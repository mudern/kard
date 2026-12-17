//! A proxy in front of the relay, and the tunnel through it.
//!
//! Two kinds: SOCKS5 (RFC 1928, with the username and password method of RFC
//! 1929) and an HTTP proxy's CONNECT method (RFC 9110, section 9.3.6). Both are
//! handed the relay's name, and it is the proxy that resolves it, so a
//! resolver on the way to the proxy is not in the path at all. Once the tunnel
//! is up the proxy is a pipe: TLS runs from this client to the relay, and what
//! the proxy sees of a session is the relay's name.
//!
//! A proxy password is kept the way an access token is: wiped when dropped,
//! and in neither `Display`, `Debug` nor any error.

use core::fmt::{self, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::ws::printable;

/// The most a username or a password may be long: the most SOCKS5 carries
/// (RFC 1929).
const LOGIN_MAX: usize = 255;
/// RFC 1035 limit on a presentation-format host name.
const HOST_MAX: usize = 253;
/// The most that is read of an HTTP proxy's answer to CONNECT.
const ANSWER_MAX: usize = 8 * 1024;

/// SOCKS5: the version, and the ways of logging in this client knows.
const SOCKS5: u8 = 0x05;
const NO_LOGIN: u8 = 0x00;
const PASSWORD: u8 = 0x02;
const NO_WAY: u8 = 0xff;
/// SOCKS5: the CONNECT command, and the address kinds of a request.
const CONNECT: u8 = 0x01;
const ADDRESS_V4: u8 = 0x01;
const ADDRESS_NAME: u8 = 0x03;
const ADDRESS_V6: u8 = 0x04;

/// What is said when the proxy, or what is behind it, goes silent.
const SILENT: &str = "the proxy stopped answering while the tunnel was being set up";

/// Which way a proxy is asked for a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    /// SOCKS5, with a username and password when one is given.
    Socks5,
    /// An HTTP proxy's CONNECT method.
    Http,
}

impl ProxyKind {
    fn scheme(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }
}

/// A proxy's username and password.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    user: String,
    password: Zeroizing<String>,
}

impl Login {
    /// `user` and `password`: one to 255 characters each, all of them ASCII
    /// from `!` to `~`, so that no space, control character or line end can be
    /// carried into what is asked of a proxy. The username may not hold `:`,
    /// which is what separates the two.
    pub fn new(user: &str, password: &str) -> Result<Self, String> {
        check_part(user, "username")?;
        check_part(password, "password")?;
        if user.contains(':') {
            return Err("a proxy username may not contain :".to_owned());
        }
        Ok(Self {
            user: user.to_owned(),
            password: Zeroizing::new(password.to_owned()),
        })
    }

    /// The name the proxy is asked to accept.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The password that goes with it.
    pub fn password(&self) -> &str {
        &self.password
    }
}

// A password is never written out, not even in a debugger's summary.
impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login { .. }")
    }
}

fn check_part(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("a proxy {what} may not be empty"));
    }
    if value.len() > LOGIN_MAX {
        return Err(format!(
            "a proxy {what} may be at most {LOGIN_MAX} characters"
        ));
    }
    if !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(format!(
            "a proxy {what} may only hold ASCII characters from ! to ~, and no spaces"
        ));
    }
    Ok(())
}

/// A proxy that every connection to the relay goes through.
///
/// Built with [`Proxy::new`] from settings, or read with [`Proxy::parse`] off
/// a command line. It is shown as `socks5://host:port`; the username and the
/// password are never part of anything that is shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    kind: ProxyKind,
    host: String,
    port: u16,
    login: Option<Login>,
}

impl Proxy {
    /// A proxy at `host:port`. `host` is a name, an IPv4 address or an IPv6
    /// address; brackets around an IPv6 address are accepted.
    pub fn new(
        kind: ProxyKind,
        host: &str,
        port: u16,
        login: Option<Login>,
    ) -> Result<Self, String> {
        let host = host.trim_matches(['[', ']']);
        check_host(host)?;
        if port == 0 {
            return Err("a proxy's port may not be 0".to_owned());
        }
        Ok(Self {
            kind,
            host: host.to_owned(),
            port,
            login,
        })
    }

    /// Reads a proxy off a command line or a settings field: `socks5://host:port`
    /// or `http://user:password@host:port`.
    ///
    /// `socks5h` is the same as `socks5`, since the relay's name is always
    /// resolved by the proxy. The port is always written. An IPv6 address goes
    /// between `[` and `]`. In the username and the password a character that
    /// a URL gives a meaning to (`@`, `:`, `%`) is percent-encoded.
    ///
    /// No error repeats anything that may be a password.
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let Some((scheme, rest)) = url.split_once("://") else {
            // Nothing of `url` is repeated: without a scheme it may be a
            // login that lost its way, and the first word of one is as likely
            // to be a password as anything else.
            return Err(
                "that is not a proxy: it is written like socks5://host:port or \
                 http://user:password@host:port"
                    .to_owned(),
            );
        };
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => ProxyKind::Socks5,
            "http" => ProxyKind::Http,
            _ => {
                return Err(format!(
                    "{} is not a kind of proxy this client knows: socks5 or http",
                    printable(scheme, 24)
                ));
            }
        };
        // The last `@` ends what comes before the host: a password may hold one.
        let (login, rest) = match rest.rsplit_once('@') {
            Some((pair, rest)) => (Some(Self::read_login(pair)?), rest),
            None => (None, rest),
        };
        let (host, port) = split_address(rest)?;
        Self::new(kind, &host, port, login)
    }

    /// `user:password` as a URL writes it.
    fn read_login(pair: &str) -> Result<Login, String> {
        let (user, password) = pair
            .split_once(':')
            .ok_or("a proxy login is a username and a password with : between them")?;
        Login::new(&decode(user)?, &decode(password)?)
    }

    /// SOCKS5 or HTTP.
    pub fn kind(&self) -> ProxyKind {
        self.kind
    }

    /// Where the proxy is, without brackets around an IPv6 address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port it listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The username and password it is shown, when there are any.
    pub fn login(&self) -> Option<&Login> {
        self.login.as_ref()
    }
}

impl fmt::Display for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}:{}",
            self.kind.scheme(),
            in_brackets(&self.host),
            self.port
        )
    }
}

// The address, and nothing of the login.
impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("a proxy needs a host".to_owned());
    }
    let plain = host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':' | b'_'));
    if host.len() > HOST_MAX || !plain {
        return Err(format!(
            "{} is not a host a proxy can be at: a name, or an IP address",
            printable(host, 64)
        ));
    }
    Ok(())
}

/// `host:port`, or `[host]:port`. Both are required.
fn split_address(address: &str) -> Result<(String, u16), String> {
    let (host, port) = match address.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest
                .split_once(']')
                .ok_or("an IPv6 address goes between [ and ]")?;
            host.parse::<Ipv6Addr>()
                .map_err(|_| "an IPv6 address goes between [ and ]")?;
            let port = after
                .strip_prefix(':')
                .ok_or("a proxy needs a port, as in socks5://[::1]:1080")?;
            (host, port)
        }
        None => address
            .rsplit_once(':')
            .ok_or("a proxy needs a port, as in socks5://127.0.0.1:1080")?,
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{} is not a port", printable(port, 16)));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("{} is not a port from 1 to 65535", printable(port, 16)))?;
    Ok((host.to_owned(), port))
}

/// `text` as a URL writes it, with `%XX` back to the byte it stands for.
fn decode(text: &str) -> Result<String, String> {
    let mut out = Vec::with_capacity(text.len());
    let mut units = text.bytes();
    while let Some(byte) = units.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let digit = |unit: Option<u8>| {
            unit.filter(|unit| unit.is_ascii_hexdigit())
                .and_then(|unit| char::from(unit).to_digit(16))
                .and_then(|value| u8::try_from(value).ok())
        };
        let Some(high) = digit(units.next()) else {
            return Err(BROKEN_ESCAPE.to_owned());
        };
        let Some(low) = digit(units.next()) else {
            return Err(BROKEN_ESCAPE.to_owned());
        };
        out.push((high << 4) | low);
    }
    String::from_utf8(out).map_err(|_| "a proxy login is not text".to_owned())
}

const BROKEN_ESCAPE: &str = "a proxy login has a % that is not followed by two hexadecimal digits";

fn in_brackets(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Why no tunnel came up.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    what: String,
    /// Trying again cannot help: the proxy refused what it was asked for, or
    /// does not speak what was asked of it.
    setting: bool,
}

impl Refusal {
    fn setting(what: &'static str) -> Self {
        Self {
            what: what.to_owned(),
            setting: true,
        }
    }

    fn now(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            setting: false,
        }
    }
}

/// A stream to `host:port` through `proxy`. The tunnel is up, and nothing has
/// gone through it yet.
pub(crate) async fn tunnel(proxy: &Proxy, host: &str, port: u16) -> Result<TcpStream, Error> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|error| Error::Proxy {
            what: format!(
                "the proxy {proxy} cannot be reached ({})",
                printable(&error.to_string(), 120)
            ),
            refused: false,
        })?;
    let setup = match proxy.kind {
        ProxyKind::Socks5 => socks5(&mut stream, proxy.login.as_ref(), host, port).await,
        ProxyKind::Http => http_connect(&mut stream, proxy.login.as_ref(), host, port).await,
    };
    setup.map_err(|refusal| Error::Proxy {
        what: refusal.what,
        refused: refusal.setting,
    })?;
    Ok(stream)
}

/// Writes all of `bytes`, and reads exactly enough to fill `bytes`. The proxy
/// going silent is the only way either fails.
async fn send(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), Refusal> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| Refusal::now(SILENT))
}

async fn receive(stream: &mut TcpStream, bytes: &mut [u8]) -> Result<(), Refusal> {
    stream
        .read_exact(bytes)
        .await
        .map(|_| ())
        .map_err(|_| Refusal::now(SILENT))
}

/// RFC 1928. The relay is asked for by name unless it is an IP address, so
/// that it is the proxy which resolves it.
async fn socks5(
    stream: &mut TcpStream,
    login: Option<&Login>,
    host: &str,
    port: u16,
) -> Result<(), Refusal> {
    // A proxy that needs no login is taken at its word, even when one is given.
    let ways: &[u8] = if login.is_some() {
        &[NO_LOGIN, PASSWORD]
    } else {
        &[NO_LOGIN]
    };
    let mut greeting = vec![SOCKS5, ways.len() as u8];
    greeting.extend_from_slice(ways);
    send(stream, &greeting).await?;
    let mut choice = [0u8; 2];
    receive(stream, &mut choice).await?;
    let [version, way] = choice;
    if version != SOCKS5 {
        return Err(Refusal::setting("the proxy does not speak SOCKS5"));
    }
    match way {
        NO_LOGIN => {}
        PASSWORD => {
            let Some(login) = login else {
                return Err(Refusal::setting(
                    "the proxy chose a way of logging in that was not offered",
                ));
            };
            // Holds the password until the proxy has been asked. Both lengths
            // are at most 255, which is all `Login` allows.
            let mut ask = Zeroizing::new(vec![0x01, login.user.len() as u8]);
            ask.extend_from_slice(login.user.as_bytes());
            ask.push(login.password.len() as u8);
            ask.extend_from_slice(login.password.as_bytes());
            send(stream, &ask).await?;
            let mut answer = [0u8; 2];
            receive(stream, &mut answer).await?;
            let [kind, status] = answer;
            if kind != 0x01 {
                return Err(Refusal::setting(
                    "the proxy does not speak SOCKS5's username and password method",
                ));
            }
            if status != 0x00 {
                return Err(Refusal::setting(
                    "the proxy refused the username and password",
                ));
            }
        }
        NO_WAY => {
            return Err(Refusal::setting(if login.is_none() {
                "the proxy asked for a username and password"
            } else {
                "the proxy refused the username and password it was offered"
            }));
        }
        _ => {
            return Err(Refusal::setting(
                "the proxy chose a way of logging in that was not offered",
            ));
        }
    }

    let mut ask = vec![SOCKS5, CONNECT, 0x00];
    if let Ok(four) = host.parse::<Ipv4Addr>() {
        ask.push(ADDRESS_V4);
        ask.extend_from_slice(&four.octets());
    } else if let Ok(six) = host.parse::<Ipv6Addr>() {
        ask.push(ADDRESS_V6);
        ask.extend_from_slice(&six.octets());
    } else {
        let name = host.as_bytes();
        let len = u8::try_from(name.len())
            .map_err(|_| Refusal::setting("the relay's name is too long for SOCKS5"))?;
        ask.push(ADDRESS_NAME);
        ask.push(len);
        ask.extend_from_slice(name);
    }
    ask.extend_from_slice(&port.to_be_bytes());
    send(stream, &ask).await?;

    let mut head = [0u8; 4];
    receive(stream, &mut head).await?;
    let [version, reply, _reserved, address_kind] = head;
    if version != SOCKS5 {
        return Err(Refusal::setting("the proxy does not speak SOCKS5"));
    }
    if reply != 0x00 {
        return Err(refused_by_socks5(reply));
    }
    // Where the proxy connected from is of no use here, but it has to be read past.
    let width = match address_kind {
        ADDRESS_V4 => 4,
        ADDRESS_V6 => 16,
        ADDRESS_NAME => {
            let mut len = [0u8; 1];
            receive(stream, &mut len).await?;
            let [len] = len;
            usize::from(len)
        }
        _ => {
            return Err(Refusal::setting(
                "the proxy answered in a way SOCKS5 does not define",
            ));
        }
    };
    let mut rest = vec![0u8; width + 2];
    receive(stream, &mut rest).await?;
    Ok(())
}

/// What a reply other than success means (RFC 1928, section 6).
fn refused_by_socks5(reply: u8) -> Refusal {
    let (what, setting) = match reply {
        0x01 => ("the proxy could not connect to the relay", false),
        0x02 => (
            "the proxy's rules do not allow connecting to the relay",
            true,
        ),
        0x03 => ("from the proxy, the relay's network is unreachable", false),
        0x04 => ("from the proxy, the relay is unreachable", false),
        0x05 => ("the relay refused the proxy's connection", false),
        0x06 => (
            "the proxy's attempt to reach the relay ran out of time",
            false,
        ),
        0x07 => ("the proxy does not offer the CONNECT command", true),
        0x08 => (
            "the proxy does not connect to addresses of the relay's kind",
            true,
        ),
        _ => ("the proxy would not connect to the relay", false),
    };
    Refusal {
        what: what.to_owned(),
        setting,
    }
}

/// RFC 9110, section 9.3.6.
async fn http_connect(
    stream: &mut TcpStream,
    login: Option<&Login>,
    host: &str,
    port: u16,
) -> Result<(), Refusal> {
    let authority = format!("{}:{port}", in_brackets(host));
    // Holds the login, in the clear, until it has been written.
    let mut ask = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(login) = login {
        let pair = Zeroizing::new(format!("{}:{}", login.user, login.password.as_str()));
        let code = base64(pair.as_bytes());
        let _ = write!(ask, "Proxy-Authorization: Basic {}\r\n", code.as_str());
    }
    ask.push_str("\r\n");
    send(stream, ask.as_bytes()).await?;
    drop(ask);

    // The headers of the answer, and not one byte more: what followed them
    // would be the relay speaking first, which it never does.
    let mut answer = Vec::new();
    let mut one = [0u8; 1];
    loop {
        match stream.read(&mut one).await {
            Ok(0) | Err(_) => return Err(Refusal::now(SILENT)),
            Ok(_) => {}
        }
        if answer.len() == ANSWER_MAX {
            return Err(Refusal::setting(
                "the proxy's answer to CONNECT is too long to be one",
            ));
        }
        let [byte] = one;
        answer.push(byte);
        if answer.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let text = String::from_utf8_lossy(&answer);
    let first = text.lines().next().unwrap_or("");
    let mut words = first.split(' ');
    let http = words.next().is_some_and(|word| word.starts_with("HTTP/1."));
    let code = words
        .next()
        .filter(|word| word.len() == 3 && word.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|word| word.parse::<u16>().ok());
    let Some(code) = code.filter(|_| http) else {
        return Err(Refusal::setting("the proxy does not speak HTTP"));
    };
    match code {
        200..=299 => Ok(()),
        407 => Err(Refusal::setting(if login.is_none() {
            "the proxy asked for a username and password"
        } else {
            "the proxy refused the username and password"
        })),
        403 => Err(Refusal::setting(
            "the proxy's rules do not allow connecting to the relay",
        )),
        _ => Err(Refusal::now(format!("the proxy answered HTTP {code}"))),
    }
}

/// `bytes` in the alphabet of RFC 4648, with padding: what HTTP's Basic scheme
/// carries (RFC 7617).
fn base64(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    fn symbol(six: u8) -> char {
        char::from(*ALPHABET.get(usize::from(six)).unwrap_or(&b'='))
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let first = three.first().copied().unwrap_or(0);
        let second = three.get(1).copied().unwrap_or(0);
        let third = three.get(2).copied().unwrap_or(0);
        out.push(symbol(first >> 2));
        out.push(symbol(((first & 0x03) << 4) | (second >> 4)));
        out.push(if three.len() > 1 {
            symbol(((second & 0x0f) << 2) | (third >> 6))
        } else {
            '='
        });
        out.push(if three.len() > 2 {
            symbol(third & 0x3f)
        } else {
            '='
        });
    }
    Zeroizing::new(out)
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;

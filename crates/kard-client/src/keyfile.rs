//! Identity files: the only place where kard touches the file system.
//!
//! A private key file is exactly the bytes of [`SecretIdentity::to_bytes`],
//! with no framing around them. It is created with mode 0600 and is never
//! overwritten. Nothing here is encryption at rest, and none is claimed.
//!
//! A public identity file is text, so that it survives being pasted into a
//! message: a header line, then the canonical public identity in hexadecimal.
//!
//! An access token, and the address of a proxy that needs a login, are one line
//! in a file only its owner can read.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use kard_core::{PUBLIC_IDENTITY_LEN, PublicIdentity, SECRET_IDENTITY_LEN, SecretIdentity};
use kard_transport::access::check_access_token;
use zeroize::Zeroizing;

/// The first line of a public identity file.
const PUBLIC_HEADER: &str = "kard-public-v1";
/// Bytes per line in a public identity file: sixty-four characters,
/// which a terminal and an editor both show whole.
const BYTES_PER_LINE: usize = 32;
/// A public identity file is never anywhere near this large.
const PUBLIC_FILE_MAX: u64 = 16 * 1024;
/// An access token is at most 512 characters, and a proxy's address with its
/// login is shorter; their files are never larger than this.
const TOKEN_FILE_MAX: u64 = 1024;

/// Writes a new private key file holding `identity`. The file must not exist.
pub fn write_key(path: &Path, identity: &SecretIdentity) -> Result<(), String> {
    let bytes = identity.to_bytes();
    write_new(path, true, &bytes)
}

/// Reads a private key file. A file that other users could read is refused.
pub fn read_key(path: &Path) -> Result<SecretIdentity, String> {
    let file = open_private(path)?;
    let bytes = read_exactly(file, SECRET_IDENTITY_LEN, path)?;
    SecretIdentity::from_bytes(&bytes)
        .map_err(|error| format!("{}: not a kard private key ({error})", path.display()))
}

/// Reads a private relay's access token: one line in a file that, like a key
/// file, only its owner can read.
///
/// A file is the only way a token is given to kard. On a command line it would
/// be kept in a shell history, and in an environment it would be handed to
/// every child process.
pub fn read_token(path: &Path) -> Result<String, String> {
    let mut text = private_line(path)?;
    check_access_token(&text).map_err(|error| {
        // The transport's own wording, without the "protocol violation" that
        // belongs to what comes over a connection.
        let what = match error {
            kard_transport::Error::Protocol(what) => what.to_owned(),
            error => error.to_string(),
        };
        format!("{}: {what}", path.display())
    })?;
    Ok(std::mem::take(&mut *text))
}

/// One line of a file that, like a key file, only its owner can read: the
/// address of a proxy, where it may have a username and a password, as the
/// command line's `--proxy-file` gives it.
pub fn read_private_line(path: &Path) -> Result<String, String> {
    private_line(path).map(|mut text| std::mem::take(&mut *text))
}

/// The one line a private file holds, without the line ending an editor puts
/// there. Nothing of it is in any error.
fn private_line(path: &Path) -> Result<Zeroizing<String>, String> {
    let file = open_private(path)?;
    let bytes = read_at_most(file, TOKEN_FILE_MAX, path)?;
    let text = core::str::from_utf8(&bytes)
        .map_err(|_| format!("{}: not text", path.display()))?
        .to_owned();
    let mut text = Zeroizing::new(text);
    while text.ends_with(['\n', '\r']) {
        text.pop();
    }
    if text.contains(['\n', '\r']) {
        return Err(format!("{}: one line, and no more", path.display()));
    }
    Ok(text)
}

/// Writes a new public identity file for `public`. The file must not exist.
pub fn write_public(path: &Path, public: &PublicIdentity) -> Result<(), String> {
    write_new(path, false, public_text(public).as_bytes())
}

/// The text of a public identity file: the header line, then the canonical
/// public identity in hexadecimal, sixty-four characters on a line.
pub fn public_text(public: &PublicIdentity) -> String {
    let bytes = public.as_bytes();
    let mut text = String::with_capacity(PUBLIC_HEADER.len() + 1 + 2 * bytes.len() + bytes.len());
    text.push_str(PUBLIC_HEADER);
    text.push('\n');
    for line in bytes.chunks(BYTES_PER_LINE) {
        for byte in line {
            text.push(hex_digit(byte >> 4));
            text.push(hex_digit(byte & 0x0f));
        }
        text.push('\n');
    }
    text
}

/// Reads a public identity file, such as the one a `/send` names.
pub fn read_public(path: &Path) -> Result<PublicIdentity, String> {
    let file = File::open(path).map_err(|error| problem(path, "could not open", &error))?;
    let metadata = file
        .metadata()
        .map_err(|error| problem(path, "could not read the details of", &error))?;
    if !metadata.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if metadata.len() > PUBLIC_FILE_MAX {
        return Err(format!(
            "{}: too large for a public identity file",
            path.display()
        ));
    }
    let mut text = String::new();
    file.take(PUBLIC_FILE_MAX + 1)
        .read_to_string(&mut text)
        .map_err(|error| problem(path, "is not text", &error))?;
    read_public_text(&text).map_err(|what| format!("{}: {what}", path.display()))
}

/// The public identity in the text of a public identity file, as
/// [`public_text`] writes it and as it survives being pasted into a message:
/// the header line, then the hexadecimal, spaces and line ends where they
/// please, the two even on one line where a message joined them. Exactly one
/// identity, and not one byte more.
pub fn read_public_text(text: &str) -> Result<PublicIdentity, String> {
    let body = match text.trim_start() {
        "" => return Err("the file is empty".to_owned()),
        text => text
            .strip_prefix(PUBLIC_HEADER)
            .ok_or_else(|| format!("the first line must be {PUBLIC_HEADER}"))?,
    };
    let mut bytes = Vec::with_capacity(PUBLIC_IDENTITY_LEN);
    // Half of a byte, waiting for the other half.
    let mut high: Option<u8> = None;
    for unit in body.chars() {
        if matches!(unit, ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if bytes.len() == PUBLIC_IDENTITY_LEN && high.is_none() {
            return Err(format!(
                "more than the {PUBLIC_IDENTITY_LEN} bytes of a public identity"
            ));
        }
        let nibble = match unit {
            '0'..='9' => unit as u8 - b'0',
            'a'..='f' => unit as u8 - b'a' + 10,
            'A'..='F' => unit as u8 - b'A' + 10,
            _ => return Err("only hexadecimal characters may follow the first line".to_owned()),
        };
        match high.take() {
            Some(high) => bytes.push((high << 4) | nibble),
            None => high = Some(nibble),
        }
    }
    if high.is_some() {
        return Err("an odd number of hexadecimal characters".to_owned());
    }
    if bytes.len() != PUBLIC_IDENTITY_LEN {
        return Err(format!(
            "{} bytes where a public identity is exactly {PUBLIC_IDENTITY_LEN}",
            bytes.len()
        ));
    }
    PublicIdentity::from_bytes(&bytes)
        .map_err(|error| format!("not a kard public identity ({error})"))
}

/// Creates `path` and writes all of `bytes` to it. A private file is 0600; a
/// public one gets the usual permissions. A file that cannot be written whole
/// is removed again, so that a truncated one is never left behind.
fn write_new(path: &Path, private: bool, bytes: &[u8]) -> Result<(), String> {
    let mut file = create_new(path, private)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| problem(path, "could not write", &error));
    if let Err(error) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn create_new(path: &Path, private: bool) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(not(unix))]
    let _ = private;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if private {
            options.mode(0o600);
        }
    }
    options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{}: already exists; kard never overwrites a key or a public identity",
                path.display()
            )
        } else {
            problem(path, "could not create", &error)
        }
    })
}

/// Opens a regular file that only its owner may read, which is what a file
/// holding a private key, an access token or a proxy's login has to be.
fn open_private(path: &Path) -> Result<File, String> {
    let file = File::open(path).map_err(|error| problem(path, "could not open", &error))?;
    let metadata = file
        .metadata()
        .map_err(|error| problem(path, "could not read the details of", &error))?;
    if !metadata.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{}: mode {:03o} lets other users read this file; make it 0600 and try again",
                path.display(),
                mode
            ));
        }
    }
    Ok(file)
}

/// The whole file, if it is at most `max` bytes.
fn read_at_most(file: File, max: u64, path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let size = file
        .metadata()
        .map_err(|error| problem(path, "could not read the size of", &error))?
        .len();
    if size > max {
        return Err(format!("{}: too large, at {size} bytes", path.display()));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size as usize));
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| problem(path, "could not read", &error))?;
    Ok(bytes)
}

/// Exactly `len` bytes, and not one more.
fn read_exactly(mut file: File, len: usize, path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let size = file
        .metadata()
        .map_err(|error| problem(path, "could not read the size of", &error))?
        .len();
    if size != len as u64 {
        return Err(format!(
            "{}: {size} bytes where a private key file is exactly {len}",
            path.display()
        ));
    }
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    file.read_exact(&mut bytes)
        .map_err(|error| problem(path, "could not read", &error))?;
    let mut extra = [0u8; 1];
    match file.read(&mut extra) {
        Ok(0) => Ok(bytes),
        Ok(_) => Err(format!(
            "{}: longer than a private key file",
            path.display()
        )),
        Err(error) => Err(problem(path, "could not read", &error)),
    }
}

fn problem(path: &Path, what: &str, error: &std::io::Error) -> String {
    format!("{}: {what} ({error})", path.display())
}

fn hex_digit(nibble: u8) -> char {
    if nibble < 10 {
        (b'0' + nibble) as char
    } else {
        (b'a' + nibble - 10) as char
    }
}

#[cfg(test)]
#[path = "keyfile_tests.rs"]
mod tests;

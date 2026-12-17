#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! The arguments: `--config <file>` or the file on its own, once, and nothing
//! else.

use super::*;

fn words(line: &[&str]) -> Vec<String> {
    line.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_config_file_is_named_or_left_to_its_default_place() {
    assert_eq!(config_file(&[]).unwrap(), None);
    // On its own, as `kard <file>` passes it on; or named.
    for line in [
        vec!["alice.config"],
        vec!["--config", "/elsewhere/kard.conf"],
    ] {
        let file = config_file(&words(&line)).unwrap().unwrap();
        assert_eq!(file, PathBuf::from(line.last().unwrap()));
    }
}

#[test]
fn what_is_not_understood_is_refused() {
    for (line, expected) in [
        (vec!["--bogus"], "not understood: --bogus"),
        (vec!["--config"], "needs a file after it"),
        (vec!["--config", "--help"], "needs a file after it"),
        (
            vec!["--config", "a", "--config", "b"],
            "one file of settings at most",
        ),
        (
            vec!["--config", "a", "stray"],
            "one file of settings at most",
        ),
        (vec!["a.conf", "b.conf"], "one file of settings at most"),
    ] {
        let error = config_file(&words(&line)).unwrap_err();
        assert!(error.contains(expected), "{line:?}: {error}");
    }
}

#[test]
fn usage_is_whole_lines() {
    assert!(USAGE.starts_with("kard-tui:"));
    assert!(USAGE.ends_with('\n'));
    assert!(USAGE.contains("--config <file>"));
    assert!(USAGE.contains("kard-tui [<file>]"));
}

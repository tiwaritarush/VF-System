//! Collecting validation problems with field paths.

use std::fmt;

/// One validation problem, e.g. `principal[3].lineage.created_by: unknown principal "A_ownr"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

/// All problems found in one file. Empty means valid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Issues(pub Vec<Issue>);

impl Issues {
    pub fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(Issue { path: path.into(), message: message.into() });
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `Ok(())` if there are no issues, otherwise `Err(self)`.
    pub fn into_result(self) -> Result<(), Issues> {
        if self.0.is_empty() { Ok(()) } else { Err(self) }
    }

    /// True if any issue's path starts with `prefix`. Used by tests.
    pub fn has_path(&self, prefix: &str) -> bool {
        self.0.iter().any(|i| i.path.starts_with(prefix))
    }
}

impl fmt::Display for Issues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, i) in self.0.iter().enumerate() {
            if n > 0 {
                writeln!(f)?;
            }
            write!(f, "{}: {}", i.path, i.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for Issues {}

/// Errors from loading a file: either it doesn't parse, or it parses and fails validation.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("parse error: {0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(Issues),
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `[a-z0-9-]` style identifier check with a length range and an extra allowed-char set.
pub(crate) fn is_ident(s: &str, min: usize, max: usize, extra: &[u8], allow_upper: bool) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || (allow_upper && b.is_ascii_uppercase())
                || extra.contains(&b)
        })
}

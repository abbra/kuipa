//! One storage policy for the server and its Tang subdirectory. Only private
//! JWKs cross this boundary, never public JWKs or the daemon's state files.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use native_ossl::util::SecretBuf;

use super::{Role, dir_files, write_private};
use crate::Error;

// systemd-creds decrypt also accepts host-only and null credentials. Check the
// first 15 bytes (20 base64 characters) of systemd's CRED_AES256_GCM_BY_TPM2_HMAC
// IDs in src/shared/creds-util.h, including WITH_PK and PINNED_SRK variants.
// systemd authenticates the complete header and payload on decryption.
const HEADER_LEN: usize = 20;
const TPM2_IDS: [&[u8; HEADER_LEN]; 4] = [
    b"DHzAexF2RZGcSwvqCLwg",
    b"+vfrk0HjQSyhpDb5Wik2",
    b"1AYt+3GtTIaAS0DvEYDx",
    b"Xi1cdgNyTq+EPG+19kCY",
];

fn is_tpm2(bytes: &[u8]) -> bool {
    TPM2_IDS.iter().any(|id| bytes.starts_with(*id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    Plain,
    Tpm2,
}

/// The only representation of a private JWK ready to commit to disk.
pub(crate) struct StoredKey(SecretBuf);

impl StoredKey {
    pub(crate) fn write(self, path: &Path) -> Result<(), Error> {
        write_private(path, self.0.as_ref())
    }
}

impl Protection {
    pub(crate) fn at(root: &Path) -> Result<Self, Error> {
        let marker = root.join(".tpm2");
        match marker.symlink_metadata() {
            Ok(m) if m.is_file() && m.len() == 0 => Ok(Self::Tpm2),
            Ok(_) => Err(format!("{} is not an empty regular file", marker.display()).into()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::Plain),
            Err(e) => Err(e.into()),
        }
    }

    /// Check existing keys before reporting protection or creating any more.
    /// Losing the marker must not silently downgrade a rotation to plaintext.
    pub(crate) fn checked(root: &Path) -> Result<Self, Error> {
        let policy = Self::at(root)?;
        let tang = root.join("tang");
        let mut header = SecretBuf::with_len(HEADER_LEN);
        for dir in [root, &tang] {
            for name in dir_files(dir, "", "jwk")? {
                if dir == root
                    && !matches!(name.as_str(), "signing.jwk" | "anchor.jwk")
                    && Role::of(&name).is_none()
                {
                    continue;
                }
                let path = dir.join(name);
                fs::File::open(&path)?.read_exact(header.as_mut_slice())?;
                if is_tpm2(header.as_ref()) != (policy == Self::Tpm2) {
                    return Err(
                        format!("{} disagrees with the .tpm2 marker", path.display()).into(),
                    );
                }
            }
        }
        Ok(policy)
    }

    pub(crate) fn prepare(self, jwk: SecretBuf) -> Result<StoredKey, Error> {
        match self {
            Self::Plain => Ok(StoredKey(jwk)),
            Self::Tpm2 => {
                let sealed = creds("encrypt", "--with-key=tpm2", jwk.as_ref())?;
                if !is_tpm2(sealed.as_ref()) {
                    return Err("systemd-creds did not produce a TPM2 credential".into());
                }
                Ok(StoredKey(sealed))
            }
        }
    }

    pub(crate) fn read(self, path: &Path) -> Result<SecretBuf, Error> {
        let bytes = SecretBuf::new(fs::read(path)?);
        match self {
            Self::Plain => Ok(bytes),
            Self::Tpm2 if is_tpm2(bytes.as_ref()) => {
                creds("decrypt", "--newline=no", bytes.as_ref())
            }
            Self::Tpm2 => Err(format!("{} is not a TPM2 credential", path.display()).into()),
        }
    }
}

// Keep the credential name stable across retirement (a rename). The seed
// travels only through pipes, never an argument or a plaintext staging file.
fn creds(verb: &str, option: &str, input: &[u8]) -> Result<SecretBuf, Error> {
    let mut child = Command::new("systemd-creds")
        .args([verb, option, "--name=kuipa-key", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("systemd-creds {verb}: {e}"))?;
    let sent = child.stdin.take().expect("piped stdin").write_all(input);
    let output = child.wait_with_output()?;
    let bytes = SecretBuf::new(output.stdout);
    if !output.status.success() {
        return Err(format!(
            "systemd-creds {verb}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    sent?;
    Ok(bytes)
}

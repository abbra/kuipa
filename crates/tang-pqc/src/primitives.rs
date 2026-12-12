//! Building blocks shared by this crate's protocol and by protocols built on
//! top of it: labelled HKDF, transcript hashing and single-use AES-256-GCM.
//!
//! ML-KEM encapsulation and decapsulation are methods on
//! [`ExchangeKey`](crate::ExchangeKey) and
//! [`ExchangeKeyPair`](crate::ExchangeKeyPair).

use std::ffi::CStr;

use native_ossl::cipher::{AeadDecryptCtx, AeadEncryptCtx, CipherAlg};
use native_ossl::digest::DigestAlg;
use native_ossl::kdf::HkdfBuilder;
use native_ossl::pkey::{DecapCtx, EncapCtx, Pkey, Private, Public};
use native_ossl::rand::Rand;
use native_ossl::util::SecretBuf;

use crate::error::{Error, Result};

/// A protocol's domain-separation label.
///
/// The label is the HKDF salt of every derivation in the protocol, and
/// prefixes every HKDF `info`, so keys derived for one protocol can never be
/// confused with keys derived for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Domain(&'static str);

impl Default for Domain {
    fn default() -> Self {
        Self::TANG
    }
}

impl Domain {
    /// The Tang escrow protocol of this crate.
    pub const TANG: Self = Self("tang-pqc/v1");

    /// A protocol label such as `"ipa-ku-enroll/v1 escrow"`.
    #[must_use]
    pub const fn new(label: &'static str) -> Self {
        Self(label)
    }

    /// The label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.0
    }

    /// `HKDF-<hash>(salt = label, ikm = ‖ikm, info = label ‖ " " ‖ purpose ‖ ‖info)`.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn hkdf(
        self,
        hash: &CStr,
        ikm: &[&[u8]],
        purpose: &str,
        info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        let mut key = SecretBuf::with_len(ikm.iter().map(|p| p.len()).sum());
        let mut offset = 0;
        for part in ikm {
            key.as_mut_slice()[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        let mut full_info = Vec::with_capacity(64);
        full_info.extend_from_slice(self.0.as_bytes());
        full_info.push(b' ');
        full_info.extend_from_slice(purpose.as_bytes());
        for part in info {
            full_info.extend_from_slice(part);
        }
        let md = DigestAlg::fetch(hash, None)?;
        HkdfBuilder::new(&md)
            .key(key.as_ref())
            .salt(self.0.as_bytes())
            .info(&full_info)
            .derive(out)?;
        Ok(())
    }

    /// A 32-byte key from [`hkdf`](Self::hkdf), held in a [`SecretBuf`].
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn derive_key(
        self,
        hash: &CStr,
        ikm: &[&[u8]],
        purpose: &str,
        info: &[&[u8]],
    ) -> Result<SecretBuf> {
        let mut key = SecretBuf::with_len(32);
        self.hkdf(hash, ikm, purpose, info, key.as_mut_slice())?;
        Ok(key)
    }

    /// A single-use 32-byte AES-256-GCM key from [`hkdf`](Self::hkdf).
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn derive_one_shot_key(
        self,
        hash: &CStr,
        ikm: &[&[u8]],
        purpose: &str,
        info: &[&[u8]],
    ) -> Result<OneShotKey> {
        Ok(OneShotKey(self.derive_key(hash, ikm, purpose, info)?))
    }
}

/// AES-256-GCM tag length.
pub const TAG_LEN: usize = 16;

/// SHA-256, by its OpenSSL name.
pub const SHA256: &CStr = c"SHA2-256";
/// SHA-384, by its OpenSSL name.
pub const SHA384: &CStr = c"SHA2-384";
/// SHA-512, by its OpenSSL name.
pub const SHA512: &CStr = c"SHA2-512";
/// SHA-256's output length.
pub const SHA256_LEN: usize = 32;
/// SHA-384's output length.
pub const SHA384_LEN: usize = 48;
/// SHA-512's output length.
pub const SHA512_LEN: usize = 64;

/// The output length of `hash`, one of [`SHA256`], [`SHA384`] and
/// [`SHA512`].
#[must_use]
pub fn digest_len(hash: &CStr) -> Option<usize> {
    [
        (SHA256, SHA256_LEN),
        (SHA384, SHA384_LEN),
        (SHA512, SHA512_LEN),
    ]
    .into_iter()
    .find(|(name, _)| *name == hash)
    .map(|(_, len)| len)
}

/// `hash` over the concatenation of `parts`.
///
/// # Errors
///
/// An OpenSSL error.
pub fn digest(hash: &CStr, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let alg = DigestAlg::fetch(hash, None)?;
    let mut ctx = alg.new_context()?;
    for part in parts {
        ctx.update(part)?;
    }
    let mut out = vec![0u8; alg.output_len()];
    let n = ctx.finish(&mut out)?;
    out.truncate(n);
    Ok(out)
}

/// SHA-256 over the concatenation of `parts`.
///
/// # Errors
///
/// An OpenSSL error.
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; SHA256_LEN]> {
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&digest(SHA256, parts)?);
    Ok(out)
}

/// SHA-384 over the concatenation of `parts`.
///
/// # Errors
///
/// An OpenSSL error.
pub fn sha384(parts: &[&[u8]]) -> Result<[u8; SHA384_LEN]> {
    let mut out = [0u8; SHA384_LEN];
    out.copy_from_slice(&digest(SHA384, parts)?);
    Ok(out)
}

/// `n` random bytes from OpenSSL's private DRBG, in a wiping buffer.
///
/// # Errors
///
/// An OpenSSL error.
pub fn random_secret(n: usize) -> Result<SecretBuf> {
    let mut buf = SecretBuf::with_len(n);
    Rand::fill_private(buf.as_mut_slice())?;
    Ok(buf)
}

fn aes_256_gcm() -> Result<CipherAlg> {
    Ok(CipherAlg::fetch(c"AES-256-GCM", None)?)
}

/// The fixed GCM nonce.  Safe because every key is single-use: each one is
/// derived from a fresh ML-KEM encapsulation.
const NONCE: [u8; 12] = [0; 12];

fn check_key(key: &[u8]) -> Result<()> {
    if key.len() == 32 {
        Ok(())
    } else {
        Err(Error::Malformed("AES-256-GCM key"))
    }
}

/// AES-256-GCM encryption under a 32-byte key with the given `nonce` and
/// optional associated data; returns `ct ‖ tag`.  Never reuse a
/// `(key, nonce)` pair.
///
/// # Errors
///
/// [`Error::Malformed`] for a key that is not 32 bytes, or an OpenSSL error.
pub fn seal_with(
    key: &[u8],
    nonce: &[u8; 12],
    aad: Option<&[u8]>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    check_key(key)?;
    let mut ctx = AeadEncryptCtx::new(&aes_256_gcm()?, key, nonce, None)?;
    if let Some(aad) = aad {
        ctx.set_aad(aad)?;
    }
    let mut out = vec![0u8; plaintext.len() + TAG_LEN];
    let n = ctx.update(plaintext, &mut out)?;
    let n = n + ctx.finalize(&mut out[n..])?;
    ctx.tag(&mut out[n..n + TAG_LEN])?;
    out.truncate(n + TAG_LEN);
    Ok(out)
}

/// Inverse of [`seal_with`].
///
/// # Errors
///
/// [`Error::RecoveryFailed`] if the ciphertext is truncated or does not
/// authenticate.
pub fn open_with(
    key: &[u8],
    nonce: &[u8; 12],
    aad: Option<&[u8]>,
    sealed: &[u8],
) -> Result<SecretBuf> {
    check_key(key)?;
    let split = sealed
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(Error::RecoveryFailed)?;
    let (ciphertext, tag) = sealed.split_at(split);
    let mut ctx = AeadDecryptCtx::new(&aes_256_gcm()?, key, nonce, None)?;
    if let Some(aad) = aad {
        ctx.set_aad(aad)?;
    }
    let mut out = SecretBuf::with_len(ciphertext.len());
    let n = ctx.update(ciphertext, out.as_mut_slice())?;
    ctx.set_tag(tag)?;
    ctx.finalize(&mut out.as_mut_slice()[n..])
        .map_err(|_| Error::RecoveryFailed)?;
    Ok(out)
}

/// A single-use 32-byte AES-256-GCM key.
///
/// Both [`seal`](Self::seal) and [`open`](Self::open) consume `self` by value,
/// preventing accidental fixed-nonce reuse at compile time.
#[must_use]
pub struct OneShotKey(SecretBuf);

impl OneShotKey {
    /// Wrap a 32-byte key for single-use AES-256-GCM.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `key` is not 32 bytes.
    pub fn try_new(key: SecretBuf) -> Result<Self> {
        check_key(key.as_ref())?;
        Ok(Self(key))
    }

    /// AES-256-GCM encryption under this single-use key; returns `ct ‖ tag`.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn seal(self, plaintext: &[u8]) -> Result<Vec<u8>> {
        seal_with(self.0.as_ref(), &NONCE, None, plaintext)
    }

    /// Inverse of [`seal`](Self::seal).
    ///
    /// # Errors
    ///
    /// [`Error::RecoveryFailed`] if the ciphertext is truncated or does not
    /// authenticate.
    pub fn open(self, sealed: &[u8]) -> Result<SecretBuf> {
        open_with(self.0.as_ref(), &NONCE, None, sealed)
    }
}

/// The nonce of chunk `counter` of a stream: a 4-byte per-stream prefix and
/// the counter, big endian.
fn chunk_nonce(prefix: [u8; 4], counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&prefix);
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// The associated data of a chunk: the stream's header, and whether this is
/// the last chunk, so truncating or extending a stream fails to authenticate.
fn chunk_aad(header: &[u8], last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 1);
    aad.extend_from_slice(header);
    aad.push(u8::from(last));
    aad
}

/// Streaming AES-256-GCM sealer that enforces a monotonic chunk counter and
/// consumes `self` on the final chunk.
#[must_use]
pub struct ChunkSealer {
    key: SecretBuf,
    prefix: [u8; 4],
    header: Vec<u8>,
    next_counter: u64,
}

impl ChunkSealer {
    /// Start a chunked stream under a 32-byte key used for this stream only.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `key` is not 32 bytes.
    pub fn new(key: SecretBuf, prefix: [u8; 4], header: Vec<u8>) -> Result<Self> {
        check_key(key.as_ref())?;
        Ok(Self {
            key,
            prefix,
            header,
            next_counter: 0,
        })
    }

    /// Seal a non-final chunk and advance the counter.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on counter overflow, or an OpenSSL error.
    pub fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let counter = self.next_counter;
        self.next_counter = counter
            .checked_add(1)
            .ok_or(Error::Malformed("chunk counter overflow"))?;
        let aad = chunk_aad(&self.header, false);
        seal_with(
            self.key.as_ref(),
            &chunk_nonce(self.prefix, counter),
            Some(&aad),
            plaintext,
        )
    }

    /// Seal the final chunk, consuming the sealer so no further chunks can be
    /// encrypted under this stream key.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn seal_final(self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let aad = chunk_aad(&self.header, true);
        seal_with(
            self.key.as_ref(),
            &chunk_nonce(self.prefix, self.next_counter),
            Some(&aad),
            plaintext,
        )
    }
}

/// Inverse of [`ChunkSealer`]: opens chunks in order and consumes `self` on
/// the final chunk.
#[must_use]
pub struct ChunkOpener {
    key: SecretBuf,
    prefix: [u8; 4],
    header: Vec<u8>,
    next_counter: u64,
}

impl ChunkOpener {
    /// Start opening a chunked stream under its 32-byte stream key.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `key` is not 32 bytes.
    pub fn new(key: SecretBuf, prefix: [u8; 4], header: Vec<u8>) -> Result<Self> {
        check_key(key.as_ref())?;
        Ok(Self {
            key,
            prefix,
            header,
            next_counter: 0,
        })
    }

    /// Open a non-final chunk and advance the counter.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on counter overflow, or [`Error::RecoveryFailed`]
    /// if the chunk is truncated, out of place, or fails authentication.
    pub fn open_next(&mut self, sealed: &[u8]) -> Result<SecretBuf> {
        let counter = self.next_counter;
        self.next_counter = counter
            .checked_add(1)
            .ok_or(Error::Malformed("chunk counter overflow"))?;
        let aad = chunk_aad(&self.header, false);
        open_with(
            self.key.as_ref(),
            &chunk_nonce(self.prefix, counter),
            Some(&aad),
            sealed,
        )
    }

    /// Open the final chunk, consuming the opener.
    ///
    /// # Errors
    ///
    /// [`Error::RecoveryFailed`] if the chunk is truncated, out of place, has
    /// the wrong last flag or header, or fails authentication.
    pub fn open_final(self, sealed: &[u8]) -> Result<SecretBuf> {
        let aad = chunk_aad(&self.header, true);
        open_with(
            self.key.as_ref(),
            &chunk_nonce(self.prefix, self.next_counter),
            Some(&aad),
            sealed,
        )
    }
}

/// ML-KEM encapsulation; returns `(ciphertext, shared secret)`.
pub(crate) fn encapsulate(key: &Pkey<Public>) -> Result<(Vec<u8>, SecretBuf)> {
    let r = EncapCtx::new(key)?.encapsulate()?;
    Ok((r.wrapped_key, SecretBuf::new(r.shared_secret)))
}

/// ML-KEM decapsulation (with FIPS 203 implicit rejection).
pub(crate) fn decapsulate(key: &Pkey<Private>, ciphertext: &[u8]) -> Result<SecretBuf> {
    Ok(SecretBuf::new(DecapCtx::new(key)?.decapsulate(ciphertext)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_secrets_have_the_length_and_differ() {
        let (a, b) = (random_secret(32).unwrap(), random_secret(32).unwrap());
        assert_eq!(a.as_ref().len(), 32);
        assert_ne!(a.as_ref(), b.as_ref());
    }

    #[test]
    fn seal_open_round_trip() {
        let key = [9u8; 32];
        let sealed = OneShotKey::try_new(SecretBuf::from_slice(&key))
            .unwrap()
            .seal(b"thirty-two bytes of shared secret")
            .unwrap();
        assert_eq!(
            OneShotKey::try_new(SecretBuf::from_slice(&key))
                .unwrap()
                .open(&sealed)
                .unwrap()
                .as_ref(),
            b"thirty-two bytes of shared secret"
        );

        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(matches!(
            OneShotKey::try_new(SecretBuf::from_slice(&key))
                .unwrap()
                .open(&bad),
            Err(Error::RecoveryFailed)
        ));
        assert!(matches!(
            OneShotKey::try_new(SecretBuf::from_slice(&[8u8; 32]))
                .unwrap()
                .open(&sealed),
            Err(Error::RecoveryFailed)
        ));
        assert!(OneShotKey::try_new(SecretBuf::from_slice(&[0u8; 16])).is_err());
    }

    #[test]
    fn chunks_match_an_independent_aes_gcm() {
        // AES-256-GCM, key 00..1f, nonce 01020304 ‖ 7 (u64 BE), aad
        // "hdr" ‖ 01, from Python's `cryptography`.
        let key: Vec<u8> = (0..32).collect();
        let expect = "771d49a91446e43e1d087f64bca14cd9fd07b5267e797316dcdb";
        let mut stream =
            ChunkSealer::new(SecretBuf::from_slice(&key), [1, 2, 3, 4], b"hdr".to_vec()).unwrap();
        for _ in 0..7 {
            let _ = stream.seal_next(b"skip").unwrap();
        }
        let sealed = stream.seal_final(b"chunk data").unwrap();
        let hex = sealed.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            write!(s, "{b:02x}").unwrap();
            s
        });
        assert_eq!(hex, expect);
        let mut opener =
            ChunkOpener::new(SecretBuf::from_slice(&key), [1, 2, 3, 4], b"hdr".to_vec()).unwrap();
        opener.next_counter = 7;
        assert_eq!(opener.open_final(&sealed).unwrap().as_ref(), b"chunk data");
    }

    #[test]
    fn a_chunk_opens_only_in_its_place() {
        let key = [5u8; 32];
        let mut stream =
            ChunkSealer::new(SecretBuf::from_slice(&key), [0; 4], b"h".to_vec()).unwrap();
        let _ = stream.seal_next(b"zero").unwrap();
        let sealed = stream.seal_next(b"x").unwrap();
        for (prefix, counter, header, last) in [
            ([1, 0, 0, 0], 1, &b"h"[..], false),
            ([0; 4], 2, b"h", false),
            ([0; 4], 1, b"g", false),
            ([0; 4], 1, b"h", true),
        ] {
            let mut opener =
                ChunkOpener::new(SecretBuf::from_slice(&key), prefix, header.to_vec()).unwrap();
            opener.next_counter = counter;
            let res = if last {
                opener.open_final(&sealed)
            } else {
                opener.open_next(&sealed)
            };
            assert!(matches!(res, Err(Error::RecoveryFailed)));
        }
        let mut opener =
            ChunkOpener::new(SecretBuf::from_slice(&key), [0; 4], b"h".to_vec()).unwrap();
        opener.next_counter = 1;
        assert!(opener.open_next(&sealed[..5]).is_err());
    }

    #[test]
    fn domains_separate_derivations() {
        let a = Domain::TANG
            .derive_key(SHA256, &[b"ikm"], "key", &[b"x"])
            .unwrap();
        let b = Domain::new("other/v1")
            .derive_key(SHA256, &[b"ikm"], "key", &[b"x"])
            .unwrap();
        let c = Domain::TANG
            .derive_key(SHA256, &[b"ikm"], "response", &[b"x"])
            .unwrap();
        assert_ne!(a.as_ref(), b.as_ref());
        assert_ne!(a.as_ref(), c.as_ref());
    }
}

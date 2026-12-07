//! Voucher issuing (§9), with `ml-dsa-blind`:
//!
//! * the **issuer** holds the voucher key and a quota, and signs blinded
//!   requests ([`sign`]): it never sees realm, host or host group, and the
//!   quota bounds the vouchers that can exist (one-more unforgeability);
//! * the **provisioner** knows what the voucher allows, blinds it
//!   ([`request`]), keeps the [`State`], and unblinds the issuer's answer
//!   into the voucher ([`finish`]);
//! * the **host** joins with the voucher (`kuipa enroll --voucher-file`),
//!   with the ephemeral key it is bound to if it is bound ([`ephemeral`]).
//!
//! Requests and responses travel as base64url text, so any channel will do.

use std::path::Path;

use kuipa_enroll::voucher::{self, Claims, SIGN_CONTEXT, Voucher};
use ml_dsa_blind::{BlindRequest, BlindResponse, Context, ParameterSet, Requester};
use native_ossl::util::SecretBuf;
use serde::{Deserialize, Serialize};
use tang_pqc::{ExchangeKeyPair, SignatureAlg, VerifyingKey, b64};

use crate::paths::{Error, write_file};

fn parameter_set(alg: SignatureAlg) -> ParameterSet {
    match alg {
        SignatureAlg::MlDsa44 => ParameterSet::MlDsa44,
        SignatureAlg::MlDsa65 => ParameterSet::MlDsa65,
        SignatureAlg::MlDsa87 => ParameterSet::MlDsa87,
    }
}

fn requester(public: &VerifyingKey) -> Result<Requester, Error> {
    let key =
        ml_dsa_blind::VerifyingKey::from_bytes(parameter_set(public.alg()), public.as_bytes())?;
    Ok(Requester::with_context(key, Context::new(SIGN_CONTEXT)?))
}

/// Generate a voucher key: write the private key (PKCS#8 PEM, mode 0600)
/// to `key` and return the public JWK for `kuipad add-voucher-key`.
///
/// # Errors
///
/// An existing `key`, a parameter set the system policy disables, or I/O.
pub fn keygen(key: &Path, alg: SignatureAlg) -> Result<String, Error> {
    if key.exists() {
        return Err(format!("{} exists", key.display()).into());
    }
    let sk = ml_dsa_blind::SigningKey::generate(parameter_set(alg))?;
    write_file(key, &sk.to_pem()?, 0o600)?;
    Ok(VerifyingKey::from_bytes(alg, sk.verifying_key().as_bytes())?.to_jwk_json())
}

/// The issuer's count.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Quota {
    /// Vouchers that may be issued in all.
    pub limit: u64,
    /// Vouchers issued so far.
    pub issued: u64,
}

/// Set the quota in `path` to `limit`, keeping the count.
///
/// # Errors
///
/// I/O or a malformed file.
pub fn set_quota(path: &Path, limit: u64) -> Result<Quota, Error> {
    let path = &real_path(path)?;
    let _guard = quota_lock(path)?;
    let quota = match std::fs::read(path) {
        Ok(bytes) => Quota {
            limit,
            ..serde_json::from_slice(&bytes)?
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Quota { limit, issued: 0 },
        Err(e) => return Err(e.into()),
    };
    store_quota(path, &quota)?;
    Ok(quota)
}

// A quota's identity is its real path: a symlink must not get a lock of its
// own, and `store_quota` replaces the file at the path it is given.
fn real_path(path: &Path) -> Result<std::path::PathBuf, Error> {
    match std::fs::canonicalize(path) {
        Ok(p) => Ok(p),
        // Not there yet (a dangling symlink is an error, not a new file).
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::fs::symlink_metadata(path).is_err() =>
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = path.file_name().ok_or("the quota path has no file name")?;
            std::fs::create_dir_all(parent)?;
            Ok(std::fs::canonicalize(parent)?.join(name))
        }
        Err(e) => Err(e.into()),
    }
}

// The separate lock inode must never be replaced while issuers are active.
fn quota_lock(path: &Path) -> Result<std::fs::File, Error> {
    crate::paths::lock_file(&crate::paths::with_suffix(path, ".lock"))
}

fn store_quota(path: &Path, quota: &Quota) -> Result<(), Error> {
    write_file(path, &serde_json::to_vec(quota)?, 0o600)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Sign one blinded `request` (base64url) with the voucher key in `key`,
/// counting it against the quota in `quota` first.  Returns the response
/// (base64url).
///
/// # Errors
///
/// An exhausted quota, a malformed request, or I/O.
pub fn sign(key: &Path, quota: &Path, request: &str) -> Result<String, Error> {
    let quota = &real_path(quota)?;
    let _guard = quota_lock(quota)?;
    let request = BlindRequest::from_bytes(&b64::decode(request.trim())?)?;
    let sk = ml_dsa_blind::SigningKey::from_pem(&crate::paths::read(key)?)?;
    let mut q: Quota = serde_json::from_slice(&std::fs::read(quota)?)?;
    if q.issued >= q.limit {
        return Err(format!("quota exhausted ({} of {} issued)", q.issued, q.limit).into());
    }
    // Counted before signing: a crash loses a voucher, never the count.
    q.issued += 1;
    store_quota(quota, &q)?;
    let response = sk.blind_sign(&request)?;
    tracing::info!("signed voucher {} of {}", q.issued, q.limit);
    Ok(b64::encode(response.as_bytes()))
}

/// What the provisioner keeps between [`request`] and [`finish`]: the
/// claims, the voucher key and the secret blinding salt.
#[derive(Serialize, Deserialize)]
pub struct State {
    key: String,
    realm: String,
    fqdn: String,
    server: String,
    hostgroup: String,
    not_before: u64,
    not_after: u64,
    lease: u64,
    binding: String,
    salt: String,
}

impl State {
    fn claims(&self) -> Result<Claims, Error> {
        let binding = b64::decode(&self.binding)?;
        if !binding.is_empty() && !voucher::is_binding_len(binding.len()) {
            return Err("bad binding in the voucher state".into());
        }
        Ok(Claims {
            realm: self.realm.clone(),
            fqdn: self.fqdn.clone(),
            server: self.server.clone(),
            hostgroup: self.hostgroup.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
            lease: self.lease,
            binding,
        })
    }
}

/// Blind `claims` for the voucher key `public` (its JWK): write the state
/// to `state` (mode 0600) and return the request (base64url) for the
/// issuer.
///
/// # Errors
///
/// A bad key, or I/O.
pub fn request(public: &[u8], claims: &Claims, state: &Path) -> Result<String, Error> {
    let key = VerifyingKey::from_jwk_json(public)?;
    let (request, pending) = requester(&key)?.blind(&claims.message())?;
    let s = State {
        key: key.to_jwk_json(),
        realm: claims.realm.clone(),
        fqdn: claims.fqdn.clone(),
        server: claims.server.clone(),
        hostgroup: claims.hostgroup.clone(),
        not_before: claims.not_before,
        not_after: claims.not_after,
        lease: claims.lease,
        binding: b64::encode(&claims.binding),
        salt: b64::encode(pending.salt()),
    };
    let json = SecretBuf::new(serde_json::to_vec(&s)?);
    write_file(state, json.as_ref(), 0o600)?;
    Ok(b64::encode(request.as_bytes()))
}

/// Unblind the issuer's `response` (base64url) for the request saved in
/// `state` into the voucher.  The response is checked first.
///
/// # Errors
///
/// A response that is not a valid signature on the request, or I/O.
pub fn finish(state: &Path, response: &str) -> Result<Voucher, Error> {
    let s: State = serde_json::from_slice(SecretBuf::new(crate::paths::read(state)?).as_ref())?;
    let key = VerifyingKey::from_jwk_json(s.key.as_bytes())?;
    let claims = s.claims()?;
    let salt = SecretBuf::new(b64::decode(&s.salt)?);
    let pending = requester(&key)?.resume(&claims.message(), salt.as_ref())?;
    let signature = pending.finalize(&BlindResponse::from(b64::decode(response.trim())?))?;
    Ok(Voucher::new(
        key.thumbprint(),
        claims,
        &signature.to_bytes(),
    )?)
}

/// Make the ephemeral key a host will join with: write it (mode 0600) to
/// `path` and return its binding, for a voucher bound to it.
///
/// # Errors
///
/// An existing `path`, or I/O.
pub fn ephemeral(path: &Path) -> Result<Vec<u8>, Error> {
    if path.exists() {
        return Err(format!("{} exists", path.display()).into());
    }
    let key = ExchangeKeyPair::generate_preferred()?;
    write_file(path, key.to_jwk()?.as_ref(), 0o600)?;
    Ok(voucher::binding(key.public().as_bytes())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_signs_cannot_exceed_the_quota() {
        // The issuer's count must be exactly the vouchers that can exist
        // (one-more unforgeability): two signers racing on the same quota
        // file must serialise, not both pass the check on one count.
        let dir = std::env::temp_dir().join(format!("kuipa-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let quota = dir.join("quota.json");
        set_quota(&quota, 4).unwrap();

        let key = dir.join("key.pem");
        let sk = ml_dsa_blind::SigningKey::generate(ParameterSet::MlDsa44).unwrap();
        std::fs::write(&key, sk.to_pem().unwrap()).unwrap();
        let public = VerifyingKey::from_bytes(SignatureAlg::MlDsa44, sk.verifying_key().as_bytes())
            .unwrap()
            .to_jwk_json();
        // One blinded request every signer uses.
        let claims = Claims {
            realm: "EXAMPLE.TEST".into(),
            fqdn: "web.example.test".into(),
            server: "ipa1.example.test".into(),
            hostgroup: String::new(),
            not_before: 0,
            not_after: 1,
            lease: 0,
            binding: Vec::new(),
        };
        let request = request(public.as_bytes(), &claims, &dir.join("state.json")).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..8 {
            let (tx, request, quota, key) =
                (tx.clone(), request.clone(), quota.clone(), key.clone());
            std::thread::spawn(move || {
                let signed = sign(&key, &quota, &request).is_ok();
                tx.send(signed).unwrap();
            });
        }
        drop(tx);
        let ok: usize = rx.into_iter().filter(|s| *s).count();
        assert_eq!(ok, 4, "exactly the quota's worth of vouchers");
        let final_: Quota = serde_json::from_slice(&std::fs::read(&quota).unwrap()).unwrap();
        assert_eq!(final_.issued, 4, "the count agrees with reality");
    }

    #[test]
    fn a_symlinked_quota_is_the_one_quota() {
        let dir = std::env::temp_dir().join(format!("kuipa-quota-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (target, link) = (dir.join("quota.json"), dir.join("link.json"));
        set_quota(&target, 3).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        set_quota(&link, 5).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        let q: Quota = serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        assert_eq!(q.limit, 5, "the target was updated, not the link replaced");
        assert_eq!(real_path(&link).unwrap(), real_path(&target).unwrap());
    }
}

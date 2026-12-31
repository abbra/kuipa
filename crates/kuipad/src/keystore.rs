//! Server key directory (`/var/lib/ipa/ku/`, §4.1): seed-form private JWKs
//! as in Tang's key directory, plus the state of the anchor exchange.
//!
//! ```text
//! anchor.jwk           this server's anchor (ML-DSA)
//! signing.jwk          server ML-DSA signing key
//! join-<kid>.jwk       advertised join keys
//! escrow-<kid>.jwk     advertised escrow keys
//! trust-<kid>.jwk      advertised trust keys (§17.4)
//! .join-<kid>.jwk      retired join keys: answered, not advertised
//! .escrow-<kid>.jwk    retired escrow keys: answered, not advertised
//! .trust-<kid>.jwk     retired trust keys: answered, not advertised
//! delegation.json      the advertised delegation, with its cosignatures
//! succession-<thp>.json  a rotated anchor's signed succession (§4.7); the
//!                      rotated anchor's private key is gone
//! peers.state          the anchor exchange state (§4.2)
//! tlog/                the transparency log and its index key (`ledger`)
//! witness-<thp>.jwk    a witness whose cosignatures the log accepts
//! .tpm2                private JWKs here and under tang/ are TPM2 credentials
//! ```

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use kuipa_enroll::anchors::AnchorState;
use kuipa_enroll::delegation::{Delegation, SignedSuccession};
use kuipa_enroll::epoch::SignedEpoch;
use kuipa_enroll::realm::ServerKeys;
use tang_pqc::{ExchangeKeyPair, SigningKey, Thumbprint, VerifyingKey};

use crate::Error;

mod private;
pub(crate) use private::Protection;

/// The sorted names of the `*.<ext>` files in `dir` that start with
/// `prefix`; none when the directory is missing.
pub(crate) fn dir_files(dir: &Path, prefix: &str, ext: &str) -> Result<Vec<String>, Error> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut names = Vec::new();
    for entry in entries {
        if let Ok(name) = entry?.file_name().into_string()
            && name.starts_with(prefix)
            && Path::new(&name).extension().is_some_and(|e| e == ext)
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// A kind of exchange key, whose old ones are kept for what they answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Join keys.
    Join,
    /// Escrow keys.
    Escrow,
    /// Trust keys (§17.4).
    Trust,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 3] = [Self::Join, Self::Escrow, Self::Trust];

    /// The file name prefix and `rotate-keys` option.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Join => "join",
            Self::Escrow => "escrow",
            Self::Trust => "trust",
        }
    }

    /// The role of a key file, and whether it is retired (`.` prefix).
    fn of(file: &str) -> Option<(Self, bool)> {
        let (retired, name) = file.strip_prefix('.').map_or((false, file), |n| (true, n));
        Self::ALL
            .into_iter()
            .find(|r| {
                name.strip_prefix(r.name())
                    .is_some_and(|t| t.starts_with('-'))
            })
            .map(|r| (r, retired))
    }
}

/// Which keys [`KeyStore::rotate`] replaces, one flag per
/// `rotate-keys` option.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    /// The roles to retire and create new keys for.
    pub roles: Vec<Role>,
    /// Replace the signing key.  The old one is not kept: it only signs
    /// advertisements and bundles, and the next claim names the new one.
    pub signing: bool,
}

/// What [`KeyStore::rotate`] or [`KeyStore::prune`] changed: file names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Keys created.
    pub created: Vec<String>,
    /// Keys retired (still answered, no longer advertised).
    pub retired: Vec<String>,
    /// Keys removed.
    pub removed: Vec<String>,
}

/// The key directory.
#[derive(Clone, Debug)]
pub struct KeyStore {
    dir: PathBuf,
}

/// Write `data` to `path` atomically with mode 0600.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

impl KeyStore {
    /// A key store at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Whether all private server and Tang keys have TPM2 credential headers.
    /// Loading the keys also authenticates the credentials on this TPM.
    ///
    /// # Errors
    ///
    /// I/O errors or keys inconsistent with the directory's `.tpm2` marker.
    pub fn tpm_sealed(&self) -> Result<bool, Error> {
        Ok(Protection::checked(&self.dir)? == Protection::Tpm2
            && self.path("signing.jwk").try_exists()?)
    }

    /// Check the independently provisioned local policy before any key operation.
    ///
    /// # Errors
    ///
    /// Missing, unsafe or inconsistent protection state, or unapproved plaintext.
    pub fn check_local_protection(&self, allow_plaintext: bool) -> Result<(), Error> {
        use std::os::unix::fs::MetadataExt as _;
        let state = self.path(".protection");
        let uid = fs::metadata("/proc/self")?.uid();
        for (path, directory) in [(&self.dir, true), (&state, false)] {
            let m = path.symlink_metadata().map_err(|e| {
                format!(
                    "{}: {e}; local mode needs a 0700 key directory with a 0600 .protection \
                     file saying tpm2 or plaintext (see \"Standalone host with localkdc\" in \
                     deploy.md)",
                    path.display()
                )
            })?;
            if m.uid() != uid
                || m.mode() & 0o077 != 0
                || (if directory { !m.is_dir() } else { !m.is_file() })
            {
                return Err(format!("unsafe local key state: {}", path.display()).into());
            }
        }
        let policy = Protection::checked(&self.dir)?;
        match (fs::read(&state)?.as_slice(), policy) {
            (b"tpm2\n", Protection::Tpm2) => Ok(()),
            (b"plaintext\n", Protection::Plain) if allow_plaintext => {
                tracing::warn!(
                    "local keys are NOT TPM-sealed: disk access exposes seals and escrow"
                );
                Ok(())
            }
            _ => Err(format!(
                "{} does not match the keys, or plaintext lacks allow_plaintext_keys",
                state.display()
            )
            .into()),
        }
    }

    /// Load the server's keys.
    ///
    /// Private key files are read into wiping buffers, so the seed does
    /// not linger in freed heap memory after the load.
    ///
    /// # Errors
    ///
    /// I/O or a malformed key.
    pub fn load(&self) -> Result<ServerKeys, Error> {
        // Load fail-closed: verify every key against the marker before any read.
        let protection = Protection::checked(&self.dir)?;
        let signing = SigningKey::from_jwk(protection.read(&self.path("signing.jwk"))?.as_ref())?;
        let mut keys = ServerKeys::new(signing);
        for name in self.names()? {
            if let Some((role, retired)) = Role::of(&name) {
                let key = ExchangeKeyPair::from_jwk(protection.read(&self.path(&name))?.as_ref())?;
                match (retired, role) {
                    (true, _) => keys.retired.push(key),
                    (false, Role::Join) => keys.join.push(key),
                    (false, Role::Escrow) => keys.escrow.push(key),
                    (false, Role::Trust) => keys.trust.push(key),
                }
            } else if name.starts_with("voucher-") {
                keys.vouchers
                    .push(VerifyingKey::from_jwk_json(&fs::read(self.path(&name))?)?);
            }
        }
        if keys.join.is_empty() || keys.escrow.is_empty() {
            return Err("key directory has no join or escrow key".into());
        }
        Ok(keys)
    }

    /// Accept vouchers signed under the public key `jwk` (§9), stored as
    /// `voucher-<thumbprint>.jwk`.  Returns the thumbprint.  Remove the
    /// file to stop accepting them.
    ///
    /// # Errors
    ///
    /// Not a public ML-DSA JWK, or an I/O error.
    pub fn add_voucher_key(&self, jwk: &[u8]) -> Result<Thumbprint, Error> {
        self.add_public_key("voucher", jwk)
    }

    /// Accept transparency-log cosignatures by the witness whose public
    /// key is `jwk` (DESIGN-tlog.md §4), stored as `witness-<thumbprint>.jwk`.
    /// Returns the thumbprint.  Remove the file to stop accepting them.
    ///
    /// # Errors
    ///
    /// Not a public ML-DSA JWK, or an I/O error.
    pub fn add_witness_key(&self, jwk: &[u8]) -> Result<Thumbprint, Error> {
        self.add_public_key("witness", jwk)
    }

    fn add_public_key(&self, role: &str, jwk: &[u8]) -> Result<Thumbprint, Error> {
        let key = Self::public_key(jwk)?;
        let thp = *key.thumbprint();
        fs::write(self.path(&format!("{role}-{thp}.jwk")), key.to_jwk_json())?;
        Ok(thp)
    }

    fn public_key(jwk: &[u8]) -> Result<VerifyingKey, Error> {
        let value: serde_json::Value = serde_json::from_slice(jwk)?;
        if value.get("priv").is_some() || value.get("d").is_some() {
            return Err("expected a public JWK, not a private key".into());
        }
        Ok(VerifyingKey::from_jwk_json(jwk)?)
    }

    /// The witnesses whose cosignatures the log accepts.
    ///
    /// # Errors
    ///
    /// I/O, or a malformed witness key file.
    pub fn witness_keys(&self) -> Result<Vec<VerifyingKey>, Error> {
        let mut keys = Vec::new();
        for name in self.names()? {
            if name.starts_with("witness-") {
                keys.push(Self::public_key(&fs::read(self.path(&name))?)?);
            }
        }
        Ok(keys)
    }

    /// Generate this server's anchor, a signing key, and one join and one
    /// escrow key, refusing to overwrite existing ones.  Returns the
    /// anchor.
    ///
    /// # Errors
    ///
    /// I/O errors, or a key the system crypto policy disables.
    pub fn generate(&self) -> Result<SigningKey, Error> {
        // Private keys live here: not readable by other users.
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)?;
        }
        if self.path("signing.jwk").exists() || self.path("anchor.jwk").exists() {
            return Err("keys already exist".into());
        }
        let protection = Protection::checked(&self.dir)?;
        let anchor = SigningKey::generate_preferred()?;
        protection
            .prepare(anchor.to_jwk()?)?
            .write(&self.path("anchor.jwk"))?;
        self.create_signing(protection)?;
        for role in Role::ALL {
            self.create(protection, role)?;
        }
        Ok(anchor)
    }

    fn names(&self) -> Result<Vec<String>, Error> {
        dir_files(&self.dir, "", "jwk")
    }

    fn create_signing(&self, protection: Protection) -> Result<(), Error> {
        let signing = SigningKey::generate_preferred()?;
        protection
            .prepare(signing.to_jwk()?)?
            .write(&self.path("signing.jwk"))
    }

    /// Create a key for `role`; returns its file name.
    fn create(&self, protection: Protection, role: Role) -> Result<String, Error> {
        let key = ExchangeKeyPair::generate_preferred()?;
        let name = format!("{}-{}.jwk", role.name(), key.public().kid());
        protection
            .prepare(key.to_jwk()?)?
            .write(&self.path(&name))?;
        Ok(name)
    }

    /// Rotate the keys selected by `which`: new join and escrow keys are
    /// created first, then the current ones are retired (renamed to
    /// `.<name>`, with the time of retirement as their modification time),
    /// so the store always has a key of each role.  The daemon picks the
    /// changes up when it restarts.
    ///
    /// # Errors
    ///
    /// I/O errors, or a key the system crypto policy disables.
    pub fn rotate(&self, which: Rotation) -> Result<Changes, Error> {
        let mut changes = Changes::default();
        let protection = Protection::checked(&self.dir)?;
        let current = self.names()?;
        for role in which.roles {
            changes.created.push(self.create(protection, role)?);
            let prefix = format!("{}-", role.name());
            for name in current.iter().filter(|n| n.starts_with(&prefix)) {
                let retired = format!(".{name}");
                fs::rename(self.path(name), self.path(&retired))?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(self.path(&retired))?
                    .set_modified(SystemTime::now())?;
                changes.retired.push(retired);
            }
        }
        if which.signing {
            self.create_signing(protection)?;
            changes.created.push("signing.jwk".into());
        }
        Ok(changes)
    }

    /// Remove retired join and trust keys retired more than `join` ago,
    /// retired escrow keys retired more than `escrow` ago, and expired
    /// successions.
    ///
    /// Join keys need to outlive the advertisements that name them (7 days);
    /// escrow keys need to outlive every sealed keytab bound to them, which
    /// hosts rebind whenever they rotate their keys.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn prune(&self, join: Duration, escrow: Duration) -> Result<Changes, Error> {
        let mut changes = Changes::default();
        let now = SystemTime::now();
        for name in self.names()? {
            let age = match Role::of(&name) {
                Some((Role::Escrow, true)) => escrow,
                Some((_, true)) => join,
                _ => continue,
            };
            let retired = fs::metadata(self.path(&name))?.modified()?;
            if now.duration_since(retired).unwrap_or_default() >= age {
                fs::remove_file(self.path(&name))?;
                changes.removed.push(name);
            }
        }
        // Successions are useless once they expire.
        let at = tang_pqc::unix_seconds(now);
        for name in dir_files(&self.dir, "succession-", "json")? {
            let expired = serde_json::from_slice::<SignedSuccession>(&fs::read(self.path(&name))?)
                .ok()
                .and_then(|s| s.statement().ok())
                .is_some_and(|s| !s.valid_at(at));
            if expired {
                fs::remove_file(self.path(&name))?;
                changes.removed.push(name);
            }
        }
        Ok(changes)
    }

    /// Replace this server's anchor (§4.7): create a new one, have the
    /// current one sign the succession to it for `realm`, valid for
    /// `validity`, store the succession, and only then replace
    /// `anchor.jwk`, which deletes the old private key.  Returns the old
    /// and the new thumbprint.  The daemon picks the new anchor up when it
    /// restarts; its next claim names it.
    ///
    /// # Errors
    ///
    /// No anchor, I/O errors, or a key the system crypto policy disables.
    pub fn rotate_anchor(
        &self,
        realm: &str,
        validity: Duration,
    ) -> Result<(Thumbprint, Thumbprint), Error> {
        let protection = Protection::checked(&self.dir)?;
        let old = self.anchor()?;
        let new = SigningKey::generate_preferred()?;
        let replacement = protection.prepare(new.to_jwk()?)?;
        let now = tang_pqc::now();
        let succession = SignedSuccession::issue(
            &old,
            realm,
            new.public().thumbprint(),
            now,
            now + validity.as_secs(),
        )?;
        let old = *old.public().thumbprint();
        write_private(
            &self.path(&format!("succession-{old}.json")),
            serde_json::to_string(&succession)?.as_bytes(),
        )?;
        replacement.write(&self.path("anchor.jwk"))?;
        Ok((old, *new.public().thumbprint()))
    }

    /// The successions of this server's rotated anchors.
    ///
    /// # Errors
    ///
    /// I/O errors or a malformed file.
    pub fn successions(&self) -> Result<Vec<SignedSuccession>, Error> {
        dir_files(&self.dir, "succession-", "json")?
            .iter()
            .map(|name| Ok(serde_json::from_slice(&fs::read(self.path(name))?)?))
            .collect()
    }

    /// Load this server's anchor.
    ///
    /// # Errors
    ///
    /// I/O errors or a malformed key.
    pub fn anchor(&self) -> Result<SigningKey, Error> {
        Ok(SigningKey::from_jwk(
            Protection::checked(&self.dir)?
                .read(&self.path("anchor.jwk"))?
                .as_ref(),
        )?)
    }

    /// The advertised delegation, if one was stored.
    ///
    /// # Errors
    ///
    /// I/O errors other than a missing file, or a malformed delegation.
    pub fn delegation(&self) -> Result<Option<Delegation>, Error> {
        match fs::read(self.path("delegation.json")) {
            Ok(json) => Ok(Some(Delegation::from_json(&json)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Store the advertised delegation.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn store_delegation(&self, delegation: &Delegation) -> Result<(), Error> {
        write_private(
            &self.path("delegation.json"),
            delegation.to_json().as_bytes(),
        )
    }

    /// The anchor exchange state (empty if none was stored).
    ///
    /// # Errors
    ///
    /// I/O errors other than a missing file, or a malformed state.
    pub fn peer_state(&self) -> Result<AnchorState, Error> {
        match fs::read(self.path("peers.state")) {
            Ok(bytes) => Ok(AnchorState::from_trusted_bytes(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AnchorState::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Store the anchor exchange state.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn store_peer_state(&self, state: &AnchorState) -> Result<(), Error> {
        write_private(&self.path("peers.state"), &state.to_bytes())
    }

    /// The anchor epoch log (§4.8); empty if none was stored.
    ///
    /// # Errors
    ///
    /// I/O errors other than a missing file, or a malformed chain.
    pub fn epoch(&self) -> Result<Vec<SignedEpoch>, Error> {
        match fs::read(self.path("epoch.json")) {
            Ok(json) => Ok(serde_json::from_slice(&json)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Store the anchor epoch log.
    ///
    /// # Errors
    ///
    /// I/O errors.
    pub fn store_epoch(&self, chain: &[SignedEpoch]) -> Result<(), Error> {
        write_private(
            &self.path("epoch.json"),
            serde_json::to_vec(chain)?.as_slice(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_protection_survives_marker_loss_and_plaintext_restore() {
        use std::os::unix::fs::DirBuilderExt as _;
        let dir = std::env::temp_dir().join(format!("kuipa-policy-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let store = KeyStore::new(&dir);
        let state = dir.join(".protection");
        let missing = store.check_local_protection(true).unwrap_err().to_string();
        assert!(missing.contains(state.to_str().unwrap()), "{missing}");
        write_private(&state, b"tpm2\n").unwrap();
        fs::write(dir.join(".tpm2"), []).unwrap();
        store.check_local_protection(false).unwrap();
        fs::remove_file(dir.join(".tpm2")).unwrap();
        let key = SigningKey::generate_preferred().unwrap();
        write_private(&dir.join("signing.jwk"), key.to_jwk().unwrap().as_ref()).unwrap();
        assert!(store.check_local_protection(true).is_err());
        write_private(&state, b"plaintext\n").unwrap();
        assert!(store.check_local_protection(false).is_err());
        store.check_local_protection(true).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sealed_key_lifecycle() {
        use crate::tang::TangKeys;
        use std::process::Command;

        // Isolate the fixture's PATH and TPM id from other tests in this process.
        let Some(dir) = std::env::var_os("KUIPA_KEYSTORE_TEST_CHILD") else {
            let dir = std::env::temp_dir().join(format!("kuipa-tpm-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let fake =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../kuipa-tools/tests/data/fake-tpm");
            assert!(fake.join("systemd-creds").is_file());
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "keystore::tests::sealed_key_lifecycle"])
                .env("KUIPA_KEYSTORE_TEST_CHILD", &dir)
                .env("KUIPA_FAKE_TPM", dir.join("id"))
                .env("PATH", format!("{}:/usr/bin:/bin", fake.display()))
                .status()
                .unwrap();
            fs::remove_dir_all(&dir).unwrap();
            assert!(status.success());
            return;
        };
        let dir = PathBuf::from(dir);
        let id = dir.join("id");
        let marker = dir.join(".tpm2");
        fs::write(&id, "one").unwrap();
        fs::write(&marker, []).unwrap();
        let store = KeyStore::new(&dir);
        let tang = TangKeys::new(&dir);
        let anchor = store.generate().unwrap();
        let old_pin = tang.generate().unwrap();
        let public = anchor.public().to_jwk_json();
        store.add_witness_key(public.as_bytes()).unwrap();
        assert_eq!(
            store.witness_keys().unwrap()[0].thumbprint(),
            anchor.public().thumbprint()
        );
        let keys = store.load().unwrap();
        let old_join = keys.join[0].public().kid();
        let rotate = Rotation {
            roles: Role::ALL.to_vec(),
            signing: true,
        };
        store.rotate(rotate.clone()).unwrap();
        let (_, new) = store
            .rotate_anchor("R", Duration::from_secs(86400))
            .unwrap();
        let pin = tang.rotate().unwrap();
        assert!(store.tpm_sealed().unwrap());
        assert_eq!(store.anchor().unwrap().public().thumbprint(), &new);
        assert!(store.load().unwrap().join_key(old_join).is_some());
        assert_eq!(tang.thumbprints().unwrap(), [pin]);

        fs::write(&id, "two").unwrap();
        assert!(store.load().is_err());
        assert!(tang.server().is_err());
        fs::remove_file(&id).unwrap();
        assert!(tang.rotate().is_err());
        fs::write(&id, "one").unwrap();
        assert_eq!(tang.thumbprints().unwrap(), [pin]);

        fs::remove_file(&marker).unwrap();
        assert!(
            store.rotate(rotate).is_err(),
            "never downgrade to plaintext"
        );
        fs::write(&marker, []).unwrap();
        let retired_join = dir.join(format!(".join-{old_join}.jwk"));
        let sealed = fs::read(&retired_join).unwrap();
        // A systemd host-key credential is encrypted but not TPM-bound.
        fs::write(&retired_join, b"Whxqht+dQJax1aZeCGLxmg==").unwrap();
        assert!(store.tpm_sealed().is_err(), "mixed server keys");
        assert!(store.load().is_err());
        fs::write(retired_join, sealed).unwrap();
        let retired = dir.join(format!("tang/.{old_pin}.jwk"));
        fs::write(retired, anchor.to_jwk().unwrap().as_ref()).unwrap();
        assert!(store.tpm_sealed().is_err(), "mixed Tang keys");
        assert!(tang.server().is_err());
    }

    #[test]
    fn rotate_anchor_leaves_a_succession() {
        let dir = std::env::temp_dir().join(format!("kuipa-keystore-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::new(&dir);
        let old = store.generate().unwrap();
        assert_eq!(store.successions().unwrap(), []);
        let (was, now) = store
            .rotate_anchor("R", Duration::from_secs(400 * 86400))
            .unwrap();
        assert_eq!(&was, old.public().thumbprint());
        let current = store.anchor().unwrap();
        assert_eq!(current.public().thumbprint(), &now);
        assert_ne!(was, now);
        assert!(
            !fs::read_dir(&dir).unwrap().any(|e| {
                fs::read(e.unwrap().path()).is_ok_and(|b| {
                    b.windows(old.to_jwk().unwrap().as_ref().len())
                        .any(|w| w == old.to_jwk().unwrap().as_ref())
                })
            }),
            "the old private key is gone"
        );
        let successions = store.successions().unwrap();
        assert_eq!(successions.len(), 1);
        let at = tang_pqc::now();
        let s = successions[0]
            .check("R", &tang_pqc::Policy::default(), at)
            .unwrap();
        assert_eq!((s.old, s.new), (was, now));
        // Kept by prune until it expires.
        let pruned = store
            .prune(Duration::from_secs(1), Duration::from_secs(1))
            .unwrap();
        assert_eq!(pruned.removed, Vec::<String>::new());
        assert_eq!(store.successions().unwrap().len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn generate_then_load() {
        let dir = std::env::temp_dir().join(format!("kuipa-keystore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::new(&dir);
        let anchor = store.generate().unwrap();
        assert!(!store.tpm_sealed().unwrap());
        let keys = store.load().unwrap();
        assert_eq!((keys.join.len(), keys.escrow.len()), (1, 1));
        assert_eq!(
            store.anchor().unwrap().public().thumbprint(),
            anchor.public().thumbprint()
        );
        assert!(store.generate().is_err(), "never overwrites keys");

        assert!(store.delegation().unwrap().is_none());
        assert!(store.peer_state().unwrap().is_empty());
        let d = Delegation::issue(&anchor, "R", "s", keys.signing.public(), 1, 2).unwrap();
        store.store_delegation(&d).unwrap();
        assert_eq!(store.delegation().unwrap(), Some(d));
        store.store_peer_state(&AnchorState::default()).unwrap();
        assert!(store.peer_state().unwrap().is_empty());

        for name in ["anchor.jwk", "signing.jwk", "delegation.json"] {
            let mode = fs::metadata(dir.join(name)).unwrap();
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotate_and_prune() {
        let dir = std::env::temp_dir().join(format!("kuipa-rotate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::new(&dir);
        store.generate().unwrap();
        let before = store.load().unwrap();
        let old_join = *before.join[0].public().kid();
        let old_signing = *before.signing.public().thumbprint();

        let changes = store
            .rotate(Rotation {
                roles: vec![Role::Join],
                signing: true,
            })
            .unwrap();
        assert_eq!(changes.created.len(), 2, "{changes:?}");
        assert_eq!(changes.retired, [format!(".join-{old_join}.jwk")]);
        let after = store.load().unwrap();
        assert_eq!(after.join.len(), 1);
        assert_ne!(after.join[0].public().kid(), &old_join);
        assert!(
            after.join_key(&old_join).is_some(),
            "the old join key is still answered"
        );
        assert_eq!(after.escrow.len(), 1, "escrow keys untouched");
        assert_ne!(after.signing.public().thumbprint(), &old_signing);

        // Escrow keys are kept longer than join keys.
        store
            .rotate(Rotation {
                roles: vec![Role::Escrow],
                ..Rotation::default()
            })
            .unwrap();
        let pruned = store
            .prune(Duration::ZERO, Duration::from_secs(3600))
            .unwrap();
        assert_eq!(pruned.removed, [format!(".join-{old_join}.jwk")]);
        let keys = store.load().unwrap();
        assert!(keys.join_key(&old_join).is_none());
        assert_eq!(keys.retired.len(), 1, "the retired escrow key stays");
        assert_eq!(
            store
                .prune(Duration::ZERO, Duration::ZERO)
                .unwrap()
                .removed
                .len(),
            1
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

//! Where the client keeps things, and atomic private writes.
//!
//! All paths hang off a root (`KUIPA_ROOT`, default `/`) so the tools can
//! be exercised without touching the system.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use kuipa_enroll::delegation::{CLOCK_SKEW, Pinned};
use kuipa_enroll::merkle::Hash;
use serde::{Deserialize, Serialize};

/// Client paths.
#[derive(Clone, Debug)]
pub struct Paths {
    root: PathBuf,
    local: Option<RealmPaths>,
}

#[derive(Clone, Debug)]
struct RealmPaths {
    config: PathBuf,
    state: PathBuf,
    server: LocalServer,
}

/// A local realm and the sole server reachable through its Unix socket.
/// Only a validated, explicitly selected client profile constructs one.
#[derive(Clone, Debug)]
pub struct LocalServer {
    pub(crate) public: PublicState,
    pub(crate) endpoint: String,
}

impl Paths {
    /// Select `realm` or `$KUIPA_REALM`, otherwise the system IPA client.
    /// The local profile roots default to `/etc/kuipa/realms` and
    /// `/var/lib/kuipa/realms` below `$KUIPA_ROOT`.
    ///
    /// # Errors
    ///
    /// The requested realm is unsafe, missing or misconfigured.
    pub fn from_env(realm: Option<&str>) -> Result<Self, Error> {
        let paths = Self::new(std::env::var_os("KUIPA_ROOT").unwrap_or_else(|| "/".into()));
        let selected = std::env::var_os("KUIPA_REALM");
        let Some(name) = realm.map(std::ffi::OsStr::new).or(selected.as_deref()) else {
            return Ok(paths);
        };
        let realm = name.to_str().ok_or("non-UTF-8 client realm")?;
        let config = std::env::var_os("KUIPA_CONFIG_DIR")
            .map_or_else(|| paths.at("etc/kuipa/realms"), PathBuf::from);
        let state = std::env::var_os("KUIPA_STATE_DIR")
            .map_or_else(|| paths.at("var/lib/kuipa/realms"), PathBuf::from);
        paths.select(realm, &config, &state)
    }

    fn select(mut self, realm: &str, config: &Path, state: &Path) -> Result<Self, Error> {
        use kuipa_enroll::realm::is_safe_name;

        #[derive(Deserialize)]
        struct Profile {
            #[serde(flatten)]
            public: PublicState,
            endpoint: String,
        }

        if !is_safe_name(realm) {
            return Err(format!("invalid client realm {realm:?}").into());
        }
        let config = config.join(realm);
        let file = config.join("realm.json");
        let Profile { public, endpoint } = serde_json::from_slice(&read(&file)?)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        if public.realm != realm
            || !is_safe_name(&public.fqdn)
            || !matches!(public.servers.as_slice(), [name] if is_safe_name(name))
            || !endpoint.starts_with("unix:/")
        {
            return Err(format!(
                "{}: expected realm {realm}, one server and an absolute unix: endpoint",
                file.display()
            )
            .into());
        }
        self.local = Some(RealmPaths {
            config,
            state: state.join(realm),
            server: LocalServer { public, endpoint },
        });
        Ok(self)
    }

    /// The selected local realm, or `None` for the system IPA client.
    #[must_use]
    pub fn local_realm(&self) -> Option<&str> {
        self.local_server().map(|s| s.public.realm.as_str())
    }

    pub(crate) fn local_server(&self) -> Option<&LocalServer> {
        self.local.as_ref().map(|l| &l.server)
    }

    pub(crate) fn check_sealed_realm(&self, realm: &str) -> Result<(), Error> {
        if let Some(selected) = self.local_realm()
            && selected != realm
        {
            return Err(format!("sealed for realm {realm}, not {selected}").into());
        }
        Ok(())
    }

    /// Paths under `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            local: None,
        }
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn config(&self, file: &str) -> PathBuf {
        match &self.local {
            Some(local) => local.config.join(file),
            None => self.at("etc/ipa").join(file),
        }
    }

    fn runtime(&self) -> PathBuf {
        match self.local_realm() {
            Some(realm) => self.at("run/kuipa/realms").join(realm),
            None => self.at("run/ipa"),
        }
    }

    /// `/etc/krb5.keytab`.
    #[must_use]
    pub fn keytab(&self) -> PathBuf {
        match &self.local {
            Some(local) => local.config.join("krb5.keytab"),
            None => self.at("etc/krb5.keytab"),
        }
    }

    /// `/run/ipa/krb5.keytab`: the unsealed keytab in file mode (§7.3).
    #[must_use]
    pub fn run_keytab(&self) -> PathBuf {
        self.runtime().join("krb5.keytab")
    }

    /// `/etc/ipa/krb5.keytab.sealed`.
    #[must_use]
    pub fn sealed(&self) -> PathBuf {
        self.config("krb5.keytab.sealed")
    }

    /// `/run/ipa/kuipa/<escaped path>`: the unsealed copy of a protected
    /// keytab or file other than the host keytab (§7.5).  The name is the
    /// absolute path with `/` as `-` and anything but ASCII letters,
    /// digits, `_` and `.` (and `-` itself) as `\xNN`, as `systemd-escape
    /// --path` writes it.
    #[must_use]
    pub fn run_copy(&self, path: &Path) -> PathBuf {
        let mut name = String::new();
        for b in path.to_string_lossy().trim_start_matches('/').bytes() {
            match b {
                b'/' => name.push('-'),
                b'.' if name.is_empty() => name.push_str("\\x2e"),
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' => name.push(char::from(b)),
                _ => {
                    let _ = write!(name, "\\x{b:02x}");
                }
            }
        }
        self.runtime().join("kuipa").join(name)
    }

    /// `/etc/ipa/ca.crt`.
    #[must_use]
    pub fn ca(&self) -> PathBuf {
        self.config("ca.crt")
    }

    /// `/etc/ipa/ku-anchors`: one thumbprint per line, optionally followed
    /// by its expiry in Unix seconds (pre-provisioned pins).
    #[must_use]
    pub fn anchors(&self) -> PathBuf {
        self.config("ku-anchors")
    }

    /// `/etc/ipa/ku-witnesses.json`: the transparency-log witnesses this
    /// host trusts, and how many of them must cosign a head
    /// (`kuipa tlog witnesses`); world-readable, like the anchors.
    #[must_use]
    pub fn witnesses(&self) -> PathBuf {
        self.config("ku-witnesses.json")
    }

    fn state_dir(&self) -> PathBuf {
        match &self.local {
            Some(local) => local.state.clone(),
            None => self.at("var/lib/ipa-client/ku"),
        }
    }

    /// The host's own kuipa data directory for `kuipa escrow`: the seal
    /// descriptors it seals deposits with, root-only.
    #[must_use]
    pub(crate) fn escrow_dir(&self) -> PathBuf {
        self.state_dir().join("escrow")
    }

    /// The servers' advertisements kept between runs, to fetch them
    /// conditionally (`net::cache_advertisements_in`).
    #[must_use]
    pub fn advertisements(&self) -> PathBuf {
        self.state_dir().join("advertisements")
    }

    /// The client state.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.state_dir().join("state.json")
    }

    /// `/etc/ipa/ku/realm.json`: public realm, hostname and servers.
    #[must_use]
    pub(crate) fn public_state(&self) -> PathBuf {
        match &self.local {
            Some(local) => local.config.join("realm.json"),
            None => self.at("etc/ipa/ku/realm.json"),
        }
    }

    /// PKINIT anchors from the realm (PEM), for anonymous PKINIT armour.
    #[must_use]
    pub fn pkinit_anchors(&self) -> PathBuf {
        self.state_dir().join("pkinit-anchors.pem")
    }

    /// The `krb5.conf` generated from verified realm data: a fallback for
    /// hosts whose system configuration does not know the realm.
    #[must_use]
    pub fn krb5_conf(&self) -> PathBuf {
        self.state_dir().join("krb5.conf")
    }

    /// `/etc/krb5.conf`.
    #[must_use]
    pub fn system_krb5_conf(&self) -> PathBuf {
        self.at("etc/krb5.conf")
    }

    /// The mode A recipient key (§8.2).
    #[must_use]
    pub fn recipient(&self) -> PathBuf {
        self.state_dir().join("recipient.jwk")
    }

    /// The mode A recipient key as a TPM credential (`prepare --tpm`).
    #[must_use]
    pub fn recipient_tpm(&self) -> PathBuf {
        self.state_dir().join("recipient.cred")
    }

    /// The recipient's public key, for the administrator.
    #[must_use]
    pub fn recipient_public(&self) -> PathBuf {
        self.state_dir().join("recipient.pub.jwk")
    }

    /// Steps left after an offline enrollment (§8.4).
    #[must_use]
    pub fn pending(&self) -> PathBuf {
        self.state_dir().join("pending.json")
    }

    fn trust_anchor_dir(&self) -> PathBuf {
        self.config("ku-anchors.d")
    }

    /// `/etc/ipa/ku-anchors.d/<REALM>`: the anchors pinned for a trusted
    /// realm, used to verify that realm's objects only (§17).  `realm` must
    /// be a safe name ([`kuipa_enroll::realm::is_safe_name`]).
    #[must_use]
    pub fn trust_anchors(&self, realm: &str) -> PathBuf {
        self.trust_anchor_dir().join(realm)
    }

    /// A trusted realm's PKINIT anchors and CA.
    #[must_use]
    pub fn trust_dir(&self, realm: &str) -> PathBuf {
        self.state_dir().join("trusts").join(realm)
    }

    /// `/etc/krb5.conf.d/kuipa_trust_<REALM>`: the trusted realm's KDCs and
    /// PKINIT anchors.  MIT `includedir` reads only names of letters,
    /// digits, `-` and `_`, so `.` becomes `_`.
    #[must_use]
    pub fn trust_krb5_conf(&self, realm: &str) -> PathBuf {
        self.at("etc/krb5.conf.d")
            .join(format!("kuipa_trust_{}", realm.replace('.', "_")))
    }

    /// The trusted realms installed on this host.
    #[must_use]
    pub fn trusted_realms(&self) -> Vec<String> {
        let mut realms: Vec<String> = fs::read_dir(self.trust_anchor_dir())
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| kuipa_enroll::realm::is_safe_name(n) && !n.ends_with(".kuipa-tmp"))
            .collect();
        realms.sort();
        realms
    }
}

/// Errors from the tools.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// `path` with `suffix` appended to its file name (`a.b` + `.c` = `a.b.c`),
/// where `with_extension` would replace `b`.
#[must_use]
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// This process's atomic writes so far, naming each one's temporary file.
static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Write what `fill` produces to `path` with `mode`, creating parent
/// directories: the file appears whole or not at all, and a symlink at
/// `path` is replaced, never followed.  The temporary file is this write's
/// own, so two writers at once never mix their bytes.
///
/// # Errors
///
/// I/O errors, or those of `fill`; nothing is left behind.
pub fn write_atomic(
    path: &Path,
    mode: u32,
    fill: impl FnOnce(&mut fs::File) -> Result<(), Error>,
) -> Result<(), Error> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = with_suffix(path, &format!(".{}.{n}.kuipa-tmp", std::process::id()));
    // `create_new` (O_EXCL) never follows a link planted at the temporary name.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let done = (|| {
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        fill(&mut f)?;
        f.sync_all()?;
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(path)?;
        }
        Ok::<(), Error>(fs::rename(&tmp, path)?)
    })();
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done?;
    tracing::debug!("wrote {} (mode {mode:o})", path.display());
    Ok(())
}

/// Write `data` atomically with `mode`, creating parent directories.
///
/// # Errors
///
/// I/O errors.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), Error> {
    write_atomic(path, mode, |f| Ok(f.write_all(data)?))
}

/// [`fs::read`], with the path in the error text and its `kind()` kept
/// (see [`read_pins_or_none`]).
///
/// # Errors
///
/// I/O errors.
pub fn read(path: impl AsRef<Path>) -> Result<Vec<u8>, Error> {
    let path = path.as_ref();
    fs::read(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())).into())
}

/// Create `path` (and its parent directories) if need be and take an
/// exclusive advisory lock on it, held until the returned file is dropped.
/// The file is opened for reading and writing, and kept as it is.
///
/// # Errors
///
/// I/O errors, or the file cannot be locked.
pub fn lock_file(path: &Path) -> Result<fs::File, Error> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.lock()
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    Ok(file)
}

/// Remove a file if it exists.
///
/// # Errors
///
/// I/O errors other than "not found".
pub fn remove(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        Err(_) => Ok(()),
        Ok(()) => {
            tracing::debug!("removed {}", path.display());
            Ok(())
        }
    }
}

/// Where the unsealed keytab lives (§7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Holder {
    /// Plain `/etc/krb5.keytab`.
    #[default]
    None,
    /// Sealed; unsealed into tmpfs at boot.
    File,
}

/// `<path>.sealed`: where a protected keytab or file other than the host
/// keytab is kept sealed (§7.5).
#[must_use]
pub fn sealed_for(path: &Path) -> PathBuf {
    with_suffix(path, ".sealed")
}

/// What a [`Protected`] entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Contents {
    /// A keytab, sealed for its own principal.
    Keytab,
    /// Any other file, sealed for the principal of [`Protected::keytab`].
    File,
}

/// A keytab or file protected besides the host keytab (§7.5): sealed in
/// [`sealed_for`]`(path)`, unsealed into [`Paths::run_copy`]`(path)`, and
/// `path` a symlink to that copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protected {
    /// A keytab or a file.
    pub contents: Contents,
    /// Where it is used (absolute).
    pub path: PathBuf,
    /// The principal on whose entry its bindings are registered.
    pub principal: String,
    /// The keytab whose keys authenticate its registrations: the keytab
    /// itself, or the one a file was sealed with.
    pub keytab: PathBuf,
    /// Permission bits, owner and group of the unsealed copy: the
    /// original file's.
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
}

/// What any user of the host may know: realm, FQDN and servers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublicState {
    /// Kerberos realm.
    pub realm: String,
    /// This host's FQDN.
    pub fqdn: String,
    /// Servers, issuing server first.
    pub servers: Vec<String>,
}

impl PublicState {
    /// Load `realm.json`.
    ///
    /// # Errors
    ///
    /// "not enrolled" when missing, or a parse error.
    pub fn load(paths: &Paths) -> Result<Cow<'_, Self>, Error> {
        if let Some(server) = paths.local_server() {
            return Ok(Cow::Borrowed(&server.public));
        }
        let bytes = fs::read(paths.public_state())
            .map_err(|_| "this host is not enrolled with kuipa (no realm.json)")?;
        Ok(Cow::Owned(serde_json::from_slice(&bytes)?))
    }
}

/// Persistent client state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Kerberos realm.
    pub realm: String,
    /// This host's FQDN.
    pub fqdn: String,
    /// Servers, issuing server first.
    pub servers: Vec<String>,
    /// Keytab protection.
    #[serde(default)]
    pub holder: Holder,
    /// Other keytabs and files that are protected (§7.5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected: Vec<Protected>,
}

impl State {
    /// Load.
    ///
    /// # Errors
    ///
    /// "not enrolled" when missing, or a parse error.
    pub fn load(paths: &Paths) -> Result<Self, Error> {
        let bytes = fs::read(paths.state())
            .map_err(|_| "this host is not enrolled with kuipa (no state file)")?;
        let state: Self = serde_json::from_slice(&bytes)?;
        state.check_profile(paths)?;
        Ok(state)
    }

    fn check_profile(&self, paths: &Paths) -> Result<(), Error> {
        if let Some(server) = paths.local_server()
            && (self.realm != server.public.realm
                || self.fqdn != server.public.fqdn
                || self.servers != server.public.servers)
        {
            return Err(format!(
                "{} does not match the selected client realm",
                paths.state().display()
            )
            .into());
        }
        Ok(())
    }

    /// Store.
    ///
    /// # Errors
    ///
    /// I/O errors.
    ///
    /// # Panics
    ///
    /// Never: the state holds only strings and plain JSON types.
    pub fn store(&self, paths: &Paths) -> Result<(), Error> {
        self.check_profile(paths)?;
        write_file(
            &paths.state(),
            &serde_json::to_vec_pretty(self).expect("serialisable"),
            0o600,
        )?;
        // The local realm.json is administrator-provisioned configuration,
        // not a projection: a protection update must not erase the socket.
        if paths.local.is_some() {
            return Ok(());
        }
        let public = PublicState {
            realm: self.realm.clone(),
            fqdn: self.fqdn.clone(),
            servers: self.servers.clone(),
        };
        let public_file = paths.public_state();
        let directory = public_file.parent().expect("public state has a parent");
        fs::create_dir_all(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
        write_file(
            &public_file,
            &serde_json::to_vec_pretty(&public).expect("serialisable"),
            0o644,
        )
    }
}

/// Write DER certificates as one PEM file.
///
/// # Errors
///
/// I/O errors.
pub fn write_pem(path: &Path, certs: &[Vec<u8>]) -> Result<(), Error> {
    let mut pem = Vec::new();
    for cert in certs {
        pem.extend_from_slice(&synta_certificate::der_to_pem("CERTIFICATE", cert));
    }
    write_file(path, &pem, 0o644)
}

/// Read the pinned anchors.
///
/// # Errors
///
/// I/O errors or a malformed thumbprint.
pub fn read_anchors(paths: &Paths) -> Result<Vec<tang_pqc::Thumbprint>, Error> {
    read_anchors_from(&paths.anchors())
}

/// Read an anchors file, leaving out pins that have expired.
///
/// # Errors
///
/// I/O errors or a malformed line.
pub fn read_anchors_from(path: &Path) -> Result<Vec<tang_pqc::Thumbprint>, Error> {
    let now = tang_pqc::now();
    Ok(read_anchor_pins(path)?
        .into_iter()
        .filter(|p| p.exp.is_none_or(|e| now <= e.saturating_add(CLOCK_SKEW)))
        .map(|p| p.anchor)
        .collect())
}

/// Every pin of an anchors file that has not expired (§4.4), the whole
/// pin rather than only its thumbprint: its head window
/// (DESIGN-claim-logs.md §1) and its frozen marker (§2) travel with it.
///
/// # Errors
///
/// I/O errors or a malformed line.
fn live_pins(path: &Path) -> Result<Vec<Pin>, Error> {
    let now = tang_pqc::now();
    Ok(read_pins_or_none(path)?
        .into_iter()
        .filter(|p| p.exp.is_none_or(|e| now <= e.saturating_add(CLOCK_SKEW)))
        .collect())
}

/// [`read_anchor_pins`], where a missing file is no pins: a malformed one
/// is still an error, since pins are trust and a corrupt pin file must fail
/// closed.
///
/// # Errors
///
/// I/O errors other than "not found", or a malformed line.
pub fn read_pins_or_none(path: &Path) -> Result<Vec<Pin>, Error> {
    match read_anchor_pins(path) {
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(Vec::new())
        }
        other => other,
    }
}

/// What a pin file hands to verification: the live anchors, every head
/// of their windows oldest first, the claims their logs retired, and the
/// anchors that are frozen (DESIGN-claim-logs.md §1.2).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Windows {
    /// The live anchors.
    pub anchors: Vec<tang_pqc::Thumbprint>,
    /// Every head of their windows, oldest first.
    pub heads: Vec<kuipa_enroll::delegation::HeadPin>,
    /// The claims their logs retired.
    pub retired: Vec<Hash>,
    /// The anchors that are frozen.
    pub frozen: Vec<tang_pqc::Thumbprint>,
}

impl Windows {
    /// What a verification checks against.
    #[must_use]
    pub fn pinned(&self) -> Pinned<'_> {
        Pinned {
            anchors: &self.anchors,
            heads: &self.heads,
            retired: &self.retired,
            frozen: &self.frozen,
        }
    }
}

/// What a pin file says this host trusts: the live anchors, every head of
/// their windows oldest first (§1.4: the whole window travels so the
/// server can try each pinned head in turn), and which of those anchors
/// are frozen (§2).  Expired pins are out, as in [`read_anchors_from`].
///
/// A missing file is nothing pinned.  A malformed one is an error: pins
/// are trust, and a corrupt pin file must fail closed rather than read as
/// "nothing pinned".
///
/// # Errors
///
/// I/O errors or a malformed line.
pub fn pinned_windows(path: &Path) -> Result<Windows, Error> {
    let pins = live_pins(path)?;
    let anchors = pins.iter().map(|p| p.anchor).collect();
    let heads = pins
        .iter()
        .flat_map(|p| {
            p.heads
                .iter()
                .map(move |(size, root)| kuipa_enroll::delegation::HeadPin {
                    anchor: p.anchor,
                    size: *size,
                    root: *root,
                })
        })
        .collect();
    let mut retired: Vec<Hash> = pins
        .iter()
        .flat_map(|p| p.retired.iter().copied())
        .collect();
    retired.sort_unstable();
    retired.dedup();
    let frozen = pins.iter().filter(|p| p.frozen).map(|p| p.anchor).collect();
    Ok(Windows {
        anchors,
        heads,
        retired,
        frozen,
    })
}

/// Every pin in an anchors file, `<thumbprint> [<expiry> [<size>
/// <root>]]` per line, with its expiry (Unix seconds) and its vouch
/// head (§4.9) if they have one.  Lists written from server responses
/// carry the head and no expiry: both are refreshed at every rekey.
/// Pins provisioned by other means (images, configuration management)
/// should carry an expiry, for the same reason enrollment strings do
/// (§4.4).  An `epoch <seq> <hash>` line (§4.8) is skipped here; see
/// [`read_epoch_from`].
///
/// # Errors
///
/// I/O errors or a malformed line.
pub fn read_anchor_pins(path: &Path) -> Result<Vec<Pin>, Error> {
    Ok(read_anchors_file(path)?.0)
}

/// One pin of an anchors file: the thumbprint, an optional expiry, the
/// vouch heads (§4.9) pinned next to it, and whether the pin is frozen.
///
/// The heads are a **window** (DESIGN-claim-logs.md §1): every head
/// the host verified for the anchor, oldest first, at most
/// `MAX_HEAD_WINDOW` of them.  A claim under any of them verifies
/// head-wise, since every prefix of the claim log is the tree an
/// earlier vouch signed; a claim older than the oldest falls back to a
/// signature proof — unless the pin is frozen, which removes the
/// fallback (DESIGN-claim-logs.md §2): what the head covers is all the
/// pin ever accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    /// The pinned anchor.
    pub anchor: tang_pqc::Thumbprint,
    /// When the pin expires (Unix seconds).
    pub exp: Option<u64>,
    /// The pinned vouch heads (§4.9), oldest first: a window over the
    /// anchor's claim log.
    pub heads: Vec<(u64, Hash)>,
    /// The pin never falls back to a signature proof
    /// (DESIGN-claim-logs.md §2): what the heads cover is all it
    /// accepts, for the host's lifetime, moved only by an operator.
    pub frozen: bool,
    /// The claims (leaf hashes) the anchor's log retired, as far as the
    /// host has read it (`DESIGN-tlog.md` §8): still in every later
    /// tree, they prove nothing head-wise.  Written as a `retired
    /// <anchor> <leaf>…` line.
    pub retired: Vec<Hash>,
}

impl Pin {
    /// A pin of `anchor` that does not expire, is not frozen and has
    /// retired nothing.
    #[must_use]
    pub fn new(anchor: tang_pqc::Thumbprint, heads: Vec<(u64, Hash)>) -> Self {
        Self {
            anchor,
            exp: None,
            heads,
            frozen: false,
            retired: Vec::new(),
        }
    }
}

/// Most heads kept in one pin's window (DESIGN-claim-logs.md §1.2):
/// enough to cover a month of daily re-vouching with room for
/// refreshes in between, small enough that a pin line stays a line.
pub(crate) const MAX_HEAD_WINDOW: usize = 4;

/// Merge a verified advertisement's heads into the host's pins
/// (DESIGN-claim-logs.md §1.2–§1.3, `DESIGN-tlog.md` §8): a head that
/// extends a pin's window is appended (the window trimmed to
/// `MAX_HEAD_WINDOW`, the oldest dropped first), with the claims its
/// log retired; a head already in the window keeps it, and one of the same
/// size with another root is a fork, reported and not pinned.  A head whose
/// size is lower is a log that no longer extends what the host pinned —
/// claim logs only grow — and is not pinned: the window keeps what it
/// had, and the fork is reported.  A pin with no head yet starts its
/// window at the new one.  Frozen pins keep exactly what they had.  The
/// consistency check, and learning the retired claims, are the
/// caller's; this only merges what verified.
///
/// `retired` holds, per anchor, the claims the log at its new head
/// retired; they join the pin's own.  Returns the merged pins and
/// whether any anchor's log shrank, for the caller to report.
#[must_use]
pub fn merge_windows(
    pins: &[Pin],
    heads: &[AnchorHead],
    retired: &[(tang_pqc::Thumbprint, Vec<Hash>)],
) -> (Vec<Pin>, bool) {
    let mut forked = false;
    let mut out = pins.to_vec();
    let learned = |anchor: &tang_pqc::Thumbprint| {
        retired
            .iter()
            .find(|(a, _)| a == anchor)
            .map(|(_, r)| r.clone())
            .unwrap_or_default()
    };
    for (anchor, head) in heads {
        let Some(pin) = out.iter_mut().find(|p| &p.anchor == anchor) else {
            // A new anchor: its pin starts at the new head.
            out.push(Pin {
                retired: head.map_or_else(Vec::new, |_| learned(anchor)),
                ..Pin::new(*anchor, head.map_or_else(Vec::new, |h| vec![h]))
            });
            continue;
        };
        let Some((size, root)) = head else { continue };
        if pin.frozen {
            // What the head covers is all the pin ever accepts
            // (DESIGN-claim-logs.md §2): the operator moves it, not
            // the exchange.
            continue;
        }
        if let Some((_, pinned)) = pin.heads.iter().find(|(s, _)| s == size) {
            // Already pinned: the window keeps it.  Another root at the
            // same size is another log: a fork, not pinned.
            forked |= pinned != root;
            continue;
        }
        match pin.heads.last() {
            Some((newest, _)) if *newest > *size => {
                // Lower than the window's newest: the log no longer
                // extends what was pinned.
                forked = true;
                continue;
            }
            Some(_) => {
                pin.heads.push((*size, *root));
                let cut = pin.heads.len().saturating_sub(MAX_HEAD_WINDOW);
                pin.heads.drain(..cut);
            }
            None => pin.heads = vec![(*size, *root)],
        }
        for leaf in learned(anchor) {
            if !pin.retired.contains(&leaf) {
                pin.retired.push(leaf);
            }
        }
    }
    (out, forked)
}

/// The anchor epoch watermark stored in an anchors file (§4.8): the
/// `(seq, head)` of the last entry of the anchor log this host has
/// verified, from the `epoch <seq> <hash>` line, if it has one.
///
/// # Errors
///
/// I/O errors or a malformed line.
pub fn read_epoch_from(
    path: &Path,
) -> Result<Option<(u64, kuipa_enroll::epoch::EpochHead)>, Error> {
    Ok(read_anchors_file(path)?.1)
}

/// What an anchors file holds: pins with optional expiries, and the
/// optional epoch watermark (§4.8).
type AnchorsFile = (Vec<Pin>, Option<(u64, kuipa_enroll::epoch::EpochHead)>);

/// A malformed `line` of the pin file `path`: `<path>: <what> in "<line>"`.
fn bad(path: &Path, line: &str, what: &str) -> Error {
    format!("{}: {what} in {line:?}", path.display()).into()
}

fn read_anchors_file(path: &Path) -> Result<AnchorsFile, Error> {
    let text = fs::read_to_string(path)?;
    let mut pins = Vec::new();
    let mut epoch = None;
    let mut retired: Vec<(tang_pqc::Thumbprint, Vec<Hash>)> = Vec::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut fields = l.split_whitespace();
        let first = fields.next().unwrap_or_default();
        if first == "retired" {
            let (anchor, leaves) = parse_retired(fields, l, path)?;
            if retired.iter().any(|(a, _)| *a == anchor) {
                return Err(format!("{}: duplicate retired line {l:?}", path.display()).into());
            }
            retired.push((anchor, leaves));
            continue;
        }
        if first == "epoch" {
            let seq = fields
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| bad(path, l, "bad epoch sequence"))?;
            let head: kuipa_enroll::epoch::EpochHead = fields
                .next()
                .and_then(|f| tang_pqc::b64::decode(f).ok())
                .and_then(|h| h.try_into().ok())
                .ok_or_else(|| bad(path, l, "bad epoch hash"))?;
            if fields.next().is_some() {
                return Err(format!("{}: unexpected text after {l:?}", path.display()).into());
            }
            // Keep the newest, whatever order the lines are in.
            if epoch.is_none_or(|(s, _)| seq > s) {
                epoch = Some((seq, head));
            }
            continue;
        }
        let anchor: tang_pqc::Thumbprint = first
            .parse()
            .map_err(|_| bad(path, l, "malformed anchor thumbprint"))?;
        // One line per anchor: two lines for one anchor would say two
        // different things about it, and the file is an administrator's
        // assertion that must round-trip.
        if pins.iter().any(|p: &Pin| p.anchor == anchor) {
            return Err(bad(path, l, "duplicate anchor"));
        }
        // The rest is `[<expiry>] [<size> <root>]… [frozen]`: an expiry
        // is a decimal number, a head is a number followed by a
        // thumbprint, and a lone number is an expiry.  The field after
        // the first number tells an expiry from a size.  The head pairs
        // are a window, oldest first (DESIGN-claim-logs.md §1.2), and
        // `frozen` (DESIGN-claim-logs.md §2) removes the signature
        // fallback.
        let mut rest: Vec<&str> = fields.collect();
        let frozen = rest.last().is_some_and(|f| *f == "frozen");
        if frozen {
            rest.pop();
        }
        let (exp, heads) = match rest.as_slice() {
            [] => (None, Vec::new()),
            [e] => (Some(parse_expiry(e, l, path)?), Vec::new()),
            // `<size> <root>` with no expiry, then more pairs: the
            // first field is a number and the second a thumbprint.
            // Checked before the expiry form, which would otherwise
            // read the first root as the expiry's size.
            [e, size, ..] if looks_like_head(e, size) => {
                let mut heads = parse_pairs(&rest, l, path)?;
                check_window(&heads, l, path)?;
                (None, std::mem::take(&mut heads))
            }
            [e, size, root, tail @ ..] => {
                let root = parse_root(root, l, path)?;
                let first = (parse_size(size, l, path)?, root);
                let mut heads = vec![first];
                heads.extend(parse_pairs(tail, l, path)?);
                (Some(parse_expiry(e, l, path)?), heads)
            }
            _ => {
                return Err(format!("{}: unexpected text after {l:?}", path.display()).into());
            }
        };
        check_window(&heads, l, path)?;
        if frozen && heads.is_empty() {
            // Frozen pins a head (DESIGN-claim-logs.md §2): what the
            // head covers is what the pin accepts, so a frozen pin with
            // no head — even one with an expiry — must fail at parse,
            // not refuse every server at runtime.
            return Err(bad(path, l, "frozen without a head"));
        }
        if heads.len() > MAX_HEAD_WINDOW {
            return Err(format!(
                "{}: more than {MAX_HEAD_WINDOW} heads in {l:?}",
                path.display()
            )
            .into());
        }
        pins.push(Pin {
            anchor,
            exp,
            heads,
            frozen,
            retired: Vec::new(),
        });
    }
    for (anchor, leaves) in retired {
        let pin = pins
            .iter_mut()
            .find(|p| p.anchor == anchor)
            .ok_or_else(|| format!("{}: retired claims for unpinned {anchor}", path.display()))?;
        pin.retired = leaves;
    }
    Ok((pins, epoch))
}

/// A `retired <anchor> <leaf>…` line's anchor and claim leaves
/// (`DESIGN-tlog.md` §8).
///
/// # Errors
///
/// A malformed anchor or leaf, or no leaf.
fn parse_retired<'a>(
    mut fields: impl Iterator<Item = &'a str>,
    line: &str,
    path: &Path,
) -> Result<(tang_pqc::Thumbprint, Vec<Hash>), Error> {
    let anchor: tang_pqc::Thumbprint = fields
        .next()
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| bad(path, line, "bad retired anchor"))?;
    let leaves: Vec<Hash> = fields
        .map(|f| parse_root(f, line, path))
        .collect::<Result<_, _>>()?;
    if leaves.is_empty() {
        return Err(bad(path, line, "no retired claims"));
    }
    Ok((anchor, leaves))
}

fn parse_expiry(field: &str, line: &str, path: &Path) -> Result<u64, Error> {
    if !is_number(field) {
        return Err(bad(path, line, "bad expiry"));
    }
    field.parse().map_err(|_| bad(path, line, "bad expiry"))
}

fn parse_size(field: &str, line: &str, path: &Path) -> Result<u64, Error> {
    if !is_number(field) {
        return Err(bad(path, line, "bad head size"));
    }
    let size = field
        .parse()
        .map_err(|_| bad(path, line, "bad head size"))?;
    if size == 0 {
        return Err(bad(path, line, "zero head size"));
    }
    Ok(size)
}

/// A number field of a pin line: ASCII digits only, as an enrollment
/// string's fields are (§4.4).  `u64::from_str` also accepts a leading
/// `+` (and whitespace is already gone), which a pin file must not carry:
/// `+5` is not an expiry anyone provisioned on purpose.
fn is_number(field: &str) -> bool {
    !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `size`-then-`root` reads as a head pair whose first field
/// is a size, not an expiry followed by one: the second field parses
/// as a thumbprint either way, so the first is the size when what
/// follows the pair is another pair or the line's end — in practice,
/// an expiry is never followed by a number that is itself followed by
/// a thumbprint.
fn looks_like_head(first: &str, second: &str) -> bool {
    is_number(first) && decode_hash(second).is_some()
}

/// Parse `<size> <root>` pairs, oldest first.
///
/// # Errors
///
/// A malformed size or root.
fn parse_pairs(fields: &[&str], line: &str, path: &Path) -> Result<Vec<(u64, Hash)>, Error> {
    if !fields.len().is_multiple_of(2) {
        return Err(bad(path, line, "odd head fields"));
    }
    fields
        .chunks(2)
        .map(|pair| {
            Ok((
                parse_size(pair[0], line, path)?,
                parse_root(pair[1], line, path)?,
            ))
        })
        .collect()
}

/// A window's heads must strictly grow (DESIGN-claim-logs.md §1.2):
/// the file is an administrator's assertion and must round-trip.
///
/// # Errors
///
/// A duplicate or shrinking head.
fn check_window(heads: &[(u64, Hash)], line: &str, path: &Path) -> Result<(), Error> {
    for pair in heads.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return Err(bad(path, line, "head sizes must grow"));
        }
    }
    Ok(())
}

/// A tree hash in base64url: 32 bytes (SHA-256) or 48 (SHA-384).
fn decode_hash(field: &str) -> Option<Hash> {
    tang_pqc::b64::decode(field)
        .ok()
        .and_then(|b| Hash::from_slice(&b).ok())
}

fn parse_root(field: &str, line: &str, path: &Path) -> Result<Hash, Error> {
    decode_hash(field).ok_or_else(|| bad(path, line, "bad head root"))
}

/// Write the pinned anchors.
///
/// # Errors
///
/// I/O errors.
pub fn write_anchors(paths: &Paths, anchors: &[tang_pqc::Thumbprint]) -> Result<(), Error> {
    let pins: Vec<Pin> = anchors.iter().map(|a| Pin::new(*a, Vec::new())).collect();
    write_anchor_pins(&paths.anchors(), "kuipa realm anchors", &pins, None)
}

/// An anchor with its current vouch head (§4.9), as server responses
/// deliver them: `None` where the server knew no head.
pub(crate) type AnchorHead = (tang_pqc::Thumbprint, Option<(u64, Hash)>);

/// Write an anchors file with expiry-bearing pins and an optional epoch
/// watermark (§4.8).
///
/// # Errors
///
/// I/O errors.
pub fn write_anchor_pins(
    path: &Path,
    comment: &str,
    pins: &[Pin],
    epoch: Option<(u64, kuipa_enroll::epoch::EpochHead)>,
) -> Result<(), Error> {
    use std::fmt::Write as _; // appending to a String cannot fail
    let mut text = format!("# {comment}\n");
    if let Some((seq, head)) = epoch {
        writeln!(text, "epoch {seq} {}", tang_pqc::b64::encode(&head))
            .expect("a String sink never fails");
    }
    for pin in pins {
        text.push_str(&pin.anchor.to_string());
        if let Some(e) = pin.exp {
            write!(text, " {e}").expect("a String sink never fails");
        }
        for (size, root) in &pin.heads {
            write!(text, " {size} {}", tang_pqc::b64::encode(root))
                .expect("a String sink never fails");
        }
        if pin.frozen {
            text.push_str(" frozen");
        }
        text.push('\n');
    }
    for pin in pins.iter().filter(|p| !p.retired.is_empty()) {
        write!(text, "retired {}", pin.anchor).expect("a String sink never fails");
        for leaf in &pin.retired {
            write!(text, " {}", tang_pqc::b64::encode(leaf)).expect("a String sink never fails");
        }
        text.push('\n');
    }
    write_file(path, text.as_bytes(), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A SHA-256-sized tree hash of `byte`s.
    fn test_hash(byte: u8) -> Hash {
        Hash::from_slice(&[byte; 32]).unwrap()
    }

    /// A scratch directory for one test, and the anchors file in it.
    fn scratch_anchors(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("kuipa-paths-{tag}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pq-anchors");
        (dir, path)
    }

    #[test]
    fn local_profiles_keep_their_socket_and_do_not_mix_state() {
        let (dir, _) = scratch_anchors("profiles");
        let config = dir.join("config");
        let state = dir.join("state");
        let select = |realm: &str| Paths::new(&dir).select(realm, &config, &state);
        let provision = |realm: &str| {
            let client = State {
                realm: realm.into(),
                fqdn: "host.test".into(),
                servers: vec!["host.test".into()],
                ..State::default()
            };
            let mut profile = serde_json::to_value(&client).unwrap();
            profile["endpoint"] = format!("unix:/run/{realm}.sock").into();
            let file = config.join(realm).join("realm.json");
            write_file(&file, &serde_json::to_vec(&profile).unwrap(), 0o644).unwrap();
            let paths = select(realm).unwrap();
            client.store(&paths).unwrap();
            select(realm).unwrap()
        };
        let a = provision("LOCAL.A");
        let b = provision("LOCAL.B");
        let ipa = Paths::new(&dir);
        assert!(State::load(&a).unwrap().store(&b).is_err());
        assert_eq!(State::load(&b).unwrap().realm, "LOCAL.B");
        assert!(!ipa.state().exists());
        assert_ne!(a.anchors(), b.anchors());
        assert_ne!(a.witnesses(), ipa.witnesses());
        assert_ne!(a.escrow_dir(), b.escrow_dir());
        assert_ne!(
            a.run_copy(Path::new("/file")),
            b.run_copy(Path::new("/file"))
        );
        assert!(a.check_sealed_realm("LOCAL.B").is_err());
        let trust = crate::flows::host_trust(&a).unwrap();
        assert_eq!(
            trust.gss_target("host.test").unwrap(),
            "ipa-ku/host.test@LOCAL.A"
        );
        assert!(trust.gss_target("foreign.test").is_err());
        assert!(crate::net::Endpoint::new("foreign.test", &trust).is_err());
        assert_eq!(a.local_server().unwrap().endpoint, "unix:/run/LOCAL.A.sock");

        let bad = config.join("LOCAL.A/realm.json");
        fs::copy(b.public_state(), &bad).unwrap();
        assert!(select("LOCAL.A").is_err());
        let mut profile = serde_json::to_value(State::load(&a).unwrap()).unwrap();
        for endpoint in ["https://host.test", "unix:relative.sock"] {
            profile["endpoint"] = endpoint.into();
            fs::write(&bad, serde_json::to_vec(&profile).unwrap()).unwrap();
            assert!(select("LOCAL.A").is_err());
        }
        assert!(select("../LOCAL.B").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn public_realm_is_separate_from_private_client_state() {
        let (dir, _) = scratch_anchors("public-realm");
        let paths = Paths::new(&dir);
        fs::create_dir_all(paths.state_dir()).unwrap();
        fs::set_permissions(paths.state_dir(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = State {
            realm: "EXAMPLE.TEST".into(),
            fqdn: "server.example.test".into(),
            servers: vec!["server.example.test".into()],
            ..State::default()
        };
        state.store(&paths).unwrap();
        assert_eq!(PublicState::load(&paths).unwrap().realm, state.realm);
        assert_eq!(
            fs::metadata(paths.state_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(paths.public_state())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(paths.public_state().parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn anchors_file_with_expiry() {
        let (dir, path) = scratch_anchors("expiry");
        let (a, b, c) = (
            tang_pqc::Thumbprint::from_bytes([1; 32]),
            tang_pqc::Thumbprint::from_bytes([2; 32]),
            tang_pqc::Thumbprint::from_bytes([3; 32]),
        );
        let now = tang_pqc::now();
        let head = tang_pqc::b64::encode(&[9; 48]);
        let text = format!(
            "# provisioned\n{a}\n\n{b} {}\n{c} {}\nepoch 7 {head}\n",
            now + 3600,
            now - CLOCK_SKEW - 1
        );
        fs::write(&path, text).unwrap();
        assert_eq!(
            read_anchor_pins(&path).unwrap(),
            vec![
                Pin {
                    anchor: a,
                    exp: None,
                    heads: Vec::new(),
                    frozen: false,
                    retired: Vec::new(),
                },
                Pin {
                    anchor: b,
                    exp: Some(now + 3600),
                    heads: Vec::new(),
                    frozen: false,
                    retired: Vec::new(),
                },
                Pin {
                    anchor: c,
                    exp: Some(now - CLOCK_SKEW - 1),
                    heads: Vec::new(),
                    frozen: false,
                    retired: Vec::new(),
                },
            ]
        );
        assert_eq!(
            read_epoch_from(&path).unwrap(),
            Some((7, [9; 48])),
            "the watermark rides with the pins"
        );
        assert_eq!(
            read_anchors_from(&path).unwrap(),
            vec![a, b],
            "expired pin left out"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn malformed_anchor_lines_are_refused() {
        let (dir, path) = scratch_anchors("malformed");
        let a = tang_pqc::Thumbprint::from_bytes([1; 32]);
        let now = tang_pqc::now();
        let root = |n: u8| tang_pqc::Thumbprint::from_bytes([n; 32]);
        for bad in [
            format!("{a} soon\n"),
            format!("{a} 1 2 3\n"),
            // A lone number is an expiry; two numbers are not a head.
            format!("{a} 0 {}\n", root(9)),
            format!("{a} 1 2\n"),
            format!("{a} 1 2 3 4\n"),
            format!("{a} x {}\n", root(9)),
            // Windows (DESIGN-claim-logs.md §1.2): sizes must grow, at
            // most MAX_HEAD_WINDOW, in pairs.
            format!("{a} 5 {} 5 {}\n", root(1), root(2)),
            format!("{a} 5 {} 4 {}\n", root(1), root(2)),
            format!(
                "{a} 1 {} 2 {} 3 {} 4 {} 5 {}\n",
                root(1),
                root(2),
                root(3),
                root(4),
                root(5)
            ),
            format!("{a} 1 {} 2\n", root(1)),
            // Frozen needs heads, with or without an expiry.
            format!("{a} frozen\n"),
            format!("{a} {} frozen\n", now + 3600),
            // A number is digits only: `u64::from_str` accepts a leading
            // `+`, a pin file does not (§4.4).
            format!("{a} +5\n"),
            format!("{a} {} +3 {}\n", now + 3600, root(9)),
            format!("{a} +1 {}\n", root(9)),
            "short\n".into(),
            "epoch nope xx\n".into(),
            "epoch 7 notahash\n".into(),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(read_anchor_pins(&path).is_err());
        }
        // One line per anchor: a duplicate is a contradiction, not a
        // pin to average.
        fs::write(&path, format!("{a}\n{a} {}\n", now + 3600)).unwrap();
        assert!(read_anchor_pins(&path).is_err());
        fs::write(&path, format!("{a} 5 {}\n{a} 6 {}\n", root(9), root(9))).unwrap();
        assert!(read_anchor_pins(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn written_pins_read_back() {
        let (dir, path) = scratch_anchors("written");
        let a = tang_pqc::Thumbprint::from_bytes([1; 32]);
        let b = tang_pqc::Thumbprint::from_bytes([2; 32]);
        let now = tang_pqc::now();
        // Written lists carry no expiry and read back unchanged.
        write_anchor_pins(
            &path,
            "test",
            &[Pin::new(a, Vec::new()), Pin::new(b, Vec::new())],
            None,
        )
        .unwrap();
        assert_eq!(read_anchors_from(&path).unwrap(), vec![a, b]);
        assert_eq!(
            read_epoch_from(&path).unwrap(),
            None,
            "no watermark written"
        );
        // A pin with a head and no expiry: written by rekeys, the shape
        // server responses produce.
        write_anchor_pins(
            &path,
            "test",
            &[Pin {
                anchor: a,
                exp: None,
                heads: vec![(5, test_hash(8))],
                frozen: false,
                retired: Vec::new(),
            }],
            None,
        )
        .unwrap();
        assert_eq!(
            read_anchor_pins(&path).unwrap(),
            vec![Pin {
                anchor: a,
                exp: None,
                heads: vec![(5, test_hash(8))],
                frozen: false,
                retired: Vec::new(),
            }]
        );
        write_anchor_pins(
            &path,
            "test",
            &[Pin {
                anchor: a,
                exp: Some(now + 3600),
                heads: vec![(3, test_hash(4))],
                frozen: false,
                retired: Vec::new(),
            }],
            Some((3, [4; 48])),
        )
        .unwrap();
        assert_eq!(
            read_anchor_pins(&path).unwrap(),
            vec![Pin {
                anchor: a,
                exp: Some(now + 3600),
                heads: vec![(3, test_hash(4))],
                frozen: false,
                retired: Vec::new(),
            }]
        );
        assert_eq!(read_epoch_from(&path).unwrap(), Some((3, [4; 48])));
        // An epoch head is SHA-384: a head of any other length is
        // malformed, a SHA-256-sized one included.
        let text = fs::read_to_string(&path).unwrap();
        for len in [tang_pqc::primitives::SHA256_LEN, 40] {
            let odd = format!("epoch 10 {}\n", tang_pqc::b64::encode(&vec![1; len]));
            fs::write(&path, format!("{text}{odd}")).unwrap();
            assert!(read_epoch_from(&path).is_err(), "{len}");
        }

        // A window round-trips: several heads, oldest first, and the
        // frozen marker (DESIGN-claim-logs.md §1.2, §2).
        let window = Pin {
            anchor: a,
            exp: Some(now + 3600),
            heads: vec![(3, test_hash(4)), (7, test_hash(5)), (9, test_hash(6))],
            frozen: true,
            retired: Vec::new(),
        };
        write_anchor_pins(&path, "test", std::slice::from_ref(&window), None).unwrap();
        assert_eq!(read_anchor_pins(&path).unwrap(), vec![window]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn live_pins_drops_expired_pins_with_their_heads() {
        let dir = std::env::temp_dir().join(format!("kuipa-paths-live-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pq-anchors");
        let live = tang_pqc::Thumbprint::from_bytes([1; 32]);
        let expired = tang_pqc::Thumbprint::from_bytes([2; 32]);
        let now = tang_pqc::now();
        let pins = [
            Pin {
                anchor: live,
                exp: Some(now + 3600),
                heads: vec![(3, test_hash(4)), (7, test_hash(5))],
                frozen: true,
                retired: Vec::new(),
            },
            Pin {
                anchor: expired,
                exp: Some(now - CLOCK_SKEW - 1),
                heads: vec![(9, test_hash(6))],
                frozen: true,
                retired: Vec::new(),
            },
        ];
        write_anchor_pins(&path, "test", &pins, None).unwrap();
        assert_eq!(live_pins(&path).unwrap(), vec![pins[0].clone()]);
        let Windows {
            anchors,
            heads,
            frozen,
            ..
        } = pinned_windows(&path).unwrap();
        assert_eq!(anchors, vec![live]);
        assert_eq!(
            heads,
            vec![
                kuipa_enroll::delegation::HeadPin {
                    anchor: live,
                    size: 3,
                    root: test_hash(4)
                },
                kuipa_enroll::delegation::HeadPin {
                    anchor: live,
                    size: 7,
                    root: test_hash(5)
                },
            ],
            "the whole window of a live pin, oldest first (§1.4)"
        );
        assert_eq!(frozen, vec![live], "an expired frozen pin is no freeze");
        // No file at all is nothing pinned; a malformed one is an error.
        fs::remove_file(&path).unwrap();
        assert_eq!(pinned_windows(&path).unwrap(), Windows::default());
        fs::write(&path, format!("{live} +5\n")).unwrap();
        assert!(
            pinned_windows(&path).is_err(),
            "a corrupt pin file fails closed"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn retired_claims_round_trip_and_forks_are_not_pinned() {
        let dir = std::env::temp_dir().join(format!("kuipa-retired-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("anchors");
        let a = tang_pqc::Thumbprint::from_bytes([1; 32]);
        let pin = Pin {
            anchor: a,
            exp: None,
            heads: vec![(3, test_hash(7))],
            frozen: false,
            retired: vec![test_hash(5), test_hash(6)],
        };
        write_anchor_pins(&path, "test", std::slice::from_ref(&pin), None).unwrap();
        assert_eq!(read_anchor_pins(&path).unwrap(), vec![pin.clone()]);
        let retired = pinned_windows(&path).unwrap().retired;
        assert_eq!(retired, vec![test_hash(5), test_hash(6)]);
        // A retired line needs a pinned anchor and at least one claim, once.
        let leaf = tang_pqc::Thumbprint::from_bytes([5; 32]);
        let other = tang_pqc::Thumbprint::from_bytes([2; 32]);
        for bad in [
            format!("{a}\nretired {a}\n"),
            format!("{a}\nretired {other} {leaf}\n"),
            format!("{a}\nretired {a} {leaf}\nretired {a} {leaf}\n"),
            format!("{a}\nretired {a} nonsense\n"),
        ] {
            fs::write(&path, &bad).unwrap();
            assert!(read_anchor_pins(&path).is_err(), "{bad:?}");
        }

        // A head that extends joins the window with what it retired; a
        // shorter one is a fork, reported, and the window keeps its heads.
        let learned = vec![(a, vec![test_hash(6), test_hash(8)])];
        let (grown, forked) = merge_windows(
            std::slice::from_ref(&pin),
            &[(a, Some((5, test_hash(9))))],
            &learned,
        );
        assert!(!forked);
        assert_eq!(grown[0].heads, vec![(3, test_hash(7)), (5, test_hash(9))]);
        assert_eq!(
            grown[0].retired,
            vec![test_hash(5), test_hash(6), test_hash(8)]
        );
        let (kept, forked) = merge_windows(&grown, &[(a, Some((2, test_hash(4))))], &[]);
        assert!(forked);
        assert_eq!(kept[0].heads, grown[0].heads);
        // The same size again: the same root is nothing new, another root
        // is another log, a fork, and the window keeps its own.
        let (same, forked) = merge_windows(&grown, &[(a, Some((5, test_hash(9))))], &[]);
        assert!(!forked);
        assert_eq!(same[0].heads, grown[0].heads);
        let (other_root, forked) = merge_windows(&grown, &[(a, Some((5, test_hash(1))))], &[]);
        assert!(forked);
        assert_eq!(other_root[0].heads, grown[0].heads);
        // A new anchor starts its pin with what its first head retired.
        let (fresh, _) = merge_windows(
            &[],
            &[(other, Some((1, test_hash(3))))],
            &[(other, vec![test_hash(1)])],
        );
        assert_eq!(fresh[0].retired, vec![test_hash(1)]);
        let _ = fs::remove_dir_all(&dir);
    }
}

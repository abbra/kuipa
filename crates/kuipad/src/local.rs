//! Single-server directory for a local KDC. The KDC authenticates callers;
//! local accounts and explicitly listed services determine who is enabled.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use kuipa_enroll::escrow::{BindingHash, Kind, RegisterParams, SealId};
use kuipa_enroll::join::{
    ChannelBinding, KERBEROS_BINDING_LEN, KerberosBinding, kerberos_prf_input,
};
use kuipa_enroll::keytab::Principal;
use kuipa_enroll::seal::{
    Approval, Deposit, DeviceEscrow, EscrowKind, Limits, Members, RecoverySettings, ReleaseRequest,
    Seal, State,
};
use kuipa_enroll::server::{Accepted, Directory, Mark, Unavailable, Use};
use kuipa_gssapi::GssServerCred;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tang_pqc::ExchangeKey;

use crate::config::{Config, LocalConfig};
use crate::keystore::write_private;
use crate::{Error, lock, userdb};

// Seal updates replace the whole record. Reserve only the owners touched by
// this operation: all together when it starts, so that users who share with
// each other do not each hold what the other waits for. Owners it finds it
// needs later can still collide: the wait is bounded, and the client may retry.
static BUSY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static RELEASED: Condvar = Condvar::new();
const BUSY_WAIT: Duration = Duration::from_secs(2);

struct Request {
    uid: u32,
    owners: std::cell::RefCell<BTreeSet<String>>,
}

impl Drop for Request {
    fn drop(&mut self) {
        let mut busy = lock(&BUSY);
        for owner in self.owners.get_mut().iter() {
            busy.remove(owner);
        }
        RELEASED.notify_all();
    }
}

tokio::task_local! { static REQUEST: Request; }

pub(crate) fn with_peer<T>(uid: u32, work: impl FnOnce() -> T) -> T {
    REQUEST.sync_scope(
        Request {
            uid,
            owners: std::cell::RefCell::default(),
        },
        work,
    )
}

/// Take all of `wanted` or none. Never call this with a store lock held: it
/// can wait.
fn reserve_owners(mut wanted: BTreeSet<String>) -> Result<(), Error> {
    REQUEST.try_with(|request| {
        let mut owners = request.owners.borrow_mut();
        wanted.retain(|owner| !owners.contains(owner));
        let (mut busy, wait) = RELEASED
            .wait_timeout_while(lock(&BUSY), BUSY_WAIT, |busy| !busy.is_disjoint(&wanted))
            .unwrap_or_else(PoisonError::into_inner);
        if wait.timed_out() {
            return Err(Unavailable("local seal owner busy").into());
        }
        busy.extend(wanted.iter().cloned());
        owners.append(&mut wanted);
        Ok(())
    })?
}

fn reserve_owner(owner: &str) -> Result<(), Error> {
    reserve_owners(BTreeSet::from([owner.to_owned()]))
}

fn peer_allowed(config: &LocalConfig, name: &str, user: Option<u32>) -> Result<bool, Error> {
    Ok(REQUEST.try_with(|request| {
        request.uid == 0
            || match user {
                Some(uid) => request.uid == uid,
                None => config
                    .service_uids
                    .get(name)
                    .is_some_and(|uids| uids.contains(&request.uid)),
            }
    })?)
}

/// The local directory and the acceptor for its one server.
pub struct LocalDirectory {
    cred: GssServerCred,
    config: LocalConfig,
    server: String,
    store: Store,
    escrow_key: Mutex<Option<ExchangeKey>>,
}

/// Seal changes and their counters commit together. There are no replicas,
/// so the totals are the authoritative counters.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    seal: Seal,
    requests: Vec<ReleaseRequest>,
    deposits: Vec<Deposit>,
}

impl Record {
    fn request(&mut self, id: &str) -> Result<&mut ReleaseRequest, Error> {
        let r = self
            .requests
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("no such release request")?;
        if r.denied.is_some() {
            return Err("release request already denied".into());
        }
        Ok(r)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    principal: String,
    /// A user name may never silently pass its seals to a different UID.
    /// Services have no local UID.
    uid: Option<u32>,
    #[serde(default)]
    retired: bool,
    keytab: BTreeSet<BindingHash>,
    files: BTreeSet<BindingHash>,
    devices: Vec<DeviceEscrow>,
}

impl Account {
    fn register(&mut self, kind: Kind, bindings: &[BindingHash], retire: &[BindingHash]) {
        match kind {
            Kind::Keytab => {
                self.keytab.clear();
                self.keytab.extend(bindings);
            }
            Kind::File => {
                for old in retire {
                    self.files.remove(old);
                }
                self.files.extend(bindings);
            }
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
enum Subject {
    Owner(String),
    Shared(String),
    Approver(String),
}

impl Subject {
    fn of(seal: &Seal) -> impl Iterator<Item = Self> {
        let shared = [&seal.managers, &seal.members, &seal.depositors]
            .into_iter()
            .flat_map(Members::entries)
            .map(Self::Shared);
        let approvers = seal
            .policy
            .approvals
            .iter()
            .flat_map(|a| a.from.entries())
            .map(Self::Approver);
        std::iter::once(Self::Owner(seal.owner.clone()))
            .chain(shared)
            .chain(approvers)
    }
}

// Index only lookup keys. The files remain authoritative for policy and counters.
#[derive(Default)]
struct SealIndex {
    names: HashMap<SealId, (String, String)>,
    by_subject: HashMap<Subject, HashSet<SealId>>,
}

impl SealIndex {
    fn contains(&self, seal: &Seal) -> bool {
        self.names.contains_key(&seal.id)
            || self
                .by_subject
                .get(&Subject::Owner(seal.owner.clone()))
                .is_some_and(|ids| ids.iter().any(|id| self.names[id].1 == seal.name))
    }

    fn insert(&mut self, seal: &Seal) {
        self.names
            .insert(seal.id, (seal.owner.clone(), seal.name.clone()));
        for subject in Subject::of(seal) {
            self.by_subject.entry(subject).or_default().insert(seal.id);
        }
    }

    fn replace(&mut self, old: &Seal, new: &Seal) {
        if old.managers == new.managers
            && old.members == new.members
            && old.depositors == new.depositors
            && old.policy.approvals == new.policy.approvals
        {
            return;
        }
        for subject in Subject::of(old) {
            if let Some(ids) = self.by_subject.get_mut(&subject) {
                ids.remove(&old.id);
                if ids.is_empty() {
                    self.by_subject.remove(&subject);
                }
            }
        }
        self.insert(new);
    }
}

fn open_directory(dir: &Path, uid: u32) -> Result<File, Error> {
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(format!(
            "{} must be a directory owned by UID {uid}, mode 0700",
            dir.display()
        )
        .into());
    }
    let file = File::open(dir)?;
    let opened = file.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err("local directory changed while opening".into());
    }
    file.try_lock()?;
    Ok(file)
}

struct Store {
    dir: PathBuf,
    realm: String,
    // Keep a second daemon out, including while a file is being replaced.
    _exclusive: File,
    writes: Mutex<()>,
    seals: Mutex<SealIndex>,
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, Error> {
    match fs::read(path) {
        Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Store {
    fn open(key_dir: &Path, realm: &str) -> Result<Self, Error> {
        let dir = key_dir.join("local");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
        let exclusive = open_directory(&dir, fs::metadata("/proc/self")?.uid())?;
        let marker = dir.join("realm");
        match fs::read_to_string(&marker) {
            Ok(name) if name != realm => {
                return Err("local directory belongs to another realm".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if fs::read_dir(&dir)?.next().is_some() {
                    return Err("missing realm in nonempty local directory".into());
                }
                write_private(&marker, realm.as_bytes())?;
            }
            Err(e) => return Err(e.into()),
        }
        let store = Self {
            dir,
            realm: realm.to_owned(),
            _exclusive: exclusive,
            writes: Mutex::new(()),
            seals: Mutex::default(),
        };
        store.index_seals()?;
        Ok(store)
    }

    fn seal_path(&self, id: &SealId) -> PathBuf {
        self.dir.join(format!("seal-{id}.json"))
    }

    fn record(&self, id: &SealId) -> Result<Option<Record>, Error> {
        let path = self.seal_path(id);
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(meta) if !meta.is_file() => return Err("not a regular seal record".into()),
            Ok(_) => {}
        }
        let record: Record = read(&path)?.ok_or("missing seal record")?;
        if record.seal.id != *id
            || record.requests.iter().any(|r| r.seal != *id)
            || record.deposits.iter().any(|d| d.seal != *id)
        {
            return Err("wrong seal in local directory".into());
        }
        self.check_seal(&record.seal)?;
        Ok(Some(record))
    }

    fn check_seal(&self, seal: &Seal) -> Result<(), Error> {
        if seal.owner.parse::<Principal>()?.realm() != self.realm {
            return Err("seal owner is not local".into());
        }
        if seal.policy.factors.passkey {
            return Err("the local directory does not support passkeys".into());
        }
        let approvers = seal.policy.approvals.as_ref().map(|a| &a.from);
        for members in [&seal.managers, &seal.members, &seal.depositors]
            .into_iter()
            .chain(approvers)
        {
            // The server normalizes user and service names to full
            // principals, but permits trusted users in the IPA backend.
            for name in members.users.iter().chain(&members.services) {
                if name.parse::<Principal>()?.realm() != self.realm {
                    return Err("seal member or approver is not local".into());
                }
            }
        }
        Ok(())
    }

    fn listed_seal(&self, id: &SealId) -> Option<Seal> {
        if let Ok(Some(record)) = self.record(id) {
            return Some(record.seal);
        }
        tracing::warn!("skipping unreadable or invalid local seal {id}");
        None
    }

    fn index_seals(&self) -> Result<(), Error> {
        let mut index = lock(&self.seals);
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_prefix("seal-"))
                .and_then(|n| n.strip_suffix(".json"))
            else {
                continue;
            };
            let Ok(id) = id.parse() else {
                tracing::warn!("skipping invalid local seal filename {name:?}");
                continue;
            };
            if let Some(seal) = self.listed_seal(&id) {
                index.insert(&seal);
            }
        }
        Ok(())
    }

    /// The seals of `subjects`, and who owns them.
    fn indexed(
        &self,
        subjects: impl IntoIterator<Item = Subject>,
    ) -> (HashSet<SealId>, BTreeSet<String>) {
        let mut ids = HashSet::new();
        let mut owners = BTreeSet::new();
        let index = lock(&self.seals);
        for subject in subjects {
            for id in index.by_subject.get(&subject).into_iter().flatten() {
                if ids.insert(*id) {
                    owners.insert(index.names[id].0.clone());
                }
            }
        }
        (ids, owners)
    }

    fn matching(
        &self,
        subjects: impl IntoIterator<Item = Subject>,
        matches: impl Fn(&Seal) -> bool,
    ) -> Result<Vec<Seal>, Error> {
        let (ids, owners) = self.indexed(subjects);
        reserve_owners(owners)?;
        Ok(ids
            .iter()
            .filter_map(|id| self.listed_seal(id))
            .filter(matches)
            .collect())
    }

    fn save(&self, record: &Record) -> Result<(), Error> {
        write_private(
            &self.seal_path(&record.seal.id),
            &serde_json::to_vec(record)?,
        )
    }

    fn add(&self, seal: &Seal) -> Result<(), Error> {
        self.check_seal(seal)?;
        let _guard = lock(&self.writes);
        if lock(&self.seals).contains(seal) || self.record(&seal.id)?.is_some() {
            return Err("seal id or name already in use".into());
        }
        let mut seal = seal.clone();
        seal.unlocks = 0;
        let record = Record {
            seal,
            requests: Vec::new(),
            deposits: Vec::new(),
        };
        self.save(&record)?;
        lock(&self.seals).insert(&record.seal);
        Ok(())
    }

    fn change(
        &self,
        id: &SealId,
        edit: impl FnOnce(&mut Record) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let _guard = lock(&self.writes);
        let mut record = self.record(id)?.ok_or("no such seal")?;
        edit(&mut record)?;
        self.save(&record)
    }

    fn replace(&self, seal: &Seal) -> Result<(), Error> {
        self.check_seal(seal)?;
        let _guard = lock(&self.writes);
        let mut record = self.record(&seal.id)?.ok_or("no such seal")?;
        if record.seal.owner != seal.owner || record.seal.name != seal.name {
            return Err("seal owner and name cannot change".into());
        }
        if record.seal.state == State::Revoked && seal.state != State::Revoked {
            return Err("cannot re-enable a revoked seal".into());
        }
        // A release may have committed since the server read this seal.
        let old = std::mem::replace(&mut record.seal, seal.clone());
        record.seal.unlocks = old.unlocks;
        self.save(&record)?;
        lock(&self.seals).replace(&old, seal);
        Ok(())
    }

    fn count(&self, id: &SealId, request: Option<&str>, limit: Option<u64>) -> Result<Use, Error> {
        let _guard = lock(&self.writes);
        let mut record = self.record(id)?.ok_or("no such seal")?;
        if record.seal.state == State::Revoked {
            return Err("seal revoked".into());
        }
        let count = match request {
            Some(r) => &mut record.request(r)?.uses,
            None => &mut record.seal.unlocks,
        };
        if *count >= limit.unwrap_or(u64::MAX) {
            return Ok(Use::LimitReached);
        }
        *count += 1;
        self.save(&record)?;
        Ok(Use::Counted)
    }

    // A Kerberos name can contain slashes and can exceed NAME_MAX.
    fn account_path(&self, name: &str) -> Result<PathBuf, Error> {
        let hash = tang_pqc::primitives::sha256(&[name.as_bytes()])?;
        let id = native_ossl::util::hex_encode(hash);
        Ok(self.dir.join(format!("principal-{id}.json")))
    }

    fn account(&self, name: &str) -> Result<Option<Account>, Error> {
        let account: Option<Account> = read(&self.account_path(name)?)?;
        if account.as_ref().is_some_and(|a| a.principal != name) {
            return Err("wrong principal in local directory".into());
        }
        Ok(account)
    }

    fn retire(&self, name: &str) -> Result<(), Error> {
        let _guard = lock(&self.writes);
        if let Some(mut account) = self.account(name)?
            && !account.retired
        {
            account.retired = true;
            account.files.clear();
            account.devices.clear();
            account.keytab.clear();
            write_private(&self.account_path(name)?, &serde_json::to_vec(&account)?)?;
        }
        Ok(())
    }

    fn pin(&self, name: &str, uid: Option<u32>) -> Result<bool, Error> {
        let _guard = lock(&self.writes);
        if let Some(account) = self.account(name)? {
            return Ok(!account.retired && account.uid == uid);
        }
        let account = Account {
            principal: name.to_owned(),
            uid,
            retired: false,
            keytab: BTreeSet::new(),
            files: BTreeSet::new(),
            devices: Vec::new(),
        };
        write_private(&self.account_path(name)?, &serde_json::to_vec(&account)?)?;
        Ok(true)
    }

    fn change_account(&self, name: &str, edit: impl FnOnce(&mut Account)) -> Result<(), Error> {
        let _guard = lock(&self.writes);
        let mut account = self.account(name)?.ok_or("no such local account")?;
        if account.retired {
            return Err("retired local account".into());
        }
        edit(&mut account);
        write_private(&self.account_path(name)?, &serde_json::to_vec(&account)?)
    }
}

/// A UID-bound local account or an explicitly admitted service.
enum Identity {
    User(userdb::User),
    Service,
}

impl Identity {
    fn enabled(&self) -> bool {
        !matches!(self, Self::User(user) if user.locked)
    }
}

/// Retire a pin before deleting the OS account, even if its UID will be reused.
///
/// # Errors
///
/// Not a local realm, daemon still running, missing pin or I/O failure.
pub fn retire_principal(cfg: &Config, name: &str) -> Result<(), Error> {
    let principal: Principal = name.parse()?;
    if cfg.local.is_none() || principal.realm() != cfg.realm || principal.to_string() != name {
        return Err("expected a full local principal".into());
    }
    let store = Store::open(&cfg.key_dir, &cfg.realm)?;
    store.account(name)?.ok_or("no such local pin")?;
    store.retire(name)
}

impl LocalDirectory {
    /// Open the local state and acquire credentials for the configured principal.
    ///
    /// # Errors
    ///
    /// The keytab cannot be used or the state is busy, inaccessible or for another realm.
    pub fn open(cfg: &Config, local: &LocalConfig) -> Result<Self, Error> {
        Ok(Self {
            cred: GssServerCred::acquire_principal(&cfg.principal, &cfg.keytab)?,
            config: local.clone(),
            server: cfg.server.clone(),
            store: Store::open(&cfg.key_dir, &cfg.realm)?,
            escrow_key: Mutex::new(None),
        })
    }

    fn identity(&self, principal: &Principal) -> Result<Option<Identity>, Error> {
        if principal.realm() != self.store.realm {
            return Ok(None);
        }
        let full = principal.to_string();
        let identity = match principal.components() {
            [name] if !name.contains('@') => {
                // Absence only denies: a name service outage looks the same,
                // and retiring destroys escrow for good.
                let Some(user) = userdb::lookup(name)? else {
                    return Ok(None);
                };
                // A temporary lock must not look like leaving a group: the
                // server prunes departed members' registered devices.
                let bound = if user.locked {
                    self.store
                        .account(&full)?
                        .is_some_and(|a| !a.retired && a.uid == Some(user.uid))
                } else {
                    self.store.pin(&full, Some(user.uid))?
                };
                if !bound {
                    self.store.retire(&full)?;
                    return Ok(None);
                }
                Identity::User(user)
            }
            [_, _] if self.config.services.contains(&full) && self.store.pin(&full, None)? => {
                Identity::Service
            }
            _ => return Ok(None),
        };
        Ok(Some(identity))
    }

    fn require_active(&self, principal: &Principal) -> Result<(), Error> {
        if self.principal_locked(principal)? {
            return Err(format!("{principal} is not an enabled local principal").into());
        }
        Ok(())
    }

    /// Reserve `caller` and everyone whose seals they have a part in.
    fn reserve_related(&self, caller: &Principal) -> Result<(), Error> {
        // Opening a seal reserved its owner already, and touches no other.
        if REQUEST.try_with(|request| !request.owners.borrow().is_empty())? {
            return Ok(());
        }
        // Without groups this only reserves less now, and more later.
        let groups = self.principal_groups(caller).unwrap_or_default();
        let subjects = Members::matching_entries(caller, &groups)
            .into_iter()
            .flat_map(|entry| [Subject::Shared(entry.clone()), Subject::Approver(entry)]);
        let (_, mut owners) = self.store.indexed(subjects);
        owners.insert(caller.to_string());
        reserve_owners(owners)
    }

    fn opener_locked(&self, principal: &Principal) -> Result<bool, Error> {
        let uid = match self.identity(principal)? {
            Some(Identity::User(user)) if !user.locked => Some(user.uid),
            Some(Identity::Service) => None,
            _ => return Ok(true),
        };
        Ok(!peer_allowed(&self.config, &principal.to_string(), uid)?)
    }
}

impl Directory for LocalDirectory {
    fn servers(&self) -> Result<Vec<String>, Error> {
        Ok(vec![self.server.clone()])
    }

    fn accept_user(&self, token: &[u8], cb: &ChannelBinding) -> Result<Accepted, Error> {
        let (principal, derived) = kuipa_gssapi::accept_bound(
            &self.cred,
            token,
            cb,
            &kerberos_prf_input(cb),
            KERBEROS_BINDING_LEN,
        )?;
        let caller = principal.parse()?;
        if self.opener_locked(&caller)? {
            return Err("local principal is disabled or not allowed for this peer".into());
        }
        self.reserve_related(&caller)?;
        Ok(Accepted {
            principal,
            binding: KerberosBinding::new(&derived)?,
            transited: None,
        })
    }

    fn principal_locked(&self, principal: &Principal) -> Result<bool, Error> {
        Ok(!self
            .identity(principal)?
            .as_ref()
            .is_some_and(Identity::enabled))
    }

    fn principal_groups(&self, principal: &Principal) -> Result<Vec<String>, Error> {
        match self.identity(principal)? {
            Some(Identity::User(user)) => user.groups(),
            _ => Ok(Vec::new()),
        }
    }

    fn seal_admin(&self, principal: &Principal) -> Result<bool, Error> {
        let Some(group) = &self.config.admin_group else {
            return Ok(false);
        };
        match self.identity(principal)? {
            Some(Identity::User(user)) if !user.locked => Ok(user.groups()?.contains(group)),
            _ => Ok(false),
        }
    }

    fn seal_limits(&self) -> Result<Limits, Error> {
        Ok(self.config.limits.clone())
    }

    fn seal_add(&self, seal: &Seal) -> Result<(), Error> {
        self.store.add(seal)
    }

    fn seal_get(&self, id: &SealId) -> Result<Option<Seal>, Error> {
        let owner = lock(&self.store.seals)
            .names
            .get(id)
            .map(|(owner, _)| owner.clone());
        let Some(owner) = owner else {
            return Ok(None);
        };
        reserve_owner(&owner)?;
        Ok(self.store.record(id)?.map(|r| r.seal))
    }

    fn seal_update(&self, seal: &Seal) -> Result<(), Error> {
        self.store.replace(seal)
    }

    fn seal_unlock(&self, id: &SealId, _: &str, limit: Option<u64>) -> Result<Use, Error> {
        self.store.count(id, None, limit)
    }

    fn seals_of(&self, owner: &Principal) -> Result<Vec<Seal>, Error> {
        let owner = owner.to_string();
        reserve_owner(&owner)?;
        self.store
            .matching([Subject::Owner(owner.clone())], |s| s.owner == owner)
    }

    fn seals_shared_with(
        &self,
        principal: &Principal,
        groups: &[String],
    ) -> Result<Vec<Seal>, Error> {
        let subjects = Members::matching_entries(principal, groups)
            .into_iter()
            .map(Subject::Shared);
        self.store.matching(subjects, |s| {
            s.managers.admits(principal, groups)
                || s.members.admits(principal, groups)
                || s.depositors.admits(principal, groups)
        })
    }

    fn seals_approved_by(
        &self,
        principal: &Principal,
        groups: &[String],
    ) -> Result<Vec<Seal>, Error> {
        let subjects = Members::matching_entries(principal, groups)
            .into_iter()
            .map(Subject::Approver);
        self.store.matching(subjects, |s| {
            s.policy
                .approvals
                .as_ref()
                .is_some_and(|a| a.from.admits(principal, groups))
        })
    }

    fn release_add(&self, request: &ReleaseRequest) -> Result<(), Error> {
        self.store.change(&request.seal, |r| {
            if r.requests.iter().any(|q| q.id == request.id) {
                return Err("release request already exists".into());
            }
            r.requests.push(request.core());
            Ok(())
        })
    }

    fn releases(&self, id: &SealId) -> Result<Vec<ReleaseRequest>, Error> {
        Ok(self.store.record(id)?.ok_or("no such seal")?.requests)
    }

    fn release_mark(
        &self,
        id: &SealId,
        request: &str,
        approval: &Approval,
        mark: Mark,
    ) -> Result<(), Error> {
        self.store.change(id, |r| {
            let request = r.request(request)?;
            match mark {
                Mark::Deny => request.denied = Some(approval.clone()),
                Mark::Approve => {
                    if request
                        .approvals
                        .iter()
                        .any(|a| a.approver == approval.approver)
                    {
                        return Err("already approved".into());
                    }
                    request.approvals.push(approval.clone());
                }
            }
            Ok(())
        })
    }

    fn release_use(&self, id: &SealId, request: &str, _: &str, limit: u64) -> Result<Use, Error> {
        self.store.count(id, Some(request), Some(limit))
    }

    fn recovery_settings(&self) -> Result<Option<RecoverySettings>, Error> {
        Ok(self.config.recovery.clone())
    }

    fn deposit_add(&self, deposit: &Deposit) -> Result<(), Error> {
        self.store.change(&deposit.seal, |r| {
            if r.deposits.iter().any(|d| d.id == deposit.id) {
                return Err("deposit already exists".into());
            }
            r.deposits.push(deposit.clone());
            Ok(())
        })
    }

    fn deposits(&self, id: &SealId) -> Result<Vec<Deposit>, Error> {
        Ok(self.store.record(id)?.ok_or("no such seal")?.deposits)
    }

    fn deposit_remove(&self, id: &SealId, deposit: &str) -> Result<(), Error> {
        self.store.change(id, |r| {
            let index = r
                .deposits
                .iter()
                .position(|d| d.id == deposit)
                .ok_or("no such deposit")?;
            r.deposits.swap_remove(index);
            Ok(())
        })
    }

    fn device_escrow_set(&self, principal: &Principal, escrow: &DeviceEscrow) -> Result<(), Error> {
        self.require_active(principal)?;
        self.store.change_account(&principal.to_string(), |a| {
            a.devices
                .retain(|d| d.kind != escrow.kind || d.device != escrow.device);
            a.devices.push(escrow.clone());
        })
    }

    fn device_escrows(&self, principal: &Principal) -> Result<Vec<DeviceEscrow>, Error> {
        self.require_active(principal)?;
        Ok(self
            .store
            .account(&principal.to_string())?
            .ok_or("no such local account")?
            .devices)
    }

    fn shards_replace(&self, principal: &Principal, rows: &[DeviceEscrow]) -> Result<(), Error> {
        self.require_active(principal)?;
        self.store.change_account(&principal.to_string(), |a| {
            a.devices
                .retain(|d| !matches!(d.kind, EscrowKind::Shards | EscrowKind::ShardsKey));
            a.devices.extend_from_slice(rows);
        })
    }

    fn register_escrow(
        &self,
        principal: &Principal,
        bindings: &[BindingHash],
    ) -> Result<(), Error> {
        self.require_active(principal)?;
        self.store.change_account(&principal.to_string(), |a| {
            a.register(Kind::Keytab, bindings, &[]);
        })
    }

    fn register_with_gss(
        &self,
        params: &RegisterParams,
        bindings: &[BindingHash],
        token: &[u8],
        cb: &ChannelBinding,
    ) -> Result<KerberosBinding, Error> {
        let caller = self.accept_user(token, cb)?;
        if caller.principal != params.principal.to_string() {
            return Err("cannot register bindings for another principal".into());
        }
        self.store.change_account(&caller.principal, |a| {
            a.register(params.kind, bindings, &params.retire);
        })?;
        Ok(caller.binding)
    }

    fn escrow_allowed(
        &self,
        principal: &Principal,
        kind: Kind,
        binding: &BindingHash,
    ) -> Result<bool, Error> {
        reserve_owner(&principal.to_string())?;
        let Some(account) = self.store.account(&principal.to_string())? else {
            return Ok(false);
        };
        let registered = match kind {
            Kind::Keytab => account.keytab.contains(binding),
            Kind::File => account.files.contains(binding),
        };
        Ok(registered && !self.opener_locked(principal)?)
    }

    fn escrow_servers(&self) -> Result<Vec<(String, ExchangeKey)>, Error> {
        Ok(lock(&self.escrow_key)
            .iter()
            .map(|k| (self.server.clone(), k.clone()))
            .collect())
    }

    fn publish_escrow_key(&self, server: &str, key: &ExchangeKey) -> Result<(), Error> {
        if server != self.server {
            return Err("cannot publish another server's escrow key".into());
        }
        *lock(&self.escrow_key) = Some(key.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const REALM: &str = "LOCAL.TEST";

    fn temp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("kuipad-local-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn seal() -> Seal {
        serde_json::from_value(serde_json::json!({
            "id": "000102030405060708090a0b0c0d0e0f",
            "owner": "alice@LOCAL.TEST",
            "name": "backup",
            "policy": {"factors": {"ticket": true}}
        }))
        .unwrap()
    }

    #[test]
    fn private_state_requires_a_real_directory_owned_by_the_daemon() {
        let dir = temp("permissions");
        let local = dir.join("local");
        fs::create_dir_all(&local).unwrap();
        fs::set_permissions(&local, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(Store::open(&dir, REALM).is_err());
        assert!(!local.join("realm").exists());

        fs::set_permissions(&local, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = local.metadata().unwrap().uid();
        assert!(open_directory(&local, uid ^ 1).is_err());
        let target = dir.join("target");
        fs::rename(&local, &target).unwrap();
        std::os::unix::fs::symlink(&target, &local).unwrap();
        assert!(Store::open(&dir, REALM).is_err());
        assert!(!target.join("realm").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    fn listed(store: &Store, subjects: impl IntoIterator<Item = Subject>) -> Vec<Seal> {
        with_peer(0, || store.matching(subjects, |_| true)).unwrap()
    }

    #[test]
    fn damaged_seals_do_not_hide_other_seals_or_allow_id_reuse() {
        let dir = temp("damaged");
        let store = Store::open(&dir, REALM).unwrap();
        let mut good = seal();
        good.owner = "damaged@LOCAL.TEST".into();
        store.add(&good).unwrap();
        let mut bad = good.clone();
        bad.id = SealId::from_bytes([1; 16]);
        bad.name = "damaged".into();
        store.add(&bad).unwrap();
        let path = store.seal_path(&bad.id);
        fs::write(&path, b"{").unwrap();
        fs::write(store.dir.join("seal-not-an-id.json"), b"{}").unwrap();
        let owned = || [Subject::Owner(good.owner.clone())];
        assert_eq!(listed(&store, owned()), [good.clone()]);
        drop(store);

        let store = Store::open(&dir, REALM).unwrap();
        assert_eq!(listed(&store, owned()), [good.clone()]);
        assert!(store.record(&bad.id).is_err());
        assert!(store.count(&bad.id, None, None).is_err());
        assert!(store.replace(&bad).is_err());
        assert!(store.add(&bad).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{");
        let mut another = bad.clone();
        another.id = SealId::from_bytes([2; 16]);
        another.name = "another".into();
        store.add(&another).unwrap();
        fs::copy(store.seal_path(&good.id), &path).unwrap();
        assert!(store.record(&bad.id).is_err());
        assert_eq!(store.count(&good.id, None, None).unwrap(), Use::Counted);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sharing_and_approval_indexes_follow_edits_and_reopen() {
        let dir = temp("index");
        let store = Store::open(&dir, REALM).unwrap();
        let mut seal = seal();
        seal.owner = "indexed@LOCAL.TEST".into();
        seal.members.users.push("bob@LOCAL.TEST".into());
        seal.managers.groups.push("operators".into());
        store.add(&seal).unwrap();
        let shared = || {
            [
                Subject::Shared("user:bob@LOCAL.TEST".into()),
                Subject::Shared("group:operators".into()),
            ]
        };
        let approved = || [Subject::Approver("group:operators".into())];
        assert_eq!(listed(&store, shared()), [seal.clone()]);
        assert_eq!(listed(&store, approved()), Vec::<Seal>::new());
        seal.members.users.clear();
        seal.policy.approvals = Some(kuipa_enroll::seal::Approvals {
            m: 1,
            from: std::mem::take(&mut seal.managers),
            window: None,
            uses: None,
        });
        store.replace(&seal).unwrap();
        assert_eq!(listed(&store, shared()), Vec::<Seal>::new());
        assert_eq!(listed(&store, approved()), [seal.clone()]);
        drop(store);

        let store = Store::open(&dir, REALM).unwrap();
        assert_eq!(listed(&store, shared()), Vec::<Seal>::new());
        assert_eq!(listed(&store, approved()), [seal]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn updates_preserve_release_and_unlock_counts_across_restarts() {
        let dir = temp("counts");
        let store = Store::open(&dir, REALM).unwrap();
        assert!(Store::open(&dir, REALM).is_err());
        let mut seal = seal();
        let id = seal.id;
        store.add(&seal).unwrap();
        let mut duplicate = seal.clone();
        duplicate.id = SealId::from_bytes([1; 16]);
        assert!(store.add(&duplicate).is_err());
        store
            .change(&id, |r| {
                r.requests.push(ReleaseRequest {
                    id: "request".into(),
                    seal: id,
                    requester: seal.owner.clone(),
                    bindings: vec![],
                    reason: "restore".into(),
                    created: 1,
                    not_after: 30,
                    approvals: vec![Approval {
                        approver: "bob@LOCAL.TEST".into(),
                        at: 2,
                    }],
                    denied: None,
                    uses: 0,
                });
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.count(&id, Some("request"), Some(1)).unwrap(),
            Use::Counted
        );
        assert_eq!(store.count(&id, None, Some(1)).unwrap(), Use::Counted);
        seal.members.groups.push("operators".into());
        store.replace(&seal).unwrap();
        drop(store);

        assert!(Store::open(&dir, "OTHER.TEST").is_err());
        let store = Store::open(&dir, REALM).unwrap();
        let record = store.record(&id).unwrap().unwrap();
        assert_eq!(record.seal.members, seal.members);
        assert_eq!(record.seal.unlocks, 1);
        assert_eq!(record.requests[0].approvals[0].approver, "bob@LOCAL.TEST");
        assert_eq!(
            store.count(&id, Some("request"), Some(1)).unwrap(),
            Use::LimitReached
        );
        assert_eq!(store.count(&id, None, Some(1)).unwrap(), Use::LimitReached);
        let mode = fs::metadata(store.seal_path(&id))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn peer_must_match_the_pin_or_service_policy() {
        let mut config = LocalConfig::default();
        let service = "host/server@LOCAL.TEST";
        config.service_uids.insert(service.into(), vec![123]);
        assert!(peer_allowed(&config, service, None).is_err());
        for uid in [0, 123, 1001, 1002] {
            with_peer(uid, || {
                assert_eq!(
                    peer_allowed(&config, "alice@LOCAL.TEST", Some(1001)).unwrap(),
                    uid == 0 || uid == 1001
                );
                assert_eq!(
                    peer_allowed(&config, service, None).unwrap(),
                    uid == 0 || uid == 123
                );
                assert_eq!(
                    peer_allowed(&config, "other/server@LOCAL.TEST", None).unwrap(),
                    uid == 0
                );
            });
        }
    }

    #[test]
    fn unrelated_owners_can_progress_during_an_operation() {
        with_peer(1001, || {
            reserve_owner("alice").unwrap();
            reserve_owner("alice").unwrap();
            with_peer(1002, || {
                reserve_owner("bob").unwrap();
                // Held throughout: give up, and let the client retry.
                let busy = reserve_owner("alice").unwrap_err();
                assert!(kuipa_enroll::server::Refusal::from(busy).is_unavailable());
            });
        });
        with_peer(1002, || reserve_owner("alice").unwrap());
    }

    #[test]
    fn a_busy_owner_is_waited_for_without_holding_others() {
        let (held, wait) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(move || {
                with_peer(1001, || {
                    reserve_owner("carol").unwrap();
                    held.send(()).unwrap();
                    std::thread::sleep(BUSY_WAIT / 20);
                    // The waiter below wants dave too, but must not hold him.
                    reserve_owner("dave").unwrap();
                });
            });
            wait.recv().unwrap();
            let both = BTreeSet::from(["carol".to_owned(), "dave".to_owned()]);
            with_peer(1002, || reserve_owners(both).unwrap());
        });
    }

    #[test]
    fn retired_principals_cannot_reclaim_escrow() {
        let dir = temp("retired");
        let store = Store::open(&dir, REALM).unwrap();
        let service = "HTTP/test@LOCAL.TEST";
        let user = "alice@LOCAL.TEST";
        for (name, uid) in [(service, None), (user, Some(1001))] {
            assert!(store.pin(name, uid).unwrap());
            store
                .change_account(name, |a| {
                    a.register(Kind::File, &[BindingHash::Sha256([1; 32])], &[]);
                })
                .unwrap();
        }
        store.retire(service).unwrap();
        store.retire(user).unwrap();
        drop(store);
        let store = Store::open(&dir, REALM).unwrap();
        assert!(!store.pin(service, None).unwrap());
        assert!(!store.pin(user, Some(1001)).unwrap());
        for name in [user, service] {
            assert!(store.account(name).unwrap().unwrap().files.is_empty());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn uid_and_binding_sets_survive_reopen() {
        let dir = temp("account");
        let store = Store::open(&dir, REALM).unwrap();
        let name = "alice@LOCAL.TEST";
        let old = BindingHash::Sha256([1; 32]);
        let current = BindingHash::Sha384([2; 48]);
        assert!(store.pin(name, Some(1001)).unwrap());
        store
            .change_account(name, |a| {
                a.register(Kind::Keytab, &[old], &[]);
                a.register(Kind::File, &[old, current], &[]);
                a.register(Kind::Keytab, &[current], &[]);
                a.register(Kind::File, &[], &[current]);
            })
            .unwrap();
        drop(store);

        let store = Store::open(&dir, REALM).unwrap();
        assert!(!store.pin(name, Some(1002)).unwrap());
        assert!(store.pin(name, Some(1001)).unwrap());
        let account = store.account(name).unwrap().unwrap();
        assert_eq!(account.keytab, BTreeSet::from([current]));
        assert_eq!(account.files, BTreeSet::from([old]));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsupported_policies_and_stale_updates_do_not_change_a_seal() {
        let dir = temp("policy");
        let store = Store::open(&dir, REALM).unwrap();
        let mut seal = seal();
        seal.members.users.push("bob@OTHER.TEST".into());
        assert!(store.add(&seal).is_err());
        seal.members.users.clear();
        seal.policy.factors.passkey = true;
        assert!(store.add(&seal).is_err());
        seal.policy.factors.passkey = false;
        store.add(&seal).unwrap();
        seal.policy.factors.passkey = true;
        assert!(store.replace(&seal).is_err());
        seal.policy.factors.passkey = false;
        seal.policy.approvals = Some(kuipa_enroll::seal::Approvals {
            m: 1,
            from: kuipa_enroll::seal::Members {
                users: vec!["bob@OTHER.TEST".into()],
                ..Default::default()
            },
            window: None,
            uses: None,
        });
        assert!(store.replace(&seal).is_err());
        seal.policy.approvals = None;
        let mut revoked = seal.clone();
        revoked.state = State::Revoked;
        store.replace(&revoked).unwrap();
        assert!(store.replace(&seal).is_err());
        assert_eq!(store.record(&seal.id).unwrap().unwrap().seal, revoked);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_unlocks_cannot_spend_the_same_use() {
        let dir = temp("race");
        let store = Store::open(&dir, REALM).unwrap();
        let seal = seal();
        store.add(&seal).unwrap();
        std::thread::scope(|scope| {
            let unlock = || store.count(&seal.id, None, Some(1)).unwrap();
            let first = scope.spawn(unlock);
            let second = unlock();
            assert_ne!(first.join().unwrap(), second);
        });
        assert_eq!(store.record(&seal.id).unwrap().unwrap().seal.unlocks, 1);
        fs::remove_dir_all(dir).unwrap();
    }
}

//! User seals (§7.6): policies, devices, the signed seal descriptor, the
//! operations that manage a seal, and files sealed to one.
//!
//! ```text
//! A, B ←$ 32 bytes                                server share, device share
//! DEK  = HKDF(A ‖ B, "seal dek", IPCV(P, V))     (B empty without factors.device)
//! for each server i:  (B_i, K_i, t_i) = tang-pqc provision to ek_i, committed to IPCV(P, V)
//!                     W_i = GCM_{K_i}(A)
//! for each device j:  (c_j, s_j) = ML-KEM.Encaps(dpk_j)
//!                     L_j = HKDF(s_j, "device", IPCV(P, V) ‖ id_j ‖ H(c_j));  U_j = GCM_{L_j}(B)
//! IPUF = P ‖ V ‖ [(server_i, B_i, ek_i, t_i, W_i)] ‖ [(id_j, c_j, U_j)] ‖ GCM_DEK(file)
//! ```
//!
//! An unlock is the unified recovery request ([`EscrowRequest`]) naming the
//! seal, with the device to answer to and, when the policy asks for it,
//! the owner's GSS-API token bound to the request.  With a device, the
//! server's answer is encrypted to that device's key ([`SealAnswer`]).

use std::fmt;
use std::str::FromStr;

use native_ossl::util::SecretBuf;
use serde::{Deserialize, Serialize};
use tang_pqc::primitives::{self, Domain};
use tang_pqc::wire::{Reader, Writer};
use tang_pqc::{
    BindingContext, ExchangeKey, ExchangeKeyPair, KemAlg, Policy as CryptoPolicy, RecoveryResponse,
    SigningKey, Thumbprint, b64,
};

use crate::delegation::{DelegatedSig, Delegation, VerifiedDelegation};
use crate::error::{Error, Result};
use crate::escrow::{self, BindingHash, EscrowRequest, SealId, Slot, commitment_data};
use crate::keytab::Principal;
use crate::realm::VerifiedRealm;
use crate::tlog::Receipt;

/// Domain of seal derivations: the data key, device shares, answers.
pub const DOMAIN: Domain = Domain::new("ipa-ku-enroll/v1 seal");

/// ML-DSA context of descriptor signatures.
pub(crate) const DESCRIPTOR_CONTEXT: &[u8] = b"ipa-ku-enroll/v1 seal descriptor";

/// ML-DSA context of session token signatures.
pub(crate) const SESSION_CONTEXT: &[u8] = b"ipa-ku-enroll/v1 seal session";

const DESCRIPTOR_MAGIC: [u8; 4] = *b"IPVD";
const REPLY_MAGIC: [u8; 4] = *b"IPVR";
/// Version 2 adds the receipts of the events an operation logged, 3 the
/// release requests, 4 device escrows, 5 deposits, 6 devices and the
/// realm's recovery settings, 7 the caller's passkeys (written only when
/// asked for, so older clients read every other reply).
const REPLY_VERSION: u8 = 6;
const REPLY_VERSION_PASSKEYS: u8 = 7;
const FILE_MAGIC: [u8; 4] = *b"IPUF";
const ANSWER_MAGIC: [u8; 4] = *b"IPVA";
const SESSION_MAGIC: [u8; 4] = *b"IPST";
const SESSION_FILE_MAGIC: [u8; 4] = *b"IPUS";
const EPOCH_KEYS_MAGIC: [u8; 4] = *b"IPEK";
const DELIVERY_MAGIC: [u8; 4] = *b"IPDD";

/// How long an offline-session epoch lasts unless the policy says.
pub const DEFAULT_EPOCH: u64 = 30 * 86_400;

/// The hash of a derivation from one KEM's shared secret: that KEM's
/// suite hash (SHA-256 for ML-KEM-768, SHA-384 for ML-KEM-1024), named by
/// the ciphertext's length, as every KEM-bound hash is (DESIGN.md §4.1.1).
///
/// # Errors
///
/// [`Error::Malformed`] for a ciphertext of no ML-KEM set.
fn suite(ct: &[u8]) -> Result<&'static std::ffi::CStr> {
    tang_pqc::KemAlg::from_ciphertext_len(ct.len())
        .map(tang_pqc::KemAlg::hash)
        .ok_or(Error::Malformed("KEM ciphertext"))
}

/// The hash of a derivation over several KEMs' shares: the strongest
/// suite hash among them.
fn strongest(algs: impl IntoIterator<Item = tang_pqc::KemAlg>) -> &'static std::ffi::CStr {
    algs.into_iter()
        .max()
        .unwrap_or(tang_pqc::KemAlg::MlKem768)
        .hash()
}

/// What an attestation proved about a device key (§7.6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    /// Nothing is attested.
    Any,
    /// The key that wraps the device key is hardware-bound.
    HardwareWrapped,
    /// The device key itself is non-extractable hardware.
    HardwareBound,
}

/// Where a device key lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceType {
    /// An encrypted key file (PBES2).
    File,
    /// A key file wrapped by a passkey's PRF output.
    Passkey,
    /// A non-extractable ML-KEM key on a PKCS#11 token.
    Pkcs11,
    /// A key file wrapped by an AES key on a PKCS#11 token.
    Pkcs11Wrapped,
    /// A key file wrapped by this host's TPM (a user-scoped systemd
    /// credential).
    Tpm,
}

impl DeviceType {
    /// The highest level a device of this type can be granted.
    #[must_use]
    pub const fn highest(self) -> Level {
        match self {
            Self::File => Level::Any,
            Self::Passkey | Self::Pkcs11Wrapped | Self::Tpm => Level::HardwareWrapped,
            Self::Pkcs11 => Level::HardwareBound,
        }
    }
}

/// Which delegated tickets satisfy `factors.ticket` (§7.6.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TicketDelegation {
    /// Any ticket naming the opener.
    #[default]
    Allow,
    /// Only tickets the opener obtained with their own credentials.
    Refuse,
    /// Delegated tickets whose every transited service is listed.
    Via(Vec<String>),
}

impl TicketDelegation {
    /// Does a ticket that passed through `transited` qualify?  `None`
    /// (the delegation is unknown) qualifies only for [`Self::Allow`].
    #[must_use]
    pub fn accepts(&self, transited: Option<&[String]>) -> bool {
        match (self, transited) {
            (Self::Allow, _) => true,
            (_, None) => false,
            (Self::Refuse, Some(t)) => t.is_empty(),
            (Self::Via(allowed), Some(t)) => t.iter().all(|s| allowed.contains(s)),
        }
    }
}

/// The factors an unlock needs besides the server's share.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Factors {
    /// A registered device of at least this level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Level>,
    /// The opener's Kerberos ticket: the owner's, or in a shared seal a
    /// manager's or member's.
    #[serde(default)]
    pub ticket: bool,
    /// A passkey assertion from one of the opener's IPA passkeys: the
    /// owner's, or in a shared seal the holder's of the device or ticket
    /// it opens with.
    #[serde(default)]
    pub passkey: bool,
}

impl Factors {
    /// Whether these factors include all of `least`'s: its device factor at
    /// its level or above, its ticket, its passkey.
    #[must_use]
    pub(crate) fn meets(&self, least: &Self) -> bool {
        least
            .device
            .is_none_or(|l| self.device.is_some_and(|d| d >= l))
            && (self.ticket || !least.ticket)
            && (self.passkey || !least.passkey)
    }
}

/// As `kuipa seal create --require` takes them: `device=any,ticket`.
impl fmt::Display for Factors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(level) = self.device {
            parts.push(format!(
                "device={}",
                serde_json::to_value(level)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ));
        }
        if self.ticket {
            parts.push("ticket".to_owned());
        }
        if self.passkey {
            parts.push("passkey".to_owned());
        }
        if parts.is_empty() {
            parts.push("none".to_owned());
        }
        f.write_str(&parts.join(","))
    }
}

/// How bindings of the seal's files are authorised.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sealing {
    /// Commitment only: sealing needs no server.
    #[default]
    Offline,
    /// Each seal's bindings are registered, so a reseal retires a copy.
    Registered,
}

/// Session kinds the seal allows (§7.6.6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sessions {
    /// The longest re-authentication session, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth: Option<u64>,
    /// The longest offline session, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline: Option<u64>,
    /// How long one session key lasts before the next epoch's replaces it
    /// for new files, in seconds (default [`DEFAULT_EPOCH`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
}

/// A seal's policy (§7.6.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// The factors an unlock needs.
    pub factors: Factors,
    /// Which delegated tickets satisfy `factors.ticket`.
    #[serde(default)]
    pub ticket_delegation: TicketDelegation,
    /// Only a host whose lease is still running opens (`DESIGN-ci.md` §2):
    /// for runners that join with leased vouchers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ticket_leased: bool,
    /// No unlock after this time (Unix seconds); the server fills it in
    /// from the realm limits when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    /// Releases over the seal's life.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unlocks: Option<u64>,
    /// Sessions.
    #[serde(default)]
    pub sessions: Sessions,
    /// Sealing mode.
    #[serde(default)]
    pub sealing: Sealing,
    /// Approvals a release needs (`DESIGN-approvals.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Approvals>,
}

/// How long a release request waits for approvals and is then usable,
/// unless the policy says.
pub(crate) const DEFAULT_APPROVAL_WINDOW: u64 = 86_400;

/// The longest approval window a policy may set.
pub(crate) const MAX_APPROVAL_WINDOW: u64 = 7 * 86_400;

/// The longest reason a release request may give, in bytes.
pub(crate) const MAX_REASON: usize = 512;

/// A seal's approvals (`DESIGN-approvals.md` §1): `m` people of `from`,
/// other than the requester, approve a release before a server answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approvals {
    /// Approvals needed.
    pub m: u32,
    /// Who may approve, named as a shared seal's members are.
    pub from: Members,
    /// How long a request may wait for approvals and then be used, in
    /// seconds (default `DEFAULT_APPROVAL_WINDOW`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<u64>,
    /// Releases one approved request covers (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<u64>,
}

impl Approvals {
    /// The approval window, in seconds.
    #[must_use]
    pub fn window(&self) -> u64 {
        self.window.unwrap_or(DEFAULT_APPROVAL_WINDOW)
    }

    /// The releases a request covers.
    #[must_use]
    pub fn uses(&self) -> u64 {
        self.uses.unwrap_or(1)
    }

    fn validate(&self) -> Result<()> {
        if self.m == 0 {
            return Err(Policy::refuse("approvals of none"));
        }
        if self.from.is_empty() {
            return Err(Policy::refuse("approvals from no one"));
        }
        let only_users = self.from.groups.is_empty()
            && self.from.hosts.is_empty()
            && self.from.services.is_empty();
        if only_users && self.from.users.len() < usize::try_from(self.m).unwrap_or(usize::MAX) {
            return Err(Policy::refuse(format!(
                "{} approvals from {} users",
                self.m,
                self.from.users.len()
            )));
        }
        if !(1..=MAX_APPROVAL_WINDOW).contains(&self.window()) {
            return Err(Policy::refuse(
                "an approval window of no length or over 7 days",
            ));
        }
        if self.uses() == 0 {
            return Err(Policy::refuse("approved requests that cover no release"));
        }
        Ok(())
    }
}

impl Policy {
    fn refuse(why: impl Into<String>) -> Error {
        Error::Policy(why.into())
    }

    /// Check what any policy must satisfy, and what this build supports.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn validate(&self) -> Result<()> {
        let f = &self.factors;
        if f.device.is_none() && !f.ticket && !f.passkey {
            return Err(Self::refuse(
                "a seal needs a factor besides the server: device, ticket or passkey",
            ));
        }
        if self.max_unlocks == Some(0) {
            return Err(Self::refuse("a seal that never unlocks"));
        }
        if self.sessions.reauth.is_some() && f.device.is_none() {
            return Err(Self::refuse(
                "re-authentication sessions need the device factor: a session token alone would open the seal",
            ));
        }
        if self.sessions.offline.is_some() && f.device.is_none() {
            return Err(Self::refuse(
                "offline sessions need the device factor: the released key is encrypted to a device",
            ));
        }
        if self.sessions.epoch == Some(0) {
            return Err(Self::refuse("an epoch of no length"));
        }
        if let TicketDelegation::Via(list) = &self.ticket_delegation
            && list.is_empty()
        {
            return Err(Self::refuse("ticket delegation via an empty list"));
        }
        if self.ticket_leased && !f.ticket {
            return Err(Self::refuse(
                "ticket.leased needs the ticket factor: the lease is the ticket's host's",
            ));
        }
        if let Some(approvals) = &self.approvals {
            approvals.validate()?;
            if self.sessions.offline.is_some() {
                return Err(Self::refuse(
                    "offline sessions open files without a server, hence without approvals",
                ));
            }
        }
        Ok(())
    }
}

/// What a realm lets its users choose (§7.6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// The longest a seal may live, in seconds.
    pub max_lifetime: u64,
    /// The largest `max_unlocks`; `None` for no cap.
    #[serde(default)]
    pub max_unlocks: Option<u64>,
    /// Seals per user.
    pub max_seals: usize,
    /// Devices per seal and holder: each member of a shared seal
    /// registers up to this many.
    pub max_devices: usize,
    /// Entries in a seal's managers and members together (§7.6.12);
    /// 0 keeps every seal to its owner.
    #[serde(default = "default_max_members")]
    pub max_members: usize,
    /// Deposits per depositor and seal (`DESIGN-recovery.md` §3).
    #[serde(default = "default_max_deposits")]
    pub max_deposits: usize,
    /// The longest re-authentication session, in seconds.
    pub max_reauth: u64,
    /// Whether offline sessions are allowed at all.
    #[serde(default)]
    pub offline_sessions: bool,
    /// Whether a seal may do without the device factor.
    pub without_device: bool,
    /// How old a descriptor may be when a client seals with it, in seconds.
    pub descriptor_age: u64,
    /// The factors a policy needs at least: it must meet one of these
    /// sets (`Factors::meets`).  Empty: any non-empty combination.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub factors: Vec<Factors>,
    /// Limits for the members of groups, in place of these where they
    /// say otherwise (`Limits::for_groups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupLimits>,
    /// Which users of trusted realms may own seals (§7.6.2).
    #[serde(default, skip_serializing_if = "TrustedOwners::is_empty")]
    pub trusted_owners: TrustedOwners,
}

/// Which principals of other realms may own seals: those matching `allow`
/// and no `deny`.  An entry is a realm (`AD.TEST`), `*.SUFFIX` for any
/// realm ending in `.SUFFIX` (not `SUFFIX` itself), `*` for any realm, or a
/// principal (`bob@AD.TEST`, it has an `@`).  Realms compare without
/// case.  Nothing allowed, the default, keeps seals to the realm's users.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedOwners {
    /// Who may own seals.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Who may not, whatever `allow` says.
    #[serde(default)]
    pub deny: Vec<String>,
}

impl TrustedOwners {
    fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// Whether `owner`, a principal of another realm, may own seals.
    #[must_use]
    pub fn permits(&self, owner: &Principal) -> bool {
        let realm = owner.realm().to_ascii_uppercase();
        let user = owner.to_string().to_ascii_uppercase();
        let hit = |entry: &String| {
            let e = entry.to_ascii_uppercase();
            match e.strip_prefix("*.") {
                _ if e == "*" => true,
                _ if e.contains('@') => e == user,
                Some(suffix) => realm.strip_suffix(suffix).is_some_and(|h| h.ends_with('.')),
                None => e == realm,
            }
        };
        self.allow.iter().any(hit) && !self.deny.iter().any(hit)
    }
}

/// Limits for the members of one user group or host group: each field
/// set here replaces the realm's, the others are the realm's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLimits {
    /// The group, by name.
    pub group: String,
    /// Of the groups a seal's owner is in, the one with the lowest
    /// priority applies (ties go to the group named first in byte order),
    /// as FreeIPA's password policies are chosen.
    pub priority: u32,
    /// What this group's members get instead of the realm's limits.
    #[serde(flatten)]
    pub set: LimitOverrides,
}

/// The fields of [`Limits`] a group can replace; `None` keeps the realm's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitOverrides {
    /// [`Limits::max_lifetime`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime: Option<u64>,
    /// [`Limits::max_unlocks`]; `null` lifts the realm's cap.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub max_unlocks: Option<Option<u64>>,
    /// [`Limits::max_seals`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seals: Option<usize>,
    /// [`Limits::max_devices`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<usize>,
    /// [`Limits::max_members`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_members: Option<usize>,
    /// [`Limits::max_deposits`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_deposits: Option<usize>,
    /// [`Limits::max_reauth`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reauth: Option<u64>,
    /// [`Limits::offline_sessions`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_sessions: Option<bool>,
    /// [`Limits::without_device`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_device: Option<bool>,
    /// [`Limits::descriptor_age`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_age: Option<u64>,
    /// [`Limits::factors`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factors: Option<Vec<Factors>>,
    /// [`Limits::trusted_owners`], replaced as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_owners: Option<TrustedOwners>,
}

/// A field that is present, `null` included: `Some` of what it holds.
fn present<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

const fn default_max_members() -> usize {
    64
}

const fn default_max_deposits() -> usize {
    32
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_lifetime: 400 * 86_400,
            max_unlocks: None,
            max_seals: 16,
            max_devices: 8,
            max_members: default_max_members(),
            max_deposits: default_max_deposits(),
            max_reauth: 12 * 3600,
            offline_sessions: false,
            without_device: true,
            descriptor_age: 30 * 86_400,
            factors: Vec::new(),
            groups: Vec::new(),
            trusted_owners: TrustedOwners::default(),
        }
    }
}

impl Limits {
    /// The limits for a seal whose owner is a member of `groups`: those
    /// of the matching group with the lowest priority over the realm's,
    /// or the realm's.  The result names no groups.
    #[must_use]
    pub(crate) fn for_groups(&self, groups: &[String]) -> Self {
        let mut out = Self {
            groups: Vec::new(),
            ..self.clone()
        };
        let Some(chosen) = self
            .groups
            .iter()
            .filter(|g| groups.contains(&g.group))
            .min_by(|a, b| (a.priority, &a.group).cmp(&(b.priority, &b.group)))
        else {
            return out;
        };
        let o = chosen.set.clone();
        out.max_lifetime = o.max_lifetime.unwrap_or(out.max_lifetime);
        out.max_unlocks = o.max_unlocks.unwrap_or(out.max_unlocks);
        out.max_seals = o.max_seals.unwrap_or(out.max_seals);
        out.max_devices = o.max_devices.unwrap_or(out.max_devices);
        out.max_members = o.max_members.unwrap_or(out.max_members);
        out.max_deposits = o.max_deposits.unwrap_or(out.max_deposits);
        out.max_reauth = o.max_reauth.unwrap_or(out.max_reauth);
        out.offline_sessions = o.offline_sessions.unwrap_or(out.offline_sessions);
        out.without_device = o.without_device.unwrap_or(out.without_device);
        out.descriptor_age = o.descriptor_age.unwrap_or(out.descriptor_age);
        out.factors = o.factors.unwrap_or(out.factors);
        out.trusted_owners = o.trusted_owners.unwrap_or(out.trusted_owners);
        out
    }

    /// Check `policy` (made valid) against these limits at `now`, filling
    /// in `not_after` when absent.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn apply(&self, policy: &mut Policy, now: u64) -> Result<()> {
        policy.validate()?;
        let latest = now.saturating_add(self.max_lifetime);
        let not_after = *policy.not_after.get_or_insert(latest);
        if not_after <= now {
            return Err(Policy::refuse("the seal would already be expired"));
        }
        if not_after > latest {
            return Err(Policy::refuse(format!(
                "the realm allows seals for at most {} days",
                self.max_lifetime / 86_400
            )));
        }
        if let (Some(asked), Some(cap)) = (policy.max_unlocks, self.max_unlocks)
            && asked > cap
        {
            return Err(Policy::refuse(format!(
                "the realm allows at most {cap} unlocks"
            )));
        }
        if policy.sessions.reauth.is_some_and(|t| t > self.max_reauth) {
            return Err(Policy::refuse("re-authentication session too long"));
        }
        if policy.sessions.offline.is_some() && !self.offline_sessions {
            return Err(Policy::refuse("the realm does not allow offline sessions"));
        }
        if policy.factors.device.is_none() && !self.without_device {
            return Err(Policy::refuse("the realm requires the device factor"));
        }
        if !self.factors.is_empty() && !self.factors.iter().any(|f| policy.factors.meets(f)) {
            let sets: Vec<String> = self.factors.iter().map(Factors::to_string).collect();
            return Err(Policy::refuse(format!(
                "the realm requires the factors of one of: {}",
                sets.join("; ")
            )));
        }
        Ok(())
    }
}

/// A device key registered in a seal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Thumbprint of the public key.
    pub id: String,
    /// The owner's label.
    pub label: String,
    /// Where the key lives.
    #[serde(rename = "type")]
    pub kind: DeviceType,
    /// The level granted at registration.
    pub level: Level,
    /// KEM id of the public key.
    pub alg: u8,
    /// The public key, base64url.
    pub key: String,
    /// When it was registered.
    pub added: u64,
    /// The principal who registered it, and who alone opens with it;
    /// absent on devices registered before shared seals, which are the
    /// owner's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
}

impl Device {
    /// A device for `key`, at level [`Level::Any`] until an attestation
    /// proves more.
    #[must_use]
    pub fn new(key: &ExchangeKey, label: &str, kind: DeviceType, added: u64) -> Self {
        Self {
            id: key.kid().to_string(),
            label: label.to_owned(),
            kind,
            level: Level::Any,
            alg: key.alg().id(),
            key: b64::encode(key.as_bytes()),
            added,
            holder: None,
        }
    }

    /// The same device, held by `holder`.
    #[must_use]
    pub(crate) fn held_by(mut self, holder: &str) -> Self {
        self.holder = Some(holder.to_owned());
        self
    }

    /// The public key, checked against the id.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] or [`Error::Mismatch`].
    pub fn public(&self) -> Result<ExchangeKey> {
        let key = ExchangeKey::from_bytes(KemAlg::from_id(self.alg)?, &b64::decode(&self.key)?)?;
        if key.kid().to_string() != self.id {
            return Err(Error::Mismatch("device key id"));
        }
        Ok(key)
    }

    /// The id.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn thumbprint(&self) -> Result<Thumbprint> {
        Thumbprint::from_str(&self.id).map_err(|_| Error::Malformed("device id"))
    }
}

/// Whether a seal still answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Unlocks are answered under the policy.
    #[default]
    Enabled,
    /// Nothing is answered any more.
    Revoked,
}

/// A seal as the directory stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    /// The id.
    pub id: SealId,
    /// The owner's principal.
    pub owner: String,
    /// The owner's label, unique per owner.
    pub name: String,
    /// The policy.
    pub policy: Policy,
    /// Who manages the seal besides its owner: its policy, members and
    /// state (§7.6.12).
    #[serde(default, skip_serializing_if = "Members::is_empty")]
    pub managers: Members,
    /// Who opens and seals with it besides its owner and managers.
    #[serde(default, skip_serializing_if = "Members::is_empty")]
    pub members: Members,
    /// Who seals to it and deposits, without opening.
    #[serde(default, skip_serializing_if = "Members::is_empty")]
    pub depositors: Members,
    /// Registered devices.
    #[serde(default)]
    pub devices: Vec<Device>,
    /// Enabled or revoked.
    #[serde(default)]
    pub state: State,
    /// Releases so far, summed over the servers (§7.6.7); kept by the
    /// directory, not by the owner.
    #[serde(default)]
    pub unlocks: u64,
    /// Offline-session keys, one per epoch, oldest first (§7.6.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_keys: Vec<SessionKey>,
    /// With `sealing = registered`: the `H(ct)` (hex) of every binding of
    /// a file sealed and not yet retired; left out of descriptors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<String>,
}

/// The public view of a [`Seal`], with private session-key slots and
/// registered binding hashes stripped by construction.
///
/// Only constructible via [`Seal::to_public`], ensuring [`Descriptor::sign`]
/// can never accidentally leak wrapped private session keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublicSeal(Seal);

impl Seal {
    /// Project this stored seal into a [`PublicSeal`] safe for signing into a
    /// [`Descriptor`], stripping private session-key slots and binding hashes.
    #[must_use]
    pub fn to_public(&self) -> PublicSeal {
        let mut public = self.clone();
        for k in &mut public.session_keys {
            k.slots.clear();
        }
        public.bindings.clear();
        PublicSeal(public)
    }
}

/// Who shares a seal: users, user and host groups (by the directory's
/// `memberOf`), hosts and services, as the signing policy names signers.
pub type Members = crate::sign::Signers;

/// What a principal may do with a seal (§7.6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Seal to it and deposit, but never open (`DESIGN-recovery.md` §3).
    Depositor,
    /// Open and seal, and register and remove its own devices.
    Member,
    /// Also change the policy, the managers and members, and revoke.
    Manager,
    /// The seal's owner: a manager, and the `P` its files are sealed to.
    Owner,
}

/// Split a seal reference, `NAME` (the caller's own) or `OWNER/NAME`
/// (one shared with the caller), at its last `/`.
#[must_use]
pub fn split_ref(reference: &str) -> (Option<&str>, &str) {
    match reference.rsplit_once('/') {
        Some((owner, name)) => (Some(owner), name),
        None => (None, reference),
    }
}

/// The most bindings a seal keeps registered.
pub(crate) const MAX_BINDINGS: usize = 4096;

/// A binding hash as the seal stores it.
#[must_use]
pub fn binding_hex(hash: &BindingHash) -> String {
    hash.to_string()
}

/// One server's way into a session key: the key's private JWK sealed to
/// the server's escrow key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionKeySlot {
    /// The server.
    pub server: String,
    /// Its escrow key's id.
    pub kid: String,
    /// The encapsulation to it, base64url.
    pub ct: String,
    /// The sealed private JWK, base64url.
    pub wrapped: String,
}

/// A seal's offline-session key for one epoch: the public half for
/// sealing, the private half sealed to each server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionKey {
    /// The epoch's number, from 1.
    pub epoch: u64,
    /// When the epoch began.
    pub started: u64,
    /// KEM id.
    pub alg: u8,
    /// The public key, base64url.
    pub key: String,
    /// The private key's slots; left out of descriptors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<SessionKeySlot>,
}

/// The key `label` derives from a KEM `secret` of ciphertext `ct`, bound to
/// `context` and to `ct` itself, under the suite hash `ct`'s KEM names.
fn kem_key(secret: &[u8], ct: &[u8], label: &str, context: &[&[u8]]) -> Result<SecretBuf> {
    let hash = suite(ct)?;
    let ct_digest = primitives::digest(hash, &[ct])?;
    let context: Vec<&[u8]> = context.iter().copied().chain([&ct_digest[..]]).collect();
    Ok(DOMAIN.derive_key(hash, &[secret], label, &context)?)
}

/// A KEM ciphertext and what was sealed under its key: the shape of
/// [`ReleasedKeys`] and [`SealAnswer`], which differ in magic and keys.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KemBox {
    ciphertext: Box<[u8]>,
    sealed: Box<[u8]>,
}

impl KemBox {
    fn to_bytes(&self, magic: [u8; 4]) -> Vec<u8> {
        let mut w = Writer::new(magic);
        w.bytes(&self.ciphertext).bytes(&self.sealed);
        w.finish()
    }

    fn from_bytes(bytes: &[u8], magic: [u8; 4], what: &'static str) -> Result<Self> {
        let mut r = Reader::new(bytes, magic, what)?;
        let b = Self {
            ciphertext: r.bytes()?.into(),
            sealed: r.bytes()?.into(),
        };
        r.finish()?;
        Ok(b)
    }
}

fn session_slot_key(
    secret: &[u8],
    seal: &SealId,
    epoch: u64,
    server: &str,
    ct: &[u8],
) -> Result<SecretBuf> {
    kem_key(
        secret,
        ct,
        "session key",
        &[seal.as_bytes(), &epoch.to_be_bytes(), server.as_bytes()],
    )
}

impl SessionKey {
    /// A new epoch's key for `seal`, sealed to each `(server, escrow key)`.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn generate(
        seal: &SealId,
        epoch: u64,
        started: u64,
        servers: &[(String, ExchangeKey)],
    ) -> Result<Self> {
        let pair = ExchangeKeyPair::generate(KemAlg::MlKem768)?;
        let mut key = Self {
            epoch,
            started,
            alg: pair.public().alg().id(),
            key: b64::encode(pair.public().as_bytes()),
            slots: Vec::new(),
        };
        key.add_slots(seal, &pair, servers)?;
        Ok(key)
    }

    /// Seal the private key to each server in `servers` it has no slot for
    /// yet.  Returns whether a slot was added.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub(crate) fn add_slots(
        &mut self,
        seal: &SealId,
        pair: &ExchangeKeyPair,
        servers: &[(String, ExchangeKey)],
    ) -> Result<bool> {
        let jwk = pair.to_jwk()?;
        let mut added = false;
        for (server, ek) in servers {
            let kid = ek.kid().to_string();
            if self.slots.iter().any(|s| s.kid == kid) {
                continue;
            }
            let (ct, secret) = ek.encapsulate()?;
            let k = primitives::OneShotKey::try_new(session_slot_key(
                secret.as_ref(),
                seal,
                self.epoch,
                server,
                &ct,
            )?)?;
            self.slots.push(SessionKeySlot {
                server: server.clone(),
                kid,
                ct: b64::encode(&ct),
                wrapped: b64::encode(&k.seal(jwk.as_ref())?),
            });
            added = true;
        }
        Ok(added)
    }

    /// Open the private key with one of `escrow` (a server's own keys).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when no slot is for any of them, or a crypto
    /// error.
    pub fn open(&self, seal: &SealId, escrow: &[ExchangeKeyPair]) -> Result<ExchangeKeyPair> {
        for slot in &self.slots {
            let Some(own) = escrow
                .iter()
                .find(|k| k.public().kid().to_string() == slot.kid)
            else {
                continue;
            };
            let ct = b64::decode(&slot.ct)?;
            let secret = own.decapsulate(&ct)?;
            let k = primitives::OneShotKey::try_new(session_slot_key(
                secret.as_ref(),
                seal,
                self.epoch,
                &slot.server,
                &ct,
            )?)?;
            let jwk = k
                .open(&b64::decode(&slot.wrapped)?)
                .map_err(|_| Error::Malformed("session key slot"))?;
            return Ok(ExchangeKeyPair::from_jwk(jwk.as_ref())?);
        }
        Err(Error::Missing("a session key slot for this server"))
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn public(&self) -> Result<ExchangeKey> {
        Ok(ExchangeKey::from_bytes(
            KemAlg::from_id(self.alg)?,
            &b64::decode(&self.key)?,
        )?)
    }
}

/// Session keys released by an offline unlock, encrypted to the device:
/// `IPEK(ct, GCM_k([epoch, private JWK]…))`, `k` from the device's
/// decapsulation of `ct`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasedKeys(KemBox);

fn released_key(secret: &[u8], seal: &SealId, ct: &[u8]) -> Result<SecretBuf> {
    kem_key(secret, ct, "released keys", &[seal.as_bytes()])
}

impl ReleasedKeys {
    /// Encrypt `keys` (epoch, key) of `seal` to `device`.
    ///
    /// # Errors
    ///
    /// A crypto error.
    ///
    /// # Panics
    ///
    /// Never for fewer than 2⁶⁴ keys.
    pub fn seal(
        device: &ExchangeKey,
        seal: &SealId,
        keys: &[(u64, ExchangeKeyPair)],
    ) -> Result<Self> {
        let mut plain = Writer::new(EPOCH_KEYS_MAGIC);
        plain.u64(u64::try_from(keys.len()).expect("few epochs"));
        for (epoch, key) in keys {
            plain.u64(*epoch).bytes(key.to_jwk()?.as_ref());
        }
        let plain = SecretBuf::new(plain.finish());
        let (ct, secret) = device.encapsulate()?;
        let k = primitives::OneShotKey::try_new(released_key(secret.as_ref(), seal, &ct)?)?;
        Ok(Self(KemBox {
            sealed: k.seal(plain.as_ref())?.into(),
            ciphertext: ct.into(),
        }))
    }

    /// Open with the device.
    ///
    /// # Errors
    ///
    /// [`Error::BadResponse`] or [`Error::Malformed`].
    pub fn open(
        &self,
        device: &dyn DeviceKey,
        seal: &SealId,
    ) -> Result<Vec<(u64, ExchangeKeyPair)>> {
        let secret = device.decapsulate(&self.0.ciphertext)?;
        let k = primitives::OneShotKey::try_new(released_key(
            secret.as_ref(),
            seal,
            &self.0.ciphertext,
        )?)?;
        let plain = k.open(&self.0.sealed).map_err(|_| Error::BadResponse)?;
        let mut r = Reader::new(plain.as_ref(), EPOCH_KEYS_MAGIC, "released keys")?;
        let n = r.u64()?;
        let mut keys = Vec::new();
        for _ in 0..n {
            let epoch = r.u64()?;
            keys.push((epoch, ExchangeKeyPair::from_jwk(r.bytes()?)?));
        }
        r.finish()?;
        Ok(keys)
    }

    /// Encode: `ct sealed`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes(EPOCH_KEYS_MAGIC)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(KemBox::from_bytes(
            bytes,
            EPOCH_KEYS_MAGIC,
            "released keys",
        )?))
    }
}

/// A file sealed for offline sessions (§7.6.6): the server share sealed to
/// the seal's epoch key instead of through the servers' escrow keys.
///
/// ```text
/// IPUS = P ‖ V ‖ epoch ‖ c_e ‖ GCM_{HKDF(Decaps(dk_e, c_e))}(A) ‖ [(id_j, c_j, U_j)] ‖ GCM_DEK(file)
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSealedFile {
    principal: Principal,
    seal: SealId,
    epoch: u64,
    ciphertext_e: Box<[u8]>,
    wrapped_a: Box<[u8]>,
    devices: Vec<DeviceSlot>,
    ciphertext: Box<[u8]>,
}

impl fmt::Debug for SessionSealedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSealedFile")
            .field("seal", &self.seal)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

fn epoch_share_key(secret: &[u8], committed: &[u8], epoch: u64, ct: &[u8]) -> Result<SecretBuf> {
    kem_key(
        secret,
        ct,
        "epoch share",
        &[committed, &epoch.to_be_bytes()],
    )
}

impl SessionSealedFile {
    /// Seal `contents` to the seal's current epoch key and its devices.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a revoked seal or one without offline
    /// sessions, [`Error::Missing`] without devices, or a crypto error.
    pub fn seal(descriptor: &VerifiedDescriptor, contents: &[u8]) -> Result<Self> {
        let seal = descriptor.seal();
        if seal.state != State::Enabled {
            return Err(Error::Policy("the seal is revoked".into()));
        }
        let current = seal
            .session_keys
            .last()
            .filter(|_| seal.policy.sessions.offline.is_some())
            .ok_or_else(|| Error::Policy("the seal has no offline sessions".into()))?;
        let principal = descriptor.owner().clone();
        let committed = commitment_data(&principal, &seal.id);
        let a = tang_pqc::primitives::random_secret(32)?;
        let (ct_e, secret_e) = current.public()?.encapsulate()?;
        let k_e = primitives::OneShotKey::try_new(epoch_share_key(
            secret_e.as_ref(),
            &committed,
            current.epoch,
            &ct_e,
        )?)?;
        let (devices, b) = device_slots(seal, &committed)?;
        let dek = primitives::OneShotKey::try_new(data_key(
            suite(&ct_e)?,
            a.as_ref(),
            b.as_ref(),
            &committed,
        )?)?;
        Ok(Self {
            wrapped_a: k_e.seal(a.as_ref())?.into(),
            ciphertext_e: ct_e.into(),
            principal,
            seal: seal.id,
            epoch: current.epoch,
            devices,
            ciphertext: dek.seal(contents)?.into(),
        })
    }

    /// The seal.
    #[must_use]
    pub fn seal_id(&self) -> &SealId {
        &self.seal
    }

    /// The epoch whose key opens the server share.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Open with the epoch's key (from an offline unlock) and the device.
    ///
    /// # Errors
    ///
    /// [`Error::BadResponse`] for the wrong keys, or a crypto error.
    pub fn open(&self, epoch_key: &ExchangeKeyPair, device: &dyn DeviceKey) -> Result<SecretBuf> {
        let committed = commitment_data(&self.principal, &self.seal);
        let secret_e = epoch_key.decapsulate(&self.ciphertext_e)?;
        let k_e = primitives::OneShotKey::try_new(epoch_share_key(
            secret_e.as_ref(),
            &committed,
            self.epoch,
            &self.ciphertext_e,
        )?)?;
        let a = k_e.open(&self.wrapped_a).map_err(|_| Error::BadResponse)?;
        let b = open_device_share(&self.devices, device, &committed)?;
        let dek = primitives::OneShotKey::try_new(data_key(
            suite(&self.ciphertext_e)?,
            a.as_ref(),
            b.as_ref(),
            &committed,
        )?)?;
        dek.open(&self.ciphertext).map_err(|_| Error::BadResponse)
    }

    /// Encode.
    ///
    /// # Panics
    ///
    /// Never: sealing refuses more than 255 devices, and decoding reads the
    /// count as a `u8`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(SESSION_FILE_MAGIC);
        w.str(&self.principal.to_string())
            .fixed(self.seal.as_bytes())
            .u64(self.epoch)
            .bytes(&self.ciphertext_e)
            .bytes(&self.wrapped_a)
            .u8(u8::try_from(self.devices.len()).expect("at most 255 devices"));
        for d in &self.devices {
            d.write(&mut w);
        }
        w.bytes(&self.ciphertext);
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, SESSION_FILE_MAGIC, "session-sealed file")?;
        let principal = r.str()?.parse()?;
        let seal = SealId::from_bytes(r.fixed()?);
        let epoch = r.u64()?;
        let ciphertext_e = r.bytes()?.into();
        let wrapped_a = r.bytes()?.into();
        let devices = (0..r.u8()?)
            .map(|_| DeviceSlot::read(&mut r))
            .collect::<Result<_>>()?;
        let ciphertext = r.bytes()?.into();
        r.finish()?;
        Ok(Self {
            principal,
            seal,
            epoch,
            ciphertext_e,
            wrapped_a,
            devices,
            ciphertext,
        })
    }
}

/// The device share `B` and a slot per registered device, or nothing
/// without the device factor.
fn device_slots(seal: &Seal, committed: &[u8]) -> Result<(Vec<DeviceSlot>, SecretBuf)> {
    if seal.policy.factors.device.is_none() {
        return Ok((Vec::new(), SecretBuf::with_len(0)));
    }
    if seal.devices.is_empty() {
        return Err(Error::Missing("registered devices"));
    }
    if seal.devices.len() > 255 {
        return Err(Error::Malformed("too many devices to seal"));
    }

    let b = tang_pqc::primitives::random_secret(32)?;
    let mut devices = Vec::new();
    for d in &seal.devices {
        let public = d.public()?;
        let (ct, secret) = public.encapsulate()?;
        let key = primitives::OneShotKey::try_new(device_key(
            secret.as_ref(),
            committed,
            public.kid(),
            &ct,
        )?)?;
        devices.push(DeviceSlot {
            id: *public.kid(),
            wrapped: key.seal(b.as_ref())?.into(),
            ciphertext: ct.into(),
        });
    }
    Ok((devices, b))
}

/// Open the device share with `device`, or nothing when there are no
/// device slots.
fn open_device_share(
    slots: &[DeviceSlot],
    device: &dyn DeviceKey,
    committed: &[u8],
) -> Result<SecretBuf> {
    if slots.is_empty() {
        return Ok(SecretBuf::with_len(0));
    }
    let slot = slots
        .iter()
        .find(|s| s.id == device.id())
        .ok_or(Error::Missing(
            "a device registered when the file was sealed",
        ))?;
    let secret = device.decapsulate(&slot.ciphertext)?;
    let key = primitives::OneShotKey::try_new(device_key(
        secret.as_ref(),
        committed,
        &slot.id,
        &slot.ciphertext,
    )?)?;
    key.open(&slot.wrapped).map_err(|_| Error::BadResponse)
}

impl Seal {
    /// What `principal`, a member of `groups`, may do with this seal, if
    /// anything.
    #[must_use]
    pub fn role(&self, principal: &Principal, groups: &[String]) -> Option<Role> {
        if principal.to_string() == self.owner {
            Some(Role::Owner)
        } else if self.managers.admits(principal, groups) {
            Some(Role::Manager)
        } else if self.members.admits(principal, groups) {
            Some(Role::Member)
        } else if self.depositors.admits(principal, groups) {
            Some(Role::Depositor)
        } else {
            None
        }
    }

    /// Whether `principal`, a member of `groups`, may open the seal's
    /// files: any role but depositor.
    #[must_use]
    pub fn opens(&self, principal: &Principal, groups: &[String]) -> bool {
        self.role(principal, groups)
            .is_some_and(|r| r >= Role::Member)
    }

    /// Who shares it, as the transparency log digests it after a share or
    /// an unshare.
    #[must_use]
    pub fn sharing_bytes(&self) -> Vec<u8> {
        // Depositors join the digest only when there are any, so the
        // digests logged before them stay what they were.
        if self.depositors.is_empty() {
            serde_json::to_vec(&(&self.managers, &self.members))
        } else {
            serde_json::to_vec(&(&self.managers, &self.members, &self.depositors))
        }
        .unwrap_or_default()
    }

    /// Who holds `device`: its holder, else the owner.
    #[must_use]
    pub fn holder<'a>(&'a self, device: &'a Device) -> &'a str {
        device.holder.as_deref().unwrap_or(&self.owner)
    }

    /// The registered device `id`, if any.
    #[must_use]
    pub fn device(&self, id: &Thumbprint) -> Option<&Device> {
        let id = id.to_string();
        self.devices.iter().find(|d| d.id == id)
    }
}

/// What the descriptor signature covers.
#[derive(Serialize, Deserialize)]
struct DescriptorBody {
    realm: String,
    seal: Seal,
    iat: u64,
    /// The realm's `descriptor_age` limit: how long a client may seal with
    /// this descriptor.
    max_age: u64,
}

/// A seal as a server describes it, signed under its delegation, so a
/// client can seal offline with it and re-check it later (§7.6.3).
#[derive(Clone, PartialEq, Eq)]
pub struct Descriptor {
    body: Box<[u8]>,
    sig: DelegatedSig,
}

impl fmt::Debug for Descriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Descriptor").finish_non_exhaustive()
    }
}

impl Descriptor {
    /// Sign a [`PublicSeal`] of `realm` as of `iat`.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn sign(
        signing: &SigningKey,
        delegation: &Delegation,
        realm: &str,
        seal: &PublicSeal,
        iat: u64,
        max_age: u64,
    ) -> Result<Self> {
        let body = serde_json::to_vec(&DescriptorBody {
            realm: realm.to_owned(),
            seal: seal.0.clone(),
            iat,
            max_age,
        })
        .map_err(|_| Error::Malformed("seal descriptor"))?;
        let body: Box<[u8]> = body.into();
        let unsigned = DelegatedSig::unsigned(signing, delegation);
        let signed = Self::signed_part_with(&body, |w| {
            unsigned.write_signed(w);
        });
        let sig = unsigned.sign(signing, DESCRIPTOR_CONTEXT, &signed)?;
        Ok(Self { body, sig })
    }

    fn signed_part_with(body: &[u8], write_sig: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut w = Writer::new(DESCRIPTOR_MAGIC);
        w.bytes(body);
        write_sig(&mut w);
        w.finish()
    }

    fn signed_part(body: &[u8], sig: &DelegatedSig) -> Vec<u8> {
        Self::signed_part_with(body, |w| {
            sig.write_signed(w);
        })
    }

    /// Verify the signature and the delegation as of the descriptor's own
    /// `iat`, against `anchors` for `realm`.
    ///
    /// # Errors
    ///
    /// [`Error::UntrustedAnchor`], [`Error::Expired`], [`Error::WrongRealm`],
    /// [`Error::Mismatch`] or a crypto error.
    pub fn verify(
        &self,
        realm: &str,
        anchors: &[Thumbprint],
        policy: &CryptoPolicy,
    ) -> Result<VerifiedDescriptor> {
        let body: DescriptorBody =
            serde_json::from_slice(&self.body).map_err(|_| Error::Malformed("seal descriptor"))?;
        let (delegation, _) = self.sig.verify(
            anchors,
            policy,
            body.iat,
            DESCRIPTOR_CONTEXT,
            "descriptor signer",
            &Self::signed_part(&self.body, &self.sig),
        )?;
        if delegation.realm != realm || body.realm != realm {
            return Err(Error::WrongRealm);
        }
        // The owner may be a user of a trusted realm the realm permits
        // (`Limits::trusted_owners`): the realm vouches for the descriptor.
        let owner: Principal = body.seal.owner.parse()?;
        Ok(VerifiedDescriptor {
            seal: body.seal,
            owner,
            iat: body.iat,
            max_age: body.max_age,
            delegation,
        })
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(DESCRIPTOR_MAGIC);
        w.bytes(&self.body);
        self.sig.write(&mut w);
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, DESCRIPTOR_MAGIC, "seal descriptor")?;
        let d = Self {
            body: r.bytes()?.into(),
            sig: DelegatedSig::read(&mut r)?,
        };
        r.finish()?;
        Ok(d)
    }
}

/// A descriptor whose signature chain verified.
#[derive(Debug)]
pub struct VerifiedDescriptor {
    seal: Seal,
    owner: Principal,
    iat: u64,
    max_age: u64,
    delegation: VerifiedDelegation,
}

impl VerifiedDescriptor {
    /// The seal.
    #[must_use]
    pub fn seal(&self) -> &Seal {
        &self.seal
    }

    /// Its owner.
    #[must_use]
    pub fn owner(&self) -> &Principal {
        &self.owner
    }

    /// When the server signed it.
    #[must_use]
    pub fn iat(&self) -> u64 {
        self.iat
    }

    /// The server that signed it.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.delegation.server
    }

    /// How long after `iat` a client may seal with it: the realm's
    /// `descriptor_age`.
    #[must_use]
    pub fn max_age(&self) -> u64 {
        self.max_age
    }

    /// Whether a client may still seal with it at `now`: at most the
    /// realm's `descriptor_age` after it was signed.
    #[must_use]
    pub fn fresh_at(&self, now: u64) -> bool {
        now.saturating_sub(self.iat) <= self.max_age
    }

    /// Check that this descriptor is both fresh at `now` and enabled, returning
    /// an [`ActiveDescriptor`] ready for sealing.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`] if stale, or [`Error::Policy`] if the seal is revoked.
    pub fn into_active(self, now: u64) -> Result<ActiveDescriptor> {
        if !self.fresh_at(now) {
            return Err(Error::Expired);
        }
        if self.seal.state != State::Enabled {
            return Err(Error::Policy("seal is revoked".into()));
        }
        Ok(ActiveDescriptor(self))
    }
}

/// A [`VerifiedDescriptor`] additionally proven fresh and [`State::Enabled`].
#[derive(Debug)]
pub struct ActiveDescriptor(VerifiedDescriptor);

impl ActiveDescriptor {
    /// The underlying verified descriptor.
    #[must_use]
    pub const fn descriptor(&self) -> &VerifiedDescriptor {
        &self.0
    }
}

/// One approval or denial of a release request: who, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The approver.
    pub approver: String,
    /// When (Unix seconds).
    pub at: u64,
}

impl fmt::Display for Approval {
    /// `<approver> <at>`, as a directory stores it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.approver, self.at)
    }
}

impl FromStr for Approval {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (approver, at) = s.rsplit_once(' ').ok_or(Error::Malformed("approval"))?;
        Ok(Self {
            approver: approver.to_owned(),
            at: at.parse().map_err(|_| Error::Malformed("approval"))?,
        })
    }
}

/// A request for the release of a file of a seal with approvals
/// (`DESIGN-approvals.md` §2), as the directory keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRequest {
    /// The id: 16 random bytes, hex.
    pub id: String,
    /// The seal.
    pub seal: SealId,
    /// Who asked, and alone may use it.
    pub requester: String,
    /// The binding hashes `H(ct)` (hex) of the file or files it is for.
    pub bindings: Vec<String>,
    /// Why, for the approvers.
    pub reason: String,
    /// When it was made.
    pub created: u64,
    /// No approval or release after this time.
    pub not_after: u64,
    /// The approvals so far, kept by the directory.
    #[serde(default)]
    pub approvals: Vec<Approval>,
    /// The denial that ended it, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied: Option<Approval>,
    /// Releases made with it so far, summed over the servers.
    #[serde(default)]
    pub uses: u64,
}

impl ReleaseRequest {
    /// Whether approvals and releases may still be made with it at `now`.
    #[must_use]
    pub(crate) fn is_open(&self, now: u64) -> bool {
        self.denied.is_none() && now <= self.not_after
    }

    /// The request without what the directory adds later: approvals, the
    /// denial and the uses.
    #[must_use]
    pub fn core(&self) -> Self {
        Self {
            approvals: Vec::new(),
            denied: None,
            uses: 0,
            ..self.clone()
        }
    }

    /// What the transparency log digests for the request: everything but
    /// what the directory adds later.
    #[must_use]
    pub(crate) fn log_bytes(&self) -> Vec<u8> {
        let core = self.core();
        serde_json::to_vec(&core).unwrap_or_default()
    }

    /// The id as the 16 bytes a recovery request carries.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for an id that is not 32 hex digits.
    pub fn id_bytes(id: &str) -> Result<[u8; 16]> {
        native_ossl::util::hex_decode(id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Malformed("release request id"))
    }
}

/// The largest deposit a server keeps, in bytes of its sealed file.
pub(crate) const MAX_DEPOSIT: usize = 16 * 1024;

/// What a deposit holds (`DESIGN-recovery.md` §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DepositKind {
    /// A user's device key, for helpdesk recovery.
    Device,
    /// A LUKS volume's recovery key.
    Luks,
    /// Any small secret: a backup repository's password, say.
    File,
}

/// A file sealed to a seal that its servers keep for the members: its
/// depositor may be gone when anyone needs it (`DESIGN-recovery.md` §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    /// The id: 16 random bytes, hex.
    pub id: String,
    /// The seal.
    pub seal: SealId,
    /// Who deposited it.
    pub depositor: String,
    /// What it holds.
    pub kind: DepositKind,
    /// What it is for, among the depositor's deposits of this kind: a
    /// device id, a volume's UUID, a name.
    pub subject: std::collections::BTreeMap<String, String>,
    /// When it was deposited.
    pub added: u64,
    /// The sealed file (`IPUF`), base64url; left out of listings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed: String,
}

/// The realm's device-key recovery (`DESIGN-recovery.md` §4), on
/// `cn=recovery,cn=kuipa,cn=etc` (`ipaKURecovery`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySettings {
    /// The helpdesk seal device keys are deposited to, `OWNER/NAME`.
    pub device_seal: String,
    /// Whether an extractable device is registered only once its key is
    /// deposited there.
    #[serde(default)]
    pub required: bool,
}

/// A recovered device key on its way to its holder's new device
/// (`DESIGN-recovery.md` §4): `IPDD ct sealed`, the key's private JWK
/// sealed under a key from an ML-KEM encapsulation to the new device.
///
/// # Errors
///
/// A crypto error.
pub fn seal_delivery(to: &ExchangeKey, key: &ExchangeKeyPair) -> Result<Vec<u8>> {
    let (ct, secret) = to.encapsulate()?;
    let k = primitives::OneShotKey::try_new(delivery_key(secret.as_ref(), to.kid(), &ct)?)?;
    let sealed = k.seal(key.to_jwk()?.as_ref())?;
    Ok(KemBox {
        ciphertext: ct.into(),
        sealed: sealed.into(),
    }
    .to_bytes(DELIVERY_MAGIC))
}

/// The key a delivery holds, opened with the device it was sealed to.
///
/// # Errors
///
/// [`Error::Malformed`], or [`Error::BadResponse`] for another device's.
pub fn open_delivery(bytes: &[u8], device: &dyn DeviceKey) -> Result<ExchangeKeyPair> {
    let KemBox { ciphertext, sealed } =
        KemBox::from_bytes(bytes, DELIVERY_MAGIC, "device delivery")?;
    let secret = device.decapsulate(&ciphertext)?;
    let k =
        primitives::OneShotKey::try_new(delivery_key(secret.as_ref(), &device.id(), &ciphertext)?)?;
    let jwk = k.open(&sealed).map_err(|_| Error::BadResponse)?;
    ExchangeKeyPair::from_jwk(jwk.as_ref()).map_err(Into::into)
}

fn delivery_key(secret: &[u8], to: &Thumbprint, ct: &[u8]) -> Result<SecretBuf> {
    kem_key(secret, ct, "device delivery", &[to.as_bytes()])
}

/// The largest escrowed device key a server keeps, in bytes.
pub const MAX_ESCROW_BLOB: usize = 16 * 1024;

/// How a [`DeviceEscrow`] row is protected: `code`, `delivery`, or, for a
/// recovery shard set's device keys, `shards` (its registration row, not a
/// protected key but the public one, is `shards-key`; `device` is the key id).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EscrowKind {
    /// Under a key derived from a recovery code.
    Code,
    /// Under a key delivered to the device.
    Delivery,
    /// A recovery shard set's device key.
    Shards,
    /// A recovery shard set's registration.
    ShardsKey,
}

/// A device key kept for recovery (`DESIGN-recovery.md` §2), on its
/// holder's own entry: the private key under a key derived from a
/// recovery code only the holder has, in the `device.key` format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEscrow {
    /// The device's id.
    pub device: String,
    /// How it is protected.
    pub kind: EscrowKind,
    /// The protected key, base64url.
    pub blob: String,
    /// When it was escrowed.
    pub added: u64,
}

/// A recovery shard set registered with the server (`DESIGN-recovery.md`
/// §2.1), the payload of the `shards-key` row. Nothing here is secret: the
/// `shards` blobs open only with the recovery private key the shares and
/// the passphrase make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardsRegistration {
    /// The recovery key's id: the thumbprint of `public`.
    pub key: String,
    /// The set id every share's header carries.
    pub set: u32,
    /// The recovery public key, its JWK.
    pub public: String,
}

/// What a user asks of their seals, sent as the operation data of a
/// `POST /ipa/ku/seal/{kid}` exchange authenticated by their ticket.
/// Every `name` is a seal reference: `NAME` for the caller's own seal,
/// `OWNER/NAME` for one shared with them ([`split_ref`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum SealOp {
    /// Create a seal.
    Create {
        /// Its label.
        name: String,
        /// Its policy; the server fills in `not_after` and checks limits.
        policy: Policy,
    },
    /// Replace a seal's policy.
    SetPolicy {
        /// The seal.
        name: String,
        /// The new policy.
        policy: Policy,
    },
    /// Register a device.
    AddDevice {
        /// The seal.
        name: String,
        /// The device's label.
        label: String,
        /// Where its key lives.
        #[serde(rename = "type")]
        kind: DeviceType,
        /// KEM id.
        alg: u8,
        /// The public key, base64url.
        key: String,
    },
    /// Remove a device.
    RemoveDevice {
        /// The seal.
        name: String,
        /// The device's id.
        id: String,
    },
    /// Revoke a seal: nothing is answered for it any more.
    Revoke {
        /// The seal.
        name: String,
    },
    /// Revoke another owner's seal using delegated administrative authority.
    AdminRevoke {
        /// The owner's Kerberos principal.
        owner: String,
        /// The seal's name.
        name: String,
    },
    /// Describe one seal.
    Show {
        /// The seal.
        name: String,
    },
    /// Describe every seal of the caller, and those shared with them.
    List,
    /// With `sealing = registered`: register the bindings of a newly sealed
    /// file, and retire those of files it replaces or that are given up.
    Register {
        /// The seal.
        name: String,
        /// Binding hashes (hex) to register.
        add: Vec<String>,
        /// Binding hashes (hex) to retire.
        retire: Vec<String>,
    },
    /// Add managers or members (§7.6.12); managers only.
    Share {
        /// The seal.
        name: String,
        /// New managers.
        #[serde(default)]
        managers: Members,
        /// New members.
        #[serde(default)]
        members: Members,
        /// New depositors.
        #[serde(default)]
        depositors: Members,
    },
    /// Remove managers or members, and the devices they hold; managers
    /// only, but anyone may leave.
    Unshare {
        /// The seal.
        name: String,
        /// Managers to remove.
        #[serde(default)]
        managers: Members,
        /// Members to remove.
        #[serde(default)]
        members: Members,
        /// Depositors to remove.
        #[serde(default)]
        depositors: Members,
    },
    /// Ask for the release of the file whose bindings these are, from a
    /// seal with approvals (`DESIGN-approvals.md` §2).
    Request {
        /// The seal.
        name: String,
        /// The file's binding hashes (hex).
        bindings: Vec<String>,
        /// Why, for the approvers.
        reason: String,
    },
    /// The open release requests of the seal, or of every seal whose
    /// approvers or members include the caller.
    Pending {
        /// The seal, if just one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Approve a release request.
    Approve {
        /// The seal.
        name: String,
        /// The request.
        id: String,
    },
    /// Deny a release request: it ends on every server.
    Deny {
        /// The seal.
        name: String,
        /// The request.
        id: String,
    },
    /// Keep `blob`, device `device`'s key under a recovery code, on the
    /// caller's entry, in place of any earlier one for that device.
    EscrowCode {
        /// The device's id; the caller must hold it in one of their seals.
        device: String,
        /// The protected key, base64url.
        blob: String,
    },
    /// The caller's device keys kept under recovery codes.
    RecoverCode,
    /// Replace the caller's recovery shard set (`DESIGN-recovery.md` §2.1):
    /// register `registration` and make the blob for each named device, all
    /// in place of the old set's registration and blobs. The caller must
    /// hold every device in one of their seals.
    EscrowShards {
        /// The new set's key id, set id and public key.
        registration: ShardsRegistration,
        /// Each device's id and its blob for the recovery key, base64url.
        blobs: Vec<(String, String)>,
    },
    /// Add blobs for `blobs` to the caller's current shard set, leaving the
    /// registration and the other devices' blobs: a host that saw a new set
    /// late, or a key file made after it (`recovery-shards enroll`,
    /// `device add`).
    EnrollShards {
        /// Each device's id and its blob, base64url.
        blobs: Vec<(String, String)>,
    },
    /// The caller's shard rows: the registration (`shards-key`) and the
    /// device-key blobs (`shards`). Opening them is the client's work.
    RecoverShards,
    /// Keep `sealed`, a file sealed to the seal, as a deposit, in place
    /// of the depositor's earlier one of the same kind and subject.
    Deposit {
        /// The seal.
        name: String,
        /// What it holds.
        kind: DepositKind,
        /// What it is for.
        subject: std::collections::BTreeMap<String, String>,
        /// The sealed file, base64url.
        sealed: String,
    },
    /// The seal's deposits, without their files: all of them for its
    /// members, their own for a depositor.
    Deposits {
        /// The seal.
        name: String,
    },
    /// One deposit, with its file; members only.
    FetchDeposit {
        /// The seal.
        name: String,
        /// The deposit.
        id: String,
    },
    /// Remove a deposit: a depositor's own, or any for a manager.
    RetireDeposit {
        /// The seal.
        name: String,
        /// The deposit.
        id: String,
    },
    /// The realm's recovery settings.
    RecoverySettings,
    /// The public key of `user`'s device `device`, to deliver to; members
    /// of the realm's device seal only.
    DeviceKey {
        /// Whose.
        user: String,
        /// The device's id.
        device: String,
    },
    /// Keep `blob`, a recovered key sealed to `user`'s device `device`
    /// (`IPDD`), on `user`'s entry until they fetch it; members of the
    /// realm's device seal only.
    Deliver {
        /// Whose.
        user: String,
        /// The device it is sealed to.
        device: String,
        /// The delivery, base64url.
        blob: String,
    },
    /// Start a session for one of the seal's devices: re-authentication,
    /// or with `offline`, the release of the seal's session keys.
    Unlock {
        /// The seal.
        name: String,
        /// The device's id.
        device: String,
        /// An offline session (§7.6.6).
        #[serde(default)]
        offline: bool,
        /// For a seal with the passkey factor: the caller's passkey
        /// assertion (an encoded [`Assertion`](crate::passkey::Assertion),
        /// base64url) over [`session_passkey_challenge`] of the exchange.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passkey: Option<String>,
    },
    /// The caller's passkeys, for their authenticator's allow list.
    Passkeys,
}

/// The challenge a passkey signs to start a session (`SealOp::Unlock`):
/// `H("ipa-ku-enroll/v1 seal session passkey" ‖ cb)`, `cb` the channel
/// binding of the operation's exchange, so an assertion serves that
/// exchange alone.
///
/// # Errors
///
/// An OpenSSL error.
pub fn session_passkey_challenge(cb: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(primitives::sha256(&[
        b"ipa-ku-enroll/v1 seal session passkey",
        cb,
    ])?)
}

impl SealOp {
    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("seal operation"))
    }
}

/// What a seal operation answers with: descriptors, and for
/// [`SealOp::Unlock`] a session token and, offline, the session keys.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    /// The seals the operation concerned.
    pub descriptors: Vec<Descriptor>,
    /// A new session.
    pub session: Option<SessionToken>,
    /// The seal's session keys, released to the device.
    pub released: Option<ReleasedKeys>,
    /// Receipts for the events the operation logged (`DESIGN-tlog.md`).
    pub receipts: Vec<Receipt>,
    /// Release requests the operation made, changed or listed.
    pub requests: Vec<ReleaseRequest>,
    /// Device keys the operation escrowed or returned.
    pub escrows: Vec<DeviceEscrow>,
    /// Deposits the operation made, listed or fetched.
    pub deposits: Vec<Deposit>,
    /// Devices the operation looked up.
    pub devices: Vec<Device>,
    /// The realm's recovery settings, when asked for.
    pub recovery: Option<RecoverySettings>,
    /// The caller's passkeys, when asked for.
    pub passkeys: Option<crate::passkey::PasskeyInfo>,
}

/// A length-prefixed JSON value.
fn put_json<T: Serialize>(w: &mut Writer, value: &T) {
    w.bytes(&serde_json::to_vec(value).unwrap_or_default());
}

/// Read what [`put_json`] wrote.
fn get_json<T: serde::de::DeserializeOwned>(r: &mut Reader<'_>, what: &'static str) -> Result<T> {
    serde_json::from_slice(r.bytes()?).map_err(|_| Error::Malformed(what))
}

impl Reply {
    /// Encode: `IPVR` version 6, `n(u64) [descriptor] session released
    /// m(u8) [receipt] requests escrows deposits devices recovery`
    /// (session and released empty without one, the rest JSON).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] with more receipts than the `u8` count carries.
    ///
    /// # Panics
    ///
    /// If `descriptors` holds more than `u64::MAX` entries; a reply built
    /// through the API never does.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let version = if self.passkeys.is_some() {
            REPLY_VERSION_PASSKEYS
        } else {
            REPLY_VERSION
        };
        let mut w = Writer::with_version(REPLY_MAGIC, version);
        w.u64(u64::try_from(self.descriptors.len()).expect("few descriptors"));
        for d in &self.descriptors {
            w.bytes(&d.to_bytes());
        }
        w.bytes(
            &self
                .session
                .as_ref()
                .map(SessionToken::to_bytes)
                .unwrap_or_default(),
        )
        .bytes(
            &self
                .released
                .as_ref()
                .map(ReleasedKeys::to_bytes)
                .unwrap_or_default(),
        );
        w.u8(u8::try_from(self.receipts.len()).map_err(|_| Error::Malformed("too many receipts"))?);
        for receipt in &self.receipts {
            w.bytes(&receipt.to_bytes());
        }
        put_json(&mut w, &self.requests);
        put_json(&mut w, &self.escrows);
        put_json(&mut w, &self.deposits);
        put_json(&mut w, &self.devices);
        put_json(&mut w, &self.recovery);
        if let Some(passkeys) = &self.passkeys {
            put_json(&mut w, passkeys);
        }
        Ok(w.finish())
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let version = if bytes.get(4) == Some(&REPLY_VERSION_PASSKEYS) {
            REPLY_VERSION_PASSKEYS
        } else {
            REPLY_VERSION
        };
        let mut r = Reader::with_version(bytes, REPLY_MAGIC, version, "seal reply")?;
        let n = r.u64()?;
        let mut descriptors = Vec::new();
        for _ in 0..n {
            descriptors.push(Descriptor::from_bytes(r.bytes()?)?);
        }
        let session = match r.bytes()? {
            [] => None,
            b => Some(SessionToken::from_bytes(b)?),
        };
        let released = match r.bytes()? {
            [] => None,
            b => Some(ReleasedKeys::from_bytes(b)?),
        };
        let receipts = (0..r.u8()?)
            .map(|_| Receipt::from_bytes(r.bytes()?))
            .collect::<Result<_>>()?;
        let requests = get_json(&mut r, "release requests")?;
        let escrows = get_json(&mut r, "device escrows")?;
        let deposits = get_json(&mut r, "deposits")?;
        let devices = get_json(&mut r, "devices")?;
        let recovery = get_json(&mut r, "recovery settings")?;
        let passkeys = if version == REPLY_VERSION_PASSKEYS {
            Some(get_json(&mut r, "passkeys")?)
        } else {
            None
        };
        r.finish()?;
        Ok(Self {
            descriptors,
            session,
            released,
            receipts,
            requests,
            escrows,
            deposits,
            devices,
            recovery,
            passkeys,
        })
    }
}

/// A re-authentication session (§7.6.6): for `device` of a seal and its
/// `holder` (the owner, or the member of a shared seal who registered it),
/// until `not_after`, signed by a server under its delegation so any
/// server can check it.  It stands in for the ticket and passkey factors;
/// the answer is still encrypted to the device.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken {
    seal: SealId,
    holder: String,
    device: Thumbprint,
    not_after: u64,
    sig: DelegatedSig,
}

/// The seal, holder and device a session must be for.
#[derive(Clone, Copy)]
pub struct SessionFor<'a> {
    /// The seal the session opens.
    pub seal: &'a SealId,
    /// The holder whose device presents the session.
    pub holder: &'a str,
    /// That device.
    pub device: &'a Thumbprint,
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("seal", &self.seal)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl SessionToken {
    /// Sign a session.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn sign(
        signing: &SigningKey,
        delegation: &Delegation,
        seal: SealId,
        holder: &str,
        device: Thumbprint,
        not_after: u64,
    ) -> Result<Self> {
        let holder = holder.to_owned();
        let unsigned = DelegatedSig::unsigned(signing, delegation);
        let signed = Self::signed_part_with(&seal, &holder, &device, not_after, |w| {
            unsigned.write_signed(w);
        });
        let sig = unsigned.sign(signing, SESSION_CONTEXT, &signed)?;
        Ok(Self {
            seal,
            holder,
            device,
            not_after,
            sig,
        })
    }

    fn signed_part_with(
        seal: &SealId,
        holder: &str,
        device: &Thumbprint,
        not_after: u64,
        write_sig: impl FnOnce(&mut Writer),
    ) -> Vec<u8> {
        let mut w = Writer::new(SESSION_MAGIC);
        w.fixed(seal.as_bytes())
            .str(holder)
            .fixed(device.as_bytes())
            .u64(not_after);
        write_sig(&mut w);
        w.finish()
    }

    fn signed_part(
        seal: &SealId,
        holder: &str,
        device: &Thumbprint,
        not_after: u64,
        sig: &DelegatedSig,
    ) -> Vec<u8> {
        Self::signed_part_with(seal, holder, device, not_after, |w| {
            sig.write_signed(w);
        })
    }

    fn own_signed_part(&self) -> Vec<u8> {
        Self::signed_part(
            &self.seal,
            &self.holder,
            &self.device,
            self.not_after,
            &self.sig,
        )
    }

    /// Check the signature and its delegation against `anchors` of
    /// `realm`, and that the session is for `expected` and lasts past `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Expired`], [`Error::Mismatch`], [`Error::UntrustedAnchor`],
    /// [`Error::WrongRealm`] or a crypto error.
    pub fn check(
        &self,
        realm: &str,
        anchors: &[Thumbprint],
        policy: &CryptoPolicy,
        expected: SessionFor<'_>,
        now: u64,
    ) -> Result<()> {
        if &self.seal != expected.seal
            || self.holder != expected.holder
            || &self.device != expected.device
        {
            return Err(Error::Mismatch("session"));
        }
        if now > self.not_after {
            return Err(Error::Expired);
        }
        let (delegation, _) = self.sig.verify(
            anchors,
            policy,
            now,
            SESSION_CONTEXT,
            "session signer",
            &self.own_signed_part(),
        )?;
        if delegation.realm != realm {
            return Err(Error::WrongRealm);
        }
        Ok(())
    }

    /// The seal.
    #[must_use]
    pub fn seal_id(&self) -> &SealId {
        &self.seal
    }

    /// When the session ends.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(SESSION_MAGIC);
        w.bytes(&self.own_signed_part()).bytes(self.sig.signature());
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut outer = Reader::new(bytes, SESSION_MAGIC, "seal session")?;
        let signed = outer.bytes()?;
        let signature: Box<[u8]> = outer.bytes()?.into();
        outer.finish()?;
        let mut r = Reader::new(signed, SESSION_MAGIC, "seal session")?;
        let t = Self {
            seal: SealId::from_bytes(r.fixed()?),
            holder: r.str()?.to_owned(),
            device: Thumbprint::from_bytes(r.fixed()?),
            not_after: r.u64()?,
            sig: DelegatedSig::read_signed(&mut r, signature)?,
        };
        r.finish()?;
        Ok(t)
    }
}

/// A device key that can decapsulate: an [`ExchangeKeyPair`] in memory, or
/// a key held by a token.
pub trait DeviceKey {
    /// The thumbprint of its public key.
    fn id(&self) -> Thumbprint;
    /// Decapsulate `ciphertext`.
    ///
    /// # Errors
    ///
    /// A crypto or token error.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBuf>;
}

impl DeviceKey for ExchangeKeyPair {
    fn id(&self) -> Thumbprint {
        *self.public().kid()
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBuf> {
        Ok(ExchangeKeyPair::decapsulate(self, ciphertext)?)
    }
}

/// The server's share, encrypted to a registered device: `IPVA(ct, sealed)`
/// with `k = HKDF(Decaps(ct), "answer", H(request))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealAnswer(KemBox);

fn answer_key(secret: &[u8], ct: &[u8], request: &EscrowRequest) -> Result<SecretBuf> {
    let hash = suite(ct)?;
    Ok(DOMAIN.derive_key(
        hash,
        &[secret],
        "answer",
        &[&primitives::digest(hash, &[&request.to_bytes()])?],
    )?)
}

impl SealAnswer {
    /// Encrypt `response` to `device` for `request`.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn seal(
        device: &ExchangeKey,
        request: &EscrowRequest,
        response: &RecoveryResponse,
    ) -> Result<Self> {
        let (ciphertext, secret) = device.encapsulate()?;
        let key =
            primitives::OneShotKey::try_new(answer_key(secret.as_ref(), &ciphertext, request)?)?;
        Ok(Self(KemBox {
            sealed: key.seal(&response.to_bytes())?.into(),
            ciphertext: ciphertext.into(),
        }))
    }

    /// Open with the device the request named.
    ///
    /// # Errors
    ///
    /// [`Error::BadResponse`].
    pub fn open(
        &self,
        device: &dyn DeviceKey,
        request: &EscrowRequest,
    ) -> Result<RecoveryResponse> {
        let secret = device.decapsulate(&self.0.ciphertext)?;
        let key = primitives::OneShotKey::try_new(answer_key(
            secret.as_ref(),
            &self.0.ciphertext,
            request,
        )?)?;
        let plain = key.open(&self.0.sealed).map_err(|_| Error::BadResponse)?;
        Ok(RecoveryResponse::from_bytes(plain.as_ref())?)
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes(ANSWER_MAGIC)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(KemBox::from_bytes(
            bytes,
            ANSWER_MAGIC,
            "seal answer",
        )?))
    }
}

/// What the server answers a recovery request with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recovered {
    /// Under the tang-pqc transport key only (machine seals, and seals
    /// answered without a device).
    Plain(RecoveryResponse),
    /// Encrypted to the device the request named.
    Device(SealAnswer),
}

impl Recovered {
    /// The plain response, for a machine seal.
    #[must_use]
    pub fn into_plain(self) -> Option<RecoveryResponse> {
        match self {
            Self::Plain(r) => Some(r),
            Self::Device(_) => None,
        }
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Plain(r) => r.to_bytes(),
            Self::Device(a) => a.to_bytes(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct DeviceSlot {
    id: Thumbprint,
    ciphertext: Box<[u8]>,
    wrapped: Box<[u8]>,
}

impl DeviceSlot {
    fn write(&self, w: &mut Writer) {
        w.fixed(self.id.as_bytes())
            .bytes(&self.ciphertext)
            .bytes(&self.wrapped);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            id: Thumbprint::from_bytes(r.fixed()?),
            ciphertext: r.bytes()?.into(),
            wrapped: r.bytes()?.into(),
        })
    }
}

/// A file sealed to a user seal.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedFile {
    principal: Principal,
    seal: SealId,
    servers: Vec<Slot>,
    devices: Vec<DeviceSlot>,
    ciphertext: Box<[u8]>,
}

impl fmt::Debug for SealedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedFile")
            .field("principal", &self.principal)
            .field("seal", &self.seal)
            .field("servers", &self.servers())
            .finish_non_exhaustive()
    }
}

fn device_key(secret: &[u8], committed: &[u8], id: &Thumbprint, ct: &[u8]) -> Result<SecretBuf> {
    kem_key(secret, ct, "device", &[committed, id.as_bytes()])
}

fn data_key(hash: &std::ffi::CStr, a: &[u8], b: &[u8], committed: &[u8]) -> Result<SecretBuf> {
    Ok(DOMAIN.derive_key(hash, &[a, b], "dek", &[committed])?)
}

/// Makes the owner's GSS-API token for `ipa-ku@<server>` with the given
/// channel binding, or gives up on that server.
pub type TicketSource<'a> = &'a mut dyn FnMut(&str, &[u8; 32]) -> Option<Vec<u8>>;

/// Makes a passkey assertion (an encoded
/// [`Assertion`](crate::passkey::Assertion)) for the request to `server`
/// over the given challenge, or gives up on that server.
pub type PasskeySource<'a> = &'a mut dyn FnMut(&str, &[u8; 32]) -> Option<Vec<u8>>;

/// What an unlock needs from its caller.
pub struct Unlock<'a> {
    /// The device to answer to, and whose share to open.
    pub device: Option<&'a dyn DeviceKey>,
    /// A re-authentication session, in place of the ticket.
    pub session: Option<&'a SessionToken>,
    /// A GSS-API token for `ipa-ku@<server>` bound to the request's
    /// `EscrowRequest::ticket_binding`, when the seal needs a ticket.
    pub ticket: Option<TicketSource<'a>>,
    /// The approved release request, for a seal with approvals.
    pub release: Option<[u8; 16]>,
    /// A passkey assertion over the request's
    /// `EscrowRequest::passkey_challenge`, when the seal needs one.
    pub passkey: Option<PasskeySource<'a>>,
}

impl SealedFile {
    /// Seal `contents` to the seal `descriptor` describes, through the
    /// escrow keys of `servers`.  Works offline.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a revoked seal, [`Error::Missing`] without
    /// servers or, when the policy needs a device, without registered
    /// devices; [`Error::WrongRealm`], [`Error::Malformed`] for more than
    /// 255 servers, or a crypto error.
    pub fn seal(
        descriptor: &VerifiedDescriptor,
        servers: &[&VerifiedRealm],
        contents: &[u8],
    ) -> Result<Self> {
        let seal = descriptor.seal();
        if seal.state != State::Enabled {
            return Err(Error::Policy("the seal is revoked".into()));
        }
        if servers.is_empty() {
            return Err(Error::Missing("escrow servers"));
        }
        if servers.len() > 255 {
            return Err(Error::Malformed("too many servers to seal"));
        }

        let principal = descriptor.owner().clone();
        let committed = commitment_data(&principal, &seal.id);
        let ctx = BindingContext::new(escrow::DOMAIN, &committed);
        let a = tang_pqc::primitives::random_secret(32)?;
        let mut slots = Vec::with_capacity(servers.len());
        for realm in servers {
            // The seal's realm, not the owner's: a trusted realm's user may own it.
            if realm.info().realm != descriptor.delegation.realm {
                return Err(Error::WrongRealm);
            }
            let escrow_key = realm.escrow_key()?.clone();
            let (binding, key, commitment) = realm.advertisement().provision_committed(
                &ctx,
                Some(escrow_key.kid()),
                &committed,
            )?;
            slots.push(Slot {
                server: realm.server().into(),
                wrapped: primitives::OneShotKey::try_new(SecretBuf::from_slice(key.as_ref()))?
                    .seal(a.as_ref())?
                    .into(),
                binding,
                escrow_key,
                commitment,
            });
        }
        let (devices, b) = device_slots(seal, &committed)?;
        let hash = strongest(slots.iter().map(|s| s.escrow_key.alg()));
        let dek =
            primitives::OneShotKey::try_new(data_key(hash, a.as_ref(), b.as_ref(), &committed)?)?;
        Ok(Self {
            principal,
            seal: seal.id,
            servers: slots,
            devices,
            ciphertext: dek.seal(contents)?.into(),
        })
    }

    /// The owner.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The seal.
    #[must_use]
    pub fn seal_id(&self) -> &SealId {
        &self.seal
    }

    /// `H(ct)` of each server slot's binding: what registered sealing
    /// registers.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn bindings(&self) -> Result<Vec<BindingHash>> {
        self.servers
            .iter()
            .map(|s| BindingHash::from_slice(&s.binding.ciphertext_hash()?))
            .collect()
    }

    /// The servers that can release the server share, in order.
    #[must_use]
    pub fn servers(&self) -> Vec<&str> {
        self.servers.iter().map(|s| s.server.as_str()).collect()
    }

    /// The devices that hold a device share.
    #[must_use]
    pub fn devices(&self) -> Vec<Thumbprint> {
        self.devices.iter().map(|d| d.id).collect()
    }

    /// Open, trying each server in turn.  `recover(server, request)` sends
    /// the request and returns the server's answer bytes, or `None`.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when the file has device shares and `unlock`
    /// names no device that holds one, [`Error::Refused`] if no server
    /// answered, [`Error::BadResponse`] or a crypto error.
    pub fn open(
        &self,
        mut unlock: Unlock<'_>,
        mut recover: impl FnMut(&str, &EscrowRequest) -> Option<Vec<u8>>,
    ) -> Result<SecretBuf> {
        let committed = commitment_data(&self.principal, &self.seal);
        let b = match unlock.device {
            Some(device) => open_device_share(&self.devices, device, &committed)?,
            None if self.devices.is_empty() => SecretBuf::with_len(0),
            None => {
                return Err(Error::Missing(
                    "a device registered when the file was sealed",
                ));
            }
        };
        for slot in &self.servers {
            let (recovery, pending) = slot.binding.recovery_request(&slot.escrow_key)?;
            let mut request = EscrowRequest::for_seal(
                self.principal.clone(),
                self.seal,
                slot.commitment,
                recovery,
                unlock.device.map(DeviceKey::id),
            );
            if let Some(session) = unlock.session {
                request = request.with_session(session.to_bytes());
            }
            if let Some(id) = unlock.release {
                request = request.with_release(id);
            }
            if let Some(ticket) = unlock.ticket.as_mut() {
                let Some(token) = ticket(&slot.server, &request.ticket_binding()?) else {
                    continue;
                };
                request = request.with_ticket(token);
            }
            if let Some(passkey) = unlock.passkey.as_mut() {
                let Some(assertion) = passkey(&slot.server, &request.passkey_challenge()?) else {
                    continue;
                };
                request = request.with_passkey(assertion);
            }
            let Some(answer) = recover(&slot.server, &request) else {
                continue;
            };
            let response = match unlock.device {
                Some(device) => {
                    SealAnswer::from_bytes(&answer).and_then(|a| a.open(device, &request))
                }
                None => RecoveryResponse::from_bytes(&answer).map_err(Error::from),
            };
            let Ok(response) = response else { continue };
            let Ok(key) = pending.finish(&response) else {
                continue;
            };
            let a = primitives::OneShotKey::try_new(SecretBuf::from_slice(key.as_ref()))?
                .open(&slot.wrapped)
                .map_err(|_| Error::BadResponse)?;
            let hash = strongest(self.servers.iter().map(|s| s.escrow_key.alg()));
            let dek = primitives::OneShotKey::try_new(data_key(
                hash,
                a.as_ref(),
                b.as_ref(),
                &committed,
            )?)?;
            return dek.open(&self.ciphertext).map_err(|_| Error::BadResponse);
        }
        Err(Error::Refused)
    }

    /// Encode.
    ///
    /// # Panics
    ///
    /// Never: sealing refuses more than 255 servers and devices, and
    /// decoding reads both counts as `u8`s.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(FILE_MAGIC);
        w.str(&self.principal.to_string())
            .fixed(self.seal.as_bytes())
            .u8(u8::try_from(self.servers.len()).expect("at most 255 servers"));
        for s in &self.servers {
            s.write(&mut w);
        }
        w.u8(u8::try_from(self.devices.len()).expect("at most 255 devices"));
        for d in &self.devices {
            d.write(&mut w);
        }
        w.bytes(&self.ciphertext);
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, FILE_MAGIC, "sealed file")?;
        let principal: Principal = r.str()?.parse()?;
        let seal = SealId::from_bytes(r.fixed()?);
        let ctx = BindingContext::new(escrow::DOMAIN, &commitment_data(&principal, &seal));
        let servers = (0..r.u8()?)
            .map(|_| Slot::read(&mut r, &ctx))
            .collect::<Result<_>>()?;
        let devices = (0..r.u8()?)
            .map(|_| DeviceSlot::read(&mut r))
            .collect::<Result<_>>()?;
        let ciphertext = r.bytes()?.into();
        r.finish()?;
        Ok(Self {
            principal,
            seal,
            servers,
            devices,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn escrow_kind_wire_names_are_pinned() {
        for (k, name) in [
            (super::EscrowKind::Code, "code"),
            (super::EscrowKind::Delivery, "delivery"),
            (super::EscrowKind::Shards, "shards"),
            (super::EscrowKind::ShardsKey, "shards-key"),
        ] {
            let row = super::DeviceEscrow {
                device: "d".into(),
                kind: k,
                blob: "b".into(),
                added: 1,
            };
            let json = format!(r#"{{"device":"d","kind":"{name}","blob":"b","added":1}}"#);
            assert_eq!(serde_json::to_string(&row).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<super::DeviceEscrow>(&json).unwrap(),
                row
            );
        }
    }

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn factors(device: Option<Level>, ticket: bool) -> Factors {
        Factors {
            device,
            ticket,
            passkey: false,
        }
    }

    fn policy(f: Factors) -> Policy {
        Policy {
            factors: f,
            ..Policy::default()
        }
    }

    #[test]
    fn factor_sets_are_met_by_their_supersets() {
        let any = factors(Some(Level::Any), false);
        let bound = factors(Some(Level::HardwareBound), true);
        assert!(bound.meets(&any), "a stronger device and more factors");
        assert!(!any.meets(&bound));
        assert!(!factors(None, true).meets(&any), "no device at all");
        assert!(any.meets(&Factors::default()), "nothing asked");
        assert_eq!(bound.to_string(), "device=hardware-bound,ticket");
        assert_eq!(Factors::default().to_string(), "none");
    }

    #[test]
    fn ticket_leased_needs_the_ticket_factor() {
        let leased = |f| Policy {
            ticket_leased: true,
            ..policy(f)
        };
        assert!(leased(factors(None, true)).validate().is_ok());
        assert!(leased(factors(Some(Level::Any), false)).validate().is_err());
    }

    #[test]
    fn a_policy_must_meet_one_of_the_realm_factor_sets() {
        let limits = Limits {
            factors: vec![
                factors(Some(Level::Any), false),
                Factors {
                    device: None,
                    ticket: true,
                    passkey: true,
                },
            ],
            ..Limits::default()
        };
        limits
            .apply(&mut policy(factors(Some(Level::Any), true)), NOW)
            .unwrap();
        let err = limits
            .apply(&mut policy(factors(None, true)), NOW)
            .unwrap_err()
            .to_string();
        assert!(err.contains("device=any; ticket,passkey"), "{err}");
    }

    #[test]
    fn a_delivery_opens_only_with_the_device_it_was_sealed_to() {
        let old = ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap();
        let new = ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap();
        let other = ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap();
        let blob = seal_delivery(new.public(), &old).unwrap();
        assert!(blob.starts_with(b"IPDD"));
        let back = open_delivery(&blob, &new).unwrap();
        assert_eq!(back.public().kid(), old.public().kid());
        assert!(open_delivery(&blob, &other).is_err());
        let mut cut = blob.clone();
        cut.truncate(blob.len() - 1);
        assert!(open_delivery(&cut, &new).is_err());
    }

    #[test]
    fn the_owners_group_with_the_lowest_priority_sets_the_limits() {
        let limits: Limits = serde_json::from_value(serde_json::json!({
            "max_lifetime": 86_400, "max_unlocks": 10, "max_seals": 2,
            "max_devices": 8, "max_reauth": 3600, "without_device": true,
            "descriptor_age": 86_400,
            "groups": [
                { "group": "ops", "priority": 20, "max_seals": 50,
                  "max_unlocks": null, "offline_sessions": true },
                { "group": "contractors", "priority": 10, "max_seals": 1,
                  "factors": [{ "device": "hardware-bound" }] },
                { "group": "auditors", "priority": 10, "max_seals": 3 },
            ],
        }))
        .unwrap();
        let of = |groups: &[&str]| {
            limits.for_groups(&groups.iter().map(|&g| g.to_owned()).collect::<Vec<_>>())
        };
        // No group: the realm's, and the result names no groups.
        let plain = of(&["staff"]);
        assert_eq!((plain.max_seals, plain.max_unlocks), (2, Some(10)));
        assert_eq!(plain.groups, Vec::new());
        // One group: its fields, the realm's for the rest; null lifts a cap.
        let ops = of(&["ops"]);
        assert_eq!((ops.max_seals, ops.max_unlocks), (50, None));
        assert!(ops.offline_sessions);
        assert_eq!(ops.max_lifetime, 86_400);
        // Several: the lowest priority wins whole, ties by name.
        let both = of(&["ops", "contractors"]);
        assert_eq!(both.max_seals, 1);
        assert!(!both.offline_sessions, "nothing merged from ops");
        assert_eq!(both.factors, [factors(Some(Level::HardwareBound), false)]);
        assert_eq!(of(&["contractors", "auditors"]).max_seals, 3);
        // What a realm stores reads back the same.
        let again: Limits = serde_json::from_slice(&serde_json::to_vec(&limits).unwrap()).unwrap();
        assert_eq!(again, limits);
    }

    fn devices(n: usize) -> Vec<Device> {
        (0..n)
            .map(|i| {
                let pair = ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap();
                Device::new(pair.public(), &format!("d{i}"), DeviceType::File, NOW)
            })
            .collect()
    }

    fn seal_with(devices: Vec<Device>) -> Seal {
        Seal {
            id: SealId::machine(
                &"alice@EXAMPLE.TEST".parse().unwrap(),
                escrow::Kind::File,
                KemAlg::MlKem768,
            )
            .unwrap(),
            owner: "alice@EXAMPLE.TEST".into(),
            name: "v".into(),
            policy: policy(factors(Some(Level::Any), false)),
            managers: Members::default(),
            members: Members::default(),
            depositors: Members::default(),
            devices,
            state: State::Enabled,
            unlocks: 0,
            session_keys: Vec::new(),
            bindings: Vec::new(),
        }
    }

    #[test]
    fn a_signer_under_a_forbidden_algorithm_is_refused() {
        use tang_pqc::SignatureAlg;
        let anchor = SigningKey::generate(SignatureAlg::MlDsa87).unwrap();
        let signer = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let delegation = Delegation::issue(
            &anchor,
            "EXAMPLE.TEST",
            "ipa.example.test",
            signer.public(),
            NOW - 60,
            NOW + 3600,
        )
        .unwrap();
        let anchors = [*anchor.public().thumbprint()];
        // The anchor's algorithm is allowed; only the delegated signer's is not.
        let only_87 = CryptoPolicy::default().with_signature_algs(&[SignatureAlg::MlDsa87]);
        let seal = seal_with(Vec::new());

        let d = Descriptor::sign(
            &signer,
            &delegation,
            "EXAMPLE.TEST",
            &seal.to_public(),
            NOW,
            60,
        )
        .unwrap();
        d.verify("EXAMPLE.TEST", &anchors, &CryptoPolicy::default())
            .unwrap();
        assert!(matches!(
            d.verify("EXAMPLE.TEST", &anchors, &only_87),
            Err(Error::UntrustedAnchor)
        ));

        let token = SessionToken::sign(
            &signer,
            &delegation,
            seal.id,
            "alice@EXAMPLE.TEST",
            *anchor.public().thumbprint(),
            NOW + 60,
        )
        .unwrap();
        let expected = SessionFor {
            seal: &seal.id,
            holder: "alice@EXAMPLE.TEST",
            device: &anchors[0],
        };
        token
            .check(
                "EXAMPLE.TEST",
                &anchors,
                &CryptoPolicy::default(),
                expected,
                NOW,
            )
            .unwrap();
        assert!(matches!(
            token.check("EXAMPLE.TEST", &anchors, &only_87, expected, NOW),
            Err(Error::UntrustedAnchor)
        ));
    }

    #[test]
    fn an_approval_round_trips_through_its_directory_value() {
        let a = Approval {
            approver: "bob@EXAMPLE.TEST".into(),
            at: NOW,
        };
        assert_eq!(a.to_string(), format!("bob@EXAMPLE.TEST {NOW}"));
        assert_eq!(a.to_string().parse::<Approval>().unwrap(), a);
        assert!("bob@EXAMPLE.TEST".parse::<Approval>().is_err());
        assert!("bob@EXAMPLE.TEST later".parse::<Approval>().is_err());
    }

    #[test]
    fn sealing_stops_at_the_slot_count_and_errors_beyond_it() {
        // The `u8` slot count: 255 devices seal, 256 error instead of
        // panicking at encode time.
        assert!(device_slots(&seal_with(devices(255)), b"committed").is_ok());
        let err = device_slots(&seal_with(devices(256)), b"committed");
        assert!(matches!(err, Err(Error::Malformed(_))));
    }

    #[test]
    fn a_reply_encodes_255_receipts_and_errors_on_the_256th() {
        let receipt = Receipt {
            log: crate::tlog::LogId(crate::merkle::Hash::zero(crate::merkle::TreeHash::Sha256)),
            index: 1,
            leaf: crate::merkle::Hash::zero(crate::merkle::TreeHash::Sha256),
            time: NOW,
            signature: Vec::new(),
        };
        let at = Reply {
            receipts: vec![receipt.clone(); 255],
            ..Reply::default()
        };
        assert!(at.to_bytes().is_ok());
        let over = Reply {
            receipts: vec![receipt; 256],
            ..Reply::default()
        };
        assert!(matches!(over.to_bytes(), Err(Error::Malformed(_))));
    }

    #[test]
    fn trusted_owners_match_realms_wildcards_and_users() {
        let owners = |allow: &[&str], deny: &[&str]| TrustedOwners {
            allow: allow.iter().map(|s| (*s).into()).collect(),
            deny: deny.iter().map(|s| (*s).into()).collect(),
        };
        let ok = |o: &TrustedOwners, who: &str| o.permits(&who.parse().unwrap());
        let o = owners(
            &["ad.test", "*.corp.test", "bob@PARTNER.TEST"],
            &["old.corp.test", "eve@AD.TEST"],
        );
        assert!(ok(&o, "ada@AD.TEST"), "exact realm, any case");
        assert!(ok(&o, "ada@eu.corp.test".to_uppercase().as_str()));
        assert!(!ok(&o, "ada@CORP.TEST"), "a wildcard excludes its apex");
        assert!(!ok(&o, "ada@XCORP.TEST"), "and needs a label boundary");
        assert!(ok(&o, "bob@PARTNER.TEST") && !ok(&o, "amy@PARTNER.TEST"));
        assert!(!ok(&o, "ada@OLD.CORP.TEST"), "deny beats a wildcard");
        assert!(!ok(&o, "eve@AD.TEST"), "deny beats the realm, by user");
        assert!(ok(&owners(&["*"], &[]), "x@ANY.TEST"));
        assert!(
            !ok(&TrustedOwners::default(), "x@AD.TEST"),
            "nothing by default"
        );
    }
}

//! [`Directory`] over 389-ds (LDAPI) and GSSAPI.
//!
//! * OTP joins bind as the host entry with the OTP and run the same join
//!   and `KEYTAB_GET` operations as `ipa-join` / `ipa-getkeytab -D -w`, so
//!   lockout, password policy and the one-time behaviour are unchanged.
//! * Password joins (password, password+OTP, RADIUS users) look up the
//!   user's entry and bind as it with the password, then join on that
//!   connection: the existing ACIs and authentication checks decide.
//! * Kerberos joins, rekeys and staging accept the client's GSS-API token
//!   with the exchange's channel binding, then act as the authenticated
//!   principal (S4U2Self + S4U2Proxy to LDAP), so the existing ACIs decide.
//! * Escrow bookkeeping uses the daemon's own identity.  Bindings live on
//!   the principal's entry: a host's by its FQDN, a service's or user's
//!   found by principal name under `cn=accounts` (§7.5).  Registration
//!   outside a rekey accepts the principal's own GSS-API token first.
//! * Anchor exchange syncs from other servers are accepted with the same
//!   credential; the sender must be `ipa-ku/<sender>` (§4.2).
//! * Voucher joins (§9), as the daemon once the voucher verified: add the
//!   host entry (as `ipa host-add` lays it out) with the spent salt in
//!   `ipaKUVoucherSpent`, so an existing host or a spent salt fails, add it
//!   to the voucher's host group, and create keys with `KEYTAB_GET`.
//! * Seals (§7.6), as the daemon once the owner's ticket is accepted: one
//!   entry per seal under `cn=seals,cn=kuipa,cn=etc,$SUFFIX` (owner, name,
//!   policy and devices as JSON, state), the realm limits as JSON on
//!   `cn=seal-limits,cn=kuipa,cn=etc,$SUFFIX`.
//! * Trusts (§17.4), as the daemon: invitations and partners are values on
//!   `cn=trusts,cn=kuipa,cn=etc,$SUFFIX`; an invitation is used up by
//!   deleting its exact value, which only one server can do.  The trust is
//!   recorded as FreeIPA records an IPA-to-IPA trust, so that FreeIPA and
//!   SSSD see it: a trusted domain object at
//!   `cn=$DOMAIN,cn=ad,cn=trusts,$SUFFIX` (the secret as `ipaNTTrustAuth*`,
//!   two-way, an `ipaTrustObject`) and the four cross-realm `krbtgt`
//!   principals as its children, given keys from the trust secret with
//!   `KEYTAB_GET` and a password, as `ipa-getkeytab -P` does (see
//!   `ipa_trust.rs`).  The partner is also kept as JSON in
//!   `ipaKUTrustedRealm`, for refreshes.

use std::time::Duration;

use kuipa_enroll::escrow::{Kind, RegisterParams, SealId};
use kuipa_enroll::join::{
    ChannelBinding, KERBEROS_BINDING_LEN, KerberosBinding, kerberos_prf_input,
};
use kuipa_enroll::keytab::{Enctype, Keytab, Principal};
use kuipa_enroll::passkey::UserPasskeys;
use kuipa_enroll::seal::{
    Approval, Deposit, Device, DeviceEscrow, EscrowKind, Limits, Members, RecoverySettings,
    ReleaseRequest, Seal, State,
};
use kuipa_enroll::server::Accepted;
use kuipa_enroll::server::{
    BrokeredKey, Directory, DirectoryError, Mark, Staged, Use, VoucherJoinError, VoucherRefused,
};
use kuipa_gssapi::{AcceptStep, GssClientCred, GssServerCred};
use kuipa_ldap::{
    ALREADY_EXISTS, Attr, Auth, LdapConnection, Mod, NO_SUCH_ATTRIBUTE, NO_SUCH_OBJECT, Scope,
    SearchEntry, Tls, Unbound, dn_escape, filter_escape,
};
use native_ossl::util::SecretBuf;

use crate::getkeytab::{self, JOIN_OID, KEYTAB_GET_OID};
use crate::ipa_trust;

/// Attribute holding registered escrow binding hashes (new schema).
const ESCROW_ATTR: &str = "ipaKUEscrowBinding";
/// Attribute holding the escrow binding hashes of sealed files (new
/// schema, §7.5).
const ESCROW_FILE_ATTR: &str = "ipaKUEscrowFileBinding";
/// Attribute recording staging (new schema), JSON.
const STAGED_ATTR: &str = "ipaKUStaged";
/// The auxiliary class that permits the daemon's attributes on an entry.
const ESCROW_CLASS: &str = "ipaKUPrincipalEscrow";

/// A spent voucher salt's own entry under `cn=vouchers,cn=kuipa,cn=etc`;
/// its `ipaKULease` is when the voucher stops being valid, after which it
/// may be purged.
const SPENT_CLASS: &str = "ipaKUVoucherSpentRecord";
/// Spent voucher salts on created hosts (new schema).
const VOUCHER_SPENT_ATTR: &str = "ipaKUVoucherSpent";
/// The host and the redeeming server a spent record was written for (new
/// schema, §9): asked again for the same pair, the home server answers ok.
const SPENT_HOST_ATTR: &str = "ipaKUVoucherHost";
const SPENT_REDEEMER_ATTR: &str = "ipaKUVoucherRedeemer";
/// Seal entries and their attributes (new schema, §7.6.2).
const SEAL_CLASS: &str = "ipaKUSeal";
const SEAL_OWNER_ATTR: &str = "ipaKUSealOwner";
const SEAL_NAME_ATTR: &str = "ipaKUSealName";
const SEAL_POLICY_ATTR: &str = "ipaKUSealPolicy";
const SEAL_DEVICE_ATTR: &str = "ipaKUSealDevice";
const SEAL_STATE_ATTR: &str = "ipaKUSealState";
/// Per-server release counts, `<server> <count>`, one value per server
/// (§7.6.7).
const SEAL_UNLOCKS_ATTR: &str = "ipaKUSealUnlocks";
/// Offline-session keys, one JSON value per epoch (§7.6.6).
const SEAL_SESSION_KEY_ATTR: &str = "ipaKUSealSessionKey";
/// Registered bindings of a seal's files, hex `H(ct)` (§7.6.2).
const SEAL_BINDING_ATTR: &str = "ipaKUSealBinding";
/// Who shares a seal (§7.6.12), one `kind:name` value each
/// (`user:bob@REALM`, `group:dba`, `host:web1.example.test`,
/// `service:HTTP/ci.example.test@REALM`): its managers, and its members.
const SEAL_MANAGER_ATTR: &str = "ipaKUSealManager";
const SEAL_MEMBER_ATTR: &str = "ipaKUSealMember";
/// Who deposits to a seal without opening it (`DESIGN-recovery.md` §3).
const SEAL_DEPOSITOR_ATTR: &str = "ipaKUSealDepositor";
/// Deposits, child entries of their seal, each kept whole as JSON.
const DEPOSIT_CLASS: &str = "ipaKUDeposit";
const DEPOSIT_ATTR: &str = "ipaKUDepositData";
/// Who approves a seal's releases (`DESIGN-approvals.md`), as its
/// policy's `approvals.from`, one `kind:name` value each: kept beside the
/// policy so approvers can be searched for.
const SEAL_APPROVER_ATTR: &str = "ipaKUSealApprover";
/// Release requests, child entries of their seal: the request (JSON),
/// one `<approver> <time>` value per approval, the denial as one, and
/// per-server use counts `<server> <count>` (as unlock counts, §7.6.7).
const RELEASE_CLASS: &str = "ipaKURelease";
const RELEASE_REQUEST_ATTR: &str = "ipaKUReleaseRequest";
const RELEASE_APPROVAL_ATTR: &str = "ipaKUReleaseApproval";
const RELEASE_DENIED_ATTR: &str = "ipaKUReleaseDenied";
const RELEASE_USES_ATTR: &str = "ipaKUReleaseUses";
/// Device keys kept for recovery on their holder's own entry, one JSON
/// value per device (`DESIGN-recovery.md` §2).
const DEVICE_ESCROW_ATTR: &str = "ipaKUDeviceEscrow";
/// The realm's device-key recovery settings, JSON, on
/// `cn=recovery,cn=kuipa,cn=etc` (`DESIGN-recovery.md` §4).
const RECOVERY_ATTR: &str = "ipaKURecovery";
/// When a leased host's lease ends, Unix seconds, on its entry; set only
/// by a voucher join with a lease (`DESIGN-ci.md` §1).
const LEASE_ATTR: &str = "ipaKULease";
/// The realm's voucher settings, JSON, on `cn=vouchers,cn=kuipa,cn=etc`.
const VOUCHERS_ATTR: &str = "ipaKUVouchers";
/// Every attribute a seal is read from.
const SEAL_ATTRS: &[&str] = &[
    SEAL_OWNER_ATTR,
    SEAL_NAME_ATTR,
    SEAL_POLICY_ATTR,
    SEAL_MANAGER_ATTR,
    SEAL_MEMBER_ATTR,
    SEAL_DEPOSITOR_ATTR,
    SEAL_DEVICE_ATTR,
    SEAL_STATE_ATTR,
    SEAL_UNLOCKS_ATTR,
    SEAL_SESSION_KEY_ATTR,
    SEAL_BINDING_ATTR,
];
/// A server's current escrow key on its `cn=masters` entry, `<KEM id>
/// <base64url key>` (§7.6.6).
const SERVER_ESCROW_KEY_ATTR: &str = "ipaKUServerEscrowKey";
/// The realm's seal limits, JSON (new schema).
const SEAL_LIMITS_ATTR: &str = "ipaKUSealLimits";
/// The realm's signing policy (`DESIGN-sign.md`), JSON, on
/// `cn=sign-policy,cn=kuipa,cn=etc`.
const SIGN_POLICY_ATTR: &str = "ipaKUSignPolicy";
/// Trust invitations, `<hex secret hash> <not after>` (new schema).
const INVITATION_ATTR: &str = "ipaKUTrustInvitation";
/// Trusted realms, JSON (new schema).
const TRUSTED_ATTR: &str = "ipaKUTrustedRealm";
/// Trusts accepted and awaiting the administrator's confirmation, JSON with
/// the trust secret (§17.4): only the daemons may read them.
const PENDING_ATTR: &str = "ipaKUTrustPending";

fn domain_level_from(entries: &[SearchEntry]) -> Result<u32, DirectoryError> {
    let [entry] = entries else {
        return Err("IPA domain level entry is unavailable".into());
    };
    let [value] = entry.values("ipaDomainLevel") else {
        return Err("IPA domain level is unavailable or ambiguous".into());
    };
    value.parse().map_err(|_| "invalid IPA domain level".into())
}

/// The LDAP-backed directory.
pub struct LdapDirectory {
    cfg: crate::config::Config,
    /// The enctypes the realm allows, strongest first.
    enctypes: Vec<Enctype>,
    server_cred: GssServerCred,
    /// The `keys` operation's backend (§18.5), if the daemon serves it.
    keys: Option<std::sync::Arc<crate::keys::KeysBackend>>,
    /// Serialises use of the daemon's initiator ccache.
    initiator: std::sync::Mutex<()>,
}

/// A seal state as the directory stores it.
fn state_name(state: State) -> &'static str {
    match state {
        State::Enabled => "enabled",
        State::Revoked => "revoked",
    }
}

/// `unix` as an LDAP generalized time; `what` names it in the error.
fn ldap_time(unix: u64, what: &str) -> Result<String, DirectoryError> {
    Ok(
        synta::GeneralizedTime::from_unix(i64::try_from(unix).unwrap_or(i64::MAX))
            .ok_or_else(|| format!("{what} is out of range"))?
            .to_string(),
    )
}

/// `(|(attr=value)…)` for every attribute and every value, escaped; none
/// when there are no values.
fn or_filter<S: AsRef<str>>(attrs: &[&str], values: impl IntoIterator<Item = S>) -> Option<String> {
    use std::fmt::Write as _;
    let mut terms = String::new();
    for value in values {
        let value = filter_escape(value.as_ref());
        for attr in attrs {
            let _ = write!(terms, "({attr}={value})");
        }
    }
    (!terms.is_empty()).then(|| format!("(|{terms})"))
}

impl LdapDirectory {
    /// Acquire the daemon's acceptor credential.
    ///
    /// # Errors
    ///
    /// A GSS-API error (keytab missing or unreadable, wrong principal).
    pub fn new(cfg: &crate::config::Config) -> Result<Self, DirectoryError> {
        let server_cred = if cfg.gssproxy {
            GssServerCred::from_gssproxy(&cfg.service)?
        } else {
            GssServerCred::acquire(&cfg.service, &cfg.keytab)?
        };
        Ok(Self {
            cfg: cfg.clone(),
            enctypes: cfg.enctypes.iter().copied().map(Enctype).collect(),
            server_cred,
            keys: None,
            initiator: std::sync::Mutex::new(()),
        })
    }

    /// Serve the `keys` operation through `keys` (§18.5).
    pub fn serve_keys(&mut self, keys: std::sync::Arc<crate::keys::KeysBackend>) {
        self.keys = Some(keys);
    }

    fn host_dn(&self, fqdn: &str) -> String {
        format!(
            "fqdn={},cn=computers,cn=accounts,{}",
            dn_escape(fqdn),
            self.cfg.basedn
        )
    }

    /// `cn=<rdn>,cn=kuipa,cn=etc,<base>`: the daemon's own containers.
    fn kuipa_dn(&self, rdn: &str) -> String {
        format!("cn={rdn},cn=kuipa,cn=etc,{}", self.cfg.basedn)
    }

    fn masters_dn(&self) -> String {
        format!("cn=masters,cn=ipa,cn=etc,{}", self.cfg.basedn)
    }

    /// The IPA servers, from `cn=masters`.
    fn masters(&self, conn: &mut LdapConnection) -> Result<Vec<String>, DirectoryError> {
        let entries = conn.search(
            &self.masters_dn(),
            Scope::OneLevel,
            "(objectClass=*)",
            &["cn"],
        )?;
        Ok(entries
            .into_iter()
            .filter_map(|e| e.first("cn").map(str::to_owned))
            .collect())
    }

    fn connect(&self) -> Result<LdapConnection<Unbound>, DirectoryError> {
        Ok(LdapConnection::connect(
            &self.cfg.ldap_uri,
            Tls::Off,
            Some(Duration::from_secs(30)),
        )?)
    }

    /// A connection bound as the daemon itself.  Requests run on several
    /// threads; its ccache is private and used by one of them at a time.
    fn service_conn(&self) -> Result<LdapConnection, DirectoryError> {
        let _guard = crate::lock(&self.initiator);
        let conn = self.connect()?;
        if self.cfg.gssproxy {
            Ok(conn.bind(&Auth::Gssapi)?)
        } else {
            let cred = GssClientCred::from_client_keytab(
                &self.cfg.keytab,
                Some(&self.cfg.principal),
                Some("MEMORY:kuipad-service"),
            )?;
            Ok(conn.bind_with_s4u_cred(&cred)?)
        }
    }

    /// Accept a one-leg GSS-API token bound to `cb`: the principal, the
    /// binding the client's context derives too (§5.1), and the credential
    /// the caller delegated, if any.
    fn accept_kerberos(
        &self,
        token: &[u8],
        cb: &ChannelBinding,
    ) -> Result<(String, Vec<u8>, Option<GssClientCred>), DirectoryError> {
        Ok(kuipa_gssapi::accept_bound_delegated(
            &self.server_cred,
            token,
            cb,
            &kerberos_prf_input(cb),
            KERBEROS_BINDING_LEN,
        )?)
    }

    /// [`accept_kerberos`](Self::accept_kerberos) without the delegation.
    fn accept_bound(
        &self,
        token: &[u8],
        cb: &ChannelBinding,
    ) -> Result<(String, KerberosBinding), DirectoryError> {
        let (principal, derived, _) = self.accept_kerberos(token, cb)?;
        Ok((principal, KerberosBinding::new(&derived)?))
    }

    /// [`accept_bound`](Self::accept_bound), and, when the caller presented a
    /// ticket kuipad can delegate with, a connection bound with it (S4U2Proxy),
    /// as FreeIPA's API endpoints do. Without one (no delegation configured)
    /// the caller is impersonated by [`conn_as`](Self::conn_as) (S4U2Self),
    /// which cannot reach a user of a trusted realm: their KDC is not ours.
    fn accept_conn(
        &self,
        token: &[u8],
        cb: &ChannelBinding,
    ) -> Result<(String, KerberosBinding, Option<LdapConnection>), DirectoryError> {
        let (caller, derived, delegated) = self.accept_kerberos(token, cb)?;
        let binding = KerberosBinding::new(&derived)?;
        let conn = match delegated {
            Some(cred) => Some(self.connect()?.bind_with_s4u_cred(&cred)?),
            None => None,
        };
        Ok((caller, binding, conn))
    }

    /// A connection bound as `principal`, through constrained delegation.
    fn conn_as(&self, principal: &str) -> Result<LdapConnection, DirectoryError> {
        let cred = if self.cfg.gssproxy {
            let initiator = GssClientCred::from_ccache(kuipa_gssapi::Impersonation::Both)?;
            GssClientCred::impersonate(&initiator, principal)?
        } else {
            kuipa_gssapi::impersonate_with_server_cred(&self.server_cred, principal)?
        };
        Ok(self.connect()?.bind_with_s4u_cred(&cred)?)
    }

    fn enctypes(&self, requested: &[Enctype]) -> Result<Vec<Enctype>, DirectoryError> {
        let chosen: Vec<_> = requested
            .iter()
            .copied()
            .filter(|e| self.enctypes.contains(e))
            .collect();
        if chosen.is_empty() {
            return Err("no allowed enctype requested".into());
        }
        Ok(chosen)
    }

    /// Run the join extended operation; returns the principal name.
    fn join(conn: &mut LdapConnection, fqdn: &str) -> Result<String, DirectoryError> {
        let result = conn.extended_operation(JOIN_OID, Some(fqdn.as_bytes()))?;
        let value = result.value.ok_or("join returned no principal")?;
        Ok(String::from_utf8(value)?.trim_end_matches('\0').to_owned())
    }

    /// Generate new keys for `principal` on the server.
    fn new_keys(
        &self,
        conn: &mut LdapConnection,
        principal: &str,
        requested: &[Enctype],
    ) -> Result<Keytab, DirectoryError> {
        let request = getkeytab::encode_keys(principal, &self.enctypes(requested)?, None)?;
        let result = conn.extended_operation(KEYTAB_GET_OID, Some(request.as_ref()))?;
        let reply = result
            .controls
            .iter()
            .find(|(oid, _)| oid == KEYTAB_GET_OID)
            .ok_or("KEYTAB_GET returned no reply control")?;
        let reply = getkeytab::decode_reply(&reply.1)?;
        let timestamp = u32::try_from(tang_pqc::now()).unwrap_or(u32::MAX);
        Ok(reply.into_keytab(principal.parse()?, timestamp))
    }

    fn seals_dn(&self) -> String {
        self.kuipa_dn("seals")
    }

    fn seal_dn(&self, id: &SealId) -> String {
        format!("cn={id},{}", self.seals_dn())
    }

    /// A seal from its entry.
    fn seal_from(entry: &kuipa_ldap::SearchEntry) -> Result<Seal, DirectoryError> {
        let one = |attr: &str| -> Result<String, DirectoryError> {
            entry
                .first(attr)
                .map(str::to_owned)
                .ok_or_else(|| format!("seal entry {} has no {attr}", entry.dn).into())
        };
        let id = entry
            .dn
            .strip_prefix("cn=")
            .and_then(|r| r.split(',').next())
            .ok_or("seal entry without cn")?
            .parse()?;
        let devices = entry
            .values(SEAL_DEVICE_ATTR)
            .iter()
            .map(|d| serde_json::from_str::<Device>(d))
            .collect::<Result<_, _>>()?;
        let members =
            |attr: &str| Members::from_entries(entry.values(attr).iter().map(String::as_str));
        let state = match one(SEAL_STATE_ATTR)?.as_str() {
            "enabled" => State::Enabled,
            _ => State::Revoked,
        };
        Ok(Seal {
            id,
            owner: one(SEAL_OWNER_ATTR)?,
            name: one(SEAL_NAME_ATTR)?,
            policy: serde_json::from_str(&one(SEAL_POLICY_ATTR)?)?,
            managers: members(SEAL_MANAGER_ATTR),
            members: members(SEAL_MEMBER_ATTR),
            depositors: members(SEAL_DEPOSITOR_ATTR),
            devices,
            state,
            unlocks: Self::counts(entry, SEAL_UNLOCKS_ATTR)
                .iter()
                .map(|(_, n)| n)
                .sum(),
            session_keys: entry
                .values(SEAL_SESSION_KEY_ATTR)
                .iter()
                .map(|k| serde_json::from_str(k))
                .collect::<Result<_, _>>()?,
            bindings: entry.values(SEAL_BINDING_ATTR).to_vec(),
        })
    }

    /// The seals in the container that match `filter`.
    fn seals_matching(&self, filter: &str) -> Result<Vec<Seal>, DirectoryError> {
        let filter = format!("(&(objectClass={SEAL_CLASS}){filter})");
        let entries = self.service_conn()?.search_if_exists(
            &self.seals_dn(),
            Scope::OneLevel,
            &filter,
            SEAL_ATTRS,
        )?;
        entries.iter().map(Self::seal_from).collect()
    }

    /// Whether `nsAccountLock` is true.
    fn is_locked(entry: &SearchEntry) -> bool {
        entry
            .values("nsAccountLock")
            .iter()
            .any(|s| s.eq_ignore_ascii_case("true"))
    }

    /// The end of the entry's lease, when it has a valid one.
    fn lease_end(entry: &SearchEntry) -> Option<u64> {
        entry.first(LEASE_ATTR)?.parse().ok()
    }

    /// The per-server counts `<server> <n>` in `attr` of an entry.
    fn counts(entry: &kuipa_ldap::SearchEntry, attr: &str) -> Vec<(String, u64)> {
        entry
            .values(attr)
            .iter()
            .filter_map(|v| {
                let (server, n) = v.rsplit_once(' ')?;
                Some((server.to_owned(), n.parse().ok()?))
            })
            .collect()
    }

    /// Add one to `server`'s count in `attr` of the `class` entry `dn`,
    /// unless the total has reached `limit`; whether it did.  Only this
    /// server's value changes, so replicas never conflict: the total is the
    /// sum of every server's own count.
    fn bump(
        &self,
        dn: &str,
        class: &str,
        attr: &str,
        server: &str,
        limit: Option<u64>,
        missing: &str,
    ) -> Result<Use, DirectoryError> {
        let mut svc = self.service_conn()?;
        let entries = svc.search(dn, Scope::Base, &format!("(objectClass={class})"), &[attr])?;
        let entry = entries.first().ok_or(missing)?;
        let counts = Self::counts(entry, attr);
        if limit.is_some_and(|l| counts.iter().map(|(_, n)| n).sum::<u64>() >= l) {
            return Ok(Use::LimitReached);
        }
        let own = counts.iter().find(|(s, _)| s == server).map(|(_, n)| *n);
        let new = format!("{server} {}", own.unwrap_or(0) + 1);
        let mut mods = Vec::new();
        let old = own.map(|n| format!("{server} {n}"));
        if let Some(old) = &old {
            mods.push(Mod::delete(attr, [old]));
        }
        mods.push(Mod::add(attr, [&new]));
        svc.modify_s(dn, &mods)?;
        Ok(Use::Counted)
    }

    /// The `kind:name` values of who approves `seal`'s releases.
    fn approvers(seal: &Seal) -> Vec<String> {
        seal.policy
            .approvals
            .as_ref()
            .map(|a| a.from.entries())
            .unwrap_or_default()
    }

    fn release_dn(&self, seal: &SealId, id: &str) -> String {
        format!("cn={id},{}", self.seal_dn(seal))
    }

    /// A release request from its entry.
    fn release_from(entry: &kuipa_ldap::SearchEntry) -> Result<ReleaseRequest, DirectoryError> {
        let values = |attr: &str| entry.values(attr);
        let approval = |v: &String| v.parse::<Approval>().ok();
        let core = entry
            .first(RELEASE_REQUEST_ATTR)
            .ok_or_else(|| format!("release entry {} has no request", entry.dn))?;
        let mut request: ReleaseRequest = serde_json::from_str(core)?;
        request.approvals = values(RELEASE_APPROVAL_ATTR)
            .iter()
            .filter_map(approval)
            .collect();
        request.denied = values(RELEASE_DENIED_ATTR).iter().find_map(approval);
        request.uses = Self::counts(entry, RELEASE_USES_ATTR)
            .iter()
            .map(|(_, n)| n)
            .sum();
        Ok(request)
    }

    /// A seal's attributes as the directory stores them (everything but its
    /// owner, name and bindings), each with its values: the policy, the
    /// session keys and the devices as JSON.
    fn seal_values(seal: &Seal) -> Result<Vec<(&'static str, Vec<String>)>, DirectoryError> {
        Ok(vec![
            (SEAL_POLICY_ATTR, vec![serde_json::to_string(&seal.policy)?]),
            (SEAL_MANAGER_ATTR, seal.managers.entries()),
            (SEAL_MEMBER_ATTR, seal.members.entries()),
            (SEAL_DEPOSITOR_ATTR, seal.depositors.entries()),
            (SEAL_APPROVER_ATTR, Self::approvers(seal)),
            (
                SEAL_DEVICE_ATTR,
                seal.devices
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<_, _>>()?,
            ),
            (SEAL_STATE_ATTR, vec![state_name(seal.state).to_owned()]),
            (
                SEAL_SESSION_KEY_ATTR,
                seal.session_keys
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<_, _>>()?,
            ),
        ])
    }

    fn trusts_dn(&self) -> String {
        self.kuipa_dn("trusts")
    }

    /// The values of `attr` on the trusts entry.
    fn trust_values(&self, attr: &str) -> Result<Vec<String>, DirectoryError> {
        let entries = self.service_conn()?.search(
            &self.trusts_dn(),
            Scope::Base,
            "(objectClass=*)",
            &[attr],
        )?;
        Ok(entries
            .first()
            .map(|e| e.values(attr).to_vec())
            .unwrap_or_default())
    }

    /// The gid of the fallback primary group of the local Samba domain
    /// entry (`ipaNTFallbackPrimaryGroup`, as `ipasam` reads it), or 0
    /// where there is none (no AD trust installed).
    fn fallback_gid(&self, conn: &mut LdapConnection) -> Result<u32, DirectoryError> {
        let domains = conn.search(
            &self.cfg.basedn,
            Scope::Subtree,
            "(objectClass=ipaNTDomainAttrs)",
            &["ipaNTFallbackPrimaryGroup"],
        )?;
        let Some(group) = domains
            .iter()
            .find_map(|d| d.first("ipaNTFallbackPrimaryGroup"))
        else {
            return Ok(0);
        };
        let groups = conn.search(group, Scope::Base, "(objectClass=*)", &["gidNumber"])?;
        Ok(groups
            .first()
            .and_then(|g| g.first("gidNumber"))
            .ok_or("the fallback primary group has no gidNumber")?
            .parse()?)
    }

    /// The `NetBIOS` name of the local domain, as stored in its Samba domain
    /// entry (`ipaNTFlatName`, which an administrator may have chosen), or
    /// the one IPA would derive from the realm where there is no such entry.
    fn local_flat_name(&self, conn: &mut LdapConnection) -> Result<String, DirectoryError> {
        Ok(self
            .stored_flat_name(conn)?
            .unwrap_or_else(|| ipa_trust::make_netbios_name(&self.cfg.realm)))
    }

    fn stored_flat_name(
        &self,
        conn: &mut LdapConnection,
    ) -> Result<Option<String>, DirectoryError> {
        let domains = conn.search(
            &self.cfg.basedn,
            Scope::Subtree,
            "(objectClass=ipaNTDomainAttrs)",
            &["ipaNTFlatName"],
        )?;
        let Some(name) = domains.iter().find_map(|d| d.first("ipaNTFlatName")) else {
            return Ok(None);
        };
        if !kuipa_enroll::realm::is_netbios_name(name) {
            return Err(format!("ipaNTFlatName {name:?} is not a usable NetBIOS name").into());
        }
        Ok(Some(name.to_owned()))
    }

    /// Create the TDO at `dn`; one that exists (a renewed trust) has its
    /// attributes replaced and its missing object classes added, as
    /// FreeIPA's `_upsert_tdo` does.
    fn upsert_tdo(
        conn: &mut LdapConnection,
        dn: &str,
        attrs: &ipa_trust::Attrs,
    ) -> Result<(), DirectoryError> {
        let added: Vec<_> = attrs.iter().map(|(n, v)| Attr::new(n, v)).collect();
        match conn.add_s(dn, &added) {
            Err(e) if e.code() == Some(ALREADY_EXISTS) => {}
            r => return Ok(r?),
        }
        let entries = conn.search(
            dn,
            Scope::Base,
            "(objectClass=*)",
            &["objectClass", "ipaNTTrustDirection"],
        )?;
        let entry = entries.first().ok_or("existing trust disappeared")?;
        let expected = attrs
            .iter()
            .find(|(name, _)| *name == "ipaNTTrustDirection")
            .and_then(|(_, values)| values.first())
            .ok_or("missing trust direction")?;
        if entry.first("ipaNTTrustDirection").map(str::as_bytes) != Some(expected.as_slice()) {
            return Err("delete the existing trust before changing its direction".into());
        }
        let have: Vec<String> = entry
            .values("objectClass")
            .iter()
            .map(|c| c.to_lowercase())
            .collect();
        let mut mods = Vec::new();
        for (name, values) in attrs {
            if *name == "objectClass" {
                for class in values {
                    let known = have.contains(&String::from_utf8_lossy(class).to_lowercase());
                    if !known {
                        mods.push(Mod::add(name, [class]));
                    }
                }
            } else {
                mods.push(Mod::replace(name, values));
            }
        }
        Ok(conn.modify_s(dn, &mods)?)
    }

    /// Add the cross-realm principal `p` as a child of the TDO `tdo_dn`
    /// and (re)set its keys from `password`.  An existing principal (a
    /// renewed trust) gets a missing alias and its flags, as FreeIPA's
    /// `_upsert_principal` does.
    fn cross_realm_principal(
        &self,
        conn: &mut LdapConnection,
        tdo_dn: &str,
        p: &ipa_trust::TrustPrincipal,
        password: &[u8],
    ) -> Result<(), DirectoryError> {
        let dn = format!("krbprincipalname={},{tdo_dn}", dn_escape(&p.name));
        let attrs = ipa_trust::principal_attrs(p, &self.cfg.basedn);
        let added: Vec<_> = attrs.iter().map(|(n, v)| Attr::new(n, v)).collect();
        match conn.add_s(&dn, &added) {
            Err(e) if e.code() == Some(ALREADY_EXISTS) => {
                let have =
                    conn.search(&dn, Scope::Base, "(objectClass=*)", &["krbPrincipalName"])?;
                let mut mods = Vec::new();
                if let Some(alias) = &p.alias
                    && !have
                        .first()
                        .is_some_and(|e| e.values("krbPrincipalName").contains(alias))
                {
                    mods.push(Mod::add("krbPrincipalName", [alias]));
                }
                if p.disabled {
                    mods.push(Mod::replace(
                        "krbTicketFlags",
                        [ipa_trust::KRB_DISALLOW_ALL_TIX],
                    ));
                }
                if !mods.is_empty() {
                    conn.modify_s(&dn, &mods)?;
                }
            }
            r => r?,
        }
        let request = getkeytab::encode_keys(&p.name, &self.enctypes, Some(password))?;
        conn.extended_operation(KEYTAB_GET_OID, Some(request.as_ref()))?;
        Ok(())
    }

    fn host_principal(&self, fqdn: &str) -> String {
        Principal::host(fqdn, &self.cfg.realm).to_string()
    }

    fn rekey_host(
        &self,
        fqdn: &str,
        caller: &str,
        enctypes: &[Enctype],
    ) -> Result<Keytab, DirectoryError> {
        let host = self.host_principal(fqdn);
        if caller != host {
            return Err(format!("{caller} may not rekey {host}").into());
        }
        let mut conn = self.conn_as(caller)?;
        let keytab = self.new_keys(&mut conn, &host, enctypes)?;
        let dn = self.host_dn(fqdn);
        let mut svc = self.service_conn()?;
        let entry = svc.search(&dn, Scope::Base, "(objectClass=*)", &[STAGED_ATTR])?;
        if entry.first().is_some_and(|e| e.has(STAGED_ATTR)) {
            svc.modify_s(
                &dn,
                &[
                    Mod::remove(STAGED_ATTR),
                    Mod::remove("krbPrincipalExpiration"),
                ],
            )?;
            tracing::info!("first contact: {host} unstaged");
        }
        match svc.modify_s(&dn, &[Mod::remove("userPassword")]) {
            Ok(()) => tracing::info!("first contact: {host}'s OTP consumed"),
            Err(e) if e.code() == Some(NO_SUCH_ATTRIBUTE) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(keytab)
    }

    /// The entry of `principal`, with `attrs`: a host's by its FQDN, any
    /// other principal's (services, users) by name under `cn=accounts`.
    fn principal_entry(
        &self,
        conn: &mut LdapConnection,
        principal: &Principal,
        attrs: &[&str],
    ) -> Result<Option<SearchEntry>, DirectoryError> {
        if principal.realm() != self.cfg.realm {
            // A user of a trusted realm is the ID override in the default
            // trust view that FreeIPA's SASL mapping binds them to
            // (71-idviews-sasl-mapping.update): groups and permissions are the
            // override's. AD holds their lock state. Only users: a trusted
            // realm's host or service is not an IPA host or service of the
            // same name.
            if principal.components().len() != 1 {
                return Ok(None);
            }
            let entries = conn.search(
                &format!(
                    "cn=default trust view,cn=views,cn=accounts,{}",
                    self.cfg.basedn
                ),
                Scope::OneLevel,
                &format!(
                    "(&(ipaOriginalUid={})(objectClass=ipaUserOverride))",
                    filter_escape(&principal.to_string())
                ),
                attrs,
            )?;
            return Ok(entries.into_iter().next());
        }
        if let [service, fqdn] = principal.components()
            && service == "host"
        {
            let entries = conn.search(
                &self.host_dn(fqdn),
                Scope::Base,
                "(objectClass=ipaHost)",
                attrs,
            )?;
            return Ok(entries.into_iter().next());
        }
        let name = principal.to_string();
        let entries = conn.search(
            &format!("cn=accounts,{}", self.cfg.basedn),
            Scope::Subtree,
            &or_filter(&["krbPrincipalName", "krbCanonicalName"], [&name]).unwrap_or_default(),
            attrs,
        )?;
        Ok(entries.into_iter().next())
    }

    /// [`principal_entry`](Self::principal_entry) for a write of the
    /// daemon's own attributes: the entry gets `ipaKUPrincipalEscrow` first
    /// if it lacks it (users and trusted realms' ID overrides start without),
    /// as the schema and the daemon's ACI require.
    fn escrow_entry(
        &self,
        conn: &mut LdapConnection,
        principal: &Principal,
        attrs: &[&str],
    ) -> Result<SearchEntry, DirectoryError> {
        let mut want = attrs.to_vec();
        want.push("objectClass");
        let entry = self
            .principal_entry(conn, principal, &want)?
            .ok_or_else(|| format!("no entry for {principal}"))?;
        let has = entry
            .values("objectClass")
            .iter()
            .any(|c| c.eq_ignore_ascii_case(ESCROW_CLASS));
        if !has {
            conn.modify_s(&entry.dn, &[Mod::add("objectClass", [ESCROW_CLASS])])?;
        }
        Ok(entry)
    }
}

impl LdapDirectory {
    /// A realm-wide JSON setting: attribute `attr` of
    /// `cn=<name>,cn=kuipa,cn=etc`; none without the entry or the value.
    fn realm_setting<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        attr: &str,
    ) -> Result<Option<T>, DirectoryError> {
        let dn = self.kuipa_dn(name);
        let entries =
            self.service_conn()?
                .search_if_exists(&dn, Scope::Base, "(objectClass=*)", &[attr])?;
        match entries.first().and_then(|e| e.first(attr)) {
            Some(json) => Ok(Some(serde_json::from_str(json)?)),
            None => Ok(None),
        }
    }
}

impl Directory for LdapDirectory {
    fn domain_level(&self) -> Result<u32, DirectoryError> {
        let entries = self.service_conn()?.search(
            &format!("cn=Domain Level,cn=ipa,cn=etc,{}", self.cfg.basedn),
            Scope::Base,
            "(objectClass=*)",
            &["ipaDomainLevel"],
        )?;
        domain_level_from(&entries)
    }

    fn join_with_otp(
        &self,
        fqdn: &str,
        otp: &[u8],
        enctypes: &[Enctype],
    ) -> Result<Keytab, DirectoryError> {
        let mut conn = self.connect()?.bind(&Auth::Simple {
            bind_dn: self.host_dn(fqdn),
            password: SecretBuf::from_slice(otp),
        })?;
        let principal = Self::join(&mut conn, fqdn)?;
        self.new_keys(&mut conn, &principal, enctypes)
    }

    fn join_with_gss(
        &self,
        fqdn: &str,
        token: &[u8],
        cb: &ChannelBinding,
        enctypes: &[Enctype],
    ) -> Result<(Keytab, KerberosBinding), DirectoryError> {
        let (caller, binding, presented) = self.accept_conn(token, cb)?;
        if caller == self.host_principal(fqdn) {
            return Ok((self.rekey_host(fqdn, &caller, enctypes)?, binding));
        }
        let mut conn = presented.map_or_else(|| self.conn_as(&caller), Ok)?;
        let principal = Self::join(&mut conn, fqdn)?;
        Ok((self.new_keys(&mut conn, &principal, enctypes)?, binding))
    }

    fn rekey_with_gss(
        &self,
        fqdn: &str,
        token: &[u8],
        cb: &ChannelBinding,
        enctypes: &[Enctype],
    ) -> Result<(Keytab, KerberosBinding), DirectoryError> {
        let (caller, binding) = self.accept_bound(token, cb)?;
        Ok((self.rekey_host(fqdn, &caller, enctypes)?, binding))
    }

    fn stage_with_gss(
        &self,
        fqdn: &str,
        token: &[u8],
        cb: &ChannelBinding,
        enctypes: &[Enctype],
        staged: &Staged,
    ) -> Result<(Keytab, KerberosBinding), DirectoryError> {
        let (caller, binding, presented) = self.accept_conn(token, cb)?;
        let mut conn = presented.map_or_else(|| self.conn_as(&caller), Ok)?;
        let host = self.host_principal(fqdn);
        // The host entry must exist (ipa host-add); joining it records
        // enrolledBy and sets the principal name, as ipa-join does.
        let principal = Self::join(&mut conn, fqdn).unwrap_or(host);
        let keytab = self.new_keys(&mut conn, &principal, enctypes)?;
        let record = serde_json::json!({
            "not_after": staged.not_after,
            "recipient": staged.recipient.map(|t| t.to_string()),
        })
        .to_string();
        let expiration = ldap_time(staged.not_after, "staging expiration")?;
        conn.modify_s(
            &self.host_dn(fqdn),
            &[
                Mod::replace(STAGED_ATTR, [&record]),
                Mod::replace("krbPrincipalExpiration", [&expiration]),
            ],
        )?;
        tracing::info!("{caller} staged {principal} until {expiration}");
        Ok((keytab, binding))
    }

    fn register_escrow(
        &self,
        principal: &Principal,
        bindings: &[kuipa_enroll::escrow::BindingHash],
    ) -> Result<(), DirectoryError> {
        let mut svc = self.service_conn()?;
        let entry = self.escrow_entry(&mut svc, principal, &[])?;
        let values: Vec<&[u8]> = bindings
            .iter()
            .map(kuipa_enroll::merkle::Hash::as_bytes)
            .collect();
        svc.modify_s(&entry.dn, &[Mod::replace(ESCROW_ATTR, values)])?;
        Ok(())
    }

    fn escrow_allowed(
        &self,
        principal: &Principal,
        kind: Kind,
        binding: &kuipa_enroll::escrow::BindingHash,
    ) -> Result<bool, DirectoryError> {
        let attr = match kind {
            Kind::Keytab => ESCROW_ATTR,
            Kind::File => ESCROW_FILE_ATTR,
        };
        let Some(entry) = self.principal_entry(
            &mut self.service_conn()?,
            principal,
            &[attr, "nsAccountLock"],
        )?
        else {
            return Ok(false);
        };
        let locked = Self::is_locked(&entry);
        let registered = entry
            .bin_attrs
            .get(&attr.to_lowercase())
            .is_some_and(|v| v.iter().any(|b| b.as_slice() == binding.as_bytes()));
        Ok(!locked && registered)
    }

    fn register_with_gss(
        &self,
        params: &RegisterParams,
        bindings: &[kuipa_enroll::escrow::BindingHash],
        token: &[u8],
        cb: &ChannelBinding,
    ) -> Result<KerberosBinding, DirectoryError> {
        let (caller, binding) = self.accept_bound(token, cb)?;
        let principal = &params.principal;
        if caller != principal.to_string() {
            return Err(
                format!("{caller} may not register escrow bindings for {principal}").into(),
            );
        }
        let mut svc = self.service_conn()?;
        let entry = self.escrow_entry(&mut svc, principal, &[])?;
        let values: Vec<&[u8]> = bindings
            .iter()
            .map(kuipa_enroll::merkle::Hash::as_bytes)
            .collect();
        match params.kind {
            Kind::Keytab => {
                svc.modify_s(&entry.dn, &[Mod::replace(ESCROW_ATTR, values)])?;
            }
            Kind::File => {
                // One value at a time: a binding already gone is no error.
                for old in &params.retire {
                    match svc.modify_s(
                        &entry.dn,
                        &[Mod::delete(ESCROW_FILE_ATTR, [old.as_bytes()])],
                    ) {
                        Ok(()) => {}
                        Err(e) if e.code() == Some(NO_SUCH_ATTRIBUTE) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                if !values.is_empty() {
                    svc.modify_s(&entry.dn, &[Mod::add(ESCROW_FILE_ATTR, values)])?;
                }
            }
        }
        tracing::info!(
            "{principal} registered {} {:?} escrow binding(s), retired {}",
            bindings.len(),
            params.kind,
            params.retire.len()
        );
        Ok(binding)
    }

    fn ca_certificates(&self) -> Result<Vec<Vec<u8>>, DirectoryError> {
        let out = synta_certificate::pem_to_der(&std::fs::read(&self.cfg.ca_file)?);
        if out.is_empty() {
            return Err(format!("no certificates in {}", self.cfg.ca_file).into());
        }
        Ok(out)
    }

    fn servers(&self) -> Result<Vec<String>, DirectoryError> {
        self.masters(&mut self.service_conn()?)
    }

    fn topology_peers(&self, hostname: &str) -> Result<Vec<String>, DirectoryError> {
        let hostname = hostname.to_ascii_lowercase();
        let base = format!("cn=topology,cn=ipa,cn=etc,{}", self.cfg.basedn);
        let filter = format!(
            "(&(objectClass=ipaReplTopoSegment){})",
            or_filter(
                &["ipaReplTopoSegmentLeftNode", "ipaReplTopoSegmentRightNode"],
                [&hostname]
            )
            .unwrap_or_default()
        );
        let entries = self.service_conn()?.search(
            &base,
            Scope::Subtree,
            &filter,
            &["ipaReplTopoSegmentLeftNode", "ipaReplTopoSegmentRightNode"],
        )?;
        let mut peers = Vec::new();
        for entry in entries {
            let left = entry.first("ipaReplTopoSegmentLeftNode");
            let right = entry.first("ipaReplTopoSegmentRightNode");
            let peer = match (left, right) {
                (Some(left), Some(right)) if left.eq_ignore_ascii_case(&hostname) => Some(right),
                (Some(left), Some(right)) if right.eq_ignore_ascii_case(&hostname) => Some(left),
                _ => None,
            };
            if let Some(peer) =
                peer.filter(|peer| !peer.is_empty() && !peer.eq_ignore_ascii_case(&hostname))
            {
                peers.push(peer.to_ascii_lowercase());
            }
        }
        peers.sort();
        peers.dedup();
        Ok(peers)
    }

    fn accept_peer(&self, token: &[u8], cb: &ChannelBinding) -> Result<String, DirectoryError> {
        match kuipa_gssapi::accept_token(&self.server_cred, token, Some(cb))? {
            AcceptStep::Complete { principal, .. } => Ok(principal),
            AcceptStep::Continue { .. } => Err("GSS-API exchange needs more than one token".into()),
        }
    }

    fn accept_user(&self, token: &[u8], cb: &ChannelBinding) -> Result<Accepted, DirectoryError> {
        let (principal, binding) = self.accept_bound(token, cb)?;
        Ok(Accepted {
            principal,
            binding,
            // The PAC's delegation info is not read yet.
            transited: None,
        })
    }

    fn fetch_key(
        &self,
        principal: &Principal,
        fetch: &kuipa_enroll::keys::KeysFetch,
    ) -> Result<Vec<u8>, DirectoryError> {
        let Some(crate::keys::KeysBackend::Local(keys)) = self.keys.as_deref() else {
            return Err("the keys operation is not configured".into());
        };
        // The policy check runs against LDAP before any handler does
        // (§18.2): the server list (`cn=masters`) and, for the CA-only
        // namespaces, the enabled CA role on the caller's own entry.
        let mut conn = self.service_conn()?;
        let masters = self.masters(&mut conn)?;
        let base = self.masters_dn();
        let needs_ca = matches!(
            fetch.namespace,
            kuipa_enroll::keys::Namespace::CaWrapped | kuipa_enroll::keys::Namespace::LwcaStore
        );
        let ca_servers: Vec<String> = if needs_ca {
            // `cn=CA,cn=<master>,cn=masters,…` with
            // `ipaConfigString=enabledService`: the masters with an
            // enabled CA.
            conn.search(
                &base,
                Scope::Subtree,
                "(&(cn=CA)(ipaConfigString=enabledService))",
                &[],
            )?
            .iter()
            .filter_map(|e| master_of(&e.dn, &base))
            .collect()
        } else {
            Vec::new()
        };
        let policy = kuipa_enroll::keys::KeysPolicy {
            servers: masters,
            ca_servers,
        };
        if let Some(reason) = policy.check(principal, fetch.namespace) {
            crate::keys::audit(&format!(
                "DENIED: {principal} asked for {}/{}: {reason}",
                fetch.namespace.label(),
                fetch.nickname
            ));
            return Err(reason.into());
        }
        let answer = keys.fetch(fetch)?;
        crate::keys::audit(&format!(
            "ALLOWED: {principal} fetched {}/{}",
            fetch.namespace.label(),
            fetch.nickname
        ));
        Ok(answer.value)
    }

    fn fetch_key_via_broker(
        &self,
        token: &[u8],
        cb: &ChannelBinding,
        fetch: &kuipa_enroll::keys::KeysFetch,
    ) -> Result<Option<BrokeredKey>, DirectoryError> {
        let Some(crate::keys::KeysBackend::Broker(broker)) = self.keys.as_deref() else {
            return Ok(None);
        };
        let answer = broker.fetch(fetch, token, cb)?;
        Ok(Some(BrokeredKey {
            principal: answer.principal,
            binding: KerberosBinding::new(&answer.binding)?,
            value: answer.value,
        }))
    }

    fn seal_limits(&self) -> Result<Limits, DirectoryError> {
        Ok(self
            .realm_setting("seal-limits", SEAL_LIMITS_ATTR)?
            .unwrap_or_default())
    }

    fn recovery_settings(&self) -> Result<Option<RecoverySettings>, DirectoryError> {
        self.realm_setting("recovery", RECOVERY_ATTR)
    }

    fn passkeys(&self, principal: &Principal) -> Result<UserPasskeys, DirectoryError> {
        let mut conn = self.service_conn()?;
        let values = self
            .principal_entry(&mut conn, principal, &["ipaPassKey"])?
            .map(|e| e.values("ipaPassKey").to_vec())
            .unwrap_or_default();
        // `ipa passkeyconfig`: user verification is required unless
        // turned off, as FreeIPA and SSSD default to.
        let dn = format!("cn=passkeyconfig,cn=etc,{}", self.cfg.basedn);
        let user_verification = match conn.search(
            &dn,
            Scope::Base,
            "(objectClass=*)",
            &["ipaRequireUserVerification"],
        ) {
            Ok(entries) => entries
                .first()
                .and_then(|e| e.first("ipaRequireUserVerification"))
                .is_none_or(|v| !v.eq_ignore_ascii_case("false")),
            Err(e) if e.code() == Some(NO_SUCH_OBJECT) => true,
            Err(e) => return Err(e.into()),
        };
        Ok(UserPasskeys {
            values,
            user_verification,
        })
    }

    fn voucher_settings(
        &self,
    ) -> Result<Option<kuipa_enroll::voucher::VoucherSettings>, DirectoryError> {
        self.realm_setting("vouchers", VOUCHERS_ATTR)
    }

    fn principal_lease(&self, principal: &Principal) -> Result<Option<u64>, DirectoryError> {
        let Some(entry) =
            self.principal_entry(&mut self.service_conn()?, principal, &[LEASE_ATTR])?
        else {
            return Ok(None);
        };
        Ok(Self::lease_end(&entry))
    }

    fn purge_leases(&self, before: u64) -> Result<Vec<String>, DirectoryError> {
        let mut conn = self.service_conn()?;
        let base = format!("cn=computers,cn=accounts,{}", self.cfg.basedn);
        // Every leased host also has a hex voucher salt, and any salt is >= 0.
        // Do not search by the lease itself: on its first use of an index with
        // an ordering rule, 389-ds holds the index lock while it waits for the
        // write transaction, and deadlocks with a write that needs that lock.
        let joined = conn.search(
            &base,
            Scope::OneLevel,
            &format!("({VOUCHER_SPENT_ATTR}>=0)"),
            &["fqdn", LEASE_ATTR],
        )?;
        let mut gone = Vec::new();
        for entry in joined {
            if Self::lease_end(&entry).is_some_and(|end| end < before) {
                // The entry carries its keys and escrow bindings; the
                // directory's referential integrity drops its group
                // memberships.  Only entries with a lease, which only the
                // daemon sets, are removed.
                conn.delete_s(&entry.dn)?;
                let fqdn = entry.first("fqdn").unwrap_or(&entry.dn).to_owned();
                tracing::info!("the lease of {fqdn} ended: host removed");
                gone.push(fqdn);
            }
        }
        // Spent records outlive their host, but not their voucher.
        let spent_base = self.kuipa_dn("vouchers");
        let records = conn.search_if_exists(
            &spent_base,
            Scope::OneLevel,
            &format!("(objectClass={SPENT_CLASS})"),
            &[LEASE_ATTR],
        )?;
        for record in records {
            if Self::lease_end(&record).is_some_and(|end| end < before) {
                conn.delete_s(&record.dn)?;
            }
        }
        Ok(gone)
    }

    fn sign_policy(&self) -> Result<kuipa_enroll::sign::SignPolicy, DirectoryError> {
        // No policy entry: no purpose, so nobody signs.
        Ok(self
            .realm_setting("sign-policy", SIGN_POLICY_ATTR)?
            .unwrap_or_default())
    }

    fn principal_groups(&self, principal: &Principal) -> Result<Vec<String>, DirectoryError> {
        let Some(entry) =
            self.principal_entry(&mut self.service_conn()?, principal, &["memberOf"])?
        else {
            return Ok(Vec::new());
        };
        // `memberOf` lists the groups' DNs, indirect membership included;
        // a group is named by its `cn`.
        Ok(entry
            .values("memberOf")
            .iter()
            .filter_map(|dn| {
                let rdn = dn.split(',').next()?;
                let (attr, value) = rdn.split_once('=')?;
                attr.trim()
                    .eq_ignore_ascii_case("cn")
                    .then(|| value.trim().to_owned())
            })
            .collect())
    }
    fn seal_admin(&self, principal: &Principal) -> Result<bool, DirectoryError> {
        let mut conn = self.service_conn()?;
        let Some(entry) = self.principal_entry(&mut conn, principal, &["memberOf"])? else {
            return Ok(false);
        };
        let privilege = format!(
            "cn=KUIPA Seal Administrators,cn=privileges,cn=pbac,{}",
            self.cfg.basedn
        );
        let membership = or_filter(
            &["member"],
            std::iter::once(&entry.dn).chain(entry.values("memberOf")),
        )
        .ok_or("no member DN")?;
        Ok(!conn
            .search(&privilege, Scope::Base, &membership, &["1.1"])?
            .is_empty())
    }

    fn seal_add(&self, seal: &Seal) -> Result<(), DirectoryError> {
        let values = Self::seal_values(seal)?;
        let id = seal.id.to_string();
        let mut attrs = vec![
            Attr::new("objectClass", ["top", SEAL_CLASS]),
            Attr::new("cn", [&id]),
            Attr::new(SEAL_OWNER_ATTR, [&seal.owner]),
            Attr::new(SEAL_NAME_ATTR, [&seal.name]),
        ];
        attrs.extend(
            values
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(attr, v)| Attr::new(attr, v)),
        );
        self.service_conn()?
            .add_s(&self.seal_dn(&seal.id), &attrs)?;
        tracing::info!("{} created seal {id} ({})", seal.owner, seal.name);
        Ok(())
    }

    fn seal_get(&self, id: &SealId) -> Result<Option<Seal>, DirectoryError> {
        let entries = self.service_conn()?.search_if_exists(
            &self.seal_dn(id),
            Scope::Base,
            &format!("(objectClass={SEAL_CLASS})"),
            SEAL_ATTRS,
        )?;
        entries.first().map(Self::seal_from).transpose()
    }

    fn seal_update(&self, seal: &Seal) -> Result<(), DirectoryError> {
        let values = Self::seal_values(seal)?;
        let mut mods: Vec<Mod> = values
            .iter()
            .map(|(attr, v)| Mod::replace(attr, v))
            .collect();
        mods.push(Mod::replace(SEAL_BINDING_ATTR, &seal.bindings));
        self.service_conn()?
            .modify_s(&self.seal_dn(&seal.id), &mods)?;
        tracing::info!(
            "updated seal {} ({}) owned by {}: {}, {} device(s)",
            seal.id,
            seal.name,
            seal.owner,
            state_name(seal.state),
            seal.devices.len()
        );
        Ok(())
    }

    fn seals_of(&self, owner: &Principal) -> Result<Vec<Seal>, DirectoryError> {
        self.seals_matching(&format!(
            "({SEAL_OWNER_ATTR}={})",
            filter_escape(&owner.to_string())
        ))
    }

    fn seals_shared_with(
        &self,
        principal: &Principal,
        groups: &[String],
    ) -> Result<Vec<Seal>, DirectoryError> {
        let entries = Members::matching_entries(principal, groups);
        let Some(filter) = or_filter(
            &[SEAL_MANAGER_ATTR, SEAL_MEMBER_ATTR, SEAL_DEPOSITOR_ATTR],
            &entries,
        ) else {
            return Ok(Vec::new());
        };
        self.seals_matching(&filter)
    }

    fn deposit_add(&self, deposit: &Deposit) -> Result<(), DirectoryError> {
        let data = serde_json::to_string(deposit)?;
        self.service_conn()?.add_s(
            &format!("cn={},{}", deposit.id, self.seal_dn(&deposit.seal)),
            &[
                Attr::new("objectClass", ["top", DEPOSIT_CLASS]),
                Attr::new("cn", [&deposit.id]),
                Attr::new(DEPOSIT_ATTR, [&data]),
            ],
        )?;
        Ok(())
    }

    fn deposits(&self, id: &SealId) -> Result<Vec<Deposit>, DirectoryError> {
        let entries = self.service_conn()?.search_if_exists(
            &self.seal_dn(id),
            Scope::OneLevel,
            &format!("(objectClass={DEPOSIT_CLASS})"),
            &[DEPOSIT_ATTR],
        )?;
        entries
            .iter()
            .filter_map(|e| e.first(DEPOSIT_ATTR))
            .map(|v| Ok(serde_json::from_str(v)?))
            .collect()
    }

    fn deposit_remove(&self, id: &SealId, deposit: &str) -> Result<(), DirectoryError> {
        self.service_conn()?
            .delete_s(&format!("cn={deposit},{}", self.seal_dn(id)))?;
        Ok(())
    }

    fn device_escrow_set(
        &self,
        principal: &Principal,
        escrow: &DeviceEscrow,
    ) -> Result<(), DirectoryError> {
        let mut svc = self.service_conn()?;
        let entry = self.escrow_entry(&mut svc, principal, &[DEVICE_ESCROW_ATTR])?;
        // That device's escrow of this kind goes, the others stay: one
        // device may hold a recovery code and a shard blob at once.
        let old: Vec<&String> = entry
            .values(DEVICE_ESCROW_ATTR)
            .iter()
            .filter(|v| {
                serde_json::from_str::<DeviceEscrow>(v)
                    .is_ok_and(|e| e.device == escrow.device && e.kind == escrow.kind)
            })
            .collect();
        let new = serde_json::to_string(escrow)?;
        let mut mods = Vec::new();
        if !old.is_empty() {
            mods.push(Mod::delete(DEVICE_ESCROW_ATTR, old));
        }
        mods.push(Mod::add(DEVICE_ESCROW_ATTR, [&new]));
        svc.modify_s(&entry.dn, &mods)?;
        Ok(())
    }

    fn device_escrows(&self, principal: &Principal) -> Result<Vec<DeviceEscrow>, DirectoryError> {
        let Some(entry) =
            self.principal_entry(&mut self.service_conn()?, principal, &[DEVICE_ESCROW_ATTR])?
        else {
            return Ok(Vec::new());
        };
        Ok(entry
            .values(DEVICE_ESCROW_ATTR)
            .iter()
            .filter_map(|v| serde_json::from_str(v).ok())
            .collect())
    }

    fn shards_replace(
        &self,
        principal: &Principal,
        rows: &[DeviceEscrow],
    ) -> Result<(), DirectoryError> {
        let mut svc = self.service_conn()?;
        let entry = self.escrow_entry(&mut svc, principal, &[DEVICE_ESCROW_ATTR])?;
        // The whole old set goes, keyed rows and code escrows of other
        // kinds stay.
        let old: Vec<&String> = entry
            .values(DEVICE_ESCROW_ATTR)
            .iter()
            .filter(|v| {
                serde_json::from_str::<DeviceEscrow>(v)
                    .is_ok_and(|e| e.kind == EscrowKind::Shards || e.kind == EscrowKind::ShardsKey)
            })
            .collect();
        let mut mods = Vec::new();
        if !old.is_empty() {
            mods.push(Mod::delete(DEVICE_ESCROW_ATTR, old));
        }
        let new: Vec<String> = rows
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()?;
        for value in &new {
            mods.push(Mod::add(DEVICE_ESCROW_ATTR, [value]));
        }
        svc.modify_s(&entry.dn, &mods)?;
        Ok(())
    }

    fn seals_approved_by(
        &self,
        principal: &Principal,
        groups: &[String],
    ) -> Result<Vec<Seal>, DirectoryError> {
        let entries = Members::matching_entries(principal, groups);
        let Some(filter) = or_filter(&[SEAL_APPROVER_ATTR], &entries) else {
            return Ok(Vec::new());
        };
        self.seals_matching(&filter)
    }

    fn release_add(&self, request: &ReleaseRequest) -> Result<(), DirectoryError> {
        // What the directory adds later is kept in attributes of its own.
        let core = serde_json::to_string(&request.core())?;
        self.service_conn()?.add_s(
            &self.release_dn(&request.seal, &request.id),
            &[
                Attr::new("objectClass", ["top", RELEASE_CLASS]),
                Attr::new("cn", [&request.id]),
                Attr::new(RELEASE_REQUEST_ATTR, [&core]),
            ],
        )?;
        Ok(())
    }

    fn releases(&self, id: &SealId) -> Result<Vec<ReleaseRequest>, DirectoryError> {
        let entries = self.service_conn()?.search_if_exists(
            &self.seal_dn(id),
            Scope::OneLevel,
            &format!("(objectClass={RELEASE_CLASS})"),
            &[
                RELEASE_REQUEST_ATTR,
                RELEASE_APPROVAL_ATTR,
                RELEASE_DENIED_ATTR,
                RELEASE_USES_ATTR,
            ],
        )?;
        entries.iter().map(Self::release_from).collect()
    }

    fn release_mark(
        &self,
        id: &SealId,
        request: &str,
        approval: &Approval,
        mark: Mark,
    ) -> Result<(), DirectoryError> {
        let value = approval.to_string();
        let attr = if mark == Mark::Deny {
            RELEASE_DENIED_ATTR
        } else {
            RELEASE_APPROVAL_ATTR
        };
        // Added, never replaced: replicas merge what different servers add.
        self.service_conn()?
            .modify_s(&self.release_dn(id, request), &[Mod::add(attr, [&value])])?;
        Ok(())
    }

    fn release_use(
        &self,
        id: &SealId,
        request: &str,
        server: &str,
        limit: u64,
    ) -> Result<Use, DirectoryError> {
        self.bump(
            &self.release_dn(id, request),
            RELEASE_CLASS,
            RELEASE_USES_ATTR,
            server,
            Some(limit),
            "no such release request",
        )
    }

    fn seal_unlock(
        &self,
        id: &SealId,
        server: &str,
        limit: Option<u64>,
    ) -> Result<Use, DirectoryError> {
        self.bump(
            &self.seal_dn(id),
            SEAL_CLASS,
            SEAL_UNLOCKS_ATTR,
            server,
            limit,
            "no such seal",
        )
    }

    fn escrow_servers(&self) -> Result<Vec<(String, tang_pqc::ExchangeKey)>, DirectoryError> {
        let base = self.masters_dn();
        let entries = self.service_conn()?.search(
            &base,
            Scope::OneLevel,
            &format!("({SERVER_ESCROW_KEY_ATTR}=*)"),
            &["cn", SERVER_ESCROW_KEY_ATTR],
        )?;
        Ok(entries
            .iter()
            .filter_map(|e| {
                let server = e.first("cn")?.to_owned();
                let value = e.first(SERVER_ESCROW_KEY_ATTR)?;
                let (alg, key) = value.split_once(' ')?;
                let key = tang_pqc::ExchangeKey::from_bytes(
                    tang_pqc::KemAlg::from_id(alg.parse().ok()?).ok()?,
                    &tang_pqc::b64::decode(key).ok()?,
                )
                .ok()?;
                Some((server, key))
            })
            .collect())
    }

    fn publish_escrow_key(
        &self,
        server: &str,
        key: &tang_pqc::ExchangeKey,
    ) -> Result<(), DirectoryError> {
        let dn = format!("cn={},{}", dn_escape(server), self.masters_dn());
        let value = format!(
            "{} {}",
            key.alg().id(),
            tang_pqc::b64::encode(key.as_bytes())
        );
        self.service_conn()?
            .modify_s(&dn, &[Mod::replace(SERVER_ESCROW_KEY_ATTR, [&value])])?;
        tracing::info!("published {server}'s escrow key {}", key.kid());
        Ok(())
    }

    fn principal_locked(&self, principal: &Principal) -> Result<bool, DirectoryError> {
        let Some(entry) =
            self.principal_entry(&mut self.service_conn()?, principal, &["nsAccountLock"])?
        else {
            return Ok(true);
        };
        Ok(Self::is_locked(&entry))
    }

    fn spend_voucher(
        &self,
        salt: &[u8; 32],
        fqdn: &str,
        redeemer: &str,
        not_after: u64,
    ) -> Result<(), DirectoryError> {
        let mut conn = self.service_conn()?;
        let spent = native_ossl::util::hex_encode(salt);
        // A host that an earlier join made with this salt: the voucher is used.
        if !self.hosts_with_salt(&mut conn, &spent)?.is_empty() {
            return Err(VoucherRefused("spent voucher").into());
        }
        let expires = not_after.to_string();
        let added = conn.add_s(
            &self.spent_dn(&spent),
            &[
                Attr::new("objectClass", ["top", SPENT_CLASS]),
                Attr::new("cn", [&spent]),
                Attr::new(VOUCHER_SPENT_ATTR, [&spent]),
                Attr::new(SPENT_HOST_ATTR, [fqdn]),
                Attr::new(SPENT_REDEEMER_ATTR, [redeemer]),
                Attr::new(LEASE_ATTR, [&expires]),
            ],
        );
        match added {
            Ok(()) => Ok(()),
            // A repeat is refused even if the previous join failed.
            Err(e) if e.code() == Some(ALREADY_EXISTS) => {
                Err(VoucherRefused("spent voucher").into())
            }
            Err(e) => Err(e.into()),
        }
    }

    fn join_with_voucher(
        &self,
        fqdn: &str,
        hostgroup: &str,
        salt: &[u8; 32],
        enctypes: &[Enctype],
        lease: Option<u64>,
    ) -> Result<Keytab, VoucherJoinError> {
        // Before the host add nothing exists to undo.
        let absent = |error: DirectoryError| VoucherJoinError {
            error,
            host_absent: true,
        };
        let mut conn = self.service_conn().map_err(absent)?;
        // The KDC issues a leased host no ticket after its lease.
        let lease = lease
            .map(|end| -> Result<(String, String), DirectoryError> {
                let expiration = ldap_time(end, "the lease end")?;
                Ok((expiration, end.to_string()))
            })
            .transpose()
            .map_err(absent)?;
        let spent = native_ossl::util::hex_encode(salt);
        let principal = self.host_principal(fqdn);
        let short = fqdn.split('.').next().unwrap_or(fqdn);
        let dn = self.host_dn(fqdn);
        // Fails for an existing host.
        if let Err(e) = conn.add_s(
            &dn,
            &[
                Attr::new(
                    "objectClass",
                    [
                        "top",
                        "ipaobject",
                        "nshost",
                        "ipahost",
                        "pkiuser",
                        "ipaservice",
                        "ipasshhost",
                        "ipaSshGroupOfPubKeys",
                        "krbprincipalaux",
                        "krbprincipal",
                        "ieee802device",
                        // Permits the salt and the lease.
                        ESCROW_CLASS,
                    ],
                ),
                Attr::new("fqdn", [fqdn]),
                Attr::new("cn", [fqdn]),
                Attr::new("serverHostName", [short]),
                Attr::new("krbPrincipalName", [&principal]),
                Attr::new("krbCanonicalName", [&principal]),
                Attr::new("managedBy", [&dn]),
                Attr::new("ipaUniqueID", ["autogenerate"]),
                Attr::new(VOUCHER_SPENT_ATTR, [&spent]),
            ]
            .into_iter()
            .chain(lease.iter().flat_map(|(expiration, end)| {
                [
                    Attr::new("krbPrincipalExpiration", [expiration]),
                    Attr::new(LEASE_ATTR, [end]),
                ]
            }))
            .collect::<Vec<_>>(),
        ) {
            // The add may have committed before the error: only a directory that
            // answers and shows no host of this join lets the record go.
            let host_absent = self
                .hosts_with_salt(&mut conn, &spent)
                .is_ok_and(|hosts| hosts.is_empty());
            return Err(VoucherJoinError {
                error: e.into(),
                host_absent,
            });
        }
        // The voucher names a host group, so a host without it is not the
        // join that was asked for: undo the host entry.
        if !hostgroup.is_empty()
            && let Err(e) = conn.modify_s(
                &format!(
                    "cn={},cn=hostgroups,cn=accounts,{}",
                    dn_escape(hostgroup),
                    self.cfg.basedn
                ),
                &[Mod::add("member", [&dn])],
            )
        {
            // A host that is gone lets the record go, so a retry can work; one
            // that may remain keeps it, or the voucher enrolls twice.
            let host_absent = match conn.delete_s(&dn) {
                Ok(()) => true,
                Err(de) => {
                    tracing::warn!("voucher {fqdn}: undo host after group failure: {de}");
                    false
                }
            };
            return Err(VoucherJoinError {
                error: format!("hostgroup {hostgroup}: {e}").into(),
                host_absent,
            });
        }
        if let Some((expiration, _)) = &lease {
            tracing::info!("voucher created host {fqdn}, leased until {expiration}");
        } else {
            tracing::info!("voucher created host {fqdn}");
        }
        self.new_keys(&mut conn, &principal, enctypes)
            .map_err(|error| VoucherJoinError {
                error,
                host_absent: false,
            })
    }

    fn add_trust_invitation(
        &self,
        hash: &kuipa_enroll::trust::InvitationHash,
        not_after: u64,
    ) -> Result<(), DirectoryError> {
        let value = format!("{} {not_after}", native_ossl::util::hex_encode(hash));
        self.service_conn()?
            .modify_s(&self.trusts_dn(), &[Mod::add(INVITATION_ATTR, [&value])])?;
        Ok(())
    }

    fn consume_trust_invitation(
        &self,
        hash: &kuipa_enroll::trust::InvitationHash,
    ) -> Result<(), DirectoryError> {
        let prefix = format!("{} ", native_ossl::util::hex_encode(hash));
        let value = self
            .trust_values(INVITATION_ATTR)?
            .into_iter()
            .find(|v| v.starts_with(&prefix))
            .ok_or("unknown or used trust invitation")?;
        // Deleting the exact value fails for every server but one.
        self.service_conn()?
            .modify_s(&self.trusts_dn(), &[Mod::delete(INVITATION_ATTR, [&value])])
            .map_err(|_| "unknown or used trust invitation")?;
        let not_after: u64 = value[prefix.len()..].parse()?;
        if not_after <= tang_pqc::now() {
            return Err("expired trust invitation".into());
        }
        Ok(())
    }
    fn add_pending_trust(&self, record: &[u8]) -> Result<(), DirectoryError> {
        let value = std::str::from_utf8(record)?;
        self.service_conn()?
            .modify_s(&self.trusts_dn(), &[Mod::add(PENDING_ATTR, [value])])?;
        Ok(())
    }

    fn pending_trusts(&self) -> Result<Vec<SecretBuf>, DirectoryError> {
        Ok(self
            .trust_values(PENDING_ATTR)?
            .into_iter()
            .map(|v| SecretBuf::new(v.into_bytes()))
            .collect())
    }

    fn remove_pending_trust(&self, record: &[u8]) -> Result<(), DirectoryError> {
        let value = std::str::from_utf8(record)?;
        // Deleting the exact value fails for every server but one.
        self.service_conn()?
            .modify_s(&self.trusts_dn(), &[Mod::delete(PENDING_ATTR, [value])])
            .map_err(|_| "the pending trust is already confirmed or gone")?;
        Ok(())
    }

    fn has_trusted_domain(&self, domain: &str) -> Result<bool, DirectoryError> {
        let dn = format!(
            "cn={},cn=ad,cn=trusts,{}",
            dn_escape(&domain.to_ascii_lowercase()),
            self.cfg.basedn
        );
        Ok(!self
            .service_conn()?
            .search_if_exists(&dn, Scope::Base, "(objectClass=*)", &["cn"])?
            .is_empty())
    }

    fn check_trust_direction(
        &self,
        domain: &str,
        direction: kuipa_enroll::trust::TrustDirection,
    ) -> Result<(), DirectoryError> {
        let dn = format!(
            "cn={},cn=ad,cn=trusts,{}",
            dn_escape(&domain.to_ascii_lowercase()),
            self.cfg.basedn
        );
        let entries = self.service_conn()?.search_if_exists(
            &dn,
            Scope::Base,
            "(objectClass=*)",
            &["ipaNTTrustDirection"],
        )?;
        if let Some(entry) = entries.first() {
            let expected = (direction as u8).to_string();
            if entry.first("ipaNTTrustDirection") != Some(expected.as_str()) {
                return Err("delete the existing trust before changing its direction".into());
            }
        }
        Ok(())
    }

    fn record_trust(
        &self,
        partner: &kuipa_enroll::realm::TrustedRealm,
        secret: &[u8],
        direction: kuipa_enroll::trust::TrustDirection,
    ) -> Result<(), DirectoryError> {
        let password = kuipa_enroll::trust::secret_text(&SecretBuf::from_slice(secret));
        let mut conn = self.service_conn()?;
        let domain = partner.domain.to_ascii_lowercase();
        // The partner's stored name, which its PAC carries; the derived one
        // only for a partner that does not advertise it.
        let remote_flat = partner
            .flat_name
            .clone()
            .unwrap_or_else(|| ipa_trust::make_netbios_name(&domain));
        let tdo_dn = format!(
            "cn={},cn=ad,cn=trusts,{}",
            dn_escape(&domain),
            self.cfg.basedn
        );
        let tdo = ipa_trust::tdo_attributes(&ipa_trust::Tdo {
            remote_domain: &domain,
            remote_flat: &remote_flat,
            secret: std::str::from_utf8(password.as_ref())?,
            fallback_gid: self.fallback_gid(&mut conn)?,
            sid: partner.sid.as_deref(),
            direction,
            fips: ipa_trust::fips_enabled(),
            unix_time: tang_pqc::now(),
        });
        Self::upsert_tdo(&mut conn, &tdo_dn, &tdo)?;
        // Recorded before the keys, so that a failure after the TDO exists
        // leaves a partner a retried confirmation may renew, not a foreign
        // trust it must refuse.
        self.update_or_add(&mut conn, partner)?;
        let local_flat = self.local_flat_name(&mut conn)?;
        for p in ipa_trust::trust_principals(
            &self.cfg.realm,
            &local_flat,
            &partner.realm,
            &remote_flat,
            direction,
        ) {
            self.cross_realm_principal(&mut conn, &tdo_dn, &p, password.as_ref())?;
        }
        tracing::info!(
            "trusted domain object and cross-realm keys for {} created",
            partner.realm
        );
        Ok(())
    }

    fn update_trust(
        &self,
        partner: &kuipa_enroll::realm::TrustedRealm,
    ) -> Result<(), DirectoryError> {
        let mut conn = self.service_conn()?;
        // A refresh may have learned the partner's domain SID: FreeIPA
        // reads it from the TDO, which a trust made without it lacks.
        // The TDO goes first: the partner record is what a later refresh
        // compares against, so a failure here leaves the change to retry.
        if let Some(sid) = &partner.sid {
            let tdo_dn = format!(
                "cn={},cn=ad,cn=trusts,{}",
                dn_escape(&partner.domain.to_ascii_lowercase()),
                self.cfg.basedn
            );
            match conn.modify_s(&tdo_dn, &[Mod::replace("ipaNTTrustedDomainSID", [sid])]) {
                Err(e) if e.code() == Some(NO_SUCH_OBJECT) => {}
                r => r?,
            }
        }
        self.update_or_add(&mut conn, partner)
    }

    fn domain_sid(&self) -> Result<Option<String>, DirectoryError> {
        let dn = format!(
            "cn={},cn=ad,cn=etc,{}",
            dn_escape(&self.cfg.domain.to_ascii_lowercase()),
            self.cfg.basedn
        );
        let entries = self.service_conn()?.search_if_exists(
            &dn,
            Scope::Base,
            "(objectClass=*)",
            &["ipaNTSecurityIdentifier"],
        )?;
        let Some(sid) = entries
            .first()
            .and_then(|e| e.first("ipaNTSecurityIdentifier"))
        else {
            return Ok(None);
        };
        if !kuipa_enroll::realm::is_domain_sid(sid) {
            return Err(format!("{dn}: {sid:?} is not a domain SID").into());
        }
        Ok(Some(sid.to_owned()))
    }

    fn flat_name(&self) -> Result<Option<String>, DirectoryError> {
        self.stored_flat_name(&mut self.service_conn()?)
    }

    fn id_ranges(&self) -> Result<Vec<kuipa_enroll::realm::IdRange>, DirectoryError> {
        let base = format!("cn=ranges,cn=etc,{}", self.cfg.basedn);
        let entries = self.service_conn()?.search_if_exists(
            &base,
            Scope::OneLevel,
            "(&(objectClass=ipaDomainIDRange)(ipaRangeType=ipa-local))",
            &["ipaBaseID", "ipaIDRangeSize"],
        )?;
        let mut ranges: Vec<kuipa_enroll::realm::IdRange> = Vec::new();
        for entry in &entries {
            let number = |attr| entry.first(attr).and_then(|v| v.parse::<u32>().ok());
            let range = number("ipaBaseID")
                .zip(number("ipaIDRangeSize"))
                .map(|(base, size)| kuipa_enroll::realm::IdRange { base, size })
                .filter(|r| r.last().is_some());
            if let Some(range) = range {
                ranges.push(range);
            } else {
                tracing::warn!("{}: not a usable ID range; skipped", entry.dn);
            }
        }
        ranges.sort_by_key(|r| r.base);
        // Local ranges do not overlap in FreeIPA; advertise none rather
        // than a set the partner would refuse as a whole.
        kuipa_enroll::realm::check_ranges(&ranges)
            .map_err(|e| format!("the local ID ranges of {base}: {e}"))?;
        Ok(ranges)
    }

    fn trusted_realms(&self) -> Result<Vec<kuipa_enroll::realm::TrustedRealm>, DirectoryError> {
        Ok(self
            .trust_values(TRUSTED_ATTR)?
            .iter()
            .filter_map(|v| kuipa_enroll::realm::TrustedRealm::from_json(v.as_bytes()).ok())
            .collect())
    }
}

impl LdapDirectory {
    /// The custody broker's side of a `keys` fetch: accept the forwarded
    /// token with this process's own credential — the only place it is
    /// accepted — derive the caller from it, and apply the namespace
    /// policy before any handler runs.  The daemon's word about who is
    /// asking is never used.
    ///
    /// # Errors
    ///
    /// A refusal: the token does not authenticate, the caller is of another
    /// realm, the policy refuses, or the handler fails.
    pub fn broker_fetch(
        &self,
        request: &crate::keys::BrokerRequest,
    ) -> Result<crate::keys::BrokerAnswer, crate::Error> {
        let (principal, binding, _) = self.accept_kerberos(&request.token, &request.cb)?;
        let caller: Principal = principal.parse()?;
        if caller.realm() != self.cfg.realm {
            return Err("caller of another realm".into());
        }
        let value = Directory::fetch_key(self, &caller, &request.fetch)?;
        Ok(crate::keys::BrokerAnswer {
            principal,
            binding,
            value,
        })
    }

    /// The hosts an earlier join made with this salt (the marker on the host
    /// entry).  The durable record is its own entry under `cn=vouchers`, so the
    /// salt stays spent after a host is deleted (lease purge, `host-del`);
    /// adding it is the single-use gate, and only the voucher's home server
    /// does.
    fn hosts_with_salt(
        &self,
        conn: &mut LdapConnection,
        spent: &str,
    ) -> Result<Vec<SearchEntry>, DirectoryError> {
        let base = format!("cn=computers,cn=accounts,{}", self.cfg.basedn);
        let filter = format!("({VOUCHER_SPENT_ATTR}={})", filter_escape(spent));
        Ok(conn.search(&base, Scope::OneLevel, &filter, &["fqdn"])?)
    }

    fn spent_dn(&self, spent: &str) -> String {
        format!("cn={},{}", dn_escape(spent), self.kuipa_dn("vouchers"))
    }

    /// Replace `partner`'s value on the trusts entry, or add it.
    fn update_or_add(
        &self,
        conn: &mut LdapConnection,
        partner: &kuipa_enroll::realm::TrustedRealm,
    ) -> Result<(), DirectoryError> {
        let old: Vec<String> = self
            .trust_values(TRUSTED_ATTR)?
            .into_iter()
            .filter(|v| {
                kuipa_enroll::realm::TrustedRealm::from_json(v.as_bytes())
                    .is_ok_and(|t| t.realm.eq_ignore_ascii_case(&partner.realm))
            })
            .collect();
        let new = partner.to_json();
        let mut mods = Vec::new();
        if !old.is_empty() {
            mods.push(Mod::delete(TRUSTED_ATTR, &old));
        }
        mods.push(Mod::add(TRUSTED_ATTR, [&new]));
        conn.modify_s(&self.trusts_dn(), &mods)?;
        Ok(())
    }
}

/// The master a `cn=<role>,cn=<master>,<base>` DN belongs to, for the
/// role entries under `cn=masters` (§18.2).
fn master_of(dn: &str, base: &str) -> Option<String> {
    let rest = dn.strip_suffix(base)?;
    let rest = rest.strip_suffix(',')?;
    // `cn=CA,cn=<master>`: the last RDN before the base is the master.
    let master_rdn = rest.rsplit(',').next()?;
    let value = master_rdn.strip_prefix("cn=")?;
    Some(value.to_owned())
}

#[cfg(test)]
mod domain_level_tests {
    use super::*;

    #[test]
    fn directory_level_requires_one_valid_value() {
        let mut entry = SearchEntry::default();
        assert!(domain_level_from(&[]).is_err());
        assert!(domain_level_from(std::slice::from_ref(&entry)).is_err());
        entry
            .attrs
            .insert("ipadomainlevel".into(), vec!["1".into()]);
        assert_eq!(domain_level_from(std::slice::from_ref(&entry)).unwrap(), 1);
        entry
            .attrs
            .insert("ipadomainlevel".into(), vec!["2".into()]);
        assert_eq!(domain_level_from(std::slice::from_ref(&entry)).unwrap(), 2);
        entry
            .attrs
            .insert("ipadomainlevel".into(), vec!["bad".into()]);
        assert!(domain_level_from(std::slice::from_ref(&entry)).is_err());
        entry
            .attrs
            .insert("ipadomainlevel".into(), vec!["2".into(), "3".into()]);
        assert!(domain_level_from(&[entry]).is_err());
    }
}

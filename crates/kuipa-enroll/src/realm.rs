//! The realm advertisement (§4.3): a `tang-pqc` advertisement signed by a
//! server key, carrying that server's delegation and the realm metadata.
//!
//! Verification runs in three steps: verify the delegation against the
//! pinned anchors, use the delegated key's thumbprint to verify the
//! advertisement, then read only the verified members.

use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use tang_pqc::{
    Advertisement, AdvertisementBuilder, ExchangeKey, ExchangeKeyPair, Lifetime, Policy,
    SignedAdvertisement, SigningKey, Thumbprint, VerifyingKey, b64, unix_seconds,
};

use crate::delegation::Claim;
use crate::delegation::{Delegation, HeadPin, HeadProof, Pinned, VerifiedDelegation};
use crate::error::{Error, Result};

/// JWK member naming a key's role.
pub(crate) const ROLE_MEMBER: &str = "ipa_use";

/// What an advertised exchange key is for.
#[derive(Clone, Copy)]
enum KeyRole {
    /// Join (and rekey and stage) keys.
    Join,
    /// Sealed-keytab escrow keys.
    Escrow,
    /// The keys trust requests from other realms are sealed to (§17.4).
    Trust,
}

impl KeyRole {
    const ALL: [Self; 3] = [Self::Join, Self::Escrow, Self::Trust];

    /// The role as the JWK member names it.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Join => "join",
            Self::Escrow => "escrow",
            Self::Trust => "trust",
        }
    }

    /// What is missing when none is advertised.
    const fn missing(self) -> &'static str {
        match self {
            Self::Join => "join key",
            Self::Escrow => "escrow key",
            Self::Trust => "trust key",
        }
    }
}

const MEMBER_IPA: &str = "ipa";
const MEMBER_DELEGATION: &str = "delegation";
/// Voucher keys (§9): signature keys, so a signed member rather than JWK
/// Set entries, which Tang takes for advertisement signers.
const MEMBER_VOUCHERS: &str = "kuipa_vouchers";

/// The head of this server's anchor epoch log (§4.8): what any host
/// that has looked before must see extended.
const MEMBER_EPOCH: &str = "epoch";

/// Realm metadata published by every server (§4.3, `"ipa"` member).
///
/// It carries certificates, not just their hashes: a host that is not
/// enrolled yet needs the PKINIT anchors for FAST armour (anonymous
/// PKINIT) before an administrator using an external IdP or a passkey can
/// `kinit`, and the IPA CA lets it verify the server's TLS certificate as
/// soon as the advertisement is verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmInfo {
    /// Kerberos realm.
    pub realm: String,
    /// DNS domain.
    pub domain: String,
    /// LDAP base DN.
    pub basedn: String,
    /// This server's FQDN.
    pub server: String,
    /// The realm's servers (KDCs), for a bootstrap `krb5.conf`.
    pub servers: Vec<String>,
    /// The IPA CA chain (DER), each a CA certificate
    /// (`check_ca`).
    #[serde(with = "b64::bytes_vec")]
    pub ca_certs: Vec<Vec<u8>>,
    /// The PKINIT trust anchors (DER) clients need for anonymous PKINIT,
    /// each a CA certificate.
    #[serde(with = "b64::bytes_vec")]
    pub pkinit_anchors: Vec<Vec<u8>>,
    /// Current realm anchors.
    pub anchors: Vec<Thumbprint>,
    /// The anchors' current vouch heads (§4.9), when this server knows
    /// them: what a client pins instead of — or beside — the
    /// thumbprint, to check a delegation with no signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<HeadPin>,
    /// Realms this realm trusts, with the anchors it vouches for (§17).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusts: Vec<TrustedRealm>,
    /// This realm's KDC proxies, when its KDCs are not reachable
    /// directly: what a trusting realm's hosts use to reach them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdc_proxy: Option<KdcProxy>,
    /// This realm's domain SID (`S-1-5-21-…`), when it has one: FreeIPA's
    /// KDC validates the PAC of a trusted realm's tickets against the
    /// SID on the trusted domain object, so a trusting realm needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// This realm's `NetBIOS` (flat) name, as stored in its Samba domain
    /// entry: FreeIPA's KDC compares the PAC's logon domain with the one on
    /// the trusted domain object, and an administrator may have chosen a
    /// name that is not the first DNS label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flat_name: Option<String>,
    /// This realm's local POSIX ID ranges: what a trusting FreeIPA turns
    /// into the ID range of the trusted domain.  Empty where unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<IdRange>,
}

/// A range of POSIX IDs: `size` IDs from `base` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRange {
    /// The first ID.
    pub base: u32,
    /// How many IDs.
    pub size: u32,
}

/// At most this many ID ranges per realm.
pub const MAX_ID_RANGES: usize = 16;

impl IdRange {
    /// The last ID of the range, if the range is valid: not empty, from
    /// ID 1 on, and ending below the unset ID `u32::MAX`.
    #[must_use]
    pub fn last(&self) -> Option<u32> {
        if self.base == 0 || self.size == 0 {
            return None;
        }
        self.base
            .checked_add(self.size - 1)
            .filter(|&last| last < u32::MAX)
    }
}

/// Check that `ranges` are at most [`MAX_ID_RANGES`] valid ranges
/// ([`IdRange::last`]), none overlapping another.
///
/// # Errors
///
/// [`Error::Malformed`].
pub fn check_ranges(ranges: &[IdRange]) -> Result<()> {
    let mut spans = ranges
        .iter()
        .map(|r| r.last().map(|last| (r.base, last)))
        .collect::<Option<Vec<_>>>()
        .filter(|_| ranges.len() <= MAX_ID_RANGES)
        .ok_or(Error::Malformed("ID ranges"))?;
    spans.sort_unstable();
    if spans.windows(2).any(|w| w[1].0 <= w[0].1) {
        return Err(Error::Malformed("ID ranges"));
    }
    Ok(())
}

/// How a realm's KDCs are reached when they are not reachable directly:
/// MS-KKDCP proxies (FreeIPA's `/KdcProxy`) over HTTPS.  A host's
/// `krb5.conf` then lists the proxy URLs as the realm's `kdc`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdcProxy {
    /// The proxy URLs, `https://<host>[:<port>][/<path>]`, in order.
    pub urls: Vec<String>,
    /// What authenticates the proxies' TLS certificates; absent on the
    /// wire for the default, the realm's own CA.
    #[serde(default, skip_serializing_if = "ProxyCa::is_realm")]
    pub ca: ProxyCa,
}

/// The certificates a host trusts for a KDC proxy's TLS server (krb5's
/// `http_anchors`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyCa {
    /// The realm's own IPA CA, from its verified advertisement: a proxy
    /// on the IPA servers themselves.
    #[default]
    Realm,
    /// The system's trust store: a front end with a public certificate.
    System,
}

impl ProxyCa {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if signature"
    )]
    fn is_realm(&self) -> bool {
        *self == Self::Realm
    }

    /// The wire and configuration name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Realm => "realm",
            Self::System => "system",
        }
    }
}

impl std::str::FromStr for ProxyCa {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "realm" => Ok(Self::Realm),
            "system" => Ok(Self::System),
            _ => Err(Error::Malformed("KDC proxy CA")),
        }
    }
}

/// At most this many proxy URLs per realm.
const MAX_KDC_PROXIES: usize = 16;

impl KdcProxy {
    /// Check that there are one to 16 URLs, each safe in generated
    /// Kerberos configuration (`is_safe_proxy_url`).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn validate(&self) -> Result<()> {
        if (1..=MAX_KDC_PROXIES).contains(&self.urls.len())
            && self.urls.iter().all(|u| is_safe_proxy_url(u))
        {
            Ok(())
        } else {
            Err(Error::Malformed("KDC proxy"))
        }
    }
}

/// Whether `url` is safe as a KDC proxy in generated Kerberos
/// configuration: `https://`, a host name that is [safe](is_safe_name),
/// an optional port, and a path of ASCII letters, digits, `.`, `-`, `_`,
/// `~` and `/` only — nothing that could end the `kdc` value or start
/// another relation.
#[must_use]
pub(crate) fn is_safe_proxy_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    url.len() <= 512
        && is_safe_name(host)
        && port.is_none_or(|p| {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p > 0)
        })
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/'))
}

/// A trusted realm, as the advertising realm vouches for it (§17): where
/// to find its servers and which of its anchors to pin, for that realm
/// only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedRealm {
    /// Its Kerberos realm.
    pub realm: String,
    /// Its DNS domain.
    pub domain: String,
    /// Some of its servers, to fetch its advertisement from.
    pub servers: Vec<String>,
    /// Its anchors.
    pub anchors: Vec<Thumbprint>,
    /// Its anchors' current vouch heads (DESIGN-claim-logs.md §3),
    /// aligned with `anchors` and in its advertisement's `heads` form:
    /// what a host of this realm pins for that realm next to its
    /// anchors, so its next refresh verifies with no signature.
    /// Empty where unknown (an older partner, or none of its anchors
    /// vouched yet).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<HeadPin>,
    /// The KDC proxies this realm's hosts use for it, when its KDCs are
    /// not reachable directly.  `None`: its KDCs, or the proxies its
    /// own advertisement names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdc_proxy: Option<KdcProxy>,
    /// Its domain SID (`S-1-5-21-` and three sub-authorities), when it
    /// has one: what FreeIPA's KDC checks the PAC of its tickets against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Its `NetBIOS` (flat) name, when it advertises one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flat_name: Option<String>,
    /// Its local POSIX ID ranges (at most 16, none overlapping), which
    /// FreeIPA turns into the ID range of the trusted domain.  Empty
    /// where unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<IdRange>,
}

/// Whether `sid` is a domain SID: `S-1-5-21-` and exactly three decimal
/// sub-authorities, each a canonical `u32`.  Nothing else may reach an
/// LDAP value.
#[must_use]
pub fn is_domain_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<_> = rest.split('-').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok_and(|n| n.to_string() == *p)
        })
}

/// Whether `name` is a usable `NetBIOS` name: 1 to 15 printable ASCII
/// characters, none of the principal-name separators `/`, `@` and `\`.  Dots
/// are fine (some deployments name the domain after its realm).
#[must_use]
pub fn is_netbios_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b'/' | b'@' | b'\\'))
}

pub(crate) fn check_flat_name(name: Option<&str>) -> Result<()> {
    if name.is_none_or(is_netbios_name) {
        Ok(())
    } else {
        Err(Error::Malformed("NetBIOS name"))
    }
}

fn check_sid(sid: Option<&str>) -> Result<()> {
    if sid.is_none_or(is_domain_sid) {
        Ok(())
    } else {
        Err(Error::Malformed("domain SID"))
    }
}

impl TrustedRealm {
    /// The JSON form, as in the advertisement's `trusts`.
    ///
    /// # Panics
    ///
    /// Never: the form has only strings.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serialisable")
    }

    /// Parse the JSON form.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_json(json: &[u8]) -> Result<Self> {
        serde_json::from_slice::<Self>(json)
            .ok()
            .filter(|t| t.kdc_proxy.as_ref().is_none_or(|p| p.validate().is_ok()))
            .filter(|t| check_sid(t.sid.as_deref()).is_ok())
            .filter(|t| check_flat_name(t.flat_name.as_deref()).is_ok())
            .filter(|t| check_ranges(&t.ranges).is_ok())
            .ok_or(Error::Malformed("trusted realm"))
    }

    /// Check that it is clearly separate from the realm `own` with `anchors`:
    /// safe names, another realm, with servers, and with anchors of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn validate_for(&self, own: &str, anchors: &[Thumbprint]) -> Result<()> {
        let names = [&self.realm, &self.domain].into_iter().chain(&self.servers);
        if !names.into_iter().all(|n| is_safe_name(n))
            || self.realm.eq_ignore_ascii_case(own)
            || self.anchors.is_empty()
            || self.servers.is_empty()
            || self.anchors.iter().any(|a| anchors.contains(a))
            || self
                .kdc_proxy
                .as_ref()
                .is_some_and(|p| p.validate().is_err())
        {
            return Err(Error::Malformed("trusted realm"));
        }
        check_sid(self.sid.as_deref())?;
        check_flat_name(self.flat_name.as_deref())?;
        check_ranges(&self.ranges)
    }

    /// The heads a client should pin for this realm's anchors
    /// (DESIGN-claim-logs.md §3): only those for anchors it lists, at
    /// most one each, whatever order the wire carried.
    #[must_use]
    pub fn pins(&self) -> Vec<HeadPin> {
        self.anchors
            .iter()
            .filter_map(|a| self.heads.iter().find(|h| &h.anchor == a))
            .copied()
            .collect()
    }
}

/// Whether `name` is safe as a realm, domain or host name in generated
/// Kerberos configuration and file names: 1–253 characters of ASCII
/// letters, digits, `.`, `-` and `_`, not starting with `.` or `-`.
#[must_use]
pub fn is_safe_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl RealmInfo {
    /// Metadata with names only: no servers, certificates, anchors,
    /// heads, trusts or KDC proxy.
    #[must_use]
    pub fn new(
        realm: impl Into<String>,
        domain: impl Into<String>,
        basedn: impl Into<String>,
        server: impl Into<String>,
    ) -> Self {
        Self {
            realm: realm.into(),
            domain: domain.into(),
            basedn: basedn.into(),
            server: server.into(),
            servers: Vec::new(),
            ca_certs: Vec::new(),
            pkinit_anchors: Vec::new(),
            anchors: Vec::new(),
            heads: Vec::new(),
            trusts: Vec::new(),
            kdc_proxy: None,
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
        }
    }

    fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serialisable")
    }

    /// Check the names, certificates and trusted realms: every name must be
    /// safe for generated configuration ([`is_safe_name`]), every CA
    /// certificate and PKINIT anchor a CA certificate
    /// (`certs::check_ca`), and every trusted
    /// realm clearly separate — not this realm, not listed twice, with
    /// servers, and with anchors of its own, none of them this realm's.
    /// KDC proxies, this realm's and its trusted realms', must be
    /// [valid](KdcProxy::validate).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for names and trusted realms, [`Error::NotCa`]
    /// for certificates.
    pub fn validate(&self) -> Result<()> {
        let names = [&self.realm, &self.domain, &self.server]
            .into_iter()
            .chain(&self.servers);
        if !names.into_iter().all(|n| is_safe_name(n)) {
            return Err(Error::Malformed("realm info names"));
        }
        if let Some(p) = &self.kdc_proxy {
            p.validate()?;
        }
        check_sid(self.sid.as_deref())?;
        check_flat_name(self.flat_name.as_deref())?;
        check_ranges(&self.ranges)?;
        for (list, certs) in [
            ("CA certificate", &self.ca_certs),
            ("PKINIT anchor", &self.pkinit_anchors),
        ] {
            for (i, cert) in certs.iter().enumerate() {
                crate::certs::check_ca(cert).map_err(|what| Error::NotCa {
                    list,
                    entry: i + 1,
                    what,
                })?;
            }
        }
        for (i, t) in self.trusts.iter().enumerate() {
            t.validate_for(&self.realm, &self.anchors)?;
            if self.trusts[..i]
                .iter()
                .any(|o| o.realm.eq_ignore_ascii_case(&t.realm))
            {
                return Err(Error::Malformed("trusted realm"));
            }
        }
        Ok(())
    }

    /// Parse and [`validate`](Self::validate).
    fn from_value(value: &serde_json::Value) -> Result<Self> {
        let info = Self::deserialize(value).map_err(|_| Error::Malformed("realm info"))?;
        info.validate()?;
        Ok(info)
    }
}

/// One server's keys (§4.1).
#[derive(Debug)]
pub struct ServerKeys {
    /// The server signing key.
    pub signing: SigningKey,
    /// Advertised join keys; the first is offered to new clients.
    pub join: Vec<ExchangeKeyPair>,
    /// Advertised escrow keys.
    pub escrow: Vec<ExchangeKeyPair>,
    /// Advertised trust keys (§17.4); none if this server does not accept
    /// trust requests.
    pub trust: Vec<ExchangeKeyPair>,
    /// Voucher keys (§9), public only: the issuer holds the private keys.
    pub vouchers: Vec<VerifyingKey>,
    /// Rotated-out keys of either role: still answered, no longer advertised.
    pub retired: Vec<ExchangeKeyPair>,
}

impl ServerKeys {
    /// Keys with only a signing key: nothing advertised yet.
    #[must_use]
    pub fn new(signing: SigningKey) -> Self {
        Self {
            signing,
            join: Vec::new(),
            escrow: Vec::new(),
            trust: Vec::new(),
            vouchers: Vec::new(),
            retired: Vec::new(),
        }
    }

    /// Sign this server's advertisement carrying `delegation`, valid from
    /// `iat` to `exp`.
    ///
    /// # Errors
    ///
    /// A signing error.
    pub fn advertisement(
        &self,
        info: &RealmInfo,
        delegation: &Delegation,
        iat: u64,
        exp: u64,
        epoch: Option<(u64, crate::epoch::EpochHead)>,
    ) -> Result<SignedAdvertisement> {
        let mut builder = AdvertisementBuilder::new(&self.signing);
        for role in KeyRole::ALL {
            for k in self.keys_for(role) {
                builder = builder.exchange_key_with(k.public(), ROLE_MEMBER, role.as_str());
            }
        }
        if !self.vouchers.is_empty() {
            let keys = self
                .vouchers
                .iter()
                .map(|k| {
                    let mut jwk: serde_json::Value = serde_json::from_str(&k.to_jwk_json())
                        .map_err(|_| Error::Malformed("voucher key"))?;
                    jwk[ROLE_MEMBER] = crate::voucher::ROLE_VOUCHER.into();
                    Ok(jwk)
                })
                .collect::<Result<Vec<_>>>()?;
            builder = builder.member(MEMBER_VOUCHERS, keys.into());
        }
        if let Some((seq, head)) = epoch {
            builder = builder.member(
                MEMBER_EPOCH,
                serde_json::json!({ "seq": seq, "head": b64::encode(&head) }),
            );
        }
        Ok(builder
            .member(MEMBER_IPA, info.to_value())
            .member(MEMBER_DELEGATION, delegation.to_value())
            .validity(Lifetime::new(iat, exp)?)
            .sign()?)
    }

    fn keys_for(&self, role: KeyRole) -> &[ExchangeKeyPair] {
        match role {
            KeyRole::Join => &self.join,
            KeyRole::Escrow => &self.escrow,
            KeyRole::Trust => &self.trust,
        }
    }

    /// A key of `role` by id, advertised or retired.
    fn key(&self, role: KeyRole, kid: &Thumbprint) -> Option<&ExchangeKeyPair> {
        self.keys_for(role)
            .iter()
            .chain(&self.retired)
            .find(|k| k.public().kid() == kid)
    }

    /// A join key by id, advertised or retired.
    #[must_use]
    pub fn join_key(&self, kid: &Thumbprint) -> Option<&ExchangeKeyPair> {
        self.key(KeyRole::Join, kid)
    }

    /// An escrow key by id, advertised or retired.
    #[must_use]
    pub fn escrow_key(&self, kid: &Thumbprint) -> Option<&ExchangeKeyPair> {
        self.key(KeyRole::Escrow, kid)
    }

    /// A trust key by id, advertised or retired.
    #[must_use]
    pub(crate) fn trust_key(&self, kid: &Thumbprint) -> Option<&ExchangeKeyPair> {
        self.key(KeyRole::Trust, kid)
    }
}

/// The deployment a client was told to join, through channels other than
/// the enrollment string and the advertisement (§4.6): the servers named
/// with `--server`, found in DNS or stored at enrollment, and the DNS
/// domain when one was given or used for discovery.  An advertisement
/// names its realm, domain and servers itself, and verifying it only shows
/// that an anchor the client trusts vouches for them; this is what they
/// must also agree with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Deployment {
    /// The servers the client was told to use.
    pub servers: Vec<String>,
    /// The realm's DNS domain, if the client knows it independently.
    pub domain: Option<String>,
}

impl Deployment {
    /// Servers only, no domain.
    #[must_use]
    pub fn servers(servers: &[String]) -> Self {
        Self {
            servers: servers.to_vec(),
            domain: None,
        }
    }

    /// Whether `name` is one of the servers.
    #[must_use]
    pub(crate) fn has_server(&self, name: &str) -> bool {
        self.servers.iter().any(|s| same_name(s, name))
    }
}

/// DNS names compare without case and without a trailing dot.
fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// A verified advertisement of one server of a realm.
#[derive(Clone, Debug)]
pub struct VerifiedRealm {
    info: RealmInfo,
    delegation: VerifiedDelegation,
    /// The head proofs the advertisement's delegation carried, parsed
    /// (each still needs a pinned window to check against — §2).
    head_proofs: Vec<HeadProof>,
    /// The heads the delegation proved **by signature** at verification
    /// time (`Delegation::verified_heads`): the only heads a reader may
    /// pin from this advertisement (DESIGN-claim-logs.md §4).
    proved_heads: Vec<HeadPin>,
    /// The server's claim the delegation carries: what head proofs are
    /// checked against (§2 gate).
    claim: Claim,
    adv: Advertisement,
    /// The signed advertisement as served, to keep without fetching it
    /// again (it verifies again wherever it is read back).
    signed: SignedAdvertisement,
    epoch: Option<(u64, crate::epoch::EpochHead)>,
}

impl VerifiedRealm {
    /// Verify `adv` as an advertisement of a server of `realm`, whose
    /// delegation is signed by one of `anchors`, as of `now`.
    ///
    /// Which server the client connected to is not checked: every key in
    /// the exchange belongs to the delegated server (§4.6).
    ///
    /// # Errors
    ///
    /// * [`Error::Missing`]: no delegation member.
    /// * [`Error::UntrustedAnchor`] / [`Error::Expired`]: from the
    ///   delegation.
    /// * [`Error::WrongRealm`]: the delegation is for another realm.
    /// * [`Error::Mismatch`]: the realm metadata names another realm or
    ///   server than the delegation.
    /// * [`Error::Crypto`]: the advertisement itself does not verify.
    pub fn verify(
        adv: &SignedAdvertisement,
        realm: &str,
        anchors: &[Thumbprint],
        policy: &Policy,
        now: SystemTime,
    ) -> Result<Self> {
        let pinned = Pinned {
            anchors,
            ..Pinned::default()
        };
        Self::verify_pinned(adv, realm, &pinned, policy, now)
    }

    /// [`verify`](Self::verify) against everything the client pins: vouch
    /// heads (§4.9) and the claims their logs retired.  A delegation that
    /// carries a head proof for one of them, for a claim not retired, is
    /// accepted with no signature.  The heads do not replace the anchors:
    /// an expired or absent head falls back to the signature proofs the
    /// advertisement also carries or the client asks for again.  Every
    /// `frozen` anchor must be proven the claim by a head proof that checks
    /// against one of its own pinned heads (DESIGN-claim-logs.md §2).
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify), and [`Error::Frozen`].
    pub fn verify_pinned(
        adv: &SignedAdvertisement,
        realm: &str,
        pinned: &Pinned<'_>,
        policy: &Policy,
        now: SystemTime,
    ) -> Result<Self> {
        let parsed = Delegation::from_value(
            adv.unverified_member(MEMBER_DELEGATION)?
                .ok_or(Error::Missing("delegation"))?,
        )?;
        let proved_heads = parsed.verified_heads(policy, unix_seconds(now));
        let head_proofs = parsed.head_proofs();
        let claim = parsed.claim()?;
        let delegation = parsed.verify_pinned(pinned, policy, unix_seconds(now))?;
        if delegation.realm != realm {
            return Err(Error::WrongRealm);
        }
        let signed = adv.clone();
        let adv = adv.verify_at(&delegation.key, policy, now)?;
        let info =
            RealmInfo::from_value(adv.member(MEMBER_IPA).ok_or(Error::Missing("realm info"))?)?;
        if info.realm != delegation.realm || info.server != delegation.server {
            return Err(Error::Mismatch("server identity"));
        }
        // The epoch head is advisory here: a server with no epoch log yet
        // names none, and a mismatch with what the client stored is the flow's
        // discovery, not a reason to reject this advertisement.
        let epoch = adv.member(MEMBER_EPOCH).and_then(|v| {
            let seq = v.get("seq")?.as_u64()?;
            let head = b64::decode(v.get("head")?.as_str()?).ok()?;
            crate::epoch::EpochHead::try_from(head.as_slice())
                .ok()
                .filter(|_| seq > 0)
                .map(|h| (seq, h))
        });
        let verified = Self {
            info,
            delegation,
            head_proofs: head_proofs.to_vec(),
            proved_heads,
            claim,
            adv,
            signed,
            epoch,
        };
        if let Some(f) = pinned
            .frozen
            .iter()
            .find(|f| !verified.head_proves(f, pinned.heads))
        {
            return Err(Error::Frozen(*f));
        }
        Ok(verified)
    }

    /// Whether it carries, for `anchor`, a head proof that checks against
    /// one of `anchor`'s pinned `heads` (§2): what a frozen pin accepts,
    /// and nothing else.
    #[must_use]
    pub fn head_proves(&self, anchor: &Thumbprint, heads: &[HeadPin]) -> bool {
        self.head_proofs.iter().any(|p| {
            p.anchor() == anchor
                && heads
                    .iter()
                    .filter(|h| &h.anchor == anchor)
                    .any(|h| h.check(&self.claim, p).unwrap_or(false))
        })
    }

    /// The realm metadata.
    #[must_use]
    pub fn info(&self) -> &RealmInfo {
        &self.info
    }

    /// The delegated server's FQDN: the identity to use for the rest of
    /// the exchange.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.delegation.server
    }

    /// The server signing key, as the verified advertisement carries it:
    /// what its transparency-log heads and receipts verify with.
    #[must_use]
    pub fn signing_key(&self) -> Option<&VerifyingKey> {
        self.adv
            .signing_keys()
            .iter()
            .find(|k| k.thumbprint() == self.signer())
    }

    /// Thumbprint of the server signing key.
    #[must_use]
    pub fn signer(&self) -> &Thumbprint {
        &self.delegation.key
    }

    /// The pinned anchor whose signature on the delegation was accepted.
    #[must_use]
    pub fn anchor(&self) -> &Thumbprint {
        &self.delegation.anchor
    }

    /// Every pinned anchor whose own proof of the delegation checked,
    /// [`anchor`](Self::anchor) first: one advertisement can carry a
    /// client's whole quorum (DESIGN §4.4).
    #[must_use]
    pub fn proven_by(&self) -> &[crate::delegation::ProvenBy] {
        &self.delegation.proven_by
    }

    /// The pinned anchor whose **head** proved the delegation, if one did
    /// (§4.9): `None` when a signature was checked.  A frozen pin
    /// demands one of these (DESIGN-claim-logs.md §2).
    #[must_use]
    pub fn head_anchor(&self) -> Option<Thumbprint> {
        self.delegation.head_anchor
    }

    /// The head proofs this advertisement carried, for a frozen pin's
    /// §2 gate: each frozen anchor must have one that checks against
    /// its pinned window ([`HeadPin::check`]).
    #[must_use]
    pub fn head_proofs(&self) -> &[HeadProof] {
        &self.head_proofs
    }

    /// The heads this advertisement proved by signature: the only heads
    /// a reader may pin from it (DESIGN-claim-logs.md §4).
    #[must_use]
    pub fn proved_heads(&self) -> &[HeadPin] {
        &self.proved_heads
    }

    /// The server's claim this advertisement delegates: the claim head
    /// proofs prove ([`HeadPin::check`] takes it).
    #[must_use]
    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    /// When the accepted anchor's vouch expires (Unix seconds).
    /// `u64::MAX` when a pinned head proved the claim instead (§4.9):
    /// a head proof has no lifetime.
    #[must_use]
    pub fn vouched_until(&self) -> u64 {
        self.delegation.vouched_until
    }

    /// The successions followed from a pinned anchor to the accepted one,
    /// as `(old, new)`; empty if the accepted anchor is pinned (§4.7).
    #[must_use]
    pub fn succeeded(&self) -> &[(Thumbprint, Thumbprint)] {
        &self.delegation.succeeded
    }

    /// The head of the server's anchor epoch log, if it named one
    /// (§4.8).
    #[must_use]
    pub fn epoch(&self) -> Option<(u64, crate::epoch::EpochHead)> {
        self.epoch
    }

    /// When the delegation's claim expires (Unix seconds).
    #[must_use]
    pub fn delegation_expires(&self) -> u64 {
        self.delegation.exp
    }

    fn key(&self, role: KeyRole) -> Result<&ExchangeKey> {
        self.adv
            .exchange_keys_where(ROLE_MEMBER, role.as_str())
            .next()
            .ok_or(Error::Missing(role.missing()))
    }

    /// The join key to use.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] if none is advertised (or the policy allows none).
    pub fn join_key(&self) -> Result<&ExchangeKey> {
        self.key(KeyRole::Join)
    }

    /// The escrow key to bind sealed keytabs to.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] if none is advertised.
    pub fn escrow_key(&self) -> Result<&ExchangeKey> {
        self.key(KeyRole::Escrow)
    }

    /// The voucher keys the realm accepts (§9).
    #[must_use]
    pub fn voucher_keys(&self) -> Vec<VerifyingKey> {
        let Some(serde_json::Value::Array(keys)) = self.adv.member(MEMBER_VOUCHERS) else {
            return Vec::new();
        };
        keys.iter()
            .filter(|k| k[ROLE_MEMBER] == crate::voucher::ROLE_VOUCHER)
            .filter_map(|k| VerifyingKey::from_jwk_json(k.to_string().as_bytes()).ok())
            .collect()
    }

    /// The key to seal a trust request to (§17.4).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] if none is advertised.
    pub fn trust_key(&self) -> Result<&ExchangeKey> {
        self.key(KeyRole::Trust)
    }

    /// The underlying `tang-pqc` advertisement.
    #[must_use]
    pub fn advertisement(&self) -> &Advertisement {
        &self.adv
    }

    /// The signed advertisement this was verified from, as served: to keep
    /// it, for verifying again later, without fetching it again.
    #[must_use]
    pub fn signed(&self) -> &SignedAdvertisement {
        &self.signed
    }

    /// Require every certificate to be one the advertisement lists, and at
    /// least one.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`].
    pub(crate) fn check_ca_certs(&self, certs: &[Vec<u8>]) -> Result<()> {
        if certs.is_empty() || certs.iter().any(|c| !self.info.ca_certs.contains(c)) {
            return Err(Error::Mismatch("CA chain"));
        }
        Ok(())
    }

    /// Require every anchor an enrollment tells this host to pin to be one
    /// the verified advertisement vouches for: advertised by the realm, or
    /// reached from a pinned anchor through proven successions.  An
    /// enrollment carries the server's own choice of anchors; without this
    /// check, any server still holding the realm's join key could pin the
    /// host to anchors of its own (§4.8's frozen-server threat).
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] for an anchor the advertisement does not vouch
    /// for.
    pub(crate) fn check_anchors(&self, anchors: &[Thumbprint]) -> Result<()> {
        // The anchors this advertisement makes believable: the realm's
        // advertised set, plus every succession end the delegation proved
        // on the way to it (old pinned ends included, so a rotation in
        // flight still verifies).
        let mut believed: Vec<Thumbprint> = self.info.anchors.clone();
        believed.extend(self.delegation.succeeded.iter().flat_map(|(a, b)| [a, b]));
        believed.push(*self.anchor());
        if anchors.is_empty() || anchors.iter().any(|a| !believed.contains(a)) {
            return Err(Error::Mismatch("anchors"));
        }
        Ok(())
    }

    /// Require an enrollment's epoch watermark to agree with what this
    /// advertisement showed: either the server named no log at all, or the
    /// watermark is the one it advertised.  The enrollment's value must
    /// never replace the client's own verified chain knowledge (§4.8).
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] when the server named an epoch and the
    /// enrollment carries a different one.
    pub(crate) fn check_epoch(&self, epoch: (u64, crate::epoch::EpochHead)) -> Result<()> {
        if self.epoch.is_some_and(|e| e != epoch) {
            return Err(Error::Mismatch("anchor epoch"));
        }
        Ok(())
    }

    /// Check that this advertisement describes `deployment` (§4.6): the
    /// delegated server is one of its servers and lists itself among the
    /// realm's servers, and the domain is the one the client knows, if it
    /// knows one.  The realm was already checked by [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`Error::Deployment`], naming what was expected and what is
    /// advertised.
    pub fn check_deployment(&self, deployment: &Deployment) -> Result<()> {
        let server = self.server();
        if !deployment.has_server(server) {
            return Err(Error::Deployment(format!(
                "the advertisement is for server {server}, which is not one of the servers to use ({})",
                deployment.servers.join(", ")
            )));
        }
        if !self.info.servers.iter().any(|s| same_name(s, server)) {
            return Err(Error::Deployment(format!(
                "server {server} is not among the servers its advertisement lists ({})",
                self.info.servers.join(", ")
            )));
        }
        if let Some(domain) = &deployment.domain
            && !same_name(domain, &self.info.domain)
        {
            return Err(Error::Deployment(format!(
                "the advertisement is for domain {}, not {domain}",
                self.info.domain
            )));
        }
        Ok(())
    }

    /// The KDCs to use before enrollment: this server first, then the
    /// other advertised servers that are also in `deployment`, so secrets
    /// sent to a KDC (a password, an OTP) only go to hosts the client was
    /// told to use.
    #[must_use]
    pub(crate) fn kdcs_within<'a>(&'a self, deployment: &Deployment) -> Vec<&'a str> {
        let server = self.server();
        let mut kdcs = vec![server];
        kdcs.extend(
            self.info
                .servers
                .iter()
                .map(String::as_str)
                .filter(|s| !same_name(s, server) && deployment.has_server(s)),
        );
        kdcs
    }

    /// A `krb5.conf` for bootstrapping Kerberos before enrollment (§5.4),
    /// with the KDCs of `Self::kdcs_within` `deployment`: see
    /// [`krb5_conf`].
    #[must_use]
    pub fn krb5_conf(&self, pkinit_anchors_file: &str, deployment: &Deployment) -> String {
        krb5_conf(
            &self.info.realm,
            &self.info.domain,
            &self.kdcs_within(deployment),
            pkinit_anchors_file,
        )
    }
}

/// A minimal `krb5.conf` for `realm`: `kdcs` in order (duplicates
/// dropped, the first is the primary), no DNS lookups, and
/// `pkinit_anchors_file` (PEM) for anonymous PKINIT armour.
#[must_use]
pub fn krb5_conf(realm: &str, domain: &str, kdcs: &[&str], pkinit_anchors_file: &str) -> String {
    let lines = [
        "# Generated by kuipa from verified realm data.",
        "[libdefaults]",
        &format!("    default_realm = {realm}"),
        "    dns_lookup_realm = false",
        "    dns_lookup_kdc = false",
        "    rdns = false",
        "    dns_canonicalize_hostname = false",
        "    udp_preference_limit = 0",
        "    forwardable = true",
        "",
    ]
    .join("\n");
    lines + "\n" + &krb5_realm_section(realm, domain, kdcs, pkinit_anchors_file)
}

/// The `[realms]` and `[domain_realm]` sections for one realm, without
/// `[libdefaults]`: as a `krb5.conf.d` snippet for a trusted realm (§17),
/// its `pkinit_anchors` apply to that realm's KDCs only.
#[must_use]
pub fn krb5_realm_section(
    realm: &str,
    domain: &str,
    kdcs: &[&str],
    pkinit_anchors_file: &str,
) -> String {
    let mut unique: Vec<&str> = Vec::new();
    for k in kdcs {
        if !unique.contains(k) {
            unique.push(k);
        }
    }
    let mut relations: Vec<String> = unique.iter().map(|k| format!("kdc = {k}:88")).collect();
    if let Some(primary) = unique.first() {
        relations.push(format!("master_kdc = {primary}:88"));
    }
    realm_section(realm, domain, relations, pkinit_anchors_file)
}

/// [`krb5_realm_section`] for a realm whose KDCs are reached through
/// `proxy`: each URL is a `kdc`, and the proxies' TLS certificates are
/// checked against `ca_file` (the realm's IPA CA, PEM) for
/// [`ProxyCa::Realm`], or the system trust store for
/// [`ProxyCa::System`].  MIT Kerberos only: Heimdal does not speak
/// MS-KKDCP.  A URL that is not safe in generated configuration
/// (`is_safe_proxy_url`) is left out rather than interpolated.
#[must_use]
pub fn krb5_proxied_realm_section(
    realm: &str,
    domain: &str,
    proxy: &KdcProxy,
    ca_file: &str,
    pkinit_anchors_file: &str,
) -> String {
    let mut unique: Vec<&str> = Vec::new();
    for u in &proxy.urls {
        if is_safe_proxy_url(u) && !unique.contains(&u.as_str()) {
            unique.push(u);
        }
    }
    let mut relations: Vec<String> = unique.iter().map(|u| format!("kdc = {u}")).collect();
    if proxy.ca == ProxyCa::Realm {
        relations.push(format!("http_anchors = FILE:{ca_file}"));
    }
    realm_section(realm, domain, relations, pkinit_anchors_file)
}

fn realm_section(
    realm: &str,
    domain: &str,
    relations: Vec<String>,
    pkinit_anchors_file: &str,
) -> String {
    let mut lines = vec!["[realms]".to_owned(), format!("    {realm} = {{")];
    lines.extend(relations.into_iter().map(|r| format!("        {r}")));
    lines.extend([
        format!("        pkinit_anchors = FILE:{pkinit_anchors_file}"),
        format!("        pkinit_pool = FILE:{pkinit_anchors_file}"),
        "    }".into(),
        String::new(),
        "[domain_realm]".into(),
        format!("    .{domain} = {realm}"),
        format!("    {domain} = {realm}"),
        String::new(),
    ]);
    lines.join("\n")
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn netbios_names_may_have_dots_but_not_principal_separators() {
        assert!(is_netbios_name("LABIPA.TEST"));
        for bad in ["", "A/B", "A@B", "A\\B", "A\nB", "ÅB", "SIXTEENCHARSLONG"] {
            assert!(!is_netbios_name(bad), "{bad:?}");
        }
    }

    use tang_pqc::{KemAlg, SignatureAlg};

    use super::*;
    use crate::delegation::{SignedVouch, VOUCH_VALIDITY};
    use crate::server::EnrollServer;

    pub(crate) struct TestRealm {
        pub anchor: SigningKey,
        pub keys: ServerKeys,
        pub delegation: Delegation,
        pub info: RealmInfo,
        pub ca: Vec<u8>,
    }

    pub(crate) fn now() -> u64 {
        tang_pqc::now()
    }

    pub(crate) fn test_realm(server: &str) -> TestRealm {
        let anchor = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        server_of(anchor, server)
    }

    pub(crate) fn server_of(anchor: SigningKey, server: &str) -> TestRealm {
        let signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let delegation = Delegation::issue(
            &anchor,
            "EXAMPLE.TEST",
            server,
            signing.public(),
            now() - 60,
            now() + 86400,
        )
        .unwrap();
        let ca = include_bytes!("../tests/data/ipa-ca.der").to_vec();
        let info = RealmInfo {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: "EXAMPLE.TEST".into(),
            domain: "example.test".into(),
            basedn: "dc=example,dc=test".into(),
            server: server.into(),
            servers: vec![server.into()],
            ca_certs: vec![ca.clone()],
            pkinit_anchors: vec![include_bytes!("../tests/data/pkinit-ca.der").to_vec()],
            anchors: vec![*anchor.public().thumbprint()],
            heads: Vec::new(),
            trusts: Vec::new(),
            kdc_proxy: None,
        };
        TestRealm {
            anchor,
            delegation,
            keys: ServerKeys {
                signing,
                join: vec![ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap()],
                escrow: vec![ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap()],
                trust: Vec::new(),
                vouchers: Vec::new(),
                retired: Vec::new(),
            },
            info,
            ca,
        }
    }

    impl TestRealm {
        pub(crate) fn signed(&self) -> SignedAdvertisement {
            self.keys
                .advertisement(&self.info, &self.delegation, now() - 10, now() + 3600, None)
                .unwrap()
        }
    }

    fn trusted(realm: &str, anchor: Thumbprint) -> TrustedRealm {
        TrustedRealm {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: realm.into(),
            domain: realm.to_ascii_lowercase(),
            servers: vec![format!("ipa1.{}", realm.to_ascii_lowercase())],
            anchors: vec![anchor],
            heads: Vec::new(),
            kdc_proxy: None,
        }
    }

    /// The JSON forms of the realm metadata, byte for byte.
    #[test]
    fn json_forms_are_pinned() {
        let anchor = Thumbprint::from_bytes([1; 32]);
        let head = HeadPin {
            anchor,
            size: 3,
            root: crate::merkle::Hash::from_slice(&[2; 32]).unwrap(),
        };
        let proxy = KdcProxy {
            urls: vec!["https://ipa1.b.test/KdcProxy".into()],
            ca: ProxyCa::System,
        };
        let trusted = TrustedRealm {
            sid: None,
            ranges: Vec::new(),
            heads: vec![head],
            kdc_proxy: Some(proxy.clone()),
            ..trusted("B.TEST", anchor)
        };
        let trusted_json = concat!(
            r#"{"realm":"B.TEST","domain":"b.test","servers":["ipa1.b.test"],"#,
            r#""anchors":["@A"],"heads":[{"anchor":"@A","root":"@R","size":3}],"#,
            r#""kdc_proxy":{"urls":["https://ipa1.b.test/KdcProxy"],"ca":"system"}}"#,
        )
        .replace("@A", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        .replace("@R", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI");
        assert_eq!(trusted.to_json(), trusted_json);
        assert_eq!(
            TrustedRealm::from_json(trusted_json.as_bytes()).unwrap(),
            trusted
        );
        for bad in [
            trusted_json.replace(r#""size":3"#, r#""size":"3""#),
            trusted_json.replace("system", "other"),
            trusted_json.replace(r#""urls":[""#, r#""urls":[1,""#),
            trusted_json.replace("AgIC", "AgI"),
        ] {
            assert!(TrustedRealm::from_json(bad.as_bytes()).is_err(), "{bad}");
        }

        let mut info = RealmInfo {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: "EXAMPLE.TEST".into(),
            domain: "example.test".into(),
            basedn: "dc=example,dc=test".into(),
            server: "ipa1.example.test".into(),
            servers: vec!["ipa1.example.test".into()],
            ca_certs: vec![b"ca-der".to_vec()],
            pkinit_anchors: Vec::new(),
            anchors: vec![anchor],
            heads: vec![head],
            trusts: vec![trusted],
            kdc_proxy: Some(proxy),
        };
        let info_json = format!(
            r#"{{"realm":"EXAMPLE.TEST","domain":"example.test","basedn":"dc=example,dc=test","server":"ipa1.example.test","servers":["ipa1.example.test"],"ca_certs":["Y2EtZGVy"],"pkinit_anchors":[],"anchors":["@A"],"heads":[{{"anchor":"@A","root":"@R","size":3}}],"trusts":[{trusted_json}],"kdc_proxy":{{"urls":["https://ipa1.b.test/KdcProxy"],"ca":"system"}}}}"#,
        )
        .replace("@A", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        .replace("@R", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI");
        assert_eq!(
            info.to_value(),
            serde_json::from_str::<serde_json::Value>(&info_json).unwrap()
        );
        // Older advertisements have no heads, trusts or proxy.
        info.ca_certs.clear();
        info.heads.clear();
        info.trusts.clear();
        info.kdc_proxy = None;
        let old = r#"{"realm":"EXAMPLE.TEST","domain":"example.test","basedn":"dc=example,dc=test","server":"ipa1.example.test","servers":["ipa1.example.test"],"ca_certs":[],"pkinit_anchors":[],"anchors":["@A"]}"#
            .replace("@A", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE");
        let old: serde_json::Value = serde_json::from_str(&old).unwrap();
        assert_eq!(info.to_value(), old);
        assert_eq!(RealmInfo::from_value(&old).unwrap(), info);
    }

    #[test]
    fn trusted_realms_are_separate_realms() {
        let mut t = test_realm("ipa1.example.test");
        let other = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        t.info.trusts = vec![trusted("B.TEST", *other.public().thumbprint())];
        let back = RealmInfo::from_value(&t.info.to_value()).unwrap();
        assert_eq!(back, t.info);

        let own = *t.anchor.public().thumbprint();
        let refused = [
            // The advertising realm itself, in any case.
            vec![trusted("example.test", *other.public().thumbprint())],
            // Listed twice.
            vec![
                trusted("B.TEST", *other.public().thumbprint()),
                trusted("b.test", *other.public().thumbprint()),
            ],
            // Sharing an anchor with the advertising realm.
            vec![trusted("B.TEST", own)],
            // Names that would inject into krb5.conf or escape a path.
            vec![TrustedRealm {
                sid: None,
                ranges: Vec::new(),
                realm: "B.TEST\n[libdefaults]".into(),
                ..trusted("B.TEST", *other.public().thumbprint())
            }],
            vec![TrustedRealm {
                sid: None,
                ranges: Vec::new(),
                servers: vec!["../etc".into()],
                ..trusted("B.TEST", *other.public().thumbprint())
            }],
        ];
        for trusts in refused {
            let info = RealmInfo {
                sid: None,
                ranges: Vec::new(),
                trusts,
                realm: "EXAMPLE.TEST".into(),
                ..t.info.clone()
            };
            assert!(RealmInfo::from_value(&info.to_value()).is_err(), "{info:?}");
        }
        assert!(is_safe_name("ipa1.b-c_d.test"));
        for bad in ["", ".x", "-x", "a b", "a/b", "a}b", "a=b"] {
            assert!(!is_safe_name(bad), "{bad:?}");
        }
    }

    fn verified(t: &TestRealm) -> VerifiedRealm {
        VerifiedRealm::verify(
            &t.signed(),
            "EXAMPLE.TEST",
            &[*t.anchor.public().thumbprint()],
            &Policy::default(),
            SystemTime::now(),
        )
        .unwrap()
    }

    #[test]
    fn enrollment_anchors_must_be_vouched_for() {
        let t = test_realm("ipa1.example.test");
        let v = verified(&t);
        let own = *t.anchor.public().thumbprint();
        // The realm's advertised anchors, and the proof's own ends, pass.
        v.check_anchors(&[own]).unwrap();
        // A pinned anchor the client does not have does not: the
        // enrollment cannot introduce trust the advertisement did not
        // vouch for.
        let stranger = *SigningKey::generate(SignatureAlg::MlDsa65)
            .unwrap()
            .public()
            .thumbprint();
        assert!(matches!(
            v.check_anchors(&[stranger]),
            Err(Error::Mismatch(_))
        ));
        // Nor may a stranger ride along beside a real one.
        assert!(matches!(
            v.check_anchors(&[own, stranger]),
            Err(Error::Mismatch(_))
        ));
        // Empty is no choice at all.
        assert!(matches!(v.check_anchors(&[]), Err(Error::Mismatch(_))));
    }

    #[test]
    fn enrollment_epoch_must_match_the_advertisement() {
        let t = test_realm("ipa1.example.test");
        let v = verified(&t);
        // This advertisement named no log: any watermark stands (a server
        // with no epoch log yet names none, §4.8).
        v.check_epoch((7, [1; 48])).unwrap();
        // One that names a log demands the same watermark.
        let e = (3, [2; 48]);
        // Re-sign with an epoch member, as the server's advertisement does.
        let set = t
            .keys
            .advertisement(&t.info, &t.delegation, now() - 10, now() + 3600, Some(e))
            .unwrap();
        let v = VerifiedRealm::verify(
            &set,
            "EXAMPLE.TEST",
            &[*t.anchor.public().thumbprint()],
            &Policy::default(),
            SystemTime::now(),
        )
        .unwrap();
        v.check_epoch(e).unwrap();
        assert!(matches!(
            v.check_epoch((4, [2; 48])),
            Err(Error::Mismatch(_))
        ));
        assert!(matches!(
            v.check_epoch((3, [3; 48])),
            Err(Error::Mismatch(_))
        ));
    }

    #[test]
    fn advertisement_must_describe_the_deployment() {
        let mut t = test_realm("ipa1.example.test");
        t.info.servers = vec!["ipa1.example.test".into(), "ipa2.example.test".into()];
        let v = verified(&t);
        let deployment = |servers: &[&str], domain: Option<&str>| Deployment {
            servers: servers.iter().map(|s| (*s).to_owned()).collect(),
            domain: domain.map(str::to_owned),
        };

        // Names compare without case or a trailing dot; the domain is
        // checked only when the client knows one.
        for ok in [
            deployment(&["ipa1.example.test"], None),
            deployment(&["IPA1.Example.Test."], Some("Example.Test")),
            deployment(
                &["ipa2.example.test", "ipa1.example.test"],
                Some("example.test"),
            ),
        ] {
            v.check_deployment(&ok).unwrap();
        }
        for (bad, why) in [
            (
                deployment(&["ipa2.example.test"], None),
                "not one of the servers to use",
            ),
            (deployment(&[], None), "not one of the servers to use"),
            (
                deployment(&["ipa1.example.test"], Some("other.test")),
                "not other.test",
            ),
        ] {
            let e = v.check_deployment(&bad).unwrap_err();
            assert!(matches!(e, Error::Deployment(_)), "{e}");
            assert!(e.to_string().contains(why), "{e}");
        }

        // A server that does not list itself among the realm's servers.
        t.info.servers = vec!["ipa2.example.test".into()];
        let e = verified(&t)
            .check_deployment(&deployment(&["ipa1.example.test"], None))
            .unwrap_err();
        assert!(e.to_string().contains("not among the servers"), "{e}");
    }

    #[test]
    fn kdcs_are_narrowed_to_the_deployment() {
        let mut t = test_realm("ipa1.example.test");
        t.info.servers = vec![
            "ipa1.example.test".into(),
            "ipa2.example.test".into(),
            "kdc.elsewhere.test".into(),
        ];
        let v = verified(&t);
        let d = Deployment::servers(&["ipa1.example.test".into(), "IPA2.example.test".into()]);
        assert_eq!(
            v.kdcs_within(&d),
            ["ipa1.example.test", "ipa2.example.test"]
        );
        let conf = v.krb5_conf("/p.pem", &d);
        assert!(conf.contains("kdc = ipa2.example.test:88"));
        assert!(!conf.contains("elsewhere"), "{conf}");
        let conf = v.krb5_conf(
            "/p.pem",
            &Deployment::servers(&["ipa1.example.test".into()]),
        );
        assert!(!conf.contains("ipa2"), "{conf}");
    }

    #[test]
    fn realm_section_has_no_defaults() {
        let s = krb5_realm_section("B.TEST", "b.test", &["k1", "k2", "k1"], "/p.pem");
        assert!(!s.contains("[libdefaults]"));
        assert!(s.contains("B.TEST = {"));
        assert_eq!(s.lines().filter(|l| l.trim() == "kdc = k1:88").count(), 1);
        assert!(s.contains("pkinit_anchors = FILE:/p.pem"));
        assert!(s.contains(".b.test = B.TEST"));
    }

    #[test]
    fn verify_realm_advertisement() {
        let t = test_realm("ipa1.example.test");
        let json = t.signed().to_json();
        let adv = SignedAdvertisement::from_json(json.as_bytes()).unwrap();
        let anchors = [*t.anchor.public().thumbprint()];
        let v = VerifiedRealm::verify(
            &adv,
            "EXAMPLE.TEST",
            &anchors,
            &Policy::default(),
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(v.server(), "ipa1.example.test");
        assert_eq!(v.join_key().unwrap().kid(), t.keys.join[0].public().kid());
        assert_eq!(
            v.escrow_key().unwrap().kid(),
            t.keys.escrow[0].public().kid()
        );
        assert!(
            v.advertisement().exchange_keys().is_empty(),
            "no plain Tang keys"
        );
        v.check_ca_certs(std::slice::from_ref(&t.ca)).unwrap();
        assert!(v.check_ca_certs(&[b"other".to_vec()]).is_err());
        assert!(v.check_ca_certs(&[]).is_err());
        let conf = v.krb5_conf(
            "/tmp/anchors.pem",
            &Deployment::servers(&["ipa1.example.test".into()]),
        );
        assert!(conf.contains("default_realm = EXAMPLE.TEST"));
        assert!(conf.contains("    forwardable = true\n"));
        assert!(conf.contains("        kdc = ipa1.example.test:88\n"));
        assert!(conf.contains("pkinit_anchors = FILE:/tmp/anchors.pem"));
        assert_eq!(
            v.info().pkinit_anchors,
            vec![include_bytes!("../tests/data/pkinit-ca.der").to_vec()]
        );

        assert!(matches!(
            VerifiedRealm::verify(
                &adv,
                "OTHER.TEST",
                &anchors,
                &Policy::default(),
                SystemTime::now()
            ),
            Err(Error::WrongRealm)
        ));
        let stranger = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        assert!(matches!(
            VerifiedRealm::verify(
                &adv,
                "EXAMPLE.TEST",
                &[*stranger.public().thumbprint()],
                &Policy::default(),
                SystemTime::now()
            ),
            Err(Error::UntrustedAnchor)
        ));
    }

    #[test]
    fn delegation_must_match_signer_and_info() {
        // A server signing with a key that is not the delegated one.
        let mut t = test_realm("ipa1.example.test");
        t.keys.signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let anchors = [*t.anchor.public().thumbprint()];
        assert!(matches!(
            VerifiedRealm::verify(
                &t.signed(),
                "EXAMPLE.TEST",
                &anchors,
                &Policy::default(),
                SystemTime::now()
            ),
            Err(Error::Crypto(_))
        ));

        // Realm info naming another server than the delegation.
        let mut t = test_realm("ipa1.example.test");
        t.info.server = "ipa2.example.test".into();
        let anchors = [*t.anchor.public().thumbprint()];
        assert!(matches!(
            VerifiedRealm::verify(
                &t.signed(),
                "EXAMPLE.TEST",
                &anchors,
                &Policy::default(),
                SystemTime::now()
            ),
            Err(Error::Mismatch(_))
        ));
    }

    #[test]
    fn advertised_certificates_must_be_ca_certificates() {
        // What a host would write into ca.crt or its PKINIT anchors: a
        // blob that is no certificate, and an end-entity certificate.
        let leaf = synta_certificate::pem_to_der(include_bytes!("../tests/data/mtc-demo-leaf.pem"));
        for bad in [b"IPA CA (DER)".to_vec(), leaf[0].clone()] {
            for pkinit in [false, true] {
                let mut t = test_realm("ipa1.example.test");
                if pkinit {
                    t.info.pkinit_anchors.push(bad.clone());
                } else {
                    t.info.ca_certs.push(bad.clone());
                }
                let anchors = [*t.anchor.public().thumbprint()];
                assert!(matches!(
                    VerifiedRealm::verify(
                        &t.signed(),
                        "EXAMPLE.TEST",
                        &anchors,
                        &Policy::default(),
                        SystemTime::now()
                    ),
                    Err(Error::NotCa { entry: 2, .. })
                ));
            }
        }

        // A Merkle Tree CA is one, though it is unsigned.
        let mut t = test_realm("ipa1.example.test");
        let mtc = synta_certificate::pem_to_der(include_bytes!("../tests/data/mtc-demo-ca.pem"));
        t.info.ca_certs.push(mtc[0].clone());
        assert!(verified(&t).info().ca_certs.contains(&mtc[0]));
    }

    #[test]
    fn kdc_proxy_urls_are_safe_in_krb5_conf() {
        for ok in [
            "https://ipa1.b.test/KdcProxy",
            "https://id.fedoraproject.org/KdcProxy",
            "https://kdc.b.test:8443/KdcProxy",
            "https://kdc.b.test",
            "https://kdc.b.test/a/b~c_d.e-f/",
        ] {
            assert!(is_safe_proxy_url(ok), "{ok}");
        }
        for bad in [
            "http://ipa1.b.test/KdcProxy",
            "ipa1.b.test/KdcProxy",
            "https://",
            "https:///KdcProxy",
            "https://ipa1.b.test:/KdcProxy",
            "https://ipa1.b.test:0/KdcProxy",
            "https://ipa1.b.test:65536/KdcProxy",
            "https://ipa1.b.test:+443/KdcProxy",
            "https://user@ipa1.b.test/KdcProxy",
            "https://ipa1.b.test/KdcProxy?x=1",
            "https://ipa1.b.test/Kdc Proxy",
            "https://ipa1.b.test/KdcProxy\n    }",
            "https://ipa1.b.test/KdcProxy}",
            "https://-b.test/KdcProxy",
        ] {
            assert!(!is_safe_proxy_url(bad), "{bad}");
        }
        let long = format!("https://b.test/{}", "a".repeat(500));
        assert!(!is_safe_proxy_url(&long));
    }

    #[test]
    fn kdc_proxies_round_trip_and_are_checked() {
        let mut t = test_realm("ipa1.example.test");
        let other = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let proxy = |ca, urls: &[&str]| KdcProxy {
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            ca,
        };
        let b = TrustedRealm {
            sid: None,
            ranges: Vec::new(),
            kdc_proxy: Some(proxy(ProxyCa::Realm, &["https://ipa1.b.test/KdcProxy"])),
            ..trusted("B.TEST", *other.public().thumbprint())
        };
        // The default CA is no member at all; another one is named.
        let json = b.to_json();
        assert!(json.contains(r#""kdc_proxy":{"urls":["https://ipa1.b.test/KdcProxy"]}"#));
        assert_eq!(TrustedRealm::from_json(json.as_bytes()).unwrap(), b);
        t.info.trusts = vec![b.clone()];
        t.info.kdc_proxy = Some(proxy(
            ProxyCa::System,
            &["https://id.example.test/KdcProxy"],
        ));
        let value = t.info.to_value();
        assert_eq!(value["kdc_proxy"]["ca"], "system");
        assert_eq!(RealmInfo::from_value(&value).unwrap(), t.info);
        // An unknown CA, an unsafe URL or no URL at all is refused, in
        // the realm's own entry or a trusted realm's.
        let mut unknown = value.clone();
        unknown["kdc_proxy"]["ca"] = "anything".into();
        assert!(RealmInfo::from_value(&unknown).is_err());
        for bad in [
            proxy(ProxyCa::Realm, &[]),
            proxy(ProxyCa::Realm, &["https://b.test/KdcProxy\n[libdefaults]"]),
        ] {
            let own = RealmInfo {
                sid: None,
                ranges: Vec::new(),
                kdc_proxy: Some(bad.clone()),
                ..t.info.clone()
            };
            assert!(RealmInfo::from_value(&own.to_value()).is_err(), "{bad:?}");
            let theirs = RealmInfo {
                sid: None,
                ranges: Vec::new(),
                trusts: vec![TrustedRealm {
                    sid: None,
                    ranges: Vec::new(),
                    kdc_proxy: Some(bad.clone()),
                    ..b.clone()
                }],
                ..t.info.clone()
            };
            assert!(
                RealmInfo::from_value(&theirs.to_value()).is_err(),
                "{bad:?}"
            );
        }
        // An advertisement without proxies is what it was before them.
        t.info.trusts = vec![trusted("B.TEST", *other.public().thumbprint())];
        t.info.kdc_proxy = None;
        assert!(!t.info.to_value().to_string().contains("kdc_proxy"));
    }

    #[test]
    fn proxied_realm_section() {
        let proxy = KdcProxy {
            urls: vec![
                "https://ipa1.b.test/KdcProxy".into(),
                "https://ipa2.b.test/KdcProxy".into(),
                "https://ipa1.b.test/KdcProxy".into(),
            ],
            ca: ProxyCa::Realm,
        };
        let s = krb5_proxied_realm_section("B.TEST", "b.test", &proxy, "/ca.crt", "/p.pem");
        assert!(!s.contains("[libdefaults]"));
        assert_eq!(
            s.lines()
                .filter(|l| l.trim().starts_with("kdc = "))
                .map(str::trim)
                .collect::<Vec<_>>(),
            [
                "kdc = https://ipa1.b.test/KdcProxy",
                "kdc = https://ipa2.b.test/KdcProxy"
            ]
        );
        assert!(!s.contains("master_kdc"), "{s}");
        assert!(s.contains("http_anchors = FILE:/ca.crt"), "{s}");
        assert!(s.contains("pkinit_anchors = FILE:/p.pem"), "{s}");
        assert!(s.contains(".b.test = B.TEST"), "{s}");
        // A public front end: the system's trust store, so no anchors.
        let public = KdcProxy {
            ca: ProxyCa::System,
            ..proxy
        };
        let s = krb5_proxied_realm_section("B.TEST", "b.test", &public, "/ca.crt", "/p.pem");
        assert!(!s.contains("http_anchors"), "{s}");
    }

    #[test]
    fn domain_sids_are_three_canonical_sub_authorities() {
        for good in [
            "S-1-5-21-1-2-3",
            "S-1-5-21-0-0-0",
            "S-1-5-21-4294967295-1234567890-3",
        ] {
            assert!(is_domain_sid(good), "{good}");
        }
        for bad in [
            "",
            "S-1-5-21-1-2",
            "S-1-5-21-1-2-3-4",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3 ",
            "S-1-5-21-1-2-+3",
            "S-1-5-21-1-2-03",
            "S-1-5-21-1-2-4294967296",
            "S-1-5-21-1--3",
            "s-1-5-21-1-2-3",
            "S-1-5-21-1-2-3,cn=x",
        ] {
            assert!(!is_domain_sid(bad), "{bad:?}");
        }
    }

    #[test]
    fn trusted_realm_sid_round_trip() {
        let a = *test_realm("ipa1.example.test").anchor.public().thumbprint();
        let mut t = TrustedRealm {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: "B.TEST".into(),
            domain: "b.test".into(),
            servers: vec!["ipa1.b.test".into()],
            anchors: vec![a],
            heads: Vec::new(),
            kdc_proxy: None,
        };
        // Absent when none, and a value from before the SID still parses.
        assert!(!t.to_json().contains("sid"));
        assert_eq!(TrustedRealm::from_json(t.to_json().as_bytes()).unwrap(), t);
        t.sid = Some("S-1-5-21-1-2-3".into());
        assert!(t.to_json().contains(r#""sid":"S-1-5-21-1-2-3""#));
        assert_eq!(TrustedRealm::from_json(t.to_json().as_bytes()).unwrap(), t);
        t.validate_for("A.TEST", &[]).unwrap();
        // Anything else is refused, on parse and when checked.
        t.sid = Some("S-1-5-21-1-2-3\nobjectClass: x".into());
        assert!(TrustedRealm::from_json(t.to_json().as_bytes()).is_err());
        assert!(t.validate_for("A.TEST", &[]).is_err());
    }

    #[test]
    fn realm_info_sid_is_validated() {
        let mut info = test_realm("ipa1.example.test").info;
        info.validate().unwrap();
        info.sid = Some("S-1-5-21-1-2-3".into());
        info.validate().unwrap();
        assert_eq!(
            RealmInfo::from_value(&info.to_value()).unwrap().sid,
            info.sid
        );
        info.sid = Some("S-1-5-21-1-2".into());
        assert!(info.validate().is_err());
        assert!(RealmInfo::from_value(&info.to_value()).is_err());
    }

    fn range(base: u32, size: u32) -> IdRange {
        IdRange { base, size }
    }

    #[test]
    fn id_ranges_are_checked() {
        for good in [
            vec![],
            vec![range(1, 1)],
            vec![range(1000, 200_000), range(5, 10)],
            vec![range(1, 5), range(6, 5)],
            vec![range(u32::MAX - 1, 1)],
            vec![range(1, u32::MAX - 1)],
            (0..16).map(|i| range(1 + i * 10, 10)).collect(),
        ] {
            check_ranges(&good).unwrap_or_else(|_| panic!("{good:?}"));
        }
        for bad in [
            vec![range(1, 0)],
            vec![range(0, 5)],
            vec![range(u32::MAX, 1)],
            vec![range(u32::MAX - 1, 2)],
            vec![range(1, u32::MAX)],
            vec![range(u32::MAX - 5, u32::MAX)],
            vec![range(10, 5), range(14, 5)],
            vec![range(14, 5), range(10, 5)],
            vec![range(10, 5), range(10, 5)],
            vec![range(10, 100), range(50, 1)],
            (0..17).map(|i| range(1 + i * 10, 10)).collect(),
        ] {
            assert!(check_ranges(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn id_ranges_round_trip() {
        let a = *test_realm("ipa1.example.test").anchor.public().thumbprint();
        let mut t = TrustedRealm {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: "B.TEST".into(),
            domain: "b.test".into(),
            servers: vec!["ipa1.b.test".into()],
            anchors: vec![a],
            heads: Vec::new(),
            kdc_proxy: None,
        };
        // Absent when none, and a value from before the ranges parses.
        assert!(!t.to_json().contains("ranges"));
        assert_eq!(TrustedRealm::from_json(t.to_json().as_bytes()).unwrap(), t);
        // The order given is kept.
        t.ranges = vec![range(300_000, 10), range(1000, 200_000)];
        assert!(
            t.to_json()
                .contains(r#""ranges":[{"base":300000,"size":10},{"base":1000,"size":200000}]"#)
        );
        assert_eq!(TrustedRealm::from_json(t.to_json().as_bytes()).unwrap(), t);
        t.validate_for("A.TEST", &[]).unwrap();
        t.ranges = vec![range(10, 5), range(12, 5)];
        assert!(TrustedRealm::from_json(t.to_json().as_bytes()).is_err());
        assert!(t.validate_for("A.TEST", &[]).is_err());
    }

    #[test]
    fn realm_info_ranges_are_validated() {
        let mut info = test_realm("ipa1.example.test").info;
        info.ranges = vec![range(1000, 200_000)];
        info.validate().unwrap();
        assert_eq!(
            RealmInfo::from_value(&info.to_value()).unwrap().ranges,
            info.ranges
        );
        info.ranges = vec![range(1000, 0)];
        assert!(info.validate().is_err());
        assert!(RealmInfo::from_value(&info.to_value()).is_err());
    }

    #[test]
    fn as_partner_carries_the_ranges() {
        let mut t = test_realm("ipa1.example.test");
        t.info.ranges = vec![range(1000, 200_000)];
        let signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let server = EnrollServer::new(ServerKeys::new(signing), t.info, t.delegation);
        assert_eq!(server.as_partner().ranges, [range(1000, 200_000)]);
    }

    #[test]
    fn as_partner_carries_the_sid() {
        let mut t = test_realm("ipa1.example.test");
        t.info.sid = Some("S-1-5-21-1-2-3".into());
        let signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let server = EnrollServer::new(ServerKeys::new(signing), t.info, t.delegation);
        assert_eq!(server.as_partner().sid.as_deref(), Some("S-1-5-21-1-2-3"));
    }

    #[test]
    fn trusted_realm_heads_round_trip() {
        let a = *test_realm("ipa1.example.test").anchor.public().thumbprint();
        let head = HeadPin {
            anchor: a,
            size: 3,
            root: crate::merkle::test_hash(7),
        };
        let t = TrustedRealm {
            sid: None,
            flat_name: None,
            ranges: Vec::new(),
            realm: "B.TEST".into(),
            domain: "b.test".into(),
            servers: vec!["ipa1.b.test".into()],
            anchors: vec![a],
            heads: vec![head],
            kdc_proxy: None,
        };
        assert_eq!(TrustedRealm::from_json(t.to_json().as_bytes()).unwrap(), t);
        // pins(): the head for an anchor it lists, none for one it
        // does not (DESIGN-claim-logs.md §3).
        assert_eq!(t.pins(), vec![head]);
        let stranger = TrustedRealm {
            sid: None,
            ranges: Vec::new(),
            anchors: vec![Thumbprint::from_bytes([9; 32])],
            heads: vec![head],
            ..t.clone()
        };
        assert_eq!(stranger.pins(), Vec::<HeadPin>::new());

        // A partner without heads (an older one) parses to none, and
        // the JSON form of one without heads carries no member.
        let bare = TrustedRealm {
            sid: None,
            ranges: Vec::new(),
            heads: Vec::new(),
            ..t
        };
        let json = bare.to_json();
        assert!(!json.contains("heads"));
        assert_eq!(TrustedRealm::from_json(json.as_bytes()).unwrap(), bare);

        // validate_for still separates the realms: a head is a fact
        // about an anchor, not a new way to share one.
        assert!(bare.validate_for("EXAMPLE.TEST", &[a]).is_err());
    }

    #[test]
    fn as_partner_carries_the_heads() {
        // The partner form fills heads from the server's published
        // vouches, aligned with its anchors (DESIGN-claim-logs.md §3).
        let t = test_realm("ipa1.example.test");
        let a = *t.anchor.public().thumbprint();
        let signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let server = EnrollServer::new(
            ServerKeys::new(signing),
            t.info.clone(),
            t.delegation.clone(),
        );
        assert_eq!(server.as_partner().heads, Vec::<HeadPin>::new());
        let vouch = SignedVouch::issue(
            &t.anchor,
            "EXAMPLE.TEST",
            [t.delegation
                .claim()
                .unwrap()
                .leaf(crate::merkle::TreeHash::Sha256)
                .unwrap()],
            now() - 60,
            now() + VOUCH_VALIDITY,
            None,
        )
        .unwrap();
        let mut vouches = std::collections::HashMap::new();
        vouches.insert(a, vouch);
        server.publish(t.delegation.clone(), vec![a], vouches);
        let heads = server.as_partner().heads;
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].anchor, a);
        assert_eq!(heads[0].size, 1);
    }
}

//! Establishing a trust between two IPA realms (§17.4).
//!
//! Realm B's administrator issues an invitation; an A server, for A's
//! administrator, sends B a trust request sealed to B's trust key:
//!
//! ```text
//! invitation = ipa-ku-trust1:<REALM-B>:<B anchor>:<direction>:<one-time secret>
//! (ct, ss)     = Encaps(ek_trust)            (dk_e, ek_e) = KeyGen()
//! T  = H(alg ‖ kid ‖ B signer ‖ realm B ‖ realm A ‖ direction ‖ H(ct) ‖ H(ek_e))
//! k  = HKDF(ss, "req" ‖ T)
//!      ── TrustRequest(alg, kid, realm B, realm A, direction, ct, ek_e,
//!            GCM_k(secret, A's realm, A's delegation, A's server key,
//!                  ML-DSA(A's server key, T, "ipa-ku-trust/v1 request"),
//!                  A's domain level)) ──▶
//! (ct_e, ss_e) = Encaps(ek_e)                T' = H(T ‖ H(ct_e))
//! k' = HKDF(ss ‖ ss_e, "rsp" ‖ T')           trust secret = HKDF(ss ‖ ss_e, "trust-secret" ‖ T')
//!      ◀── TrustResponse(ct_e, GCM_k'(B's realm, B's domain level)) ──
//! code = HKDF(ss ‖ ss_e, "confirm" ‖ T' ‖ A's anchors ‖ B's anchors), as 8 digits
//! ```
//!
//! The invitation's secret authorises the request; A's delegation, checked
//! against the anchors A sends and binding the signing key that signed `T`,
//! shows that a server of A made it.  Both sides derive the same trust
//! secret, which neither chose alone, for the cross-realm Kerberos keys
//! (FreeIPA's `trust-add --trust_secret`).  All derivations use their own
//! protocol domain, so nothing here can be taken for a join.

use native_ossl::util::SecretBuf;
use tang_pqc::primitives::{self, Domain};
use tang_pqc::wire::{Reader, Writer};
use tang_pqc::{ExchangeKey, ExchangeKeyPair, KemAlg, SigningKey, Thumbprint, b64};

use crate::delegation::Delegation;
use crate::enrollment::Secret;
use crate::error::{Error, Result};
use crate::realm::{IdRange, TrustedRealm, VerifiedRealm, check_flat_name, check_ranges};
use crate::server::{Directory, DirectoryError};

/// Domain of all trust derivations.
pub const DOMAIN: Domain = Domain::new("ipa-ku-trust/v1");

/// ML-DSA context of the initiating server's signature over `T`.
pub(crate) const SIGN_CONTEXT: &[u8] = b"ipa-ku-trust/v1 request";

const PREFIX: &str = "ipa-ku-trust1";
const SECRET_LABEL: &[u8] = b"ipa-ku-trust/v1 invitation";
/// Minimum IPA domain level required for IPA-to-IPA trust.
pub const MIN_TRUST_DOMAIN_LEVEL: u32 = 2;

/// Reject realms that have not enabled IPA-to-IPA trust.
///
/// # Errors
///
/// The domain level is too low.
pub fn check_domain_level(level: u32) -> Result<()> {
    if level < MIN_TRUST_DOMAIN_LEVEL {
        return Err(Error::Mismatch("IPA trust requires domain level 2"));
    }
    Ok(())
}

/// Trust direction from the local realm's perspective.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TrustDirection {
    /// The partner authenticates to this realm.
    Inbound = 1,
    /// This realm authenticates to the partner.
    Outbound = 2,
    /// Both realms authenticate to each other.
    Both = 3,
}

impl TrustDirection {
    /// The partner's corresponding direction.
    #[must_use]
    pub fn inverse(self) -> Self {
        match self {
            Self::Inbound => Self::Outbound,
            Self::Outbound => Self::Inbound,
            Self::Both => Self::Both,
        }
    }

    fn issuer(value: u8) -> Result<Self> {
        match value {
            2 => Ok(Self::Outbound),
            3 => Ok(Self::Both),
            _ => Err(Error::Malformed("trust invitation direction")),
        }
    }
}

/// A trust invitation: `ipa-ku-trust1:<REALM>:<anchor>:<direction>:<secret>`.
#[derive(Debug)]
pub struct Invitation {
    realm: String,
    anchor: Thumbprint,
    direction: TrustDirection,
    secret: Secret,
}

impl Invitation {
    /// A new invitation to `realm`, pinning its `anchor`, with a fresh
    /// 256-bit secret.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn new(realm: &str, anchor: Thumbprint) -> Result<Self> {
        Self::new_with_direction(realm, anchor, TrustDirection::Outbound)
    }

    /// Create an invitation with the issuer's authorized direction.
    ///
    /// # Errors
    ///
    /// An unsupported direction or an OpenSSL error.
    pub fn new_with_direction(
        realm: &str,
        anchor: Thumbprint,
        direction: TrustDirection,
    ) -> Result<Self> {
        TrustDirection::issuer(direction as u8)?;
        let s = tang_pqc::primitives::random_secret(32)?;
        Ok(Self {
            realm: realm.into(),
            anchor,
            direction,
            secret: Secret::new(b64::encode(s.as_ref()).as_bytes()),
        })
    }

    /// Parse.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn parse(text: &[u8]) -> Result<Self> {
        let malformed = || Error::Malformed("trust invitation");
        let text = std::str::from_utf8(text).map_err(|_| malformed())?.trim();
        let mut parts = text.splitn(5, ':');
        let (Some(PREFIX), Some(realm), Some(anchor), Some(direction), Some(secret)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(malformed());
        };
        if realm.is_empty() || secret.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            realm: realm.into(),
            anchor: anchor.parse().map_err(|_| malformed())?,
            direction: TrustDirection::issuer(direction.parse().map_err(|_| malformed())?)?,
            secret: Secret::new(secret.as_bytes()),
        })
    }

    /// Encode.
    #[must_use]
    pub fn encode(&self) -> SecretBuf {
        let mut s = format!(
            "{PREFIX}:{}:{}:{}:",
            self.realm, self.anchor, self.direction as u8
        )
        .into_bytes();
        s.extend_from_slice(self.secret.as_bytes());
        SecretBuf::new(s)
    }

    /// The inviting realm.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Its anchor, to verify its advertisement with.
    #[must_use]
    pub fn anchor(&self) -> &Thumbprint {
        &self.anchor
    }

    /// The authorized direction from the issuer's perspective.
    #[must_use]
    pub fn direction(&self) -> TrustDirection {
        self.direction
    }

    /// What the inviting realm stores: a hash of the secret.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn secret_hash(&self) -> Result<InvitationHash> {
        secret_hash(self.secret.as_bytes(), self.direction)
    }
}

/// The stored form of an invitation secret: SHA-384 under every policy,
/// as no key decides it and a stored hash must outlive a policy change.
pub type InvitationHash = [u8; primitives::SHA384_LEN];

pub(crate) fn secret_hash(secret: &[u8], direction: TrustDirection) -> Result<InvitationHash> {
    Ok(primitives::sha384(&[
        SECRET_LABEL,
        &[direction as u8],
        secret,
    ])?)
}

/// Encode a realm's description:
/// `realm ‖ domain ‖ n[server] ‖ n[anchor] ‖ sid ‖ flat ‖ n[base ‖ size]`
/// (`sid` and `flat` empty when the realm has none, the ID ranges' `u32`s
/// big-endian).
fn put_realm(w: &mut Writer, r: &TrustedRealm) -> Result<()> {
    let count = |n: usize| u8::try_from(n).map_err(|_| Error::Malformed("too many entries"));
    w.str(&r.realm).str(&r.domain).u8(count(r.servers.len())?);
    for s in &r.servers {
        w.str(s);
    }
    w.u8(count(r.anchors.len())?);
    for a in &r.anchors {
        w.fixed(a.as_bytes());
    }
    // The domain SID, empty for none: a SID is never empty.
    w.str(r.sid.as_deref().unwrap_or_default());
    w.str(r.flat_name.as_deref().unwrap_or_default());
    w.u8(count(r.ranges.len())?);
    for range in &r.ranges {
        w.fixed(&range.base.to_be_bytes())
            .fixed(&range.size.to_be_bytes());
    }
    Ok(())
}

fn get_realm(r: &mut Reader) -> Result<TrustedRealm> {
    let realm = r.str()?.to_owned();
    let domain = r.str()?.to_owned();
    let servers = r.list(|r| r.str().map(str::to_owned))?;
    let anchors = r.list(|r| r.fixed().map(Thumbprint::from_bytes))?;
    let sid = Some(r.str()?.to_owned()).filter(|s| !s.is_empty());
    let flat_name = Some(r.str()?.to_owned()).filter(|s| !s.is_empty());
    check_flat_name(flat_name.as_deref())?;
    let ranges = r.list(|r| {
        Ok(IdRange {
            base: u32::from_be_bytes(r.fixed()?),
            size: u32::from_be_bytes(r.fixed()?),
        })
    })?;
    // Bounded here too, so no more than a few are held.
    check_ranges(&ranges)?;
    Ok(TrustedRealm {
        sid,
        flat_name,
        ranges,
        realm,
        domain,
        servers,
        anchors,
        // The wire form carries no heads: they arrive with the
        // partner's first refresh, from its advertisement
        // (DESIGN-claim-logs.md §3).
        heads: Vec::new(),
        // Nor KDC proxies: those, too, come with the refresh.
        kdc_proxy: None,
    })
}

/// A trust request (`POST /ipa/ku/trust/{kid}`).
#[derive(Clone, PartialEq, Eq)]
pub struct TrustRequest {
    alg: KemAlg,
    kid: Thumbprint,
    realm: String,
    initiator: String,
    direction: TrustDirection,
    ciphertext: Box<[u8]>,
    ephemeral_key: Box<[u8]>,
    sealed: Box<[u8]>,
}

impl std::fmt::Debug for TrustRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustRequest")
            .field("kid", &self.kid)
            .field("realm", &self.realm)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}

const REQUEST_MAGIC: [u8; 4] = *b"IPTQ";
const BODY_MAGIC: [u8; 4] = *b"IPTB";
const RESPONSE_MAGIC: [u8; 4] = *b"IPTS";
const PAYLOAD_MAGIC: [u8; 4] = *b"IPTP";

impl TrustRequest {
    /// The trust key it is sealed to.
    #[must_use]
    pub fn kid(&self) -> &Thumbprint {
        &self.kid
    }

    /// The realm asked to trust.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The realm asking.
    #[must_use]
    pub fn initiator(&self) -> &str {
        &self.initiator
    }
    pub(crate) fn direction(&self) -> TrustDirection {
        self.direction
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(REQUEST_MAGIC);
        w.u8(1)
            .u8(self.alg.id())
            .fixed(self.kid.as_bytes())
            .str(&self.realm)
            .str(&self.initiator)
            .u8(self.direction as u8)
            .bytes(&self.ciphertext)
            .bytes(&self.ephemeral_key)
            .bytes(&self.sealed);
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf, REQUEST_MAGIC, "trust request")?;
        if r.u8()? != 1 {
            return Err(Error::Malformed("trust request version"));
        }
        let alg = KemAlg::from_id(r.u8()?)?;
        let request = Self {
            alg,
            kid: Thumbprint::from_bytes(r.fixed()?),
            realm: r.str()?.into(),
            initiator: r.str()?.into(),
            direction: TrustDirection::issuer(r.u8()?)?,
            ciphertext: r.bytes_exact(alg.ciphertext_len())?.into(),
            ephemeral_key: r.bytes_exact(alg.encapsulation_key_len())?.into(),
            sealed: r.bytes()?.into(),
        };
        r.finish()?;
        Ok(request)
    }

    pub(crate) fn alg(&self) -> KemAlg {
        self.alg
    }

    pub(crate) fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// `T`; `signer` is the asked realm's server signing key.
    pub(crate) fn transcript(&self, signer: &Thumbprint) -> Result<Vec<u8>> {
        let hash = self.alg.hash();
        let mut w = Writer::new(*b"IPTT");
        w.u8(self.alg.id())
            .fixed(self.kid.as_bytes())
            .fixed(signer.as_bytes())
            .str(&self.realm)
            .str(&self.initiator)
            .u8(self.direction as u8)
            .fixed(&primitives::digest(hash, &[&self.ciphertext])?)
            .fixed(&primitives::digest(hash, &[&self.ephemeral_key])?);
        let fields = w.finish();
        Ok(primitives::digest(hash, &[&fields])?)
    }

    pub(crate) fn open(&self, ss: &[u8], t: &[u8]) -> Result<TrustBody> {
        let k = DOMAIN.derive_one_shot_key(self.alg.hash(), &[ss], "req", &[t])?;
        let plain = k.open(&self.sealed).map_err(|_| Error::Refused)?;
        let mut r = Reader::new(plain.as_ref(), BODY_MAGIC, "trust request body")?;
        let body = TrustBody {
            secret: SecretBuf::from_slice(r.bytes()?),
            partner: get_realm(&mut r)?,
            delegation: Delegation::from_json(r.bytes()?)?,
            signer_key: r.str()?.to_owned(),
            signature: r.bytes()?.to_vec(),
            domain_level: u32::from_be_bytes(r.fixed()?),
        };
        r.finish()?;
        Ok(body)
    }

    /// Answer with `own` realm's description, and return the trust secret
    /// and the confirmation code for the request's `initiator` anchors.
    pub(crate) fn respond(
        &self,
        ss: &[u8],
        t: &[u8],
        domain_level: u32,
        own: &TrustedRealm,
        initiator: &[Thumbprint],
    ) -> Result<(TrustResponse, SecretBuf, ConfirmationCode)> {
        // Importing runs the FIPS 203 encapsulation-key check.
        let ephemeral = ExchangeKey::from_bytes(self.alg, &self.ephemeral_key)?;
        let (ct_e, ss_e) = ephemeral.encapsulate()?;
        let (k, secret) = response_keys(self.alg, ss, ss_e.as_ref(), t, &ct_e)?;
        let code = ConfirmationCode::derive(
            self.alg,
            ss,
            ss_e.as_ref(),
            t,
            &ct_e,
            initiator,
            &own.anchors,
        )?;
        let mut w = Writer::new(PAYLOAD_MAGIC);
        put_realm(&mut w, own)?;
        w.fixed(&domain_level.to_be_bytes());
        let response = TrustResponse {
            sealed: primitives::OneShotKey::try_new(k)?
                .seal(&w.finish())?
                .into(),
            ciphertext: ct_e.into(),
        };
        Ok((response, secret, code))
    }
}

/// The opened request body.
pub(crate) struct TrustBody {
    pub(crate) secret: SecretBuf,
    pub(crate) partner: TrustedRealm,
    pub(crate) delegation: Delegation,
    pub(crate) signer_key: String,
    pub(crate) signature: Vec<u8>,
    pub(crate) domain_level: u32,
}

/// `k'` and the trust secret.
fn response_keys(
    alg: KemAlg,
    ss: &[u8],
    ss_e: &[u8],
    t: &[u8],
    ct_e: &[u8],
) -> Result<(SecretBuf, SecretBuf)> {
    let hash = alg.hash();
    let t2 = response_transcript(alg, t, ct_e)?;
    Ok((
        DOMAIN.derive_key(hash, &[ss, ss_e], "rsp", &[&t2])?,
        DOMAIN.derive_key(hash, &[ss, ss_e], "trust-secret", &[&t2])?,
    ))
}

/// `T' = H(T ‖ H(ct_e))`.
fn response_transcript(alg: KemAlg, t: &[u8], ct_e: &[u8]) -> Result<Vec<u8>> {
    let hash = alg.hash();
    Ok(primitives::digest(
        hash,
        &[t, &primitives::digest(hash, &[ct_e])?],
    )?)
}

/// The code that confirms a trust on the responding side: 8 decimal digits
/// that both sides derive, shown as `1234-5678`.
///
/// It is not a secret, only a check that the trust B holds pending is the
/// exchange A finished, with the anchors A has: A's administrator reads it
/// to B's administrator, who gives it to [`confirm`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConfirmationCode(u32);

const CONFIRM_LABEL: &[u8] = b"ipa-ku-trust/v1 confirmation";
const CODE_MODULUS: u64 = 100_000_000;

impl ConfirmationCode {
    /// `HKDF(ss ‖ ss_e, "confirm" ‖ T' ‖ initiator anchors ‖ responder
    /// anchors)`, reduced to 8 digits.
    fn derive(
        alg: KemAlg,
        ss: &[u8],
        ss_e: &[u8],
        t: &[u8],
        ct_e: &[u8],
        initiator: &[Thumbprint],
        responder: &[Thumbprint],
    ) -> Result<Self> {
        let t2 = response_transcript(alg, t, ct_e)?;
        let mut w = Writer::new(*b"IPTC");
        for anchors in [initiator, responder] {
            w.list(anchors, |w, a| {
                w.fixed(a.as_bytes());
            });
        }
        let anchors = w.finish();
        let key = DOMAIN.derive_key(alg.hash(), &[ss, ss_e], "confirm", &[&t2, &anchors])?;
        let mut head = [0u8; 8];
        head.copy_from_slice(&key.as_ref()[..8]);
        // The bias of reducing 64 bits to 8 digits is below 2^-36.
        let value = u64::from_be_bytes(head) % CODE_MODULUS;
        Ok(Self(u32::try_from(value).expect("below 10^8")))
    }

    /// Parse `12345678`, `1234-5678` or `1234 5678`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for anything but 8 digits.
    pub fn parse(text: &str) -> Result<Self> {
        let digits: String = text.chars().filter(|c| !matches!(c, '-' | ' ')).collect();
        if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Malformed("confirmation code"));
        }
        Ok(Self(
            digits
                .parse()
                .map_err(|_| Error::Malformed("confirmation code"))?,
        ))
    }

    /// What B stores: a hash of the code, compared in constant time.
    fn hash(self) -> Result<InvitationHash> {
        Ok(primitives::sha384(&[
            CONFIRM_LABEL,
            format!("{:08}", self.0).as_bytes(),
        ])?)
    }
}

impl std::fmt::Display for ConfirmationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl std::fmt::Debug for ConfirmationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ConfirmationCode({self})")
    }
}

/// How long B keeps an unconfirmed trust.
pub const PENDING_LIFETIME: u64 = 7 * 24 * 3600;

/// A trust B accepted and holds until its administrator confirms it: the
/// partner, the direction, the shared secret, and the hash of the code.
///
/// Its stored form carries the trust secret: only the daemon may read it.
pub struct PendingConfirmation {
    /// The partner, as its request described it.
    pub partner: TrustedRealm,
    /// The direction, from this (the inviting) realm's perspective.
    pub direction: TrustDirection,
    secret: SecretBuf,
    code_hash: InvitationHash,
    /// Until when it may be confirmed (Unix seconds).
    pub not_after: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingJson {
    partner: serde_json::Value,
    direction: u8,
    secret: String,
    code: String,
    not_after: u64,
}

impl PendingConfirmation {
    pub(crate) fn new(
        partner: TrustedRealm,
        direction: TrustDirection,
        secret: SecretBuf,
        code: ConfirmationCode,
        not_after: u64,
    ) -> Result<Self> {
        Ok(Self {
            partner,
            direction,
            secret,
            code_hash: code.hash()?,
            not_after,
        })
    }

    /// The stored form, JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the partner does not serialise.
    pub fn to_record(&self) -> Result<SecretBuf> {
        let json = PendingJson {
            partner: serde_json::from_str(&self.partner.to_json())
                .map_err(|_| Error::Malformed("pending trust"))?,
            direction: self.direction as u8,
            secret: b64::encode(self.secret.as_ref()),
            code: native_ossl::util::hex_encode(self.code_hash),
            not_after: self.not_after,
        };
        Ok(SecretBuf::new(
            serde_json::to_vec(&json).map_err(|_| Error::Malformed("pending trust"))?,
        ))
    }

    /// Parse the stored form.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_record(record: &[u8]) -> Result<Self> {
        let malformed = || Error::Malformed("pending trust");
        let json: PendingJson = serde_json::from_slice(record).map_err(|_| malformed())?;
        let partner = TrustedRealm::from_json(json.partner.to_string().as_bytes())?;
        let direction = match json.direction {
            2 => TrustDirection::Outbound,
            3 => TrustDirection::Both,
            _ => return Err(malformed()),
        };
        let code = native_ossl::util::hex_decode(&json.code).map_err(|_| malformed())?;
        Ok(Self {
            partner,
            direction,
            secret: SecretBuf::new(b64::decode(&json.secret).map_err(|_| malformed())?),
            code_hash: code.try_into().map_err(|_| malformed())?,
            not_after: json.not_after,
        })
    }

    fn matches(&self, domain: &str, code: ConfirmationCode, now: u64) -> Result<bool> {
        Ok(self.partner.domain.eq_ignore_ascii_case(domain)
            && self.not_after > now
            && native_ossl::util::ct_eq(&self.code_hash, &code.hash()?))
    }
}

impl std::fmt::Debug for PendingConfirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingConfirmation")
            .field("partner", &self.partner.realm)
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}

/// Confirm the pending trust with `domain` whose code is `code`: record it
/// as [`Directory::record_trust`] does and drop the pending record.
///
/// A realm or domain that already has a trust is refused, unless it is a
/// trust kuipa recorded and the new description shares an anchor with the
/// recorded one (a renewal).  A trust recorded otherwise (`ipa trust-add
/// --trust_secret`, Active Directory) is never replaced.
///
/// # Errors
///
/// No pending trust with that domain and code, a refused replacement, or a
/// directory failure.
pub fn confirm(
    directory: &dyn Directory,
    domain: &str,
    code: ConfirmationCode,
    now: u64,
) -> std::result::Result<TrustedRealm, DirectoryError> {
    let mut found = None;
    for record in prune_pending(directory, now)? {
        let Ok(pending) = PendingConfirmation::from_record(record.as_ref()) else {
            continue;
        };
        if pending.matches(domain, code, now)? {
            found = Some((record, pending));
            break;
        }
    }
    let (record, pending) =
        found.ok_or("no pending trust with this domain and confirmation code")?;
    check_replacement(directory, &pending.partner)?;
    // Removing the exact value succeeds for one caller only.
    directory.remove_pending_trust(record.as_ref())?;
    if let Err(e) =
        directory.record_trust(&pending.partner, pending.secret.as_ref(), pending.direction)
    {
        // Put it back, so it can be confirmed once the directory works.
        if let Err(restore) = directory.add_pending_trust(record.as_ref()) {
            return Err(format!("{e}; and the pending trust is lost: {restore}").into());
        }
        return Err(e);
    }
    Ok(pending.partner)
}

/// Remove the pending trusts that expired (they hold trust secrets no one
/// will use), and return the others.  A removal that fails is left for the
/// next call: another server may have removed it first.
///
/// # Errors
///
/// The pending trusts cannot be read.
pub fn prune_pending(
    directory: &dyn Directory,
    now: u64,
) -> std::result::Result<Vec<SecretBuf>, DirectoryError> {
    let mut live = Vec::new();
    for record in directory.pending_trusts()? {
        match PendingConfirmation::from_record(record.as_ref()) {
            Ok(p) if p.not_after <= now => {
                // Failing to remove it only delays it to the next call.
                directory.remove_pending_trust(record.as_ref()).ok();
            }
            _ => live.push(record),
        }
    }
    Ok(live)
}

/// Refuse to replace a trust unless it is a renewal of one kuipa recorded.
fn check_replacement(
    directory: &dyn Directory,
    partner: &TrustedRealm,
) -> std::result::Result<(), DirectoryError> {
    let recorded = directory.trusted_realms()?;
    let existing = recorded.iter().find(|t| {
        t.realm.eq_ignore_ascii_case(&partner.realm)
            || t.domain.eq_ignore_ascii_case(&partner.domain)
    });
    match existing {
        Some(t) if t.anchors.iter().any(|a| partner.anchors.contains(a)) => Ok(()),
        Some(t) => Err(format!(
            "{} is already trusted with other anchors; delete that trust first",
            t.realm
        )
        .into()),
        None if directory.has_trusted_domain(&partner.domain)? => Err(format!(
            "a trust with {} exists that kuipa did not record; delete it first",
            partner.domain
        )
        .into()),
        None => Ok(()),
    }
}

/// The answer to a trust request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustResponse {
    ciphertext: Box<[u8]>,
    sealed: Box<[u8]>,
}

impl TrustResponse {
    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(RESPONSE_MAGIC);
        w.u8(1).bytes(&self.ciphertext).bytes(&self.sealed);
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf, RESPONSE_MAGIC, "trust response")?;
        if r.u8()? != 1 {
            return Err(Error::Malformed("trust response version"));
        }
        let response = Self {
            ciphertext: r.bytes()?.into(),
            sealed: r.bytes()?.into(),
        };
        r.finish()?;
        Ok(response)
    }
}

/// What the initiating side keeps until the response arrives.
pub struct PendingTrust {
    alg: KemAlg,
    ss: SecretBuf,
    t: Vec<u8>,
    ephemeral: ExchangeKeyPair,
    direction: TrustDirection,
    realm: String,
    anchor: Thumbprint,
    own: TrustedRealm,
}

/// The trust, as the initiating side ends up with it.
pub struct Established {
    /// The other realm, as it describes itself.
    pub partner: TrustedRealm,
    /// Direction from the initiating realm's perspective.
    pub direction: TrustDirection,
    /// The shared trust secret (32 bytes).
    pub secret: SecretBuf,
    /// The code the inviting realm's administrator confirms the trust with.
    pub confirmation: ConfirmationCode,
}

/// The trust secret as the text FreeIPA's `trust-add --trust_secret` takes
/// (base64url), the same on both sides.
#[must_use]
pub fn secret_text(secret: &SecretBuf) -> SecretBuf {
    SecretBuf::new(b64::encode(secret.as_ref()).into_bytes())
}

/// Build the trust request to the realm whose verified advertisement is
/// `adv` (verified with the invitation's anchor), describing this realm as
/// `own` and proving a server of it with that server's `delegation` and
/// `signing` key.
///
/// # Errors
///
/// [`Error::WrongRealm`] if `adv` is not the inviting realm's,
/// [`Error::Missing`] without a trust key, or a crypto error.
pub fn request(
    adv: &VerifiedRealm,
    invitation: &Invitation,
    own: &TrustedRealm,
    delegation: &Delegation,
    signing: &SigningKey,
    domain_level: u32,
) -> Result<(TrustRequest, PendingTrust)> {
    if adv.info().realm != invitation.realm {
        return Err(Error::WrongRealm);
    }
    let key = adv.trust_key()?;
    let (ct, ss) = key.encapsulate()?;
    let ephemeral = ExchangeKeyPair::generate(key.alg())?;
    let mut request = TrustRequest {
        alg: key.alg(),
        kid: *key.kid(),
        realm: invitation.realm.clone(),
        initiator: own.realm.clone(),
        direction: invitation.direction,
        ciphertext: ct.into(),
        ephemeral_key: ephemeral.public().as_bytes().into(),
        sealed: Box::default(),
    };
    let t = request.transcript(adv.signer())?;
    let signature = signing.sign_with_context(&t, SIGN_CONTEXT)?;
    let mut w = Writer::new(BODY_MAGIC);
    w.bytes(invitation.secret.as_bytes());
    put_realm(&mut w, own)?;
    w.bytes(delegation.to_json().as_bytes())
        .str(&signing.public().to_jwk_json())
        .bytes(&signature)
        .fixed(&domain_level.to_be_bytes());
    let body = SecretBuf::new(w.finish());
    let k = DOMAIN.derive_one_shot_key(key.alg().hash(), &[ss.as_ref()], "req", &[&t])?;
    request.sealed = k.seal(body.as_ref())?.into();
    let pending = PendingTrust {
        alg: key.alg(),
        ss,
        t,
        ephemeral,
        direction: invitation.direction.inverse(),
        realm: invitation.realm.clone(),
        anchor: invitation.anchor,
        own: own.clone(),
    };
    Ok((request, pending))
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Established")
            .field("partner", &self.partner)
            .finish_non_exhaustive()
    }
}

impl PendingTrust {
    /// Open the response and derive the trust secret.
    ///
    /// # Errors
    ///
    /// [`Error::BadResponse`] for a response to another request, or
    /// [`Error::Mismatch`] if the other realm's description is not the
    /// invited realm's or does not include the invitation's anchor.
    pub fn finish(self, response: &TrustResponse) -> Result<Established> {
        let ss_e = self
            .ephemeral
            .decapsulate(&response.ciphertext)
            .map_err(|_| Error::BadResponse)?;
        let (k, secret) = response_keys(
            self.alg,
            self.ss.as_ref(),
            ss_e.as_ref(),
            &self.t,
            &response.ciphertext,
        )?;
        let plain = primitives::OneShotKey::try_new(k)?
            .open(&response.sealed)
            .map_err(|_| Error::BadResponse)?;
        let mut r = Reader::new(plain.as_ref(), PAYLOAD_MAGIC, "trust response payload")?;
        let partner = get_realm(&mut r)?;
        let domain_level = u32::from_be_bytes(r.fixed()?);
        check_domain_level(domain_level)?;
        r.finish()?;
        if partner.realm != self.realm || !partner.anchors.contains(&self.anchor) {
            return Err(Error::Mismatch("trusted realm"));
        }
        partner.validate_for(&self.own.realm, &self.own.anchors)?;
        let confirmation = ConfirmationCode::derive(
            self.alg,
            self.ss.as_ref(),
            ss_e.as_ref(),
            &self.t,
            &response.ciphertext,
            &self.own.anchors,
            &partner.anchors,
        )?;
        Ok(Established {
            partner,
            secret,
            direction: self.direction,
            confirmation,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::SystemTime;

    use tang_pqc::{ExchangeKeyPair, Policy, SignatureAlg, SignedAdvertisement};

    use super::*;
    use crate::EnrollServer;
    use crate::realm::{RealmInfo, ServerKeys};
    use crate::server::{Directory, DirectoryError};

    fn now() -> u64 {
        tang_pqc::now()
    }

    /// A directory that only keeps invitations and trusts.
    #[derive(Default)]
    struct Trusts {
        invitations: Mutex<HashMap<[u8; 48], u64>>,
        pending: Mutex<Vec<Vec<u8>>>,
        recorded: Mutex<Vec<(TrustedRealm, Vec<u8>, TrustDirection)>>,
        /// Trusted domain objects kuipa did not record.
        foreign: Mutex<Vec<String>>,
        level: Mutex<Option<u32>>,
    }

    impl Directory for Trusts {
        fn domain_level(&self) -> Result<u32, DirectoryError> {
            Ok(self.level.lock().unwrap().unwrap_or(2))
        }
        fn add_trust_invitation(
            &self,
            hash: &[u8; 48],
            not_after: u64,
        ) -> Result<(), DirectoryError> {
            self.invitations.lock().unwrap().insert(*hash, not_after);
            Ok(())
        }
        fn consume_trust_invitation(&self, hash: &[u8; 48]) -> Result<(), DirectoryError> {
            match self.invitations.lock().unwrap().remove(hash) {
                Some(not_after) if not_after > now() => Ok(()),
                _ => Err("unknown, used or expired invitation".into()),
            }
        }
        fn add_pending_trust(&self, record: &[u8]) -> Result<(), DirectoryError> {
            self.pending.lock().unwrap().push(record.to_vec());
            Ok(())
        }
        fn pending_trusts(&self) -> Result<Vec<SecretBuf>, DirectoryError> {
            Ok(self
                .pending
                .lock()
                .unwrap()
                .iter()
                .map(|r| SecretBuf::from_slice(r))
                .collect())
        }
        fn remove_pending_trust(&self, record: &[u8]) -> Result<(), DirectoryError> {
            let mut pending = self.pending.lock().unwrap();
            let at = pending
                .iter()
                .position(|r| r == record)
                .ok_or("no such pending trust")?;
            pending.remove(at);
            Ok(())
        }
        fn has_trusted_domain(&self, domain: &str) -> Result<bool, DirectoryError> {
            Ok(self.foreign.lock().unwrap().iter().any(|d| d == domain)
                || self
                    .recorded
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(t, ..)| t.domain == domain))
        }
        fn record_trust(
            &self,
            partner: &TrustedRealm,
            secret: &[u8],
            direction: TrustDirection,
        ) -> Result<(), DirectoryError> {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.retain(|(t, ..)| t.realm != partner.realm);
            recorded.push((partner.clone(), secret.to_vec(), direction));
            Ok(())
        }
        fn trusted_realms(&self) -> Result<Vec<TrustedRealm>, DirectoryError> {
            Ok(self
                .recorded
                .lock()
                .unwrap()
                .iter()
                .map(|(t, ..)| t.clone())
                .collect())
        }
    }

    /// B's administrator confirms the trust with A's code.
    fn confirm_a(dir: &Trusts, est: &Established) {
        confirm(dir, "a.test", est.confirmation, now()).unwrap();
    }

    struct Realm {
        server: EnrollServer,
        anchor: SigningKey,
        signing: SigningKey,
    }

    fn realm(name: &str) -> Realm {
        realm_with_sid(name, None)
    }

    fn realm_with_sid(name: &str, sid: Option<&str>) -> Realm {
        realm_with(name, sid, &[])
    }

    fn realm_with(name: &str, sid: Option<&str>, ranges: &[IdRange]) -> Realm {
        let anchor = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let signing = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        let fqdn = format!("ipa1.{}", name.to_ascii_lowercase());
        let delegation = Delegation::issue(
            &anchor,
            name,
            &fqdn,
            signing.public(),
            now() - 60,
            now() + 86400,
        )
        .unwrap();
        let info = RealmInfo {
            sid: sid.map(str::to_owned),
            flat_name: Some(format!("{}X", name.split('.').next().unwrap())),
            ranges: ranges.to_vec(),
            realm: name.into(),
            domain: name.to_ascii_lowercase(),
            basedn: "dc=test".into(),
            server: fqdn.clone(),
            servers: vec![fqdn],
            ca_certs: vec![include_bytes!("../tests/data/ipa-ca.der").to_vec()],
            pkinit_anchors: vec![include_bytes!("../tests/data/pkinit-ca.der").to_vec()],
            anchors: vec![*anchor.public().thumbprint()],
            heads: Vec::new(),
            trusts: Vec::new(),
            kdc_proxy: None,
        };
        let copy = SigningKey::from_jwk(signing.to_jwk().unwrap().as_ref()).unwrap();
        let keys = ServerKeys {
            signing: copy,
            join: vec![ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap()],
            escrow: vec![ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap()],
            trust: vec![ExchangeKeyPair::generate(KemAlg::MlKem768).unwrap()],
            vouchers: Vec::new(),
            retired: Vec::new(),
        };
        Realm {
            server: EnrollServer::new(keys, info, delegation),
            anchor,
            signing,
        }
    }

    fn verified(r: &Realm, anchor: &Thumbprint) -> VerifiedRealm {
        let json = r.server.advertisement(&[*anchor]).unwrap().to_json();
        VerifiedRealm::verify(
            &SignedAdvertisement::from_json(json.as_bytes()).unwrap(),
            &r.server.info().realm,
            &[*anchor],
            &Policy::default(),
            SystemTime::now(),
        )
        .unwrap()
    }

    #[test]
    fn invitation_round_trip() {
        let anchor = Thumbprint::from_bytes([3; 32]);
        let inv = Invitation::new("B.TEST", anchor).unwrap();
        let back = Invitation::parse(inv.encode().as_ref()).unwrap();
        assert_eq!(back.realm(), "B.TEST");
        assert_eq!(back.anchor(), &anchor);
        assert_eq!(back.secret_hash().unwrap(), inv.secret_hash().unwrap());
        assert_eq!(back.direction(), TrustDirection::Outbound);
        let text = String::from_utf8(inv.encode().as_ref().to_vec()).unwrap();
        assert!(text.starts_with("ipa-ku-trust1:B.TEST:"));
        let old_layout = format!("ipa-ku-trust1:B.TEST:{anchor}:secret");
        assert!(Invitation::parse(old_layout.as_bytes()).is_err());
        assert!(
            Invitation::parse(
                text.replacen("ipa-ku-trust1:", "ipa-ku-trust2:", 1)
                    .as_bytes()
            )
            .is_err()
        );
        for bad in [
            "ipa-ku1:B:x:y",
            "ipa-ku-trust1:B.TEST:notathumbprint:s",
            "ipa-ku-trust1::a:",
        ] {
            assert!(Invitation::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn establish_a_trust() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let b_anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", b_anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();

        let adv = verified(&b, &b_anchor);
        let (req, pending) = request(
            &adv,
            &inv,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        let mut bytes = req.to_bytes();
        assert_eq!(&bytes[..5], b"IPTQ\x01");
        bytes[4] = 2;
        assert!(TrustRequest::from_bytes(&bytes).is_err());
        let req = TrustRequest::from_bytes(&req.to_bytes()).unwrap();
        let response = b.server.establish_trust(&req, &dir).unwrap();
        let est = pending
            .finish(&TrustResponse::from_bytes(&response.to_bytes()).unwrap())
            .unwrap();

        // B holds the trust pending until its administrator confirms it.
        assert!(dir.recorded.lock().unwrap().is_empty());
        assert_eq!(dir.pending.lock().unwrap().len(), 1);
        let wrong = ConfirmationCode::parse(if est.confirmation.to_string() == "0000-0000" {
            "0000-0001"
        } else {
            "0000-0000"
        })
        .unwrap();
        assert!(confirm(&dir, "a.test", wrong, now()).is_err());
        assert!(confirm(&dir, "c.test", est.confirmation, now()).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        confirm_a(&dir, &est);
        assert!(dir.pending.lock().unwrap().is_empty());
        // Confirmed once only.
        assert!(confirm(&dir, "a.test", est.confirmation, now()).is_err());

        // Both sides hold the same secret, and each the other's description.
        assert_eq!(est.partner.realm, "B.TEST");
        assert_eq!(est.partner.anchors, [b_anchor]);
        let recorded = dir.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.realm, "A.TEST");
        assert_eq!(recorded[0].0.anchors, [*a.anchor.public().thumbprint()]);
        assert_eq!(recorded[0].1, est.secret.as_ref());
        assert_eq!(recorded[0].2, TrustDirection::Outbound);
        assert_eq!(est.direction, TrustDirection::Inbound);
        assert_eq!(secret_text(&est.secret).as_ref().len(), 43);
        drop(recorded);

        // The invitation is used up.
        assert!(b.server.establish_trust(&req, &dir).is_err());
    }

    #[test]
    fn domain_levels_are_required_before_consuming_an_invitation() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", anchor).unwrap();
        let hash = inv.secret_hash().unwrap();
        dir.add_trust_invitation(&hash, now() + 3600).unwrap();
        let adv = verified(&b, &anchor);
        let make_request = |level| {
            request(
                &adv,
                &inv,
                &a.server.as_partner(),
                &a.server.delegation(),
                &a.signing,
                level,
            )
            .unwrap()
        };
        let (old, _) = make_request(1);
        assert!(b.server.establish_trust(&old, &dir).is_err());
        let (req, _) = make_request(2);
        *dir.level.lock().unwrap() = Some(1);
        assert!(b.server.establish_trust(&req, &dir).is_err());
        *dir.level.lock().unwrap() = Some(2);

        let mut missing = req.clone();
        let key = b.server.keys().trust_key(missing.kid()).unwrap();
        let ss = key.decapsulate(missing.ciphertext()).unwrap();
        let t = missing
            .transcript(b.server.keys().signing.public().thumbprint())
            .unwrap();
        let k = DOMAIN
            .derive_key(missing.alg().hash(), &[ss.as_ref()], "req", &[&t])
            .unwrap();
        let plain = primitives::OneShotKey::try_new(SecretBuf::from_slice(k.as_ref()))
            .unwrap()
            .open(&missing.sealed)
            .unwrap();
        missing.sealed = primitives::OneShotKey::try_new(k)
            .unwrap()
            .seal(&plain.as_ref()[..plain.as_ref().len() - 4])
            .unwrap()
            .into();
        assert!(b.server.establish_trust(&missing, &dir).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        assert!(dir.invitations.lock().unwrap().contains_key(&hash));
        assert!(b.server.establish_trust(&req, &dir).is_ok());
    }

    #[test]
    fn response_requires_an_authenticated_current_domain_level() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", anchor).unwrap();
        let adv = verified(&b, &anchor);
        for level in [1, 2] {
            let (req, pending) = request(
                &adv,
                &inv,
                &a.server.as_partner(),
                &a.server.delegation(),
                &a.signing,
                2,
            )
            .unwrap();
            let key = b.server.keys().trust_key(req.kid()).unwrap();
            let ss = key.decapsulate(req.ciphertext()).unwrap();
            let t = req
                .transcript(b.server.keys().signing.public().thumbprint())
                .unwrap();
            let (mut response, ..) = req
                .respond(
                    ss.as_ref(),
                    &t,
                    level,
                    &b.server.as_partner(),
                    &a.server.as_partner().anchors,
                )
                .unwrap();
            if level == 2 {
                let ss_e = pending.ephemeral.decapsulate(&response.ciphertext).unwrap();
                let (k, _) = response_keys(
                    pending.alg,
                    pending.ss.as_ref(),
                    ss_e.as_ref(),
                    &pending.t,
                    &response.ciphertext,
                )
                .unwrap();
                let plain = primitives::OneShotKey::try_new(SecretBuf::from_slice(k.as_ref()))
                    .unwrap()
                    .open(&response.sealed)
                    .unwrap();
                response.sealed = primitives::OneShotKey::try_new(k)
                    .unwrap()
                    .seal(&plain.as_ref()[..plain.as_ref().len() - 4])
                    .unwrap()
                    .into();
            }
            assert!(pending.finish(&response).is_err());
        }
    }

    #[test]
    fn invitation_direction_cannot_be_widened() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let text = String::from_utf8(inv.encode().as_ref().to_vec()).unwrap();
        let widened = Invitation::parse(text.replacen(":2:", ":3:", 1).as_bytes()).unwrap();
        let adv = verified(&b, &anchor);
        let (widened_request, _) = request(
            &adv,
            &widened,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        assert!(b.server.establish_trust(&widened_request, &dir).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        let (request, pending) = request(
            &adv,
            &inv,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        let response = b.server.establish_trust(&request, &dir).unwrap();
        let est = pending.finish(&response).unwrap();
        assert_eq!(est.direction, TrustDirection::Inbound);
        confirm_a(&dir, &est);
    }

    #[test]
    fn two_way_invitation_establishes_both_sides() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new_with_direction("B.TEST", anchor, TrustDirection::Both).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let (request, pending) = request(
            &verified(&b, &anchor),
            &inv,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        let response = b.server.establish_trust(&request, &dir).unwrap();
        let est = pending.finish(&response).unwrap();
        assert_eq!(est.direction, TrustDirection::Both);
        confirm_a(&dir, &est);
        assert_eq!(dir.recorded.lock().unwrap()[0].2, TrustDirection::Both);
    }

    #[test]
    fn the_domain_sids_travel_both_ways() {
        let (sid_a, sid_b) = ("S-1-5-21-111-222-333", "S-1-5-21-4000000000-5-6");
        // Both realms with a SID, then only the answering one.
        for (a_sid, b_sid) in [(Some(sid_a), Some(sid_b)), (None, Some(sid_b))] {
            let (a, b) = (
                realm_with_sid("A.TEST", a_sid),
                realm_with_sid("B.TEST", b_sid),
            );
            let dir = Trusts::default();
            let b_anchor = *b.anchor.public().thumbprint();
            let inv = Invitation::new("B.TEST", b_anchor).unwrap();
            dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
                .unwrap();
            let (req, pending) = request(
                &verified(&b, &b_anchor),
                &inv,
                &a.server.as_partner(),
                &a.server.delegation(),
                &a.signing,
                2,
            )
            .unwrap();
            let response = b.server.establish_trust(&req, &dir).unwrap();
            let est = pending.finish(&response).unwrap();
            confirm_a(&dir, &est);
            assert_eq!(est.partner.sid.as_deref(), b_sid);
            assert_eq!(dir.recorded.lock().unwrap()[0].0.sid.as_deref(), a_sid);
            // The partners' stored NetBIOS names travel too.
            assert_eq!(est.partner.flat_name.as_deref(), Some("BX"));
            assert_eq!(
                dir.recorded.lock().unwrap()[0].0.flat_name.as_deref(),
                Some("AX")
            );
        }
    }

    #[test]
    fn the_id_ranges_travel_both_ways() {
        let r = |base, size| IdRange { base, size };
        let (ranges_a, ranges_b) = ([r(1000, 200_000)], [r(5, 1), r(300_000, 10)]);
        for (a_ranges, b_ranges) in [
            (&ranges_a[..], &ranges_b[..]),
            (&[][..], &ranges_b[..]),
            (&ranges_a[..], &[][..]),
        ] {
            let (a, b) = (
                realm_with("A.TEST", None, a_ranges),
                realm_with("B.TEST", Some("S-1-5-21-1-2-3"), b_ranges),
            );
            let dir = Trusts::default();
            let b_anchor = *b.anchor.public().thumbprint();
            let inv = Invitation::new("B.TEST", b_anchor).unwrap();
            dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
                .unwrap();
            let (req, pending) = request(
                &verified(&b, &b_anchor),
                &inv,
                &a.server.as_partner(),
                &a.server.delegation(),
                &a.signing,
                2,
            )
            .unwrap();
            let response = b.server.establish_trust(&req, &dir).unwrap();
            let est = pending.finish(&response).unwrap();
            confirm_a(&dir, &est);
            assert_eq!(est.partner.ranges, b_ranges);
            assert_eq!(dir.recorded.lock().unwrap()[0].0.ranges, a_ranges);
        }
    }

    #[test]
    fn bad_id_ranges_are_refused() {
        let r = |base, size| IdRange { base, size };
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let b_anchor = *b.anchor.public().thumbprint();
        let too_many: Vec<_> = (0..=16).map(|i| r(1 + i * 10, 5)).collect();
        for bad in [
            vec![r(1, 0)],
            vec![r(0, 5)],
            vec![r(u32::MAX - 1, 2)],
            vec![r(u32::MAX, 1)],
            vec![r(10, 5), r(14, 5)],
            vec![r(10, 5), r(10, 5)],
            too_many,
        ] {
            let dir = Trusts::default();
            let inv = Invitation::new("B.TEST", b_anchor).unwrap();
            dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
                .unwrap();
            let mut own = a.server.as_partner();
            own.ranges = bad.clone();
            let (req, _) = request(
                &verified(&b, &b_anchor),
                &inv,
                &own,
                &a.server.delegation(),
                &a.signing,
                2,
            )
            .unwrap();
            let refused = b.server.establish_trust(&req, &dir).is_err();
            assert!(refused, "{bad:?}");
            assert!(dir.recorded.lock().unwrap().is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn a_malformed_sid_is_refused() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let b_anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", b_anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let mut own = a.server.as_partner();
        own.sid = Some("S-1-5-21-1-2-3,cn=evil".into());
        let (req, _) = request(
            &verified(&b, &b_anchor),
            &inv,
            &own,
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        assert!(b.server.establish_trust(&req, &dir).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
    }

    #[test]
    fn refused_trust_requests() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let b_anchor = *b.anchor.public().thumbprint();
        let adv = verified(&b, &b_anchor);
        let attempt = |inv: &Invitation, signing: &SigningKey| {
            let (req, _) = request(
                &adv,
                inv,
                &a.server.as_partner(),
                &a.server.delegation(),
                signing,
                2,
            )
            .unwrap();
            b.server.establish_trust(&req, &dir)
        };
        // An invitation B never issued.
        let unknown = Invitation::new("B.TEST", b_anchor).unwrap();
        assert!(attempt(&unknown, &a.signing).is_err());
        // A valid invitation, but signed by a key A's delegation does not
        // name.
        let inv = Invitation::new("B.TEST", b_anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let stranger = SigningKey::generate(SignatureAlg::MlDsa65).unwrap();
        assert!(attempt(&inv, &stranger).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        // A tampered request does not open.
        let inv = Invitation::new("B.TEST", b_anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let (req, _) = request(
            &adv,
            &inv,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        let mut bytes = req.to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = TrustRequest::from_bytes(&bytes).unwrap();
        assert!(b.server.establish_trust(&tampered, &dir).is_err());
        // An advertisement of another realm is not the invited one.
        let other = Invitation::new("C.TEST", b_anchor).unwrap();
        assert!(matches!(
            request(
                &adv,
                &other,
                &a.server.as_partner(),
                &a.server.delegation(),
                &a.signing,
                2
            ),
            Err(Error::WrongRealm)
        ));
    }

    #[test]
    fn confirmation_codes_parse_and_print() {
        let code = ConfirmationCode::parse("1234-5678").unwrap();
        assert_eq!(code.to_string(), "1234-5678");
        assert_eq!(ConfirmationCode::parse("12345678").unwrap(), code);
        assert_eq!(ConfirmationCode::parse(" 1234 5678 ").unwrap(), code);
        assert_eq!(
            ConfirmationCode::parse("00000042").unwrap().to_string(),
            "0000-0042"
        );
        for bad in [
            "",
            "1234567",
            "123456789",
            "1234-567a",
            "+1234567",
            "١٢٣٤٥٦٧٨",
        ] {
            assert!(ConfirmationCode::parse(bad).is_err(), "{bad}");
        }
    }

    /// Run one invitation from B to `a` through to A's `Established`.
    fn exchange(a: &Realm, b: &Realm, dir: &Trusts) -> Established {
        let anchor = *b.anchor.public().thumbprint();
        let inv = Invitation::new("B.TEST", anchor).unwrap();
        dir.add_trust_invitation(&inv.secret_hash().unwrap(), now() + 3600)
            .unwrap();
        let (req, pending) = request(
            &verified(b, &anchor),
            &inv,
            &a.server.as_partner(),
            &a.server.delegation(),
            &a.signing,
            2,
        )
        .unwrap();
        let response = b.server.establish_trust(&req, dir).unwrap();
        pending.finish(&response).unwrap()
    }

    #[test]
    fn pending_trusts_round_trip_and_expire() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        let dir = Trusts::default();
        let est = exchange(&a, &b, &dir);
        let record = dir.pending.lock().unwrap()[0].clone();
        let pending = PendingConfirmation::from_record(&record).unwrap();
        assert_eq!(pending.partner.realm, "A.TEST");
        assert_eq!(pending.direction, TrustDirection::Outbound);
        assert_eq!(pending.secret.as_ref(), est.secret.as_ref());
        assert_eq!(
            pending.to_record().unwrap().as_ref(),
            &record[..],
            "the stored form is stable"
        );
        assert!(!format!("{pending:?}").contains(&b64::encode(est.secret.as_ref())));
        // Past its lifetime it can no longer be confirmed.
        let late = now() + PENDING_LIFETIME + 1;
        assert!(confirm(&dir, "a.test", est.confirmation, late).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        assert!(dir.pending.lock().unwrap().is_empty(), "and it is removed");
        for bad in [&b"{}"[..], b"not json", &record[..record.len() - 2]] {
            assert!(PendingConfirmation::from_record(bad).is_err());
        }
    }

    #[test]
    fn a_confirmation_never_replaces_another_trust() {
        let (a, b) = (realm("A.TEST"), realm("B.TEST"));
        // A trust with a.test that kuipa did not record.
        let dir = Trusts::default();
        dir.foreign.lock().unwrap().push("a.test".into());
        let est = exchange(&a, &b, &dir);
        assert!(confirm(&dir, "a.test", est.confirmation, now()).is_err());
        assert!(dir.recorded.lock().unwrap().is_empty());
        assert_eq!(dir.pending.lock().unwrap().len(), 1, "kept for later");

        // A realm calling itself A.TEST with another anchor, against the
        // recorded A.TEST: refused.
        let dir = Trusts::default();
        confirm_a(&dir, &exchange(&a, &b, &dir));
        let impostor = realm("A.TEST");
        let est = exchange(&impostor, &b, &dir);
        assert!(confirm(&dir, "a.test", est.confirmation, now()).is_err());
        let recorded = dir.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0.anchors, [*a.anchor.public().thumbprint()]);
        drop(recorded);

        // The same A renewing its trust: allowed, with the new secret.
        let est = exchange(&a, &b, &dir);
        confirm_a(&dir, &est);
        let recorded = dir.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1, est.secret.as_ref());
    }

    #[test]
    fn the_code_binds_both_realms_anchors() {
        let (alg, ss, ss_e, t, ct) = (KemAlg::MlKem768, [1u8; 32], [2u8; 32], [3u8; 32], [4u8; 9]);
        let (a, b, x) = (
            Thumbprint::from_bytes([5; 32]),
            Thumbprint::from_bytes([6; 32]),
            Thumbprint::from_bytes([7; 32]),
        );
        let code = |i: &[Thumbprint], r: &[Thumbprint]| {
            ConfirmationCode::derive(alg, &ss, &ss_e, &t, &ct, i, r).unwrap()
        };
        let honest = code(&[a], &[b]);
        assert_eq!(honest, code(&[a], &[b]));
        // Another initiator anchor, the same exchange otherwise: the
        // request re-sealed by someone holding B's trust key.
        assert_ne!(honest, code(&[x], &[b]));
        assert_ne!(honest, code(&[a, x], &[b]));
        assert_ne!(honest, code(&[a], &[b, x]));
        // The lists stay apart.
        assert_ne!(code(&[a, b], &[]), code(&[a], &[b]));
    }
}

//! Sealed keytabs and files (§7.1, §7.5), their registration (§7.5) and
//! the unified escrow recovery request (§7.2, §7.6.5).
//!
//! ```text
//! DEK ←$ 32 bytes                         (fresh on every seal)
//! V = machine seal of (principal, kind)  (§7.6.8)
//! for each server i:  (B_i, K_i, t_i) = tang-pqc provision to its escrow key,
//!                     domain "ipa-ku-enroll/v1 escrow", info = principal,
//!                     committed to (principal, V)
//!                     W_i = GCM_{K_i}(DEK)
//! IPSK = principal ‖ [(server_i, B_i, ek_i, t_i, W_i)] ‖ GCM_DEK(MIT keytab)
//! IPSF = principal ‖ [(server_i, B_i, ek_i, t_i, W_i)] ‖ GCM_DEK(file)
//! ```
//!
//! Any one server can unseal.  A recovery request names the principal and
//! the seal and carries the slot's commitment `t_i`, which the server
//! checks after opening the request, so a binding cannot be presented under
//! another principal or seal than it was made for.  For a machine seal
//! the server then answers only for bindings registered in that kind's set
//! on the enabled directory entry of the principal (`H(ct_i)`, see
//! [`Binding::ciphertext_hash`]).  Each slot keeps the server's public escrow key, so
//! unsealing needs no extra round trip to seal the request.  The key is
//! authenticated by the binding's `kid`.

use native_ossl::util::SecretBuf;
use tang_pqc::primitives::{self, Domain};
use tang_pqc::wire::{Reader, Writer};
use tang_pqc::{Binding, BindingContext, ExchangeKey, RecoveryRequest, RecoveryResponse};

use crate::error::{Error, Result};
use crate::keytab::{Keytab, Principal};
use crate::realm::VerifiedRealm;

/// A binding's identity: the suite hash of its ciphertext
/// ([`Binding::ciphertext_hash`]), 32 bytes for ML-KEM-768 and 48 for
/// ML-KEM-1024 (CNSA 2.0), as the KEM's HKDF hash goes.
pub use crate::merkle::Hash as BindingHash;

/// Domain of escrow bindings and recovery responses.
pub const DOMAIN: Domain = Domain::new("ipa-ku-enroll/v1 escrow");

const SEALED_MAGIC: [u8; 4] = *b"IPSK";
const SEALED_FILE_MAGIC: [u8; 4] = *b"IPSF";
const SEALED_TPM_MAGIC: [u8; 4] = *b"IPTK";
const SEALED_TPM_FILE_MAGIC: [u8; 4] = *b"IPTF";
const REQUEST_MAGIC: [u8; 4] = *b"IPEQ";
const REGISTER_MAGIC: [u8; 4] = *b"IPRP";
const REGISTERED_MAGIC: [u8; 4] = *b"IPRA";
const COMMIT_MAGIC: [u8; 4] = *b"IPCV";

fn context(principal: &Principal) -> BindingContext {
    BindingContext::new(DOMAIN, principal.to_string().as_bytes())
}

/// What a sealed object holds, and so which of its principal's binding
/// sets opens it (§7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// The principal's keytab.  Its bindings are replaced at every seal.
    Keytab = 1,
    /// Any other file.  Its bindings are added beside the others', and
    /// retired one seal at a time.
    File,
}

impl Kind {
    const fn magic(self, tpm: bool) -> [u8; 4] {
        match (self, tpm) {
            (Self::Keytab, false) => SEALED_MAGIC,
            (Self::File, false) => SEALED_FILE_MAGIC,
            (Self::Keytab, true) => SEALED_TPM_MAGIC,
            (Self::File, true) => SEALED_TPM_FILE_MAGIC,
        }
    }

    const ALL: [Self; 2] = [Self::Keytab, Self::File];

    const fn id(self) -> u8 {
        self as u8
    }

    fn from_id(id: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.id() == id)
            .ok_or(Error::Malformed("binding set"))
    }
}

/// A seal: a user seal's random id, or the id a machine seal derives
/// from its principal and kind (§7.6.8).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SealId([u8; 16]);

impl SealId {
    /// From its bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The machine seal of `principal`'s `kind` set, as escrowed to an
    /// `alg` key: `H("ipa-ku-enroll/v1 machine seal" ‖ kind ‖ principal)`,
    /// truncated, `H` the KEM's suite hash (SHA-256 for ML-KEM-768,
    /// SHA-384 for ML-KEM-1024).
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub fn machine(principal: &Principal, kind: Kind, alg: tang_pqc::KemAlg) -> Result<Self> {
        let digest = primitives::digest(
            alg.hash(),
            &[
                b"ipa-ku-enroll/v1 machine seal",
                &[kind.id()],
                principal.to_string().as_bytes(),
            ],
        )?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(Self(id))
    }

    /// Which machine seal of `principal` this is, if it is one, for a
    /// request to an `alg` key.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub(crate) fn machine_kind(
        &self,
        principal: &Principal,
        alg: tang_pqc::KemAlg,
    ) -> Result<Option<Kind>> {
        for kind in [Kind::Keytab, Kind::File] {
            if Self::machine(principal, kind, alg)? == *self {
                return Ok(Some(kind));
            }
        }
        Ok(None)
    }
}

impl std::fmt::Display for SealId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&native_ossl::util::hex_encode(self.0))
    }
}

impl std::str::FromStr for SealId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        native_ossl::util::hex_decode(s)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(Self)
            .ok_or(Error::Malformed("seal id"))
    }
}

impl serde::Serialize for SealId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for SealId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Debug for SealId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SealId({self})")
    }
}

/// What a binding commits to: its principal and seal.
#[must_use]
pub(crate) fn commitment_data(principal: &Principal, seal: &SealId) -> Vec<u8> {
    let mut w = Writer::new(COMMIT_MAGIC);
    w.str(&principal.to_string()).fixed(seal.as_bytes());
    w.finish()
}

/// One server's way into the sealed object.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) server: String,
    pub(crate) binding: Binding,
    pub(crate) escrow_key: ExchangeKey,
    pub(crate) commitment: [u8; 32],
    pub(crate) wrapped: Box<[u8]>,
}

impl Slot {
    pub(crate) fn write(&self, w: &mut Writer) {
        w.str(&self.server)
            .bytes(&self.binding.to_bytes())
            .bytes(self.escrow_key.as_bytes())
            .fixed(&self.commitment)
            .bytes(&self.wrapped);
    }

    pub(crate) fn read(r: &mut Reader<'_>, ctx: &BindingContext) -> Result<Self> {
        let server = r.str()?.to_owned();
        if !crate::realm::is_safe_name(&server) {
            return Err(Error::Malformed("sealed slot server"));
        }
        let binding = Binding::from_bytes_with(ctx, r.bytes()?)?;
        let escrow_key = ExchangeKey::from_bytes(binding.alg(), r.bytes()?)?;
        if escrow_key.kid() != binding.kid() {
            return Err(Error::Mismatch("escrow key"));
        }
        Ok(Self {
            server,
            binding,
            escrow_key,
            commitment: r.fixed()?,
            wrapped: r.bytes()?.into(),
        })
    }
}

/// The TPM share of a sealed object (§7.1): a 32-byte share kept as a
/// credential bound to the host's TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmShare {
    /// The PCRs the credential is bound to, as `systemd-creds` takes them
    /// (empty: none).
    pub pcrs: String,
    /// The credential, as `systemd-creds` made it.
    pub credential: Box<[u8]>,
}

/// The data key of a sealed object that has a TPM share: `a` is what the
/// servers open, `b` what the TPM opens.
fn tpm_key(a: &[u8], b: &[u8], kind: Kind, principal: &Principal) -> Result<SecretBuf> {
    Ok(DOMAIN.derive_key(
        primitives::SHA384,
        &[a, b],
        "tpm dek",
        &[&[kind.id()], principal.to_string().as_bytes()],
    )?)
}

/// A keytab or file sealed to the realm's escrow keys.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    kind: Kind,
    principal: Principal,
    slots: Vec<Slot>,
    tpm: Option<TpmShare>,
    ciphertext: Box<[u8]>,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("kind", &self.kind)
            .field("principal", &self.principal)
            .field("servers", &self.servers())
            .field("tpm", &self.tpm.is_some())
            .finish_non_exhaustive()
    }
}

/// The binding hash to register on each server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    /// The server.
    pub server: String,
    /// `H(ct)` of the binding to that server.
    pub binding: BindingHash,
}

/// Bindings and a data key, made before what they will protect is known:
/// for a host keytab, the registrations travel in the same rekey request
/// that delivers the new keys (§7.2); otherwise in a registration of their
/// own (§7.5).
pub struct Sealer {
    kind: Kind,
    principal: Principal,
    dek: SecretBuf,
    slots: Vec<Slot>,
    tpm: Option<(SecretBuf, TpmShare)>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer")
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

impl Sealer {
    /// Bind a fresh data key to the escrow key of every server in
    /// `servers` (each verified for `principal`'s realm), committed to
    /// `principal`'s machine seal for `kind`.
    ///
    /// Returns the sealer and the registrations to send.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] without servers or when one has no escrow key,
    /// [`Error::WrongRealm`] for a server of another realm,
    /// [`Error::Malformed`] for more than 255 servers, or a crypto error.
    pub fn prepare(
        principal: &Principal,
        kind: Kind,
        servers: &[&VerifiedRealm],
    ) -> Result<(Self, Vec<Registration>)> {
        if servers.is_empty() {
            return Err(Error::Missing("escrow servers"));
        }
        if servers.len() > 255 {
            return Err(Error::Malformed("too many escrow servers to seal"));
        }

        let ctx = context(principal);
        let dek = tang_pqc::primitives::random_secret(32)?;
        let mut slots = Vec::with_capacity(servers.len());
        let mut registrations = Vec::with_capacity(servers.len());
        for realm in servers {
            if realm.info().realm != principal.realm() {
                return Err(Error::WrongRealm);
            }
            let escrow_key = realm.escrow_key()?.clone();
            // Each slot commits to the seal id of its own KEM's hash.
            let seal = SealId::machine(principal, kind, escrow_key.alg())?;
            let committed = commitment_data(principal, &seal);
            let (binding, key, commitment) = realm.advertisement().provision_committed(
                &ctx,
                Some(escrow_key.kid()),
                &committed,
            )?;
            registrations.push(Registration {
                server: realm.server().into(),
                binding: BindingHash::from_slice(&binding.ciphertext_hash()?)?,
            });
            slots.push(Slot {
                server: realm.server().into(),
                wrapped: primitives::OneShotKey::try_new(SecretBuf::from_slice(key.as_ref()))?
                    .seal(dek.as_ref())?
                    .into(),
                binding,
                escrow_key,
                commitment,
            });
        }
        Ok((
            Self {
                kind,
                principal: principal.clone(),
                dek,
                slots,
                tpm: None,
            },
            registrations,
        ))
    }

    /// Also bind the sealed object to this host's TPM: it opens only with
    /// `share` (32 bytes), of which `tpm` is the TPM-bound copy.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] unless `share` is 32 bytes.
    pub fn with_tpm(mut self, share: SecretBuf, tpm: TpmShare) -> Result<Self> {
        if share.len() != 32 {
            return Err(Error::Malformed("TPM share"));
        }
        self.tpm = Some((share, tpm));
        Ok(self)
    }

    /// Seal `keytab`.  Consumes the sealer: each data key encrypts once.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatch`] for a keytab of another principal, or a crypto
    /// error.
    pub fn seal(self, keytab: &Keytab) -> Result<Sealed> {
        if keytab.principal() != &self.principal {
            return Err(Error::Mismatch("keytab principal"));
        }
        self.seal_as(Kind::Keytab, keytab.to_mit()?.as_ref())
    }

    /// Seal an MIT keytab as it is, byte for byte (the name types its
    /// writer chose stay).  Consumes the sealer.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for no keytab, [`Error::Mismatch`] for a keytab
    /// of another principal, or a crypto error.
    pub fn seal_mit(self, mit: &[u8]) -> Result<Sealed> {
        if Keytab::from_mit(mit)?.principal() != &self.principal {
            return Err(Error::Mismatch("keytab principal"));
        }
        self.seal_as(Kind::Keytab, mit)
    }

    /// Seal the contents of a file.  Consumes the sealer.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn seal_file(self, contents: &[u8]) -> Result<Sealed> {
        self.seal_as(Kind::File, contents)
    }

    fn seal_as(self, kind: Kind, plain: &[u8]) -> Result<Sealed> {
        if kind != self.kind {
            return Err(Error::Mismatch("prepared for another kind"));
        }
        let (tpm, ciphertext) = match self.tpm {
            Some((share, tpm)) => {
                let key = primitives::OneShotKey::try_new(tpm_key(
                    self.dek.as_ref(),
                    share.as_ref(),
                    kind,
                    &self.principal,
                )?)?;
                (Some(tpm), key.seal(plain)?.into())
            }
            None => (
                None,
                primitives::OneShotKey::try_new(self.dek)?
                    .seal(plain)?
                    .into(),
            ),
        };
        Ok(Sealed {
            kind,
            principal: self.principal,
            slots: self.slots,
            tpm,
            ciphertext,
        })
    }
}

impl Sealed {
    /// Seal `keytab` to the escrow key of every server in `servers`:
    /// [`Sealer::prepare`] followed by [`Sealer::seal`].
    ///
    /// # Errors
    ///
    /// As for those.
    pub fn seal(keytab: &Keytab, servers: &[&VerifiedRealm]) -> Result<(Self, Vec<Registration>)> {
        let (sealer, registrations) = Sealer::prepare(keytab.principal(), Kind::Keytab, servers)?;
        Ok((sealer.seal(keytab)?, registrations))
    }

    /// A keytab or a file.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The principal whose keytab this is, or on whose entry the bindings
    /// of a file are registered.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The TPM share, if this object is bound to a TPM.
    #[must_use]
    pub fn tpm(&self) -> Option<&TpmShare> {
        self.tpm.as_ref()
    }

    /// `H(ct)` of each slot's binding: what is registered for it.
    ///
    /// # Errors
    ///
    /// A crypto error.
    pub fn bindings(&self) -> Result<Vec<BindingHash>> {
        self.slots
            .iter()
            .map(|s| BindingHash::from_slice(&s.binding.ciphertext_hash()?))
            .collect()
    }

    /// The servers that can unseal it, in order.
    #[must_use]
    pub fn servers(&self) -> Vec<&str> {
        self.slots.iter().map(|s| s.server.as_str()).collect()
    }

    /// Unseal a keytab, trying each server in turn: as
    /// [`unseal_contents`](Self::unseal_contents), for a sealed keytab of
    /// its principal.
    ///
    /// # Errors
    ///
    /// As for that, and [`Error::Mismatch`] for a sealed file or a keytab
    /// of another principal.
    pub fn unseal(
        &self,
        recover: impl FnMut(&str, &EscrowRequest) -> Option<RecoveryResponse>,
        tpm_share: Option<&[u8]>,
    ) -> Result<Keytab> {
        Keytab::from_mit(self.unseal_mit(recover, tpm_share)?.as_ref())
    }

    /// Unseal a keytab, trying each server in turn, and return it in MIT
    /// form as it was sealed.
    ///
    /// # Errors
    ///
    /// As for [`unseal`](Self::unseal).
    pub fn unseal_mit(
        &self,
        recover: impl FnMut(&str, &EscrowRequest) -> Option<RecoveryResponse>,
        tpm_share: Option<&[u8]>,
    ) -> Result<SecretBuf> {
        if self.kind != Kind::Keytab {
            return Err(Error::Mismatch("a sealed file, not a keytab"));
        }
        let plain = self.unseal_contents(recover, tpm_share)?;
        if Keytab::from_mit(plain.as_ref())?.principal() != &self.principal {
            return Err(Error::Mismatch("sealed keytab principal"));
        }
        Ok(plain)
    }

    /// Unseal, trying each server in turn, and return what was sealed.
    ///
    /// `recover(server, request)` sends the request to `server` and returns
    /// its response, or `None` if the server could not be reached or
    /// refused.  The first server that answers correctly wins.
    /// `tpm_share` is the opened TPM share of an object that has one
    /// ([`tpm`](Self::tpm)).
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] if no server could unseal it, [`Error::Missing`]
    /// for a TPM-bound object and no share, [`Error::Policy`] for a share
    /// that does not fit, or a crypto error.
    pub fn unseal_contents(
        &self,
        mut recover: impl FnMut(&str, &EscrowRequest) -> Option<RecoveryResponse>,
        tpm_share: Option<&[u8]>,
    ) -> Result<SecretBuf> {
        match (&self.tpm, tpm_share) {
            (Some(_), None) => return Err(Error::Missing("TPM share")),
            (None, Some(_)) => return Err(Error::Policy("this seal has no TPM share".into())),
            _ => {}
        }
        for slot in &self.slots {
            let seal = SealId::machine(&self.principal, self.kind, slot.escrow_key.alg())?;
            let (request, pending) = slot.binding.recovery_request(&slot.escrow_key)?;
            let request = EscrowRequest::for_seal(
                self.principal.clone(),
                seal,
                slot.commitment,
                request,
                None,
            );
            let Some(response) = recover(&slot.server, &request) else {
                continue;
            };
            let Ok(key) = pending.finish(&response) else {
                continue;
            };
            let dek = primitives::OneShotKey::try_new(SecretBuf::from_slice(key.as_ref()))?
                .open(&slot.wrapped)
                .map_err(|_| Error::BadResponse)?;
            return match tpm_share {
                Some(share) => {
                    let key = primitives::OneShotKey::try_new(tpm_key(
                        dek.as_ref(),
                        share,
                        self.kind,
                        &self.principal,
                    )?)?;
                    key.open(&self.ciphertext)
                        .map_err(|_| Error::Policy("the TPM share does not open this seal".into()))
                }
                None => primitives::OneShotKey::try_new(dek)?
                    .open(&self.ciphertext)
                    .map_err(|_| Error::BadResponse),
            };
        }
        Err(Error::Refused)
    }

    /// Encode for storage.
    ///
    /// # Panics
    ///
    /// Never: sealing refuses more than 255 servers, and decoding reads the
    /// count as a `u8`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(self.kind.magic(self.tpm.is_some()));
        w.str(&self.principal.to_string())
            .u8(u8::try_from(self.slots.len()).expect("at most 255 servers"));
        for s in &self.slots {
            s.write(&mut w);
        }
        if let Some(t) = &self.tpm {
            w.str(&t.pcrs).bytes(&t.credential);
        }
        w.bytes(&self.ciphertext);
        w.finish()
    }

    /// Decode from storage: a sealed keytab or file.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (kind, tpm) = [
            (Kind::Keytab, false),
            (Kind::File, false),
            (Kind::Keytab, true),
            (Kind::File, true),
        ]
        .into_iter()
        .find(|&(k, t)| bytes.starts_with(&k.magic(t)))
        .unwrap_or((Kind::Keytab, false));
        let mut r = Reader::new(bytes, kind.magic(tpm), "sealed keytab or file")?;
        let principal: Principal = r.str()?.parse()?;
        let ctx = context(&principal);
        let slots = (0..r.u8()?)
            .map(|_| Slot::read(&mut r, &ctx))
            .collect::<Result<_>>()?;
        let tpm = if tpm {
            Some(TpmShare {
                pcrs: r.str()?.to_owned(),
                credential: r.bytes()?.into(),
            })
        } else {
            None
        };
        let ciphertext = r.bytes()?.into();
        r.finish()?;
        Ok(Self {
            kind,
            principal,
            slots,
            tpm,
            ciphertext,
        })
    }
}

/// What a registration (`POST /ipa/ku/register/{kid}`, §7.5) changes,
/// sent as the request's operation data beside the new bindings.  The
/// caller must be `principal` itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterParams {
    /// Whose entry holds the bindings.
    pub principal: Principal,
    /// [`Kind::Keytab`]: the new bindings replace the keytab set.
    /// [`Kind::File`]: they join the file set, and `retire` leaves it.
    pub kind: Kind,
    /// File bindings to remove: those of the seal being replaced or undone.
    pub retire: Vec<BindingHash>,
}

impl RegisterParams {
    /// Encode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for more than 255 bindings to retire.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new(REGISTER_MAGIC);
        w.str(&self.principal.to_string())
            .u8(self.kind.id())
            .u8(u8::try_from(self.retire.len())
                .map_err(|_| Error::Malformed("too many bindings to retire"))?);
        for b in &self.retire {
            w.bytes(b);
        }
        Ok(w.finish())
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, REGISTER_MAGIC, "registration")?;
        let principal = r.str()?.parse()?;
        let kind = Kind::from_id(r.u8()?)?;
        let retire = (0..r.u8()?)
            .map(|_| BindingHash::from_slice(r.bytes()?))
            .collect::<Result<_>>()?;
        r.finish()?;
        Ok(Self {
            principal,
            kind,
            retire,
        })
    }

    /// The server's answer to an accepted registration: the principal it
    /// changed.
    #[must_use]
    pub fn acknowledgement(&self) -> Vec<u8> {
        let mut w = Writer::new(REGISTERED_MAGIC);
        w.str(&self.principal.to_string());
        w.finish()
    }

    /// Check the server's answer.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], or [`Error::Mismatch`] for another principal.
    pub(crate) fn check_acknowledgement(&self, payload: &[u8]) -> Result<()> {
        let mut r = Reader::new(payload, REGISTERED_MAGIC, "registration answer")?;
        let principal: Principal = r.str()?.parse()?;
        r.finish()?;
        if principal != self.principal {
            return Err(Error::Mismatch("registered principal"));
        }
        Ok(())
    }
}

/// `POST /ipa/ku/rec/{kid}`: the unified recovery request (§7.6.5): a
/// `tang-pqc` recovery request naming the principal and the seal, with the
/// binding's commitment to both; for a user seal also the device to answer
/// to, the owner's GSS-API token and a passkey assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowRequest {
    principal: Principal,
    seal: SealId,
    commitment: [u8; 32],
    request: RecoveryRequest,
    device: Option<tang_pqc::Thumbprint>,
    session: Vec<u8>,
    ticket: Vec<u8>,
    release: Option<[u8; 16]>,
    passkey: Vec<u8>,
}

/// `IPEQ` version 2 adds the release request id (`DESIGN-approvals.md` §4).
const REQUEST_VERSION_RELEASE: u8 = 2;
/// `IPEQ` version 3 adds a passkey assertion, and the release request id
/// becomes optional (§7.6.5).
const REQUEST_VERSION_PASSKEY: u8 = 3;

impl EscrowRequest {
    /// A request for a user seal, answered to `device` if given.
    #[must_use]
    pub(crate) fn for_seal(
        principal: Principal,
        seal: SealId,
        commitment: [u8; 32],
        request: RecoveryRequest,
        device: Option<tang_pqc::Thumbprint>,
    ) -> Self {
        Self {
            principal,
            seal,
            commitment,
            request,
            device,
            session: Vec::new(),
            ticket: Vec::new(),
            release: None,
            passkey: Vec::new(),
        }
    }

    /// The same request naming an approved release request.
    #[must_use]
    pub fn with_release(mut self, id: [u8; 16]) -> Self {
        self.release = Some(id);
        self
    }

    /// The approved release request it names, if any.
    #[must_use]
    pub fn release(&self) -> Option<&[u8; 16]> {
        self.release.as_ref()
    }

    /// The same request carrying a re-authentication session token.
    #[must_use]
    pub(crate) fn with_session(mut self, token: Vec<u8>) -> Self {
        self.session = token;
        self
    }

    /// The session token, empty without one.
    #[must_use]
    pub fn session(&self) -> &[u8] {
        &self.session
    }

    /// The same request carrying the owner's GSS-API `token`, made with
    /// [`ticket_binding`](Self::ticket_binding) as its channel binding.
    #[must_use]
    pub(crate) fn with_ticket(mut self, token: Vec<u8>) -> Self {
        self.ticket = token;
        self
    }

    /// The device the answer is encrypted to.
    #[must_use]
    pub fn device(&self) -> Option<&tang_pqc::Thumbprint> {
        self.device.as_ref()
    }

    /// The owner's GSS-API token, empty without one.
    #[must_use]
    pub fn ticket(&self) -> &[u8] {
        &self.ticket
    }

    /// The same request carrying a passkey assertion (encoded
    /// [`Assertion`](crate::passkey::Assertion)) made over
    /// [`passkey_challenge`](Self::passkey_challenge).
    #[must_use]
    pub(crate) fn with_passkey(mut self, assertion: Vec<u8>) -> Self {
        self.passkey = assertion;
        self
    }

    /// The passkey assertion, empty without one.
    #[must_use]
    pub fn passkey(&self) -> &[u8] {
        &self.passkey
    }

    /// The request without its ticket and assertion, which both bind to it.
    fn bare(&self) -> Vec<u8> {
        Self {
            ticket: Vec::new(),
            passkey: Vec::new(),
            ..self.clone()
        }
        .to_bytes()
    }

    /// The channel binding of the token: `H("ipa-ku-enroll/v1 seal
    /// unlock" ‖ the request without its token and assertion)`, `H` the
    /// recovery KEM's suite hash (SHA-256 for ML-KEM-768, SHA-384 for
    /// ML-KEM-1024), taken to the 32 bytes every channel binding has.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub(crate) fn ticket_binding(&self) -> Result<[u8; crate::join::CHANNEL_BINDING_LEN]> {
        self.challenge(b"ipa-ku-enroll/v1 seal unlock")
    }

    /// `H(label ‖ the request without its token and assertion)`, as a
    /// channel binding.
    fn challenge(&self, label: &[u8]) -> Result<[u8; crate::join::CHANNEL_BINDING_LEN]> {
        let digest = primitives::digest(self.request.alg().hash(), &[label, &self.bare()])?;
        Ok(crate::join::channel_binding_of(&digest))
    }

    /// The challenge a passkey signs, as its CTAP `clientDataHash`: as
    /// [`ticket_binding`](Self::ticket_binding), under its own label
    /// (`"ipa-ku-enroll/v1 seal passkey"`).  A fresh recovery request
    /// makes every challenge new; a replayed one only releases to the
    /// requester's ephemeral key again.
    ///
    /// # Errors
    ///
    /// An OpenSSL error.
    pub(crate) fn passkey_challenge(&self) -> Result<[u8; 32]> {
        self.challenge(b"ipa-ku-enroll/v1 seal passkey")
    }

    /// The principal.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The seal.
    #[must_use]
    pub fn seal(&self) -> &SealId {
        &self.seal
    }

    /// The binding's commitment to `commitment_data` of the principal and
    /// seal.
    #[must_use]
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    /// The recovery request.
    #[must_use]
    pub fn recovery(&self) -> &RecoveryRequest {
        &self.request
    }

    /// Encode.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        // Version 1 without a release request or an assertion, as every
        // client sent it, and version 2 with a release request alone, so
        // older servers still take what they understand.
        let version = if !self.passkey.is_empty() {
            Some(REQUEST_VERSION_PASSKEY)
        } else if self.release.is_some() {
            Some(REQUEST_VERSION_RELEASE)
        } else {
            None
        };
        let mut w = match version {
            None => Writer::new(REQUEST_MAGIC),
            Some(v) => Writer::with_version(REQUEST_MAGIC, v),
        };
        w.str(&self.principal.to_string())
            .fixed(self.seal.as_bytes())
            .fixed(&self.commitment)
            .bytes(&self.request.to_bytes())
            .bytes(self.device.as_ref().map_or(&[][..], |d| d.as_bytes()))
            .bytes(&self.session)
            .bytes(&self.ticket);
        match version {
            Some(REQUEST_VERSION_PASSKEY) => {
                w.bytes(self.release.as_ref().map_or(&[][..], |id| &id[..]))
                    .bytes(&self.passkey);
            }
            Some(_) => {
                if let Some(id) = &self.release {
                    w.fixed(id);
                }
            }
            None => {}
        }
        w.finish()
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let version = bytes
            .get(4)
            .copied()
            .filter(|v| [REQUEST_VERSION_RELEASE, REQUEST_VERSION_PASSKEY].contains(v));
        let mut r = match version {
            Some(v) => Reader::with_version(bytes, REQUEST_MAGIC, v, "escrow request")?,
            None => Reader::new(bytes, REQUEST_MAGIC, "escrow request")?,
        };
        let principal = r.str()?.parse()?;
        let seal = SealId::from_bytes(r.fixed()?);
        let commitment = r.fixed()?;
        let request = RecoveryRequest::from_bytes(r.bytes()?)?;
        let device = match r.bytes()? {
            [] => None,
            id => Some(tang_pqc::Thumbprint::from_bytes(
                id.try_into().map_err(|_| Error::Malformed("device id"))?,
            )),
        };
        let session = r.bytes()?.to_vec();
        let ticket = r.bytes()?.to_vec();
        let (release, passkey) = match version {
            Some(REQUEST_VERSION_PASSKEY) => {
                let release = match r.bytes()? {
                    [] => None,
                    id => Some(id.try_into().map_err(|_| Error::Malformed("release id"))?),
                };
                (release, r.bytes()?.to_vec())
            }
            Some(_) => (Some(r.fixed()?), Vec::new()),
            None => (None, Vec::new()),
        };
        r.finish()?;
        Ok(Self {
            principal,
            seal,
            commitment,
            request,
            device,
            session,
            ticket,
            release,
            passkey,
        })
    }
}

#[cfg(test)]
mod tests {
    use tang_pqc::KemAlg;
    use tang_pqc::primitives::sha256;

    use super::*;

    #[test]
    fn machine_seal_ids_follow_the_escrow_kem() {
        // ML-KEM-768 keeps the SHA-256 ids already sealed to; ML-KEM-1024
        // (CNSA 2.0) gives a SHA-384 one, and each id names its own KEM.
        let host: Principal = "host/web1.example.test@EXAMPLE.TEST".parse().unwrap();
        let old = sha256(&[
            b"ipa-ku-enroll/v1 machine seal",
            &[Kind::Keytab.id()],
            host.to_string().as_bytes(),
        ])
        .unwrap();
        let v768 = SealId::machine(&host, Kind::Keytab, KemAlg::MlKem768).unwrap();
        assert_eq!(v768.as_bytes(), &old[..16]);
        let v1024 = SealId::machine(&host, Kind::Keytab, KemAlg::MlKem1024).unwrap();
        assert_ne!(v768, v1024);
        assert_eq!(
            v1024.machine_kind(&host, KemAlg::MlKem1024).unwrap(),
            Some(Kind::Keytab)
        );
        assert_eq!(v1024.machine_kind(&host, KemAlg::MlKem768).unwrap(), None);
    }
}

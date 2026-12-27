//! A Clevis pin and command-line client for post-quantum Tang (`tang-pqc`).
//!
//! `encrypt` fetches the server's advertisement, verifies it against the
//! pinned signing-key thumbprint, provisions a binding, and encrypts the
//! input as a compact JWE (`"alg": "dir"`, `"enc": "A256GCM"`) under the
//! binding's key.  The protected header carries what `decrypt` needs and
//! nothing secret:
//!
//! ```text
//! {"alg":"dir","enc":"A256GCM",
//!  "clevis":{"pin":"kuipa","kuipa":{"url":…,"thp":…,"binding":…[,"ca":…]}}}
//! ```
//!
//! `decrypt` fetches the binding's exchange key from `URL/key/{kid}` (the
//! binding's `kid` authenticates it), sends a sealed recovery request to
//! `URL/rec/{kid}`, and decrypts.  The header is the JWE's additional
//! authenticated data, so a changed URL, thumbprint or binding fails to
//! decrypt.
//!
//! Configuration (the pin's JSON argument): `url` (the Tang URL, required),
//! `thp` (the signing key to trust, required: `tang-pqc adv URL` lists
//! them), `adv` (an advertisement file instead of fetching one, for offline
//! provisioning), `ca` (a PEM file of the CA certificates to verify an
//! `https` server against, Merkle Tree CAs included;
//! without it any certificate is accepted, since the advertisement is
//! verified and the exchange needs no transport security, as in Tang).
//! Other members, such as the `binding` that `clevis luks regen` passes back,
//! are ignored.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use native_ossl::util::SecretBuf;
use serde::Deserialize;
use serde_json::{Value, json};
use tang_pqc::primitives::{TAG_LEN, open_with, seal_with};
use tang_pqc::{Binding, ExchangeKey, RecoveryResponse, SignedAdvertisement, Thumbprint, b64};

/// The pin's name, in the JWE header.
pub const PIN: &str = "kuipa";

/// Errors.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

const IV_LEN: usize = 12;

// The JWE header is unauthenticated until after recovery. Never let it
// direct a privileged Clevis process to an arbitrary UNIX socket.
const LOCAL: &str = "unix:/run/kuipad-local.sock";

/// A validated Tang server endpoint (guaranteed non-empty URL).
#[derive(Clone, Debug)]
pub struct Endpoint {
    url: String,
    adv: Option<PathBuf>,
    ca: Option<PathBuf>,
}

impl Endpoint {
    /// Construct a validated endpoint.
    ///
    /// # Errors
    ///
    /// If `url` is empty.
    pub fn new(url: impl Into<String>, ca: Option<PathBuf>) -> Result<Self, Error> {
        let url = url.into();
        if url.is_empty() {
            return Err("the configuration needs a \"url\"".into());
        }
        if url.starts_with("unix:") && (url != LOCAL || ca.is_some()) {
            return Err("local Tang requires unix:/run/kuipad-local.sock without a TLS CA".into());
        }
        Ok(Self { url, adv: None, ca })
    }

    /// Use an offline advertisement file instead of fetching `GET /adv`.
    #[must_use]
    pub fn with_adv(mut self, adv: PathBuf) -> Self {
        self.adv = Some(adv);
        self
    }

    /// The endpoint URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    fn base(&self) -> &str {
        if self.url == LOCAL {
            "http://localhost/ipa/ku/tang"
        } else {
            self.url.trim_end_matches('/')
        }
    }
}

/// Validated encryption configuration: an [`Endpoint`] plus a parsed signing
/// key [`Thumbprint`].
#[derive(Clone, Debug)]
pub struct EncryptConfig {
    endpoint: Endpoint,
    thp: Thumbprint,
}

impl EncryptConfig {
    /// Pair an [`Endpoint`] with a trusted signing-key [`Thumbprint`].
    #[must_use]
    pub fn new(endpoint: Endpoint, thp: Thumbprint) -> Self {
        Self { endpoint, thp }
    }

    /// The target endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The pinned signing-key thumbprint.
    #[must_use]
    pub const fn thp(&self) -> &Thumbprint {
        &self.thp
    }
}

/// Raw JSON pin configuration as passed on the command line.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Config {
    /// The Tang URL, e.g. `https://ipa1.example.test/ipa/ku/tang`.
    pub url: String,
    /// The pinned signing-key thumbprint.
    pub thp: Option<String>,
    /// An advertisement file to use instead of fetching one.
    pub adv: Option<PathBuf>,
    /// A PEM CA file for `https` URLs.
    pub ca: Option<PathBuf>,
}

/// Parse the pin's JSON argument.
///
/// Fails on malformed JSON or a missing `url`.
impl FromStr for Config {
    type Err = Error;

    fn from_str(json: &str) -> Result<Self, Error> {
        let config: Self =
            serde_json::from_str(json).map_err(|e| format!("bad configuration: {e}"))?;
        if config.url.is_empty() {
            return Err("the configuration needs a \"url\"".into());
        }
        Ok(config)
    }
}

impl Config {
    /// Extract the validated [`Endpoint`].
    ///
    /// # Errors
    ///
    /// If `url` is empty.
    pub fn endpoint(&self) -> Result<Endpoint, Error> {
        let mut endpoint = Endpoint::new(self.url.clone(), self.ca.clone())?;
        if let Some(adv) = &self.adv {
            endpoint = endpoint.with_adv(adv.clone());
        }
        Ok(endpoint)
    }

    /// Validate into an [`EncryptConfig`] with a parsed signing thumbprint.
    /// If `thp` is missing, queries the endpoint's advertisement to include
    /// the advertised signing keys in the error message.
    ///
    /// # Errors
    ///
    /// Missing/unparseable `thp`, empty `url`, or a network error while
    /// listing advertised keys.
    pub fn into_encrypt_config(self) -> Result<EncryptConfig, Error> {
        let endpoint = self.endpoint()?;
        let Some(thp) = self.thp else {
            let keys: Vec<String> = signing_keys(&endpoint)?
                .iter()
                .map(ToString::to_string)
                .collect();
            return Err(format!(
                "the configuration needs \"thp\": the signing key to trust; {} advertises {}",
                endpoint.url(),
                keys.join(", ")
            )
            .into());
        };
        let pinned: Thumbprint = thp.parse().map_err(|_| "\"thp\" is not a thumbprint")?;
        Ok(EncryptConfig::new(endpoint, pinned))
    }
}

fn client(endpoint: &Endpoint) -> Result<reqwest::blocking::Client, Error> {
    let _ = rustls_native_ossl::default_provider().install_default();
    let builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if let Some(path) = endpoint.url.strip_prefix("unix:") {
        return Ok(builder
            .no_proxy()
            .unix_socket(path.to_owned())
            .redirect(reqwest::redirect::Policy::none())
            .build()?);
    }
    let ca = endpoint.ca.as_deref();
    // The same TLS configuration as kuipa's: ML-DSA certificates, and Merkle
    // Tree CAs when `ca` names one; without `ca` any certificate is accepted.
    let roots = ca
        .map(|path| -> Result<_, Error> {
            let roots = synta_certificate::pem_to_der(&std::fs::read(path)?);
            if roots.is_empty() {
                return Err(format!("no certificates in {}", path.display()).into());
            }
            Ok(roots)
        })
        .transpose()?;
    Ok(builder
        .tls_backend_preconfigured(kuipa_enroll::tls::client_config(roots.as_deref())?)
        .build()?)
}

/// Most bytes read from one response: an advertisement, a JWK or a
/// recovery answer is a few KiB; more is broken or hostile, and Tang URLs
/// are plain `http://` by design, so an attacker on the network can be
/// the sender.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Read one response's body, capped.
///
/// # Errors
///
/// I/O, or a body larger than [`MAX_RESPONSE_BYTES`].
fn body(response: reqwest::blocking::Response) -> Result<Vec<u8>, Error> {
    if response
        .content_length()
        .is_some_and(|n| usize::try_from(n).is_ok_and(|n| n > MAX_RESPONSE_BYTES))
    {
        return Err("response too large".into());
    }
    let bytes = response.bytes()?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err("response too large".into());
    }
    Ok(bytes.to_vec())
}

fn get_adv(
    http: &reqwest::blocking::Client,
    url: &str,
) -> Result<Option<SignedAdvertisement>, Error> {
    let response = http.get(url).send()?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response.error_for_status()?;
    Ok(Some(SignedAdvertisement::from_json(&body(response)?)?))
}

/// The advertisement at `endpoint` (or from its offline file), not yet verified.
///
/// # Errors
///
/// A network error or a malformed advertisement.
pub fn advertisement(endpoint: &Endpoint) -> Result<SignedAdvertisement, Error> {
    if let Some(file) = &endpoint.adv {
        return Ok(SignedAdvertisement::from_json(&std::fs::read(file)?)?);
    }
    get_adv(&client(endpoint)?, &format!("{}/adv", endpoint.base()))?
        .ok_or_else(|| format!("{}/adv: not found", endpoint.base()).into())
}

/// The signing keys `endpoint` advertises, for choosing `thp`.
///
/// # Errors
///
/// As for [`advertisement`].
pub fn signing_keys(endpoint: &Endpoint) -> Result<Vec<Thumbprint>, Error> {
    Ok(advertisement(endpoint)?.advertised_signing_keys()?)
}

/// Encrypt `plaintext` for `config`: the compact JWE.
///
/// # Errors
///
/// An advertisement that does not verify against the pinned thumbprint, a
/// network error, or an OpenSSL error.
pub fn encrypt(config: &EncryptConfig, plaintext: &[u8]) -> Result<String, Error> {
    let endpoint = config.endpoint();
    let advertised = advertisement(endpoint)?;
    let pinned = *config.thp();
    let adv = match advertised.verify(&pinned) {
        Ok(adv) => adv,
        // After a rotation the pinned key is retired: Tang servers sign
        // `adv/{thp}` with it too.
        Err(_) if endpoint.adv.is_none() => get_adv(
            &client(endpoint)?,
            &format!("{}/adv/{pinned}", endpoint.base()),
        )?
        .ok_or("the advertisement is not signed by the pinned key")?
        .verify(&pinned)
        .map_err(|_| "the advertisement is not signed by the pinned key")?,
        Err(_) => return Err("the advertisement is not signed by the pinned key".into()),
    };
    let (binding, key) = adv.provision(None)?;
    let mut pin = json!({
        "url": endpoint.url(),
        "thp": pinned.to_string(),
        "binding": b64::encode(&binding.to_bytes()),
    });
    if let Some(ca) = &endpoint.ca {
        pin["ca"] = ca.display().to_string().into();
    }
    let header = json!({
        "alg": "dir",
        "enc": "A256GCM",
        "clevis": { "pin": PIN, PIN: pin },
    });
    let protected = b64::encode(header.to_string().as_bytes());
    let mut iv = [0u8; IV_LEN];
    native_ossl::rand::Rand::fill(&mut iv)?;
    let sealed = seal_with(key.as_ref(), &iv, Some(protected.as_bytes()), plaintext)?;
    let (ciphertext, tag) = sealed.split_at(plaintext.len());
    Ok(format!(
        "{protected}..{}.{}.{}",
        b64::encode(&iv),
        b64::encode(ciphertext),
        b64::encode(tag)
    ))
}

/// A parsed tang-pqc JWE: the pin's part of the header, the header's
/// encoded form (the AAD), and the encrypted parts.
struct Jwe {
    protected: String,
    url: String,
    ca: Option<PathBuf>,
    binding: Binding,
    iv: [u8; IV_LEN],
    ciphertext: Vec<u8>,
    tag: [u8; TAG_LEN],
}

fn parse(jwe: &str) -> Result<Jwe, Error> {
    let malformed = || -> Error { "not a kuipa JWE".into() };
    let parts: Vec<&str> = jwe.trim().split('.').collect();
    let [protected, key, iv, ciphertext, tag] = parts[..] else {
        return Err(malformed());
    };
    if !key.is_empty() {
        return Err(malformed());
    }
    let header: Value = serde_json::from_slice(&b64::decode(protected)?)?;
    if header["alg"] != "dir" || header["enc"] != "A256GCM" || header["clevis"]["pin"] != PIN {
        return Err(malformed());
    }
    let pin = &header["clevis"][PIN];
    let url = pin["url"].as_str().ok_or_else(malformed)?.to_owned();
    let binding = Binding::from_bytes(&b64::decode(
        pin["binding"].as_str().ok_or_else(malformed)?,
    )?)?;
    let ca = pin["ca"].as_str().map(PathBuf::from);
    let iv = b64::decode_array::<IV_LEN>(iv).map_err(|_| malformed())?;
    let tag = b64::decode_array::<TAG_LEN>(tag).map_err(|_| malformed())?;
    Ok(Jwe {
        protected: protected.to_owned(),
        url,
        ca,
        binding,
        iv,
        ciphertext: b64::decode(ciphertext)?,
        tag,
    })
}

/// Decrypt a JWE made by [`encrypt`], recovering its key from the server.
///
/// # Errors
///
/// Not a kuipa JWE, a server that cannot recover the key, or a JWE that
/// does not authenticate.
pub fn decrypt(jwe: &str) -> Result<SecretBuf, Error> {
    let jwe = parse(jwe)?;
    let endpoint = Endpoint::new(jwe.url, jwe.ca)?;
    let http = client(&endpoint)?;
    let base = endpoint.base();
    let kid = jwe.binding.kid();
    let key = http
        .get(format!("{base}/key/{kid}"))
        .send()?
        .error_for_status()?;
    let exchange_key = ExchangeKey::from_jwk_json(&body(key)?)?;
    let (request, pending) = jwe.binding.recovery_request(&exchange_key)?;
    let response = http
        .post(format!("{base}/rec/{kid}"))
        .header("content-type", "application/vnd.tang-pqc.rec-req")
        .body(request.to_bytes())
        .send()?
        .error_for_status()?;
    let key = pending.finish(&RecoveryResponse::from_bytes(&body(response)?)?)?;
    let sealed = [jwe.ciphertext.as_slice(), &jwe.tag].concat();
    Ok(open_with(
        key.as_ref(),
        &jwe.iv,
        Some(jwe.protected.as_bytes()),
        &sealed,
    )
    .map_err(|_| "the JWE does not authenticate")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration() {
        let c = r#"{"url":"http://t/","thp":"x","binding":"ignored"}"#
            .parse::<Config>()
            .unwrap();
        assert_eq!(c.endpoint().unwrap().base(), "http://t");
        assert!(Endpoint::new("unix:/run/other.sock", None).is_err());
        assert_eq!(
            Endpoint::new(LOCAL, None).unwrap().base(),
            "http://localhost/ipa/ku/tang"
        );
        assert!(r#"{"thp":"x"}"#.parse::<Config>().is_err());
        assert!(r#"{"url":""}"#.parse::<Config>().is_err());
    }

    #[test]
    fn foreign_jwes_are_refused() {
        assert!(decrypt("a.b.c").is_err());
        let header = b64::encode(br#"{"alg":"dir","enc":"A256GCM","clevis":{"pin":"tang"}}"#);
        assert!(decrypt(&format!("{header}..AAAA.AAAA.AAAA")).is_err());
    }
}

//! Daemon configuration (`/etc/ipa/kuipad.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use kuipa_enroll::keytab::Enctype;
use kuipa_enroll::realm::{KdcProxy, ProxyCa, RealmInfo, TrustedRealm};
use serde::Deserialize;
use tang_pqc::Thumbprint;

use crate::Error;

/// Default configuration path.
pub const DEFAULT_PATH: &str = "/etc/ipa/kuipad.json";

/// The configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Kerberos realm.
    pub realm: String,
    /// DNS domain.
    pub domain: String,
    /// LDAP base DN.
    #[serde(default)]
    pub basedn: String,
    /// This server's FQDN.
    pub server: String,
    /// LDAPI URI.
    #[serde(default)]
    pub ldap_uri: String,
    /// The daemon's principal.
    pub principal: String,
    /// The daemon's GSS-API service name (`ipa-ku@<fqdn>`).
    pub service: String,
    /// The daemon's keytab.
    pub keytab: String,
    /// Obtain Kerberos credentials through gssproxy instead of opening the keytab.
    #[serde(default)]
    pub gssproxy: bool,
    /// PEM file with the IPA CA chain.
    #[serde(default)]
    pub ca_file: String,
    /// PEM file with the PKINIT trust anchors clients need (§4.3).
    #[serde(default = "default_pkinit_anchors_file")]
    pub pkinit_anchors_file: String,
    /// Key directory.
    #[serde(default = "default_key_dir")]
    pub key_dir: PathBuf,
    /// Peers to exchange anchors with (FQDNs), in addition to the IPA
    /// servers found in LDAP (§4.2).
    #[serde(default)]
    pub peers: Vec<String>,
    /// Discover IPA members and their directly connected topology peers.
    #[serde(default = "default_true")]
    pub discover_peers: bool,
    /// Base URLs of peers by FQDN, instead of `https://<fqdn>`.
    #[serde(default)]
    pub peer_endpoints: BTreeMap<String, String>,
    /// Seconds between anchor exchange rounds.
    #[serde(default = "default_peer_interval")]
    pub peer_interval: u64,
    /// Whether this server holds an anchor and vouches for claims (§4.2);
    /// a realm needs at least one anchor server.
    #[serde(default = "default_true")]
    pub anchor: bool,
    /// Least seconds between vouches that only add claims.
    #[serde(default = "default_peer_interval")]
    pub vouch_interval: u64,
    /// Rate limits (§5.1).
    #[serde(default)]
    pub rate_limit: crate::limit::Limits,
    /// This realm's domain SID, advertised for realms that trust it; it
    /// overrides the one read from the directory.
    #[serde(default)]
    pub sid: Option<String>,
    /// Trusted realms to advertise, with their anchors (§17).
    #[serde(default)]
    pub trusts: Vec<TrustConfig>,
    /// This realm's KDC proxies, advertised for realms that trust it,
    /// when its KDCs are not reachable from their hosts.
    #[serde(default)]
    pub kdc_proxy: Option<KdcProxyConfig>,
    /// Allowed enctypes, strongest first.
    #[serde(default = "default_enctypes")]
    pub enctypes: Vec<i32>,
    /// Listen address when not socket-activated (`unix:/path` or `host:port`).
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The `keys` operation's handlers (§18.5); absent disables it.
    #[serde(default)]
    pub keys: Option<KeysConfig>,
    /// Seconds between published transparency-log heads
    /// (`DESIGN-tlog.md` §5): a head covers what was logged before its
    /// period began, so watching it grow tells how many events a period
    /// had, not when each happened.  Zero publishes every event at once.
    #[serde(default = "default_tlog_head_interval")]
    pub tlog_head_interval: u64,
    /// Months of transparency-log openings kept (`DESIGN-tlog.md` §5):
    /// older events can no longer be looked up or said to be about anyone.
    #[serde(default = "default_tlog_retention_months")]
    pub tlog_retention_months: u32,
    /// Local KDC and systemd userdb instead of FreeIPA.
    pub local: Option<Box<LocalConfig>>,
}

/// Single-host authorization policy.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalConfig {
    /// Permit an explicitly provisioned plaintext store instead of TPM2.
    pub allow_plaintext_keys: bool,
    /// Additional UNIX callers per configured service. Root is always allowed.
    pub service_uids: std::collections::BTreeMap<String, Vec<u32>>,
    /// UNIX group allowed to administer seals.
    pub admin_group: Option<String>,
    /// Exact Kerberos service principals allowed in addition to regular users.
    pub services: Vec<String>,
    /// Realm and group seal policy.
    pub limits: kuipa_enroll::seal::Limits,
    /// Helpdesk recovery policy.
    pub recovery: Option<kuipa_enroll::seal::RecoverySettings>,
}

/// Only a validated configuration may start a daemon or manage its keys.
pub struct Validated(Config);

impl Validated {
    /// The immutable, checked settings.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.0
    }

    /// Open an IPA-only operation.
    ///
    /// # Errors
    ///
    /// A local deployment or unusable LDAP credentials.
    pub fn ldap(&self) -> Result<crate::directory::LdapDirectory, Error> {
        if self.0.local.is_some() {
            return Err("this operation requires FreeIPA".into());
        }
        crate::directory::LdapDirectory::new(&self.0)
    }
}

fn default_tlog_head_interval() -> u64 {
    crate::ledger::HEAD_INTERVAL.as_secs()
}

fn default_tlog_retention_months() -> u32 {
    crate::ledger::RETENTION_MONTHS
}

fn default_key_dir() -> PathBuf {
    "/var/lib/ipa/ku".into()
}

fn default_pkinit_anchors_file() -> String {
    "/var/lib/ipa-client/pki/kdc-ca-bundle.pem".into()
}

fn default_enctypes() -> Vec<i32> {
    Enctype::DEFAULT.iter().map(|e| e.0).collect()
}

/// One trusted realm.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Its Kerberos realm.
    pub realm: String,
    /// Its DNS domain.
    pub domain: String,
    /// Servers to fetch its advertisement from.
    pub servers: Vec<String>,
    /// Its anchors (base64url thumbprints), from its trust invitation.
    pub anchors: Vec<String>,
    /// The KDC proxies this realm's hosts use for it; absent, its KDCs
    /// are reached directly (or through the proxies it advertises).
    #[serde(default)]
    pub kdc_proxy: Option<KdcProxyConfig>,
    /// Its domain SID (`S-1-5-21-…`), when it has one.
    #[serde(default)]
    pub sid: Option<String>,
    /// Its `NetBIOS` name, when it is not the first label of its domain.
    #[serde(default)]
    pub flat_name: Option<String>,
}

impl TrustConfig {
    /// As advertised, with no heads: configuration cannot know the
    /// partner's; the trust refresh fills them from its advertisement
    /// (DESIGN-claim-logs.md §3).
    fn trusted_realm(&self) -> Result<TrustedRealm, Error> {
        Ok(TrustedRealm {
            flat_name: self.flat_name.clone(),
            sid: self.sid.clone(),
            ranges: Vec::new(),
            realm: self.realm.clone(),
            domain: self.domain.clone(),
            servers: self.servers.clone(),
            anchors: self
                .anchors
                .iter()
                .map(|a| a.parse())
                .collect::<Result<_, _>>()?,
            heads: Vec::new(),
            kdc_proxy: self
                .kdc_proxy
                .as_ref()
                .map(KdcProxyConfig::to_proxy)
                .transpose()?,
        })
    }
}

/// A realm's KDC proxies (MS-KKDCP, FreeIPA's `/KdcProxy`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdcProxyConfig {
    /// The proxy URLs, `https://<host>[:<port>][/<path>]`.
    pub urls: Vec<String>,
    /// What authenticates their TLS certificates: `"realm"` (default),
    /// the realm's IPA CA, or `"system"`, the system trust store.
    #[serde(default)]
    pub ca: Option<String>,
}

impl KdcProxyConfig {
    fn to_proxy(&self) -> Result<KdcProxy, Error> {
        let proxy = KdcProxy {
            urls: self.urls.clone(),
            ca: self.ca.as_deref().map_or(Ok(ProxyCa::Realm), str::parse)?,
        };
        proxy.validate()?;
        Ok(proxy)
    }
}

/// The `keys` operation's configuration (§18.5).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysConfig {
    /// Whether the operation is served; default true when the section is
    /// present.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Local privileged custody broker, when handlers cannot run as the daemon.
    #[serde(default)]
    pub broker: Option<PathBuf>,
    /// A handler per namespace, keyed by its label (`dm`, `ra`, `ca`,
    /// `ca_wrapped`, `lwca-store`).
    pub handlers: BTreeMap<String, HandlerConfig>,
}

/// One namespace's handler.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerConfig {
    /// The executable.
    pub command: String,
    /// The user to run it as (`root`, `pkiuser`); absent keeps the
    /// daemon's own user.
    #[serde(default)]
    pub runas: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_peer_interval() -> u64 {
    60
}

fn default_listen() -> String {
    "unix:/run/ipa/kuipad.sock".into()
}

impl Config {
    /// Read and parse.
    ///
    /// # Errors
    ///
    /// I/O or parse errors.
    pub fn load(path: &str) -> Result<Validated, Error> {
        serde_json::from_slice::<Self>(&std::fs::read(path)?)?.validate()
    }

    fn validate(mut self) -> Result<Validated, Error> {
        if let Some(local) = &self.local {
            if !self.ldap_uri.is_empty()
                || !self.basedn.is_empty()
                || !self.ca_file.is_empty()
                || self.gssproxy
                || !self.peers.is_empty()
                || !self.peer_endpoints.is_empty()
                || !self.trusts.is_empty()
                || self.keys.is_some()
                || self.kdc_proxy.is_some()
                || self.sid.is_some()
                || !self.anchor
            {
                return Err("local mode requires a standalone anchor without IPA settings".into());
            }
            if !self.listen.starts_with("unix:/")
                || self.listen == default_listen()
                || !self.key_dir.is_absolute()
                || self.key_dir == default_key_dir()
            {
                return Err("local mode needs a separate absolute key_dir and unix:/socket".into());
            }
            self.discover_peers = false;
            if self.principal != format!("ipa-ku/{}@{}", self.server, self.realm)
                || self.service != format!("ipa-ku@{}", self.server)
            {
                return Err("local service principal does not match server and realm".into());
            }
            if local
                .service_uids
                .keys()
                .any(|s| !local.services.contains(s))
            {
                return Err("service_uids requires a listed local service".into());
            }
            for service in &local.services {
                let p: kuipa_enroll::keytab::Principal = service.parse()?;
                if p.realm() != self.realm || p.components().len() != 2 || p.to_string() != *service
                {
                    return Err("expected a local service/host@REALM".into());
                }
            }
            self.realm_info(vec![self.server.clone()], None)?;
        } else if self.ldap_uri.is_empty() || self.basedn.is_empty() || self.ca_file.is_empty() {
            return Err("FreeIPA requires ldap_uri, basedn and ca_file".into());
        }
        Ok(Validated(self))
    }

    /// The `keys` operation's handler table (§18.5), or `None` when the
    /// section is absent or disabled.
    ///
    /// # Errors
    ///
    /// A namespace label that is not one of §18.1's.
    pub fn keys_service(&self) -> Result<Option<crate::keys::LocalKeys>, Error> {
        let Some(cfg) = &self.keys else {
            return Ok(None);
        };
        if !cfg.enabled {
            return Ok(None);
        }
        let mut handlers = Vec::new();
        for (label, handler) in &cfg.handlers {
            let namespace = label
                .parse()
                .map_err(|_| format!("unknown keys namespace: {label}"))?;
            handlers.push((
                namespace,
                crate::keys::Handler {
                    command: handler.command.clone().into(),
                    runas: handler.runas.clone(),
                },
            ));
        }
        Ok(Some(crate::keys::LocalKeys::new(handlers)))
    }

    /// The realm metadata this server publishes, listing `servers` and,
    /// until the anchor exchange has run, only this server's own `anchor`
    /// (none without the anchor role).
    ///
    /// # Errors
    ///
    /// Unreadable or empty certificate files, or a malformed trusted
    /// realm.
    pub fn realm_info(
        &self,
        servers: Vec<String>,
        anchor: Option<Thumbprint>,
    ) -> Result<RealmInfo, Error> {
        let read = |path: &str| -> Result<Vec<Vec<u8>>, Error> {
            if self.local.is_some() {
                return Ok(Vec::new());
            }
            let certs = synta_certificate::pem_to_der(&std::fs::read(path)?);
            if certs.is_empty() {
                return Err(format!("no certificates in {path}").into());
            }
            Ok(certs)
        };
        let info = RealmInfo {
            flat_name: None,
            sid: self.sid.clone(),
            ranges: Vec::new(),
            realm: self.realm.clone(),
            domain: self.domain.clone(),
            basedn: self.basedn.clone(),
            server: self.server.clone(),
            servers,
            ca_certs: read(&self.ca_file)?,
            pkinit_anchors: read(&self.pkinit_anchors_file)?,
            anchors: anchor.into_iter().collect(),
            heads: Vec::new(),
            trusts: self
                .trusts
                .iter()
                .map(TrustConfig::trusted_realm)
                .collect::<Result<_, Error>>()?,
            kdc_proxy: self
                .kdc_proxy
                .as_ref()
                .map(KdcProxyConfig::to_proxy)
                .transpose()?,
        };
        info.validate()?;
        Ok(info)
    }

    /// The configured trusted realms.
    ///
    /// # Errors
    ///
    /// A malformed anchor or KDC proxy.
    pub fn trusted_realms(&self) -> Result<Vec<TrustedRealm>, Error> {
        self.trusts.iter().map(TrustConfig::trusted_realm).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_is_standalone() {
        let cfg: Config = serde_json::from_str(r#"{
            "realm":"LOCAL.TEST","domain":"local.test","server":"one.local.test",
            "principal":"ipa-ku/one.local.test@LOCAL.TEST","service":"ipa-ku@one.local.test",
            "keytab":"/etc/kuipa/local.keytab","key_dir":"/var/lib/kuipa-local",
            "listen":"unix:/run/kuipa-local.sock","local":{"services":["host/one.local.test@LOCAL.TEST"]}
        }"#).unwrap();
        let checked = cfg.clone().validate().unwrap();
        assert!(!checked.config().discover_peers);
        let mut mixed = cfg.clone();
        mixed.ldap_uri = "ldapi:///".into();
        assert!(mixed.validate().is_err());
        let mut tcp = cfg.clone();
        tcp.listen = "localhost:8080".into();
        assert!(tcp.validate().is_err());
        let mut foreign = cfg;
        foreign.local.as_mut().unwrap().services = vec!["host/one.local.test@OTHER.TEST".into()];
        assert!(foreign.validate().is_err());
    }

    fn trust(kdc_proxy: &str) -> Result<TrustedRealm, Error> {
        let anchor = Thumbprint::from_bytes([7; 32]);
        let json = format!(
            r#"{{"realm": "B.TEST", "domain": "b.test", "servers": ["ipa1.b.test"],
                "anchors": ["{anchor}"]{kdc_proxy}}}"#
        );
        serde_json::from_str::<TrustConfig>(&json)?.trusted_realm()
    }

    #[test]
    fn trusted_realm_kdc_proxies() {
        assert_eq!(trust("").unwrap().kdc_proxy, None);
        let t = trust(r#", "kdc_proxy": {"urls": ["https://ipa1.b.test/KdcProxy"]}"#).unwrap();
        assert_eq!(
            t.kdc_proxy,
            Some(KdcProxy {
                urls: vec!["https://ipa1.b.test/KdcProxy".into()],
                ca: ProxyCa::Realm,
            })
        );
        let t = trust(r#", "kdc_proxy": {"urls": ["https://id.b.test/KdcProxy"], "ca": "system"}"#)
            .unwrap();
        assert_eq!(t.kdc_proxy.unwrap().ca, ProxyCa::System);
        for bad in [
            r#", "kdc_proxy": {"urls": ["https://id.b.test/KdcProxy"], "ca": "public"}"#,
            r#", "kdc_proxy": {"urls": ["http://id.b.test/KdcProxy"]}"#,
            r#", "kdc_proxy": {"urls": []}"#,
            r#", "kdc_proxy": {"url": "https://id.b.test/KdcProxy"}"#,
        ] {
            assert!(trust(bad).is_err(), "{bad}");
        }
    }
}

//! `kuipad`: serve, or manage the server's keys.
//!
//! ```text
//! kuipad [serve] [--config FILE]
//! kuipad generate-keys [--config FILE]   create the keys, print the anchor
//! kuipad retire-local --principal NAME --config FILE  retire a local pin and escrow
//! kuipad anchor [--config FILE]          print this server's anchor thumbprint
//! kuipad enrollment-string [--days N] [--head] [--config FILE]
//!                                                print ipa-ku1:REALM:<anchor>:<expiry>
//!                                                (with --head, ipa-ku2 with the anchor's
//!                                                vouch head: signature-free checks §4.9),
//!                                                to append :<OTP> to (default: 7 days)
//! kuipad rotate-anchor [--days N] [--config FILE]
//!                                                new anchor; the old one signs a succession
//!                                                to it, valid N days (default 400), and is
//!                                                deleted
//! kuipad rotate-keys [--join] [--escrow] [--trust] [--signing] [--config FILE]
//!                                                new keys (default: join, escrow, trust);
//!                                                the old ones are retired
//! kuipad trust-invitation [--two-way] [--days N] [--config FILE]
//!                                                invite another realm to trust this one
//!                                                (default: valid for 7 days)
//! kuipad establish-trust --invitation-file F|- --server S... [--two-way] [--config FILE]
//!                                                trust the realm that issued F
//!                                                (`-`: read it from standard input);
//!                                                prints the confirmation code
//! kuipad confirm-trust --domain D --code C [--config FILE]
//!                                                record the pending trust with D, which
//!                                                established a trust from this realm's
//!                                                invitation and printed C
//! kuipad add-voucher-key --file JWK [--config FILE]
//!                                                accept vouchers under a voucher key (§9)
//! kuipad add-witness-key --file JWK [--config FILE]
//!                                                accept the transparency-log cosignatures
//!                                                of a witness (DESIGN-tlog.md §4)
//! kuipad tang-keygen [--config FILE]   Tang keys: serve post-quantum Tang
//!                                                at /ipa/ku/tang; prints the thumbprint
//! kuipad tang-rotate [--config FILE]   retire the Tang keys, create new ones
//! kuipad tang-thp [--config FILE]      the Tang signing keys' thumbprints
//! kuipad prune-keys [--join-days N] [--escrow-days N] [--config FILE]
//!                                                remove keys retired longer ago
//!                                                (default 14 and 400 days)
//! ```
//!
//! The daemon reads its keys at start: restart it after `rotate-keys` or
//! `prune-keys` (the socket stays open, so clients see no outage).

use std::process::ExitCode;
use std::sync::Arc;

use kuipa_enroll::EnrollServer;
use kuipa_enroll::server::{Directory as _, SharedDirectory};
use kuipad::config::{self, Config, Validated};
use kuipad::http::{App, router};
use kuipad::keystore::{Changes, KeyStore, Role, Rotation};
use kuipad::peers::{self, KeytabInitiator, Peers, Settings};
use kuipad::tang::TangKeys;

type Error = Box<dyn std::error::Error + Send + Sync>;

struct Args {
    command: String,
    config: String,
    flags: Vec<String>,
    options: Vec<(String, String)>,
}

impl Args {
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.options
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn days(&self, name: &str, default: u64) -> Result<std::time::Duration, Error> {
        let days = match self.options.iter().find(|(n, _)| n == name) {
            Some((_, v)) => v
                .parse()
                .map_err(|_| format!("--{name} needs a number of days"))?,
            None => default,
        };
        let secs = days
            .checked_mul(86400)
            .ok_or_else(|| format!("--{name} is too large"))?;
        Ok(std::time::Duration::from_secs(secs))
    }

    /// `--days`, at least one and at most [`MAX_STRING_DAYS`].
    fn bounded_days(&self, default: u64) -> Result<std::time::Duration, Error> {
        let days = self.days("days", default)?;
        if days.is_zero() || days.as_secs() > MAX_STRING_DAYS * 86400 {
            return Err(format!("--days must be between 1 and {MAX_STRING_DAYS}").into());
        }
        Ok(days)
    }
}

fn parse_args() -> Result<Args, Error> {
    let mut args = Args {
        command: "serve".into(),
        config: config::DEFAULT_PATH.into(),
        flags: Vec::new(),
        options: Vec::new(),
    };
    let mut it = std::env::args().skip(1).peekable();
    if let Some(first) = it.peek()
        && !first.starts_with("--")
    {
        args.command = it.next().unwrap_or_default();
    }
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => args.config = it.next().ok_or("--config needs a value")?,
            "--join" | "--escrow" | "--trust" | "--signing" | "--head" | "--two-way" => {
                args.flags.push(arg[2..].to_owned());
            }
            "--join-days" | "--escrow-days" | "--days" | "--invitation-file" | "--server"
            | "--file" | "--domain" | "--code" | "--principal" => {
                let value = it.next().ok_or_else(|| format!("{arg} needs a value"))?;
                args.options.push((arg[2..].to_owned(), value));
            }
            other => return Err(format!("unknown argument {other:?}").into()),
        }
    }
    Ok(args)
}

/// The keys operation's handler: the custody broker where one is configured,
/// else the handlers run in-process.
fn open_keys_service(cfg: &Config) -> Result<Option<Arc<kuipad::keys::KeysBackend>>, Error> {
    match &cfg.keys {
        Some(keys) if keys.enabled => match &keys.broker {
            Some(broker) => Ok(Some(Arc::new(kuipad::keys::KeysBackend::Broker(
                kuipad::keys::BrokerClient::new(broker.clone()),
            )))),
            None => Ok(cfg
                .keys_service()?
                .map(|local| Arc::new(kuipad::keys::KeysBackend::Local(local)))),
        },
        _ => Ok(None),
    }
}

/// The transparency log, opened and expired.
fn open_ledger(
    cfg: &Config,
    store: &KeyStore,
    hash: kuipa_enroll::merkle::TreeHash,
) -> Result<Arc<kuipad::ledger::FileLedger>, Error> {
    let ledger = Arc::new(
        kuipad::ledger::FileLedger::open(&cfg.key_dir, &cfg.realm, &cfg.server, hash)?
            .with_witnesses(store.witness_keys()?)
            .with_head_interval(std::time::Duration::from_secs(cfg.tlog_head_interval))
            .with_retention(cfg.tlog_retention_months),
    );
    ledger.expire(tang_pqc::now())?;
    tracing::info!(
        "transparency log {} at /ipa/ku/tlog ({} leaves)",
        ledger.id(),
        ledger.size()
    );
    Ok(ledger)
}

fn peer_settings(cfg: &Config, ca_certs: Vec<Vec<u8>>) -> Settings {
    Settings {
        me: cfg.server.clone(),
        realm: cfg.realm.clone(),
        peers: cfg.peers.clone(),
        discover: cfg.discover_peers,
        endpoints: cfg.peer_endpoints.clone(),
        interval: std::time::Duration::from_secs(cfg.peer_interval.max(5)),
        ca_certs,
        vouch_interval: std::time::Duration::from_secs(cfg.vouch_interval),
    }
}

/// This realm's domain SID to advertise: the configured one, else the
/// directory's.  A directory that cannot tell leaves it out (the trust
/// then has no SID on the partner's side), never fails the command.
fn own_sid(
    cfg: &Config,
    configured: Option<String>,
    directory: &dyn kuipa_enroll::server::Directory,
) -> Option<String> {
    if configured.is_some() {
        return configured;
    }
    match directory.domain_sid() {
        Ok(sid) => sid,
        Err(e) => {
            tracing::warn!(
                "cannot read the domain SID of {} ({e}); not advertising it",
                cfg.realm
            );
            None
        }
    }
}

/// This realm's local POSIX ID ranges to advertise, from the directory;
/// a directory that cannot tell leaves them out, never fails the command.
fn own_ranges(
    cfg: &Config,
    directory: &dyn kuipa_enroll::server::Directory,
) -> Vec<kuipa_enroll::realm::IdRange> {
    directory.id_ranges().unwrap_or_else(|e| {
        tracing::warn!(
            "cannot read the ID ranges of {} ({e}); not advertising them",
            cfg.realm
        );
        Vec::new()
    })
}

async fn serve(deployment: &Validated) -> Result<(), Error> {
    let cfg = deployment.config();
    let store = KeyStore::new(&cfg.key_dir);
    if cfg.local.is_some() && !store.tpm_sealed()? {
        tracing::warn!(
            "local keys are NOT TPM-sealed: a disk image can expose ticket-only seals and escrow"
        );
    }
    let keys = store.load()?;
    let anchor = if cfg.anchor {
        Some(store.anchor()?)
    } else {
        None
    };
    let keys_service = open_keys_service(cfg)?;
    let directory: SharedDirectory = if let Some(local) = &cfg.local {
        Arc::new(kuipad::local::LocalDirectory::open(cfg, local)?)
    } else {
        let mut ldap = deployment.ldap()?;
        if let Some(keys) = &keys_service {
            tracing::info!("serving the keys operation at /ipa/ku/keys");
            ldap.serve_keys(keys.clone());
        }
        Arc::new(ldap)
    };
    let servers = directory.servers().unwrap_or_else(|e| {
        tracing::warn!("cannot list servers ({e}); advertising only this one");
        vec![cfg.server.clone()]
    });
    let delegation = peers::initial_delegation(
        &store,
        anchor.as_ref(),
        &cfg.realm,
        &cfg.server,
        keys.signing.public(),
    )?;
    let mut info = cfg.realm_info(servers, anchor.as_ref().map(|a| *a.public().thumbprint()))?;
    info.sid = own_sid(cfg, info.sid.take(), &*directory);
    // Unlike the SID, no fallback: a directory that cannot tell would make
    // partners derive the name from the DNS label and disagree with the PACs.
    info.flat_name = directory.flat_name()?;
    info.ranges = own_ranges(cfg, &*directory);
    let ca_certs = info.ca_certs.clone();
    let ledger = open_ledger(
        cfg,
        &store,
        kuipa_enroll::merkle::TreeHash::for_signer(keys.signing.public().alg()),
    )?;
    let server = Arc::new(
        EnrollServer::new(keys, info, delegation)
            .with_policy(tang_pqc::Policy::from_system()?)
            .with_ledger(ledger.clone()),
    );
    let settings = peer_settings(cfg, ca_certs);
    let initiator = KeytabInitiator::new(cfg.keytab.clone(), cfg.principal.clone());
    let initiator = Arc::new(if cfg.gssproxy {
        initiator.with_gssproxy()
    } else {
        initiator
    });
    let peers = Peers::new(
        settings,
        anchor,
        server.clone(),
        directory.clone(),
        initiator,
        store,
    )?;
    let peers = if cfg.local.is_some() {
        // Renew our own claim and vouch without running gossip or accepting peers.
        tokio::spawn(peers.maintain());
        None
    } else {
        server.set_voucher_spender(peers.voucher_spender());
        tokio::spawn(peers.clone().run());
        spawn_maintenance(cfg, &server, &directory)?;
        Some(peers)
    };
    let tang = TangKeys::new(&cfg.key_dir).server()?.map(Arc::new);
    if tang.is_some() {
        tracing::info!("serving post-quantum Tang at /ipa/ku/tang");
    }
    let app = App::new(server, directory)
        .with_tang(tang)
        .with_keys(keys_service)
        .with_limiter(kuipad::limit::Limiter::new(cfg.rate_limit))
        .with_ledger(ledger);
    let app = match peers {
        Some(peers) => router(Arc::new(app.with_peers(peers))),
        None => kuipad::http::local_router(app),
    };
    listen(app, &cfg.listen).await
}

/// Start the maintenance loops: refreshing the trusted realms, and
/// removing hosts whose lease ended.
///
/// # Errors
///
/// A malformed trusted-realm configuration.
fn spawn_maintenance(
    cfg: &Config,
    server: &Arc<EnrollServer>,
    directory: &SharedDirectory,
) -> Result<(), Error> {
    let (server, trusts) = (server.clone(), directory.clone());
    let configured = cfg.trusted_realms()?;
    let endpoints = cfg.peer_endpoints.clone();
    let every = std::time::Duration::from_secs(cfg.peer_interval.max(5) * 10);
    tokio::spawn(async move {
        loop {
            kuipad::trust::refresh(&server, &trusts, &configured, &endpoints).await;
            tokio::time::sleep(every).await;
        }
    });
    tokio::spawn(purge_ended_leases(directory.clone()));
    Ok(())
}

/// Remove leased hosts (DESIGN-ci.md §1) an hour after their lease, which
/// lets a job that is still running finish logging; the KDC stopped
/// issuing them tickets when it ended.  Every five minutes, forever.
async fn purge_ended_leases(directory: SharedDirectory) {
    loop {
        let directory = directory.clone();
        let purged = tokio::task::spawn_blocking(move || {
            let now = tang_pqc::now();
            directory.purge_leases(now.saturating_sub(3600))
        })
        .await;
        if let Ok(Err(e)) = purged {
            tracing::warn!("purging ended leases: {e}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    }
}

/// Serve `app` on the socket-activated Unix socket, or else on `listen`
/// (`unix:<path>` or a TCP address).
async fn listen(app: axum::Router, listen: &str) -> Result<(), Error> {
    let mut fds = listenfd::ListenFd::from_env();
    if let Some(listener) = fds.take_unix_listener(0)? {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        tracing::info!("serving on the socket-activated Unix socket");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<kuipad::http::PeerUid>(),
        )
        .await?;
    } else if let Some(path) = listen.strip_prefix("unix:") {
        use std::os::unix::fs::FileTypeExt as _;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_socket()
        {
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        tracing::info!("serving on {path}");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<kuipad::http::PeerUid>(),
        )
        .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        tracing::info!("serving on {listen}");
        axum::serve(listener, app).await?;
    }
    Ok(())
}

/// Longest validity of an enrollment string, in days (§4.4).
const MAX_STRING_DAYS: u64 = 400;

/// `enrollment-string`: the string for this realm and this server's
/// anchor, without a secret, valid for `--days` (§4.4).  With `--head`,
/// a version 2 string that also pins the anchor's current vouch head
/// (§4.9), from the stored delegation's proof by this anchor: the host
/// then checks delegations with no signature at all.
fn enrollment_string(cfg: &Config, store: &KeyStore, args: &Args) -> Result<(), Error> {
    let days = args.bounded_days(7)?;
    let exp = tang_pqc::now() + days.as_secs();
    let head = args.flag("head").then(|| head_of(store)).transpose()?;
    let string = kuipa_enroll::enrollment::EnrollmentString::with_head(
        &cfg.realm,
        *store.anchor()?.public().thumbprint(),
        head,
        exp,
        None,
    );
    println!("{}", String::from_utf8_lossy(string.encode().as_ref()));
    Ok(())
}

/// The anchor's current vouch head (§4.9), from the stored delegation:
/// the `(size, root)` its own proof's vouch signed.
fn head_of(store: &KeyStore) -> Result<(u64, kuipa_enroll::merkle::Hash), Error> {
    let anchor = *store.anchor()?.public().thumbprint();
    let delegation = store.delegation()?.ok_or("no stored delegation")?;
    delegation.vouch_head(&anchor).ok_or_else(|| {
        "no vouch by this anchor in the stored delegation: wait for the next exchange round".into()
    })
}

/// `trust-invitation`: issue an invitation for another realm (§17.4).
fn trust_invitation(deployment: &Validated, store: &KeyStore, args: &Args) -> Result<(), Error> {
    let cfg = deployment.config();
    let directory = deployment.ldap()?;
    kuipa_enroll::trust::check_domain_level(directory.domain_level()?)?;
    let anchor = store.anchor()?;
    let direction = if args.flag("two-way") {
        kuipa_enroll::trust::TrustDirection::Both
    } else {
        kuipa_enroll::trust::TrustDirection::Outbound
    };
    let invitation = kuipa_enroll::trust::Invitation::new_with_direction(
        &cfg.realm,
        *anchor.public().thumbprint(),
        direction,
    )?;
    let days = args.bounded_days(7)?;
    let not_after = tang_pqc::now() + days.as_secs();
    directory.add_trust_invitation(&invitation.secret_hash()?, not_after)?;
    println!("{}", String::from_utf8_lossy(invitation.encode().as_ref()));
    Ok(())
}

/// `establish-trust`: trust the realm that issued an invitation (§17.4).
fn establish_trust(deployment: &Validated, store: &KeyStore, args: &Args) -> Result<(), Error> {
    let cfg = deployment.config();
    let directory = deployment.ldap()?;
    let file = args
        .option("invitation-file")
        .ok_or("--invitation-file is required")?;
    // `-`: standard input, which `reexec_unprivileged` leaves unread and
    // `exec` hands on, so the invitation need not touch a file or argv.
    let text = if file == "-" {
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut text)?;
        text
    } else {
        std::fs::read(file)?
    };
    let invitation = kuipa_enroll::trust::Invitation::parse(&text)?;
    if args.flag("two-way") != (invitation.direction() == kuipa_enroll::trust::TrustDirection::Both)
    {
        return Err("invitation direction does not match --two-way".into());
    }
    let servers = args.all("server");
    if servers.is_empty() {
        return Err("at least one --server of the inviting realm is required".into());
    }
    let keys = store.load()?;
    let anchor = if cfg.anchor {
        Some(store.anchor()?)
    } else {
        None
    };
    let delegation = peers::initial_delegation(
        store,
        anchor.as_ref(),
        &cfg.realm,
        &cfg.server,
        keys.signing.public(),
    )?;
    let mut info = cfg.realm_info(
        directory
            .servers()
            .unwrap_or_else(|_| vec![cfg.server.clone()]),
        anchor.as_ref().map(|a| *a.public().thumbprint()),
    )?;
    info.sid = own_sid(cfg, info.sid.take(), &directory);
    // Unlike the SID, no fallback: a directory that cannot tell would make
    // partners derive the name from the DNS label and disagree with the PACs.
    info.flat_name = directory.flat_name()?;
    info.ranges = own_ranges(cfg, &directory);
    // What the system crypto policy allows, as tang_pqc's default narrows to.
    let policy = tang_pqc::Policy::from_system()?;
    // The anchors this server's delegation is proven by.
    info.anchors = delegation.signers(&policy);
    let server = EnrollServer::new(keys, info, delegation).with_policy(policy);
    let (established, recorded) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(kuipad::trust::establish(
            &server,
            &invitation,
            &servers,
            &cfg.peer_endpoints,
            &directory,
        ))?;
    let p = &established.partner;
    println!(
        "trusted realm {} (domain {}, servers {:?})",
        p.realm, p.domain, p.servers
    );
    // The line FreeIPA's trust-add reads; the administrator of the other
    // realm confirms the trust with it.
    println!("confirmation code: {}", established.confirmation);
    eprintln!(
        "kuipad: {} keeps the trust pending until its administrator confirms it \
         with this code: ipa trust-add {} --type ipa --kuipa-confirm {}",
        p.realm, cfg.domain, established.confirmation
    );
    if !recorded {
        println!(
            "record it with the trust secret: ipa trust-add --type=ipa {} --trust-secret=SECRET{}",
            p.realm,
            if established.direction == kuipa_enroll::trust::TrustDirection::Both {
                " --two-way"
            } else {
                ""
            }
        );
        println!(
            "trust secret: {}",
            String::from_utf8_lossy(kuipa_enroll::trust::secret_text(&established.secret).as_ref())
        );
        println!(
            "and add to `trusts` in the configuration: {}",
            serde_json::json!({
                "realm": p.realm, "domain": p.domain, "servers": p.servers,
                "anchors": p.anchors.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
        );
    }
    Ok(())
}

/// `confirm-trust`: record the trust a partner established from this realm's
/// invitation, once its administrator passed on the confirmation code
/// (§17.4).
fn confirm_trust(deployment: &Validated, args: &Args) -> Result<(), Error> {
    let domain = args.option("domain").ok_or("--domain is required")?;
    let code = kuipa_enroll::trust::ConfirmationCode::parse(
        args.option("code").ok_or("--code is required")?,
    )?;
    let directory = deployment.ldap()?;
    kuipa_enroll::trust::check_domain_level(directory.domain_level()?)?;
    let partner = kuipa_enroll::trust::confirm(&directory, domain, code, tang_pqc::now())?;
    println!(
        "trusted realm {} (domain {}, servers {:?})",
        partner.realm, partner.domain, partner.servers
    );
    Ok(())
}

/// Management commands must not create root-owned daemon state: as root,
/// run again as `kuipad`.  Returns only when no re-execution is needed.
fn reexec_unprivileged(cfg: &Config, args: &Args) -> Result<(), Error> {
    if cfg.gssproxy && args.command != "keys-broker" {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let euid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            .ok_or("cannot determine effective user")?;
        if euid == "0" {
            use std::os::unix::process::CommandExt as _;
            return Err(std::process::Command::new("/usr/sbin/runuser")
                .args(["-u", "kuipad", "--"])
                .arg(std::env::current_exe()?)
                .args(std::env::args_os().skip(1))
                .env("GSS_USE_PROXY", "yes")
                .env("GSSPROXY_BEHAVIOR", "REMOTE_ONLY")
                .env_remove("KRB5CCNAME")
                .exec()
                .into());
        }
    }
    Ok(())
}

fn run(args: &Args) -> Result<(), Error> {
    let deployment = Config::load(&args.config)?;
    let cfg = deployment.config();
    reexec_unprivileged(cfg, args)?;
    let store = KeyStore::new(&cfg.key_dir);
    if cfg.local.is_some() {
        match args.command.as_str() {
            "serve" | "generate-keys" | "anchor" | "rotate-anchor" | "tang-keygen"
            | "tang-rotate" | "tang-thp" | "add-witness-key" | "prune-keys" | "retire-local" => {}
            "rotate-keys"
                if !args.flag("trust")
                    && (args.flag("join") || args.flag("escrow") || args.flag("signing")) => {}
            _ => return Err("this operation requires FreeIPA".into()),
        }
    }
    match args.command.as_str() {
        "serve" => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(serve(&deployment)),
        "keys-broker" => {
            let keys = cfg.keys_service()?.ok_or("custody handlers are disabled")?;
            let listener = listenfd::ListenFd::from_env()
                .take_unix_listener(0)?
                .ok_or("custody broker requires socket activation")?;
            // Through gssproxy, as the daemon does, but under its own service
            // section (`contrib/gssproxy-kuipad-keys.conf.example`): the broker
            // is the only one that accepts a custody caller's token.
            let mut directory = deployment.ldap()?;
            directory.serve_keys(Arc::new(kuipad::keys::KeysBackend::Local(keys)));
            kuipad::keys::LocalKeys::serve_broker(&listener, &|request| {
                directory.broker_fetch(request)
            })?;
            Ok(())
        }
        "retire-local" => kuipad::local::retire_principal(
            cfg,
            args.option("principal").ok_or("--principal is required")?,
        ),
        "generate-keys" => {
            println!("{}", store.generate()?.public().thumbprint());
            Ok(())
        }
        "anchor" | "enrollment-string" | "rotate-anchor" if !cfg.anchor => Err(
            "this server has no anchor role; enrollment strings use an anchor server's thumbprint"
                .into(),
        ),
        "anchor" => {
            println!("{}", store.anchor()?.public().thumbprint());
            Ok(())
        }
        "enrollment-string" => enrollment_string(cfg, &store, args),
        "rotate-anchor" => rotate_anchor(cfg, &store, args),
        "tang-keygen" => {
            println!("{}", TangKeys::new(&cfg.key_dir).generate()?);
            eprintln!("kuipad: restart the daemon to serve Tang");
            Ok(())
        }
        "tang-rotate" => {
            println!("{}", TangKeys::new(&cfg.key_dir).rotate()?);
            eprintln!("kuipad: restart the daemon to advertise the new keys");
            Ok(())
        }
        "tang-thp" => {
            for thp in TangKeys::new(&cfg.key_dir).thumbprints()? {
                println!("{thp}");
            }
            Ok(())
        }
        "add-witness-key" => {
            let file = args.option("file").ok_or("--file is required")?;
            println!("{}", store.add_witness_key(&std::fs::read(file)?)?);
            eprintln!("kuipad: restart the daemon to accept cosignatures by it");
            Ok(())
        }
        "add-voucher-key" => {
            let file = args.option("file").ok_or("--file is required")?;
            println!("{}", store.add_voucher_key(&std::fs::read(file)?)?);
            eprintln!("kuipad: restart the daemon to accept vouchers under it");
            Ok(())
        }
        "rotate-keys" => rotate_keys(&store, args),
        "trust-invitation" => trust_invitation(&deployment, &store, args),
        "establish-trust" => establish_trust(&deployment, &store, args),
        "confirm-trust" => confirm_trust(&deployment, args),
        "prune-keys" => {
            report(&store.prune(args.days("join-days", 14)?, args.days("escrow-days", 400)?)?);
            Ok(())
        }
        other => Err(format!("unknown command {other:?}").into()),
    }
}

fn rotate_anchor(cfg: &Config, store: &KeyStore, args: &Args) -> Result<(), Error> {
    let days = args.bounded_days(MAX_STRING_DAYS)?;
    let (old, new) = store.rotate_anchor(&cfg.realm, days)?;
    println!("{new}");
    eprintln!(
        "kuipad: anchor {old} replaced by {new}; its succession is valid for {} \
         days.\nRestart kuipad, then issue new enrollment strings \
         (enrollment-string) and replace pinned anchors in images.",
        days.as_secs() / 86400
    );
    Ok(())
}

fn rotate_keys(store: &KeyStore, args: &Args) -> Result<(), Error> {
    let mut which = Rotation {
        roles: Role::ALL
            .into_iter()
            .filter(|role| args.flag(role.name()))
            .collect(),
        signing: args.flag("signing"),
    };
    if which == Rotation::default() {
        which.roles = Role::ALL.to_vec();
    }
    report(&store.rotate(which)?);
    Ok(())
}

fn report(changes: &Changes) {
    for (what, names) in [
        ("created", &changes.created),
        ("retired", &changes.retired),
        ("removed", &changes.removed),
    ] {
        for name in names {
            println!("{what} {name}");
        }
    }
    if changes != &Changes::default() {
        println!("restart kuipad to use the changed keys");
    }
}

#[test]
fn local_admin_rejects_ipa_operations_before_opening_keys() {
    let path = std::env::temp_dir().join(format!("kuipad-admin-{}.json", std::process::id()));
    std::fs::write(
        &path,
        r#"{
        "realm":"LOCAL.TEST","domain":"local.test","server":"one.local.test",
        "principal":"ipa-ku/one.local.test@LOCAL.TEST","service":"ipa-ku@one.local.test",
        "keytab":"/unused","key_dir":"/unused","listen":"unix:/run/kuipad-local.sock","local":{}
    }"#,
    )
    .unwrap();
    for command in [
        "enrollment-string",
        "add-voucher-key",
        "keys-broker",
        "trust-invitation",
        "establish-trust",
        "confirm-trust",
        "rotate-keys",
    ] {
        let args = Args {
            command: command.into(),
            config: path.display().to_string(),
            flags: vec![],
            options: vec![],
        };
        assert_eq!(
            run(&args).unwrap_err().to_string(),
            "this operation requires FreeIPA"
        );
    }
    std::fs::remove_file(path).unwrap();
}

fn main() -> ExitCode {
    // Standard error, one event per line without a timestamp (the journal
    // adds its own); `RUST_LOG` overrides the default `info`.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .init();
    match parse_args().and_then(|a| run(&a)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kuipad: {e}");
            ExitCode::FAILURE
        }
    }
}

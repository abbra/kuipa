//! The `keys` operation's server side (§18): handler execution with
//! runas, and the audit line every fetch writes.
//!
//! The handlers are FreeIPA's executables (`ipa-custodia-dmldap` and
//! friends), spawned directly on the blocking pool with the user each
//! namespace names (§18.5): root for `dm` and `ra`, `pkiuser` for the
//! NSS handlers.  `ca_wrapped` is export-only, so it never runs
//! `--import`.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use kuipa_enroll::keys::{KeysAnswer, KeysFetch, MAX_VALUE, Namespace};

use crate::Error;

/// One namespace's handler (§18.5).
#[derive(Clone, Debug)]
pub struct Handler {
    /// The executable.
    pub command: PathBuf,
    /// The user to run it as (`root` or `pkiuser`); None keeps the
    /// daemon's own user.
    pub runas: Option<String>,
}

/// Local custody handlers run in-process (either by `kuipad` or by
/// `kuipad keys-broker`).
pub struct LocalKeys {
    handlers: Vec<(Namespace, Handler)>,
}

/// Client handle to the privileged local custody broker socket.
pub struct BrokerClient {
    path: PathBuf,
}

/// How the daemon serves the `keys` operation: mutually exclusive local
/// handlers or a remote custody broker client.
pub enum KeysBackend {
    /// Run handlers directly in-process.
    Local(LocalKeys),
    /// Forward fetches to the privileged local custody broker.
    Broker(BrokerClient),
}

/// Magic of a broker request.
const BROKER_MAGIC: &[u8; 4] = b"IPKB";

/// Largest broker request: a Kerberos token with its PAC, the channel
/// binding and a fetch.
const MAX_BROKER_REQUEST: usize = 64 * 1024;

/// What the daemon sends the custody broker: the fetch with the caller's
/// token and channel binding, so the broker derives the caller itself.
#[derive(Debug)]
pub struct BrokerRequest {
    /// The caller's one-leg GSS-API token.
    pub token: Vec<u8>,
    /// The channel binding the token is bound to.
    pub cb: [u8; 32],
    /// What to fetch.
    pub fetch: KeysFetch,
}

impl BrokerRequest {
    fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(self.token.len()).map_err(|_| "token too large")?;
        let mut out = BROKER_MAGIC.to_vec();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.cb);
        out.extend_from_slice(&self.fetch.to_bytes().map_err(|e| e.to_string())?);
        if out.len() > MAX_BROKER_REQUEST {
            return Err("custody request too large".into());
        }
        Ok(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bad = || Error::from("malformed custody request");
        let rest = bytes.strip_prefix(BROKER_MAGIC).ok_or_else(bad)?;
        let (len, rest) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| bad())?;
        let (token, rest) = rest.split_at_checked(len).ok_or_else(bad)?;
        let (cb, fetch) = rest.split_first_chunk::<32>().ok_or_else(bad)?;
        Ok(Self {
            token: token.to_vec(),
            cb: *cb,
            fetch: KeysFetch::from_bytes(fetch).map_err(|e| e.to_string())?,
        })
    }
}

/// What the broker answers: the caller it authenticated, the binding its
/// context derived, and the handler's value.
#[derive(Debug)]
pub struct BrokerAnswer {
    /// The caller's principal.
    pub principal: String,
    /// The binding derived from the caller's context.
    pub binding: Vec<u8>,
    /// The handler's value.
    pub value: Vec<u8>,
}

impl BrokerAnswer {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [self.principal.as_bytes(), &self.binding] {
            out.extend_from_slice(&u16::try_from(part.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(part);
        }
        out.extend_from_slice(&self.value);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bad = || Error::from("invalid custody broker response");
        let field = |rest: &mut &[u8]| -> Result<Vec<u8>, Error> {
            let (len, tail) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
            let (part, tail) = tail
                .split_at_checked(usize::from(u16::from_be_bytes(*len)))
                .ok_or_else(bad)?;
            *rest = tail;
            Ok(part.to_vec())
        };
        let mut rest = bytes;
        let principal = String::from_utf8(field(&mut rest)?).map_err(|_| bad())?;
        let binding = field(&mut rest)?;
        if rest.len() > MAX_VALUE {
            return Err(bad());
        }
        Ok(Self {
            principal,
            binding,
            value: rest.to_vec(),
        })
    }
}

impl BrokerClient {
    /// Connect to the privileged local custody broker at `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Hand `fetch` to the custody broker with the caller's `token` and its
    /// channel binding `cb`.  The broker authenticates the caller, applies
    /// the policy and runs the handler; its answer names the caller it
    /// found, with the binding its context derived.
    ///
    /// # Errors
    ///
    /// An error: the broker cannot be reached or refused.
    pub fn fetch(
        &self,
        fetch: &KeysFetch,
        token: &[u8],
        cb: &[u8; 32],
    ) -> Result<BrokerAnswer, Error> {
        let mut stream =
            UnixStream::connect(&self.path).map_err(|e| format!("custody broker: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .map_err(|e| format!("custody broker: {e}"))?;
        let request = BrokerRequest {
            token: token.to_vec(),
            cb: *cb,
            fetch: fetch.clone(),
        }
        .to_bytes()?;
        stream
            .write_all(&request)
            .and_then(|()| stream.shutdown(Shutdown::Write))
            .map_err(|e| format!("custody broker: {e}"))?;
        let mut response = Vec::new();
        stream
            .take((MAX_VALUE + 4097) as u64)
            .read_to_end(&mut response)
            .map_err(|e| format!("custody broker: {e}"))?;
        match response.split_first() {
            Some((0, answer)) => BrokerAnswer::from_bytes(answer),
            Some((1, message)) if message.len() <= 4096 => {
                Err(format!("custody broker: {}", String::from_utf8_lossy(message)).into())
            }
            _ => Err("invalid custody broker response".into()),
        }
    }
}

impl LocalKeys {
    /// From the configuration's handler table; namespaces absent from the table
    /// are disabled.
    #[must_use]
    pub fn new(handlers: Vec<(Namespace, Handler)>) -> Self {
        Self { handlers }
    }

    /// Run the handler for `fetch` and answer with its value (§18.2).
    ///
    /// # Errors
    ///
    /// An error naming what failed: no handler for the
    /// namespace, the user does not exist, the handler failed, or its
    /// value is too large.
    pub fn fetch(&self, fetch: &KeysFetch) -> Result<KeysAnswer, Error> {
        let (_, handler) = self
            .handlers
            .iter()
            .find(|(n, _)| *n == fetch.namespace)
            .ok_or_else(|| format!("no handler for {}", fetch.namespace.label()))?;
        let mut cmd = Command::new(&handler.command);
        cmd.args(["--export", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(user) = &handler.runas {
            // The broker runs configured handlers as their required identities.
            let (uid, gid) = passwd_ids(user)?;
            if uid != std::fs::metadata("/proc/self")?.uid() {
                cmd.uid(uid).gid(gid);
            }
        }
        // The NSS handlers take the nickname as a flag; `ca_wrapped` also
        // takes the wrap algorithm the caller chose (§18.3), validated by
        // the wire format's allowlist before any handler runs.  `dm` and
        // `ra` have one secret and take neither.
        match fetch.namespace {
            Namespace::Ca => {
                cmd.args(["--nickname", &fetch.nickname]);
            }
            Namespace::CaWrapped => {
                let alg = fetch.alg.map_or_else(
                    || "2.16.840.1.101.3.4.1.42".to_owned(),
                    |a| a.oid().to_owned(),
                );
                cmd.args(["--nickname", &fetch.nickname, "--algorithm", &alg]);
            }
            _ => {}
        }
        let out = cmd
            .output()
            .map_err(|e| format!("{}: {e}", handler.command.display()))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "{} failed ({}): {}",
                handler.command.display(),
                out.status,
                stderr.trim()
            )
            .into());
        }
        if out.stdout.len() > MAX_VALUE {
            return Err("handler value too large".into());
        }
        Ok(KeysAnswer { value: out.stdout })
    }

    /// Serve custody requests on an inherited private socket: `handle`
    /// authenticates the forwarded caller and runs the handler.
    ///
    /// # Errors
    ///
    /// A listener failure.
    pub fn serve_broker(
        listener: &UnixListener,
        handle: &dyn Fn(&BrokerRequest) -> Result<BrokerAnswer, Error>,
    ) -> std::io::Result<()> {
        for stream in listener.incoming() {
            if let Err(error) = Self::serve_request(stream?, handle) {
                tracing::warn!("custody broker request: {error}");
            }
        }
        Ok(())
    }

    fn serve_request(
        mut stream: UnixStream,
        handle: &dyn Fn(&BrokerRequest) -> Result<BrokerAnswer, Error>,
    ) -> std::io::Result<()> {
        stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(60)))?;
        let result = (|| -> Result<BrokerAnswer, Error> {
            let mut request = Vec::new();
            (&mut stream)
                .take(MAX_BROKER_REQUEST as u64 + 1)
                .read_to_end(&mut request)
                .map_err(|e| e.to_string())?;
            if request.len() > MAX_BROKER_REQUEST {
                return Err("custody request too large".into());
            }
            handle(&BrokerRequest::from_bytes(&request)?)
        })();
        let response = match result {
            Ok(answer) => {
                let mut response = vec![0];
                response.extend_from_slice(&answer.to_bytes());
                response
            }
            Err(error) => {
                tracing::warn!("custody broker: {error}");
                b"\x01custody export failed".to_vec()
            }
        };
        stream.write_all(&response)
    }
}

/// The audit line for one fetch (§18.2), and the decision's reason when it
/// was refused: one line per fetch, the parity
/// `/var/log/ipa-custodia.audit.log` needs (caller, namespace, nickname,
/// decision).  The daemon logs to stderr for now; a file destination comes
/// with deployment.
pub(crate) fn audit(line: &str) {
    tracing::info!("keys: {line}");
}

/// The uid and primary gid of `user`, from `/etc/passwd` (no libc
/// dependency).
fn passwd_ids(user: &str) -> Result<(u32, u32), Error> {
    let passwd =
        std::fs::read_to_string("/etc/passwd").map_err(|e| format!("reading /etc/passwd: {e}"))?;
    passwd
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            let (name, uid, gid) = (fields.next()?, fields.nth(1)?, fields.next()?);
            (name == user).then_some(())?;
            Some((uid.parse().ok()?, gid.parse().ok()?))
        })
        .ok_or_else(|| format!("no such user: {user}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuipa_enroll::keys::WrapAlg;

    /// A handler that prints its arguments, one line.  `/bin/echo` and not a
    /// script we write: the test tmpdir may be mounted noexec.
    fn echo_keys(namespace: Namespace) -> LocalKeys {
        LocalKeys::new(vec![(
            namespace,
            Handler {
                command: "/bin/echo".into(),
                runas: None,
            },
        )])
    }

    fn run(keys: &LocalKeys, namespace: Namespace, nickname: &str, alg: Option<WrapAlg>) -> String {
        let fetch = KeysFetch {
            namespace,
            nickname: nickname.to_owned(),
            alg,
        };
        let answer = keys.fetch(&fetch).unwrap();
        String::from_utf8(answer.value).unwrap().trim().to_owned()
    }

    #[test]
    fn nss_handlers_get_their_flags() {
        let ca = echo_keys(Namespace::Ca);
        assert_eq!(
            run(&ca, Namespace::Ca, "subsystemCert cert-pki-ca", None),
            "--export - --nickname subsystemCert cert-pki-ca"
        );
        let wrapped = echo_keys(Namespace::CaWrapped);
        assert_eq!(
            run(
                &wrapped,
                Namespace::CaWrapped,
                "lwca",
                Some(WrapAlg::Aes256Wrap)
            ),
            "--export - --nickname lwca --algorithm 2.16.840.1.101.3.4.1.45"
        );
        assert_eq!(
            run(&wrapped, Namespace::CaWrapped, "lwca", None),
            "--export - --nickname lwca --algorithm 2.16.840.1.101.3.4.1.42"
        );
    }

    #[test]
    fn single_secret_handlers_get_no_nickname() {
        let dm = echo_keys(Namespace::Dm);
        assert_eq!(run(&dm, Namespace::Dm, "DMHash", None), "--export -");
    }

    /// Another test's fork can hold the write descriptor of a script for a
    /// moment, and exec then fails with ETXTBSY (os error 26).
    fn wait_until_executable(script: &std::path::Path) {
        for _ in 0..500 {
            match std::process::Command::new(script)
                .args(["--export", "-"])
                .output()
            {
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => break,
            }
        }
    }
    #[test]
    fn broker_exports_only_configured_namespaces() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "kuipad-broker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir(&dir).expect("create fixture");
        let handler = dir.join("handler");
        std::fs::write(
            &handler,
            "#!/bin/sh\n\
             [ \"$1\" = --export ] && [ \"$2\" = - ] || exit 1\n\
             case \"$3:$4:$5:$6\" in\n\
             :::) printf dmhash;;\n\
             --nickname:certificate::) printf certificate;;\n\
             --nickname:certificate:--algorithm:2.16.840.1.101.3.4.1.45) printf wrapped;;\n\
             *) exit 1;;\n\
             esac\n",
        )
        .expect("write handler");
        std::fs::set_permissions(&handler, std::fs::Permissions::from_mode(0o700))
            .expect("make handler executable");
        wait_until_executable(&handler);
        let path = dir.join("broker.sock");
        let listener = UnixListener::bind(&path).expect("bind broker");
        let thread = std::thread::spawn(move || {
            let keys = LocalKeys::new(
                [Namespace::Dm, Namespace::Ca, Namespace::CaWrapped]
                    .into_iter()
                    .map(|namespace| {
                        (
                            namespace,
                            Handler {
                                command: handler.clone(),
                                runas: None,
                            },
                        )
                    })
                    .collect(),
            );
            for _ in 0..4 {
                LocalKeys::serve_request(listener.accept().expect("accept").0, &|request| {
                    assert_eq!(request.token, b"token", "the proof reaches the broker");
                    assert_eq!(request.cb, [7; 32]);
                    Ok(BrokerAnswer {
                        principal: "host/ipa1.example.test@EXAMPLE.TEST".into(),
                        binding: vec![9; 32],
                        value: keys
                            .fetch(&request.fetch)
                            .inspect_err(|e| eprintln!("test handler: {e}"))?
                            .value,
                    })
                })
                .expect("reply");
            }
        });
        let proxy = BrokerClient::new(path.clone());
        let mut fetch = KeysFetch {
            namespace: Namespace::Dm,
            nickname: String::new(),
            alg: None,
        };
        let (token, cb) = (b"token".as_slice(), [7; 32]);
        let answer = proxy.fetch(&fetch, token, &cb).expect("export");
        assert_eq!(answer.value, b"dmhash");
        assert_eq!(answer.principal, "host/ipa1.example.test@EXAMPLE.TEST");
        assert_eq!(answer.binding, [9; 32], "the broker's binding comes back");
        fetch.namespace = Namespace::Ca;
        fetch.nickname = "certificate".into();
        assert_eq!(
            proxy.fetch(&fetch, token, &cb).expect("CA export").value,
            b"certificate"
        );
        fetch.namespace = Namespace::CaWrapped;
        fetch.alg = Some(kuipa_enroll::keys::WrapAlg::Aes256Wrap);
        assert_eq!(
            proxy
                .fetch(&fetch, token, &cb)
                .expect("wrapped export")
                .value,
            b"wrapped"
        );
        fetch.namespace = Namespace::Ra;
        fetch.alg = None;
        assert!(proxy.fetch(&fetch, token, &cb).is_err());
        thread.join().expect("broker thread");
        std::fs::remove_dir_all(dir).expect("remove fixture");
    }
}

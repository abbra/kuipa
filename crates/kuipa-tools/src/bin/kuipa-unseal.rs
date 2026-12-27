//! `kuipa-unseal`: the unattended unseal path (§10.5, §7.3, §7.4, §7.5).
//!
//! ```text
//! kuipa-unseal            file mode: write /run/ipa/krb5.keytab
//! kuipa-unseal --memfd    gssproxy keytab_loader: write the keytab to the
//!                          memfd inherited as file descriptor 3
//! kuipa-unseal --all      boot: the host keytab if protected, and the
//!                          unsealed copy of every other protected keytab
//!                          and file
//! kuipa-unseal --sealed S [--out F | --out - [--force] | --memfd]
//!                          one sealed keytab or file: to F, to standard
//!                          output, to fd 3, or to its unsealed copy when
//!                          kuipa protected it
//! ```
//!
//! `--out -` writes to standard output as it is (a pipe or a file the shell
//! opened), and refuses a terminal unless `--force`: keys and secrets do not
//! belong in a scrollback.  Any other `--out` must name a regular file or
//! nothing yet, outside `/dev`: it is replaced atomically, which for a
//! symlink such as `/dev/stdout` would replace the link itself.
//!
//! `--verbose` / `--trace` (or `KUIPA_TRACE`) trace the requests on
//! standard error, as for `kuipa`.
//!
//! Runs in its own SELinux domain: it only reads the sealed keytabs and
//! files, anchors and CA, talks to the IPA servers, and writes the result.
//! It has no Kerberos client rights, so it never rebinds; `kuipa
//! rotate-keys` (on a timer) refreshes the host keytab's bindings.
//!
//! Exit status: 0 success, 75 no server could unseal (retry later), 1 error.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use kuipa_tools::flows;
use kuipa_tools::output::Output;
use kuipa_tools::paths::{self, Error, Paths, State};

#[derive(Parser)]
#[command(
    about = "Unseal the machine keytab, or another sealed keytab or file, without \
a human: the unattended unseal path used at boot and by gssproxy's keytab_loader.",
    after_help = "This runs in its own SELinux domain: it only reads the sealed \
keytabs and files, anchors and CA, talks to the IPA servers, and writes the result.  \
It has no Kerberos client rights, so it never rebinds; `kuipa rotate-keys` (on a \
timer) refreshes the host keytab's bindings.  Exit status: 0 success, 75 no server \
could unseal (retry later), 1 error, 2 usage."
)]
struct Args {
    /// Select a local client realm (default: `$KUIPA_REALM`, else IPA).
    #[arg(long, value_name = "REALM")]
    client_realm: Option<String>,
    /// Write the keytab to the memfd inherited as file descriptor 3
    /// (`gssproxy keytab_loader`) instead of `/run/ipa/krb5.keytab`.
    #[arg(long, conflicts_with_all = ["all", "out"])]
    memfd: bool,
    /// Unseal the host keytab if it is protected, and every other keytab
    /// and file `kuipa protect` sealed, each to its unsealed copy.
    #[arg(long, conflicts_with = "sealed")]
    all: bool,
    /// A sealed keytab or file to unseal instead of the host keytab.
    #[arg(long, value_name = "FILE")]
    sealed: Option<PathBuf>,
    /// Where to write what `--sealed` holds, `-` for standard output
    /// (default: its unsealed copy, for one `kuipa protect` sealed).
    #[arg(long, value_name = "FILE", requires = "sealed")]
    out: Option<PathBuf>,
    /// With `--out -`, write to standard output even when it is a terminal.
    #[arg(long, requires = "out")]
    force: bool,
    #[command(flatten)]
    tracing: kuipa_tools::cli::Tracing,
}

/// The loader protocol: gssproxy passes a memfd as fd 3.
fn write_memfd(bytes: &[u8]) -> Result<(), Error> {
    let mut fd = std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/fd/3")?;
    fd.write_all(bytes)?;
    Ok(())
}

/// Where an unsealed file goes.
#[derive(Clone, Copy)]
enum Dest<'a> {
    /// The loader protocol's memfd (fd 3).
    Memfd,
    /// The file or standard output the caller named.
    Out(Output<'a>),
    /// Where `kuipa` protected it: the run copy.
    Unsealed,
}

fn unseal_one(paths: &Paths, sealed: &Path, dest: Dest<'_>) -> Result<(), Error> {
    let bytes = flows::unseal_file(paths, sealed)?;
    match dest {
        Dest::Memfd => return write_memfd(bytes.as_ref()),
        Dest::Out(out) => return out.write(bytes.as_ref()),
        Dest::Unsealed => {}
    }
    let state = State::load(paths)?;
    let item = state
        .protected
        .iter()
        .find(|p| paths::sealed_for(&p.path) == sealed)
        .ok_or("kuipa did not protect this file: give --out or --memfd")?;
    let copy = paths.run_copy(&item.path);
    paths::write_file(&copy, bytes.as_ref(), item.mode)?;
    std::os::unix::fs::chown(&copy, Some(item.uid), Some(item.gid))?;
    Ok(())
}

fn run(args: &Args) -> Result<(), Error> {
    let paths = Paths::from_env(args.client_realm.as_deref())?;
    if args.all {
        flows::unseal_all(&paths)?;
        return Ok(());
    }
    if let Some(sealed) = &args.sealed {
        let sealed = std::path::absolute(sealed)?;
        let out = args
            .out
            .as_deref()
            .map(|o| Output::check(o, args.force))
            .transpose()?;
        let dest = match (args.memfd, out) {
            (true, _) => Dest::Memfd,
            (false, Some(out)) => Dest::Out(out),
            (false, None) => Dest::Unsealed,
        };
        return unseal_one(&paths, &sealed, dest);
    }
    let keytab = flows::unseal(&paths)?;
    let bytes = keytab.to_mit()?;
    if args.memfd {
        write_memfd(bytes.as_ref())
    } else {
        paths::write_file(&paths.run_keytab(), bytes.as_ref(), 0o600)
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    args.tracing.init();
    kuipa_tools::cli::finish("kuipa-unseal", run(&args))
}

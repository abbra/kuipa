//! Issuer quota coordination across independent signing processes.

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use kuipa_enroll::voucher::Claims;
use kuipa_tools::voucher::{self, Quota};
use tang_pqc::SignatureAlg;

fn signer(key: &Path, quota: &Path, request: &str) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kuipa-voucher"))
        .arg("sign")
        .arg("--key")
        .arg(key)
        .arg("--quota")
        .arg(quota)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.as_bytes())
        .unwrap();
    child
}

#[test]
fn reservation_survives_parallel_processes_and_lost_response() {
    let dir = std::env::temp_dir().join(format!("kuipa-issuer-process-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key.pem");
    let quota = dir.join("quota");
    let public = voucher::keygen(&key, SignatureAlg::MlDsa44).unwrap();
    voucher::set_quota(&quota, 1).unwrap();
    let claims = Claims {
        realm: "EXAMPLE.TEST".into(),
        fqdn: "host.example.test".into(),
        server: "ipa.example.test".into(),
        hostgroup: String::new(),
        not_before: 0,
        not_after: 1,
        lease: 0,
        binding: Vec::new(),
    };
    let state = dir.join("state");
    let request = voucher::request(public.as_bytes(), &claims, &state).unwrap();
    let children: Vec<_> = (0..8).map(|_| signer(&key, &quota, &request)).collect();
    let outputs: Vec<_> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    let successes: Vec<_> = outputs.iter().filter(|o| o.status.success()).collect();
    assert_eq!(
        successes.len(),
        1,
        "only one process may reserve the last slot"
    );
    let response = std::str::from_utf8(&successes[0].stdout).unwrap();
    voucher::finish(&state, response).unwrap();

    voucher::set_quota(&quota, 2).unwrap();
    let mut lost = signer(&key, &quota, &request);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let count: Quota = serde_json::from_slice(&std::fs::read(&quota).unwrap()).unwrap();
        if count.issued == 2 {
            break;
        }
        assert!(Instant::now() < deadline, "signer did not reserve a slot");
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = lost.kill();
    let _ = lost.wait();
    let restarted = signer(&key, &quota, &request).wait_with_output().unwrap();
    assert!(
        !restarted.status.success(),
        "lost response must not free a slot"
    );
    assert_eq!(voucher::set_quota(&quota, 2).unwrap().issued, 2);
    std::fs::write(&quota, b"").unwrap();
    assert!(
        voucher::set_quota(&quota, 2).is_err(),
        "corrupt state must not reset the count"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

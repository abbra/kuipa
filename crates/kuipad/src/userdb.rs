//! Direct Varlink: the `incomplete` flag lives outside the user record.
//! Losing it could let a device-only release bypass shadow account expiry.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::{Error, lock};

const SOCKET: &str = "/run/systemd/userdb/io.systemd.Multiplexer";
const SERVICE: &str = "io.systemd.Multiplexer";
const MAX_REPLY: u64 = 4 * 1024 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(2);
const CACHE_USERS: usize = 128;
const CACHE_NAME_BYTES: usize = 256;
const CACHE_GROUP_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(borrow)]
    parameters: Option<&'a serde_json::value::RawValue>,
    error: Option<String>,
    #[serde(default)]
    continues: bool,
}

async fn replies<T: DeserializeOwned>(
    input: impl AsyncRead + Unpin,
    more: bool,
) -> Result<Vec<T>, Error> {
    let mut reader = BufReader::new(input.take(MAX_REPLY));
    let mut buf = Vec::new();
    let mut records = Vec::new();
    loop {
        buf.clear();
        reader.read_until(0, &mut buf).await?;
        if buf.pop() != Some(0) {
            return Err("truncated or oversized userdb reply".into());
        }
        // Error replies may carry an empty parameters object.
        let envelope: Reply<'_> = serde_json::from_slice(&buf)?;
        if let Some(error) = envelope.error {
            // Also how systemd answers for a user without supplementary groups.
            // After some rows it is a broken stream, not evidence of departure.
            if records.is_empty()
                && !envelope.continues
                && error == "io.systemd.UserDatabase.NoRecordFound"
            {
                return Ok(records);
            }
            return Err(format!("userdb: {error}").into());
        }
        records.push(serde_json::from_str(
            envelope
                .parameters
                .ok_or("missing userdb parameters")?
                .get(),
        )?);
        if !envelope.continues {
            return Ok(records);
        }
        if !more {
            return Err("ambiguous userdb identity".into());
        }
    }
}

// Directory operations run on the daemon's blocking pool. Bound the whole
// stream, not just individual reads: partial membership must never be used.
fn query<T: DeserializeOwned>(
    method: &str,
    mut parameters: serde_json::Value,
    more: bool,
) -> Result<Vec<T>, Error> {
    parameters["service"] = json!(SERVICE);
    let mut request = serde_json::to_vec(&json!({
        "method":format!("io.systemd.UserDatabase.{method}"), "parameters":parameters, "more":more
    }))?;
    request.push(0);
    tokio::runtime::Handle::try_current()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut socket = UnixStream::connect(SOCKET).await?;
            socket.write_all(&request).await?;
            replies(socket, more).await
        })
        .await?
    })
}

fn require_complete<'de, D: serde::Deserializer<'de>>(input: D) -> Result<(), D::Error> {
    if bool::deserialize(input)? {
        return Err(serde::de::Error::custom("incomplete userdb record"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Record<T> {
    record: T,
    #[serde(rename = "incomplete", deserialize_with = "require_complete")]
    _complete: (),
}

#[derive(Deserialize)]
struct Account {
    #[serde(rename = "userName")]
    name: String,
    uid: u32,
    gid: u32,
    disposition: Option<String>,
    #[serde(default)]
    locked: bool,
    #[serde(rename = "notBeforeUSec")]
    start: Option<u64>,
    #[serde(rename = "notAfterUSec")]
    end: Option<u64>,
}

pub(crate) struct User {
    snapshot: Arc<Snapshot>,
    pub uid: u32,
    pub locked: bool,
}

// A refresh replaces the entire snapshot: groups cannot survive a UID or GID change.
struct Snapshot {
    at: Instant,
    account: Account,
    groups: OnceLock<Vec<String>>,
}

impl Snapshot {
    fn user(self: Arc<Self>, now: u64) -> User {
        let a = &self.account;
        User {
            uid: a.uid,
            locked: a.locked || a.start.is_some_and(|t| now < t) || a.end.is_some_and(|t| now >= t),
            snapshot: self,
        }
    }
}

#[derive(Default)]
struct Cache(Mutex<VecDeque<Arc<Snapshot>>>);

impl Cache {
    fn lookup(
        &self,
        name: &str,
        at: Instant,
        fetch: impl FnOnce() -> Result<Option<Record<Account>>, Error>,
    ) -> Result<Option<Arc<Snapshot>>, Error> {
        if let Some(hit) = lock(&self.0)
            .iter()
            .find(|s| s.account.name == name && at.duration_since(s.at) < CACHE_TTL)
        {
            return Ok(Some(Arc::clone(hit)));
        }

        // Never hold the cache lock while waiting for userdb.
        let Some(Record { record: a, .. }) = fetch()? else {
            return Ok(None);
        };
        if a.name != name {
            return Err("aliased userdb account".into());
        }
        if a.uid < 1000
            || a.uid == 65534
            || a.uid == u32::MAX
            || matches!(name, "root" | "nobody")
            || a.disposition.as_deref().is_some_and(|d| d != "regular")
        {
            return Ok(None);
        }
        let snapshot = Arc::new(Snapshot {
            at,
            account: a,
            groups: OnceLock::new(),
        });
        if name.len() <= CACHE_NAME_BYTES {
            let mut entries = lock(&self.0);
            entries.retain(|s| s.account.name != name && at.duration_since(s.at) < CACHE_TTL);
            if entries.len() == CACHE_USERS {
                entries.pop_front();
            }
            entries.push_back(Arc::clone(&snapshot));
        }
        Ok(Some(snapshot))
    }
}

pub(crate) fn lookup(name: &str) -> Result<Option<User>, Error> {
    static CACHE: Cache = Cache(Mutex::new(VecDeque::new()));
    let Some(snapshot) = CACHE.lookup(name, Instant::now(), || {
        Ok(query("GetUserRecord", json!({"userName":name}), false)?.pop())
    })?
    else {
        return Ok(None);
    };
    // A cached record must not extend an account's validity.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(Some(snapshot.user(now.as_micros().try_into()?)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    group_name: String,
    gid: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Membership {
    user_name: String,
    group_name: String,
    // Unlike the user/group methods, GetMemberships normally omits this field.
    #[serde(default, rename = "incomplete", deserialize_with = "require_complete")]
    _complete: (),
}

impl User {
    pub fn groups(&self) -> Result<Vec<String>, Error> {
        self.snapshot.groups(Instant::now(), Account::groups)
    }
}

impl Snapshot {
    fn groups(
        &self,
        at: Instant,
        fetch: impl FnOnce(&Account) -> Result<Vec<String>, Error>,
    ) -> Result<Vec<String>, Error> {
        if at.duration_since(self.at) >= CACHE_TTL {
            return fetch(&self.account);
        }
        if let Some(groups) = self.groups.get() {
            return Ok(groups.clone());
        }
        let names = fetch(&self.account)?;
        // Large results are usable, but do not retain a full MAX_REPLY per user.
        if std::mem::size_of_val(names.as_slice()) + names.iter().map(String::len).sum::<usize>()
            <= CACHE_GROUP_BYTES
        {
            let _ = self.groups.set(names.clone());
        }
        Ok(names)
    }
}

impl Account {
    fn groups(&self) -> Result<Vec<String>, Error> {
        let primary = query::<Record<Group>>("GetGroupRecord", json!({"gid":self.gid}), false)?
            .pop()
            .ok_or("missing primary group")?
            .record;
        if primary.gid != self.gid || primary.group_name.is_empty() {
            return Err("wrong primary group".into());
        }
        let mut names = vec![primary.group_name];
        for membership in
            query::<Membership>("GetMemberships", json!({"userName":self.name}), true)?
        {
            if membership.user_name != self.name || membership.group_name.is_empty() {
                return Err("mismatched userdb membership".into());
            }
            names.push(membership.group_name);
        }
        names.sort_unstable();
        names.dedup();
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, uid: u32, locked: bool) -> Record<Account> {
        serde_json::from_value(json!({
            "incomplete":false, "record":{"userName":name,"uid":uid,"gid":1000,"locked":locked,
            "notBeforeUSec":10,"notAfterUSec":20}
        }))
        .unwrap()
    }

    #[test]
    fn account_boundaries() {
        let at = Instant::now();
        let cache = Cache::default();
        for uid in [0, 999, 65534, u32::MAX] {
            assert!(
                cache
                    .lookup("alice", at, || Ok(Some(record("alice", uid, false))))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cache
                .lookup("alias", at, || Ok(Some(record("alice", 1000, false))))
                .is_err()
        );
        for (now, locked, denied) in [
            (9, false, true),
            (10, false, false),
            (19, true, true),
            (20, false, true),
        ] {
            let snapshot = Cache::default()
                .lookup("alice", at, || Ok(Some(record("alice", 1000, locked))))
                .unwrap()
                .unwrap();
            assert_eq!(snapshot.user(now).locked, denied);
        }
    }

    #[test]
    fn cache_does_not_extend_validity_or_reuse_old_groups() {
        let cache = Cache::default();
        let at = Instant::now();
        let fetch = || Ok(Some(record("alice", 1000, false)));
        let first = cache.lookup("alice", at, fetch).unwrap().unwrap();
        assert!(first.groups(at, |_| Err("offline".into())).is_err());
        first.groups(at, |_| Ok(vec!["staff".into()])).unwrap();
        assert!(!first.user(10).locked);
        let halfway = at + CACHE_TTL / 2;
        let hit = cache
            .lookup("alice", halfway, || panic!("cache miss"))
            .unwrap()
            .unwrap();
        let groups = hit.groups(halfway, |_| panic!("cache miss")).unwrap();
        assert_eq!(groups, ["staff"]);
        let expired = at + CACHE_TTL;
        assert!(hit.groups(expired, |_| Err("offline".into())).is_err());
        assert!(hit.user(20).locked);
        assert!(
            cache
                .lookup("alice", expired, || Err("offline".into()))
                .is_err()
        );
        assert!(
            cache
                .lookup("alice", expired, || Ok(None))
                .unwrap()
                .is_none()
        );
        let next = cache
            .lookup("alice", expired, || Ok(Some(record("alice", 1001, false))))
            .unwrap()
            .unwrap();
        assert!(next.groups(expired, |_| Err("offline".into())).is_err());
        assert_eq!(next.user(10).uid, 1001);
    }

    #[test]
    fn cache_evicts_oldest_account() {
        let cache = Cache::default();
        let at = Instant::now();
        for i in 0..=CACHE_USERS {
            let name = format!("user{i}");
            cache
                .lookup(&name, at, || Ok(Some(record(&name, 1000, false))))
                .unwrap();
        }
        assert!(cache.lookup("user0", at, || Ok(None)).unwrap().is_none());
    }

    #[tokio::test]
    async fn incomplete_accounts_and_primary_groups_are_errors() {
        let account = b"{\"parameters\":{\"incomplete\":true,\"record\":{\"userName\":\"a\",\"uid\":1000,\"gid\":1000}}}\0";
        assert!(
            replies::<Record<Account>>(&account[..], false)
                .await
                .is_err()
        );
        let group = b"{\"parameters\":{\"incomplete\":true,\"record\":{\"groupName\":\"g\",\"gid\":1000}}}\0";
        assert!(replies::<Record<Group>>(&group[..], false).await.is_err());
        let missing = b"{\"parameters\":{\"record\":{\"groupName\":\"g\",\"gid\":1000}}}\0";
        assert!(replies::<Record<Group>>(&missing[..], false).await.is_err());
    }

    #[tokio::test]
    async fn membership_failure_is_not_departure() {
        let partial =
            b"{\"parameters\":{\"userName\":\"a\",\"groupName\":\"g\"},\"continues\":true}\0";
        let failed = b"{\"error\":\"io.systemd.UserDatabase.ServiceNotAvailable\"}\0";
        let absent = b"{\"error\":\"io.systemd.UserDatabase.NoRecordFound\",\"parameters\":{}}\0";
        let incomplete =
            b"{\"parameters\":{\"userName\":\"a\",\"groupName\":\"h\",\"incomplete\":true}}\0";
        let last = b"{\"parameters\":{\"userName\":\"a\",\"groupName\":\"h\"}}\0";
        assert!(
            replies::<Record<Account>>(&absent[..], false)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            replies::<Record<Account>>(&failed[..], false)
                .await
                .is_err()
        );
        assert!(
            replies::<Membership>(&absent[..], true)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(replies::<Membership>(&failed[..], true).await.is_err());
        assert!(replies::<Membership>(&partial[..], true).await.is_err());
        for tail in [&failed[..], absent, incomplete] {
            assert!(
                replies::<Membership>(&[&partial[..], tail].concat()[..], true)
                    .await
                    .is_err()
            );
        }
        let groups = replies::<Membership>(&[&partial[..], last].concat()[..], true)
            .await
            .unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1].group_name, "h");
    }
}

//! Direct Varlink: the `incomplete` flag lives outside the user record.
//! Losing it could let a device-only release bypass shadow account expiry.

use std::time::Duration;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::Error;

const SOCKET: &str = "/run/systemd/userdb/io.systemd.Multiplexer";
const SERVICE: &str = "io.systemd.Multiplexer";
const MAX_REPLY: u64 = 4 * 1024 * 1024;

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
    name: String,
    pub uid: u32,
    gid: u32,
    pub locked: bool,
}

impl Record<Account> {
    fn admit(self, name: &str, now: u64) -> Result<Option<User>, Error> {
        let a = self.record;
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
        Ok(Some(User {
            name: a.name,
            uid: a.uid,
            gid: a.gid,
            locked: a.locked || a.start.is_some_and(|t| now < t) || a.end.is_some_and(|t| now >= t),
        }))
    }
}

pub(crate) fn lookup(name: &str) -> Result<Option<User>, Error> {
    let Some(record) =
        query::<Record<Account>>("GetUserRecord", json!({"userName":name}), false)?.pop()
    else {
        return Ok(None);
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    record.admit(name, now.as_micros().try_into()?)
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

    #[test]
    fn account_boundaries() {
        let record = |uid, locked| {
            serde_json::from_value::<Record<Account>>(json!({
            "incomplete":false, "record":{"userName":"alice","uid":uid,"gid":1000,"locked":locked,
            "notBeforeUSec":10,"notAfterUSec":20}
        })).unwrap()
        };
        for uid in [0, 999, 65534] {
            assert!(record(uid, false).admit("alice", 10).unwrap().is_none());
        }
        assert!(record(1000, false).admit("alias", 10).is_err());
        for (now, lock, denied) in [
            (9, false, true),
            (10, false, false),
            (19, true, true),
            (20, false, true),
        ] {
            assert_eq!(
                record(1000, lock)
                    .admit("alice", now)
                    .unwrap()
                    .unwrap()
                    .locked,
                denied
            );
        }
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

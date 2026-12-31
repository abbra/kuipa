# Deploying kuipad on an IPA server

Every IPA server that hosts should be able to enroll through runs `kuipad`,
socket-activated behind the server's httpd. This chapter sets one server
up; repeat it on each, and they find each other.

> **Automated on a FreeIPA development branch only.** There
> `ipa-server-install`, `ipa-replica-install` and `ipa-server-upgrade` do
> everything in this chapter. No FreeIPA release does (see
> [TODO.md](https://github.com/abbra/kuipa/blob/main/TODO.md) for what is
> missing). The steps below show what the installers set up, and how to do
> it by hand. Use them on a test realm only.

## Standalone host with localkdc

Instead of configuring LDAP and httpd, install `kuipa-server` and `localkdc`.
On Fedora 45, `systemd` supplies `systemd-userdbd`; install `sssd-proxy`,
`sssd-krb5` and `krb5-pkinit` for the default localkdc setup. Run
`lkdcctl setup` and verify `lkdcctl kinit alice` as a regular user before
provisioning kuipa. If authentication fails on an enforcing host, check the
KDC and PAM helper journals and SELinux denials. Then mount private
removable storage and run as root:

```sh
kuipa-local-setup /mnt/offline/kuipa-keys.tar
```

This creates `ipa-ku/<short-host>.localkdc.site@REALM`, exports a dedicated
keytab, generates server and Tang keys, pins the anchor and enables
`kuipad-local.socket`. The backup contains **plaintext private keys**.
Unmount it and keep it offline. Setup prefers `systemd-creds` TPM2 sealing.
Without it, the daemon warns at every start: a disk image can expose the
server share, including ticket-only data. TPM protection does not prevent
rollback of revocations or counters. Keep current backups of the directory
state and renewed keys too. After TPM loss, stop the service and socket,
restore the corresponding private JWKs under `/var/lib/kuipad-local` with
mode 0600. For plaintext recovery also remove `.tpm2`, write `plaintext` to
`.protection` and set `"allow_plaintext_keys":true` in the `local` object.
Then restart the socket. Do not replace newer directory records with an old
snapshot.

`/var/lib/kuipad-local/.protection` records which protection the keys must
have. The daemon and its key commands refuse to run if it is missing or
disagrees with the keys, so losing `.tpm2` cannot go unnoticed. Setup writes
it. **A host set up before this file existed must add it before upgrading**,
or the service does not start. Decide from what you expect, not from what is
on disk. For TPM2-sealed keys, as root:

```sh
(umask 077; echo tpm2 > /var/lib/kuipad-local/.protection)
```

For keys kept in plaintext write `plaintext` instead. After the upgrade, not
before (older versions reject the option), set `"allow_plaintext_keys":true`
in the `local` object and restart `kuipad-local.service`.

`lkdcctl` configures MIT Kerberos to reach `/run/localkdc/kdc.sock`.
Clients talk separately to `/run/kuipad-local.sock`; the daemon accepts
tickets from its keytab. Select the local profile without changing the
system default realm or overwriting IPA enrollment:

```sh
export KUIPA_REALM=$(cat /etc/localkdc/realm)
kinit "alice@$KUIPA_REALM"
kuipa seal list
```

`kuipa --client-realm REALM` selects the same profile. Kerberos selects
the credentials. Use qualified principals such as `alice@REALM` in policy.
The public profile and pins live in `/etc/kuipa/realms/REALM`, host state
in `/var/lib/kuipa/realms/REALM`; `KUIPA_CONFIG_DIR` and `KUIPA_STATE_DIR`
override the parent directories. Leave the selector unset for the usual
IPA paths. Enrollment in IPA does not migrate local seals.

For unattended escrow, allow the keytab principal in `local.services`
(for example `HTTP/test.localkdc.site@REALM`), then use `kuipa protect
--keytab FILE` or `kuipa protect --file SECRET --keytab FILE` as root. Enable
`kuipa-unseal-local@REALM.service` and order consumers after it. Never
protect the daemon's own keytab, or the files it needs to start.

Edit `/etc/kuipa/kuipad-local.json` and restart `kuipad-local.service`
to change the `local` object. `admin_group` names a UNIX group (default:
no seal administrators), `services` lists exact `service/host@REALM`
principals (default: none), `service_uids` lists the UIDs besides root that
may use a listed service's ticket, for example
`{"HTTP/test.localkdc.site@REALM":[48]}` for `kuipa seal` run by Apache
(default: none), `allow_plaintext_keys` accepts keys without TPM2 sealing (default:
false), `limits` and `recovery` set seal limits and
helpdesk recovery. Changing `key_dir` also requires updating the unit's
`ReadWritePaths` and file labels. The service uses UID 0 without capabilities
for complete userdb records. It admits regular users from UID 1000, pins
their UID, checks account lock and validity even for device-only release,
and includes the primary group. Expire the UNIX account to block device
access; expiring only the KDC principal stops new tickets, not device use.

A missing account, or a service removed from `services`, is denied but keeps
its escrow: access returns with the account or the entry. Before you delete a UNIX
account whose name and UID may be reused, or to remove a service for good,
retire it. This deletes its escrow and **cannot be undone**:

```sh
systemctl stop kuipad-local.socket kuipad-local.service
/usr/libexec/kuipad retire-local --principal "alice@$KUIPA_REALM" --config /etc/kuipa/kuipad-local.json
systemctl start kuipad-local.socket
```

An account that returns with another UID is retired automatically.

This mode serves seals, sharing, approvals, recovery, file and keytab
escrow, the transparency log and Tang. For the Clevis kuipa pin, use
`"url":"unix:/run/kuipad-local.sock"` with the thumbprint from
`kuipad tang-thp --config /etc/kuipa/kuipad-local.json`. Local Tang
requires a running local service; it cannot unlock the disk it lives on.
No enrollment, peer exchange, trusts, vouchers, custody handlers, signing
or IPA passkey factor. Passkey-wrapped device keys still work.

## What the server needs

```mermaid
flowchart LR
    client["hosts, users"] -- "HTTPS /ipa/ku/" --> httpd
    httpd -- "unix:/run/ipa/kuipad.sock" --> kuipad
    kuipad -- "LDAPI, as itself or as the caller" --> ds["389-ds"]
    kuipad -- "ipa-ku/&lt;server&gt; keytab" --> kdc["KDC"]
    kuipad -- "anchor exchange" --> peers["other servers' kuipad"]
```

1. **A Kerberos identity.** The daemon is the service `ipa-ku/<server>`.
   Clients and other servers get tickets for it; it uses the same key to
   reach its peers.
2. **The right to act for callers.** When a host or an administrator
   authenticates with Kerberos, the daemon talks to LDAP *as them*
   (protocol transition and constrained delegation to `ldap/<server>`), so
   FreeIPA's existing access controls decide what they may do.
3. **A key directory**, `/var/lib/ipa/ku`, with the server's anchor and
   keys.
4. **The LDAP schema and access controls** for kuipa's attributes (escrow
   bindings, staging, vouchers, trusts, seals). The development branch
   ships them as `install/share/schema.d/74-kuipa.ldif` and
   `install/updates/74-kuipa.update`; a server without them needs both
   applied first.

## 1. The service principal and its keytab

On any enrolled machine with an administrator's ticket:

```sh
ipa service-add ipa-ku/ipa1.example.test
ipa service-mod ipa-ku/ipa1.example.test --ok-to-auth-as-delegate=true

# Let it act for callers towards this server's LDAP.
ipa servicedelegationtarget-add kuipa-ldap
ipa servicedelegationtarget-add-member kuipa-ldap \
    --principals=ldap/ipa1.example.test@EXAMPLE.TEST
ipa servicedelegationrule-add kuipa
ipa servicedelegationrule-add-member kuipa \
    --principals=ipa-ku/ipa1.example.test@EXAMPLE.TEST
ipa servicedelegationrule-add-target kuipa --servicedelegationtargets=kuipa-ldap
```

For further servers, add their `ldap/` and `ipa-ku/` principals to the same
target and rule.

On the server itself:

```sh
systemd-sysusers contrib/kuipad.sysusers
install -d -m 0700 -o kuipad -g kuipad /var/lib/ipa/ku
ipa-getkeytab -s ipa1.example.test -p ipa-ku/ipa1.example.test \
    -k /etc/ipa/kuipad.keytab
chmod 0600 /etc/ipa/kuipad.keytab
```

## 2. The configuration

`/etc/ipa/kuipad.json` (start from `contrib/kuipad.json.example`):

```json
{
  "realm": "EXAMPLE.TEST",
  "domain": "example.test",
  "basedn": "dc=example,dc=test",
  "server": "ipa1.example.test",
  "ldap_uri": "ldapi://%2Frun%2Fslapd-EXAMPLE-TEST.socket",
  "principal": "ipa-ku/ipa1.example.test@EXAMPLE.TEST",
  "service": "ipa-ku@ipa1.example.test",
  "keytab": "/etc/ipa/kuipad.keytab",
  "gssproxy": true,
  "ca_file": "/etc/ipa/ca.crt",
  "pkinit_anchors_file": "/var/lib/ipa-client/pki/kdc-ca-bundle.pem",
  "key_dir": "/var/lib/ipa/ku"
}
```

The other settings have sensible defaults; [Configuration](../reference/configuration.md)
lists them all: the anchor exchange (`peers`, `discover_peers`,
`peer_interval`, `anchor`), rate limits, configured trusts, enctypes.

Configure gssproxy for the `kuipad` UID with `keytab` and `client_keytab`
pointing to `/etc/ipa/kuipad.keytab`, `cred_usage = both`,
`allow_protocol_transition = true`, and `allow_constrained_delegation = true`.
The IPA installer writes this policy automatically. Keep the keytab root-owned;
the daemon obtains credentials from gssproxy without reading the file.
The daemon config must be root-owned and readable by the kuipad group.
For custody exports, set `keys.broker` to `/run/ipa/kuipad-keys.sock`
and configure the existing namespace handlers in `keys.handlers`.

The custody broker is the only process that accepts a custody caller's
token (the daemon hands it over), so it needs a gssproxy section of its
own for root, beside the daemon's: `euid = 0` with `program =
/usr/libexec/kuipad` (other root sections, nfs-client, match euid 0 too),
the same `keytab` and `client_keytab`, and `cred_usage = both`. See
`contrib/gssproxy-kuipad-keys.conf.example`; the IPA installer writes it.

## 3. The keys

```sh
kuipad generate-keys
```

This creates the server's **anchor**, its signing key, and its join,
escrow and trust keys in `/var/lib/ipa/ku`, and prints the anchor's
thumbprint. Keep it: enrollment strings and image pins name it.

In a large realm, not every server needs an anchor: set `"anchor": false`
on most of them and keep a few anchor servers (see
[Keys and rotation](keys.md)).

## 4. httpd and the units

```sh
install -m 0755 target/release/kuipad /usr/libexec/kuipad
install -m 0644 contrib/kuipa.conf /etc/httpd/conf.d/kuipa.conf
install -m 0644 contrib/kuipad.socket contrib/kuipad.service \
    contrib/kuipad-keys.socket contrib/kuipad-keys.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kuipad.socket kuipad.service
systemctl reload httpd
```

httpd forwards `/ipa/ku/` to the daemon's socket and adds the
`X-Forwarded-For` header the per-address rate limit uses. Enable both units:
the socket only starts the daemon on a request, while the anchor exchange,
the voucher lease purge and the log-head publishing run inside it. The daemon
starts on its own keys, with its own sandbox: `/etc/ipa` read-only, core
dumps off. The daemon runs as `kuipad`. The separate root custody broker runs
only the configured export handlers; its socket is accessible to the kuipad
group. Root-invoked management commands in gssproxy mode re-execute as
`kuipad`, so input files supplied to those commands must be readable by that user.

## 5. Check it

```sh
curl -s https://ipa1.example.test/ipa/ku/adv | head -c 300; echo
kuipad anchor
journalctl -u kuipad -f
```

The advertisement is a JSON Web Signature with the server's keys and the
realm's configuration. The log shows each request's outcome. Refusals
are logged with their reason, while clients only see an empty `403`.

Within a minute, the log also shows the **anchor exchange**: the server
finds the IPA servers in LDAP (`cn=masters`) and repairs with its direct
IPA topology neighbors and configured peers. Claims propagate through those
neighbors. A peer that does not run kuipa yet answers `404` and is retried
when selected in a later round or neighbor sweep.

## Restarting after key changes

The daemon reads its keys at start. Restart it (`systemctl restart
kuipad`) after `rotate-keys`, `rotate-anchor`, `prune-keys`,
`add-voucher-key` and the Tang commands. The socket stays open, so clients
see no outage.

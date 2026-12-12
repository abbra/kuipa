# Configuration

## kuipad: `/etc/ipa/kuipad.json`

| key | default | meaning |
|---|---|---|
| `realm` | required | the Kerberos realm |
| `domain` | required | the DNS domain |
| `basedn` | required | the LDAP suffix |
| `server` | required | this server's FQDN |
| `ldap_uri` | required | the LDAPI URI of this server's 389-ds |
| `principal` | required | the daemon's principal, `ipa-ku/<server>@REALM` |
| `service` | required | its GSS-API service name, `ipa-ku@<server>` |
| `keytab` | required | service keytab path; in gssproxy mode the proxy reads it, not kuipad |
| `gssproxy` | `false` | acquire Kerberos credentials through the UID-matched gssproxy service instead of opening the keytab |
| `ca_file` | required | the IPA CA chain (PEM): CA certificates only, Merkle Tree CAs included |
| `pkinit_anchors_file` | `/var/lib/ipa-client/pki/kdc-ca-bundle.pem` | the PKINIT anchors hosts need for armoured `kinit`: CA certificates only |
| `key_dir` | `/var/lib/ipa/ku` | the key directory |
| `listen` | `unix:/run/ipa/kuipad.sock` | where to listen when not socket-activated (`unix:/path` or `host:port`) |
| `peers` | `[]` | explicitly configured repair peers, in addition to discovered topology neighbors |
| `discover_peers` | `true` | discover full membership from `cn=masters` and direct repair neighbors from IPA topology segments |
| `peer_endpoints` | `{}` | base URLs of peers by FQDN, instead of `https://<fqdn>` |
| `peer_interval` | `60` | seconds between anchor exchange rounds (at least 5) |
| `anchor` | `true` | whether this server holds an anchor and vouches for others |
| `vouch_interval` | `60` | least seconds between vouches that only add servers |
| `rate_limit` | see [Limits](../realm/limits.md) | `{"per_host": {"burst", "per_minute"}, "per_source": {…}}` |
| `sid` | read from the directory | this realm's domain SID (`S-1-5-21-…`), advertised to realms that trust it; overrides the directory's `ipaNTSecurityIdentifier`. The realm's local ID ranges (`ipa-local` under `cn=ranges,cn=etc`) are always read from the directory |
| `trusts` | `[]` | trusted realms configured by hand: `{"realm", "domain", "servers", "anchors"}`, and optionally `sid` and `kdc_proxy` (see [Trusted realms](../realm/trusts.md#reaching-a-kdc-through-an-https-proxy)) |
| `kdc_proxy` | none | this realm's KDC proxies, `{"urls": ["https://ipa1.example.test/KdcProxy"], "ca": "realm" \| "system"}`: advertised for realms that trust this one, when its KDCs are not reachable from their hosts |
| `enctypes` | `[20, 19, 18, 17]` | Kerberos enctypes to issue keys for, strongest first |
| `tlog_head_interval` | `3600` | seconds between published transparency-log heads: a head covers what was logged before its period began, so watching it says how many events a period had, not when each happened; `0` publishes every event at once (tests only) |
| `tlog_retention_months` | `13` | months of transparency-log openings kept: older events stay in the log but can no longer be looked up or tied to anyone |
| `keys.broker` | none | Unix socket of the privileged custody export broker; the broker uses the configured `keys.handlers` |

Unknown keys are refused, so a typo stops the daemon instead of being
ignored.

## Realm-wide seal limits

On `cn=seal-limits,cn=kuipa,cn=etc,<suffix>`, attribute
`ipaKUSealLimits`, as JSON; see [Limits and revocation](../realm/limits.md#limits-on-users-seals).

## Units

| unit | runs |
|---|---|
| `kuipad.socket` / `kuipad.service` | the daemon, behind httpd |
| `kuipad-keys.socket` / `kuipad-keys.service` | root custody export broker, accessible only to the kuipad group |
| `kuipa-unseal.service` | `kuipa-unseal --all` at boot, before SSSD, gssproxy and certmonger; retries on 75 |
| `ipa-client-complete.service` | `kuipa complete` while an offline enrollment is pending; retries on 75 |
| `kuipa-rotate.timer` / `.service` | `kuipa rotate-keys` monthly |

# Letting hosts join

How a host proves it may join decides what an administrator hands it. This
chapter covers each way, from the realm's side; the host's side is in
[Enrolling a host](../host/enroll.md).

| the host has | the administrator provides | the realm checks |
|---|---|---|
| an enrollment string with an OTP | `ipa host-add --random`, and `kuipad enrollment-string` where that prints no string | the OTP, as FreeIPA does today |
| a user's password | nothing: the user has one | the user's right to join hosts (FreeIPA's access controls) |
| a Kerberos ticket | nothing | the same, for the ticket's principal |
| a voucher | a voucher key, and an issuer with a quota | the voucher's signature, hostname and expiry; it is single use |
| a staged bundle | a staging step before the host exists | the bundle's signature and expiry, then a first contact |

## Enrollment strings

An enrollment string tells a host which anchor to trust, until when, and
(for an OTP join) its one-time password:

```sh
ipa host-add web1.example.test --random        # prints the OTP
kuipad enrollment-string --days 1              # ipa-ku1:EXAMPLE.TEST:<anchor>:<expiry>
kuipad enrollment-string --days 1 --head       # ipa-ku2:EXAMPLE.TEST:<anchor>:<expiry>:<size>:<root>
```

Append `:<OTP>` and hand the string to whoever enrolls `web1`, through a
channel you trust: it is what the host authenticates the realm with.

On the FreeIPA development branch `ipa host-add --random` and
`ipa host-mod --random` print the whole string themselves, OTP included, as
`Enrollment string`. It is always the `ipa-ku1` form, the only one
`ipa-client-install` accepts.

The `--head` form also pins the anchor's **vouch head**: a checkpoint of
the claims every server of the realm was vouched for at issue time. A
host holding it checks a server's proof against that checkpoint with no
signature at all — for that anchor the advertisement it fetches carries
no anchor key and no signature, only the claim's inclusion path; a second
pinned anchor's head replaces its signature the same way, and only an
anchor whose head you do not hold answers by signature. The head is
pinned through the same channel as the thumbprint and is only as fresh:
the realm keeps working past it (servers answer with a normal signed
proof once the head is stale), so `--head` is a size and speed
optimisation, not a stronger pin.

* **Keep strings short-lived.** `--days 1` is plenty for interactive
  installs; the most is 400. The expiry is what makes an old string (left
  in a wiki or a kickstart file) useless after you rotate or lose an
  anchor.
* **The OTP should also be the host's temporary Kerberos key**, so the
  host authenticates the join with Kerberos and the realm's answer is bound
  to the realm's keys. `ipa host-add --random` does not set that key yet,
  not even on the FreeIPA development branch (the playground does). Until
  then, enroll with `kuipa enroll --ldap-otp`, as `ipa-client-install`
  does. It checks the OTP with an LDAP bind, but only the anchor
  authenticates the server, and the server learns the OTP.

## Pinned anchors for images

For hosts built from images or by configuration management, pin the realm
instead of shipping strings:

```text
# /etc/ipa/ku-anchors: thumbprint, expiry (Unix seconds) and optional
# vouch head, one per line
pjLVUZeo5CYHWwNIxNTa1uAyFIRS9Z6NVW7X2h_qgOQ 1798761600
Qx3l…                                       1798761600 12 4hZ2…9kQ
```

Hosts then enroll with `--realm EXAMPLE.TEST` and a password, a ticket or
a voucher. Pin **two** anchors from different servers: a host that knows
two demands that both vouch for a server, so one stolen anchor cannot
impersonate the realm to it. In a realm with a single anchor server, pin
exactly one.

### Frozen pins

A pin line may end in `frozen`: the host then verifies the realm
**only** against that pin's vouch heads, never falling back to a
signature, for the host's lifetime. What the head covers — the claims
in the tree when the pin was written — is all it ever accepts; a
renewed claim outside the tree is refused, naming the freeze:

```text
# /etc/ipa/ku-anchors: a frozen pin, its head pinned
pjLVUZeo5CYHWwNIxNTa1uAyFIRS9Z6NVW7X2h_qgOQ 1798761600 12 4hZ2…9kQ frozen
```

This is for appliances and images whose trust must not move without an
operator: the enrollment writes the host's keys as usual, but its pin
file's frozen lines are preserved untouched beside them. The freeze lasts
as long as the pin: when a frozen line's own expiry passes, the pin is
expired like any other. Unfreeze by editing the pin file (removing the
marker) or re-provisioning. `kuipa
status` marks frozen pins; `kuipa check` refuses a server whose claims
the frozen head cannot prove.

## Vouchers

Vouchers let something else (an autoscaler, an image pipeline) decide
which hosts join, without being able to join more than you allowed:

```sh
# The issuer, once: a key and a quota.
kuipa-voucher keygen --key voucher.key > voucher.pub.jwk
kuipa-voucher quota --quota quota.json --limit 500

# Each IPA server accepts vouchers under that key.
kuipad add-voucher-key --file voucher.pub.jwk
systemctl restart kuipad
```

The realm administrator must also set `ipaKUVouchers` on
`cn=vouchers,cn=kuipa,cn=etc,<basedn>`, using the voucher public key's
thumbprint as the key in this JSON:

```json
{
  "max_lease": 604800,
  "keys": {
    "<thumbprint>": {
      "profile": "ci",
      "dns_subtree": "runners.example.test",
      "hostgroups": ["ci-runners"],
      "max_validity": 86400,
      "max_lease": 14400
    }
  }
}
```

The CI profile requires a bound voucher and a positive host lease, no longer
than either lease cap. Times are seconds. `max_validity` limits the signed
interval, which `kuipa-voucher request --days N` makes exactly `N * 86400`.
The permitted DNS subtree includes its apex and label-boundary descendants;
names are case-insensitive, without a trailing dot. A voucher with no host group is allowed; an empty `hostgroups`
list permits only that case. Missing or invalid settings fail closed.

For an existing key that must retain bearer or unleased vouchers during
migration, explicitly use `{"profile":"legacy"}` for that thumbprint. Replace
it with a restricted policy after migrating its users; use a different key for
each trust level.

The provisioner then requests a voucher per host, blinded so the issuer
never sees which, and the host enrolls with it. A voucher creates one host,
once, in the host group it names, and refuses a hostname that already
exists. The full workflow, including binding vouchers to the instance, is
in [Cloud virtual machines](../scenarios/cloud.md#join-instances-from-an-autoscaler-with-vouchers).

To stop accepting a voucher key, delete its `voucher-<thp>.jwk` file from
`/var/lib/ipa/ku` and restart `kuipad` on **every** accepting server. Verify
that a lagging or offline replica cannot accept the withdrawn key before
declaring revocation complete. This does not revoke already enrolled hosts.

Use separate issuer keys for differently trusted provisioners. The issuer
sees only the blinded request and cannot enforce its hostname, host group or
lease. Authenticate a host's ephemeral-key binding to the provisioner; keep
the private key on that host and out of shared images and logs.

Keep one authoritative quota state per signing key and protect it from
rollback and copies. After restoring stale quota or spent-record state, stop
issuance and redemption until authoritative state is recovered; otherwise
withdraw affected keys everywhere and reissue under fresh keys. Never clear a
spent record to retry an uncertain join. Review hosts already enrolled under a
compromised key.
Stop all old issuers before upgrading: older versions lock the quota file,
whereas the current issuer locks `QUOTA.lock`. Never delete or replace that
lock file while issuers can run. The quota filesystem must support locking and
durable `fsync`; do not sign from copied or stale quota state.

Deploy enforcement on every home and redeeming server before relying on new
restrictions: an older server can still accept a voucher under its old rules.
Inventory unspent vouchers, bearer deployments and intentionally unleased
hosts before changing policy. Record signing key identities and refusal
categories without logging vouchers, blinded requests, private keys or
keytabs. Reconcile reservations that did not lead to an enrollment; a
compromised realm member can burn a voucher even when it is bound.

## Staged hosts and bundles

An administrator can stage a host before it ever reaches the network: the
server creates its keys and packs them into a signed, sealed **bundle**.
The host opens the bundle offline and finishes at first contact.

* **mode A**: sealed to a key the host made (`kuipa prepare` prints it);
* **mode B**: sealed under a secret carried in the enrollment string,
  so the bundle and the string can travel separately;
* **mode C**: signed only, for labs: the keys travel as safely as a copied
  keytab, so `kuipa enroll --bundle` opens one only with
  `--insecure-signed-only`.

The staged keys expire at the time you choose, enforced by the KDC. FreeIPA
has no command that stages a host yet: `ipa host-add --stage` is planned,
while the schema and access controls for it are on the development branch.
The playground's `pq_offline` helper stages with an administrator's ticket
the way it will.

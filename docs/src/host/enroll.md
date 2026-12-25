# Enrolling a host

`kuipa enroll` joins a host to the realm: it finds and verifies the
realm's servers, proves the host may join, and installs what it receives.

## What the host must know first

Before it sends anything, `kuipa` verifies a server's advertisement
against an anchor it trusts. It gets that anchor from one of:

* an **enrollment string**, from `--enrollment-file F`,
  `$KUIPA_ENROLLMENT_FILE`, or standard input:

  ```text
  ipa-ku1:EXAMPLE.TEST:<anchor>:<expiry>[:<OTP>]
  ipa-ku2:EXAMPLE.TEST:<anchor>:<expiry>:<size>:<root>[:<OTP>]
  ```

  An expired string is refused before anything is sent. A version 2
  string also pins the anchor's vouch head, so the realm's proof is
  checked against it with no signature;
* or **pinned anchors** in `/etc/ipa/ku-anchors`, with `--realm R`, for
  images and configuration management.

It finds servers from `--server` (repeat it for each), else DNS SRV
records for `--domain` (default: the host's domain). Every advertisement
must describe exactly that deployment: if a verified server names another
realm, domain or server list, `kuipa` stops instead of trying the next
one.

```mermaid
sequenceDiagram
    participant H as kuipa
    participant S as kuipad (a server named by --server or DNS)
    participant K as the realm's KDC
    H->>H: the deployment: realm, domain, the servers named
    H->>S: GET /ipa/ku/adv with the pinned anchors
    S-->>H: the signed advertisement
    H->>H: verify it against the pins<br/>(see What every request is checked against)
    alt it names another realm, domain or server list
        H-->>H: stop with an error for the administrator:<br/>no request is built, no kinit runs,<br/>nothing is written, the next server is not tried
    else it names this deployment
        H->>K: armoured kinit, with KDCs narrowed to advertised<br/>servers that are also in the deployment
        H->>S: join request, sealed to the advertised ML-KEM key
        S-->>H: keys, CA chain, realm configuration
    end
```

A mismatch is not a failed verification: the advertisement verified
against the pins. It says the realm's own description of itself does not
match what you asked for — a misconfigured server, or someone pointing your
hosts at another deployment. Fix the server or the `--server`/DNS list;
`kuipa` will not pick a different server for you (see
[Troubleshooting](troubleshooting.md#the-advertisement-does-not-verify)).

## The ways to join

**With a one-time password** from `ipa host-add --random`, appended to the
enrollment string:

```sh
kuipa enroll --server ipa1.example.test --enrollment-file string.txt
```

The OTP doubles as the host's temporary Kerberos key, so the join is
authenticated with Kerberos and the host gets its real keys straight away.
FreeIPA's `host-add` does not set that key yet, so there add `--ldap-otp` to
have the server check the OTP with an LDAP bind instead.

**With a user's password** (anyone allowed to join hosts):

```sh
kuipa enroll --server ipa1.example.test --enrollment-file string.txt \
    --principal admin --password-file pw.txt
```

`kuipa` gets a ticket with the password through an armoured exchange with
the realm's KDC; the password never leaves the host. Without
`--password-file` it reads the password from standard input, or asks for
it on a terminal. A realm that wants more than the password — the value of
an OTP token, a PIN, a RADIUS or IdP answer, the PIN of a passkey — is
asked for on the terminal too, inside the same armour, so an impostor's KDC
cannot collect it; run this on a terminal, or use the ticket path below.
With `--realm` instead of an enrollment string, the pinned anchors
authenticate the realm.

**With an existing ticket**, for administrators already logged in, or
users of an external IdP or passkeys:

```sh
kuipa realm-info --server ipa1.example.test --enrollment-file string.txt \
    --krb5-dir /tmp/realm                         # verified Kerberos configuration
KRB5_CONFIG=/tmp/realm/krb5.conf kinit -n -c /tmp/armor.ccache @EXAMPLE.TEST
KRB5_CONFIG=/tmp/realm/krb5.conf kinit -T /tmp/armor.ccache admin
kuipa enroll --server ipa1.example.test --enrollment-file string.txt --use-ccache
```

`realm-info` writes a Kerberos configuration whose KDCs and PKINIT anchors
come from the verified advertisement, so even the `kinit` is armoured with
anchors the host can trust.

An already enrolled host may also use its own host ticket with
`--use-ccache`: the daemon rekeys that host only. FreeIPA's server and
replica installers use this after their normal bootstrap, pinning their
local daemon's anchor. Existing keytab entries are retained, including
entries for other principals and the previous host keys. A keytab symlink
is refused rather than replaced; resolve it before re-enrolling.
If the keytab contains multiple principals, `kuipa status` reports enrollment
but cannot report its key version, and `kuipa rotate-keys` and `kuipa protect`
refuse it rather than discard the other principals.

`realm-info --trust-first-use` replaces the enrollment string and pins:
it trusts the advertisement as the server serves it, and warns that
nothing was checked. It exists for `realm-info` only; enrollment always
needs a pinned anchor.

**A host that already has its keytab** (installed by `ipa-client-install`,
say) is adopted, not enrolled:

```sh
kuipa adopt --enrollment-file string.txt --server ipa1.example.test
```

The realm is verified through the string's pins and the keytab must get a
ticket from the KDC as `host/<fqdn>`. `kuipa` records its state and leaves
the keytab untouched; nothing is rekeyed. Run `kuipa rotate-keys` or
`kuipa protect` afterwards when you want kuipa's keys.

**With a voucher**, for autoscalers and image pipelines:

```sh
kuipa voucher-key --out /run/kuipa-ephemeral.jwk      # optional: bind the voucher
kuipa enroll --realm EXAMPLE.TEST --voucher-file web17.voucher \
    --ephemeral-key /run/kuipa-ephemeral.jwk
```

See [Cloud virtual machines](../scenarios/cloud.md#join-instances-from-an-autoscaler-with-vouchers)
for the whole voucher workflow.

**From a staged bundle**, with no network:

```sh
kuipa prepare                                    # mode A: make a key, report it
kuipa prepare --tpm                              # the same, key held by this host's TPM
kuipa enroll --bundle web5.bundle --enrollment-file string.txt
```

The host opens the bundle offline and installs it. At first contact,
`ipa-client-complete.service` runs `kuipa complete`, which replaces the
staged keys with fresh ones and lists the steps `ipa-client-install`
still has to run.

## What it installs

| file | holds |
|---|---|
| `/etc/krb5.keytab` | the host's keys |
| `/etc/ipa/ca.crt` | the IPA CA chain |
| `/etc/ipa/ku-anchors` | the realm's current anchors, refreshed at every key rotation |
| `/var/lib/ipa-client/ku/krb5.conf`, `pkinit-anchors.pem` | Kerberos configuration from the enrollment, used when the system has none for the realm |
| `/var/lib/ipa-client/ku/state.json` | realm, host name, servers, protection (root only) |
| `/etc/ipa/ku/realm.json` | realm, host name and servers, for users' `kuipa seal` |

`kuipa enroll` does what `ipa-join` does. The rest of
`ipa-client-install` (SSSD, certificates, DNS update and so on) is not its
job. On the FreeIPA development branch `ipa-client-install` calls it: give
the enrollment string as the password (`-w`, or `-W` to be asked for it),
or join as an administrator with `-p`. The administrator route trusts the
realm on first use; the string pins an anchor. Vouchers and staged bundles
still need `kuipa enroll` itself.

## Secrets never come from the command line

Enrollment strings and passwords are read from files or standard input,
never from arguments, where other users could see them. From a pipe, the
string is the first line and the password the second:

```sh
printf '%s\n%s\n' "$STRING" "$PASSWORD" | kuipa enroll --server ipa1.example.test --principal admin
```

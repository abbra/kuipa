# Trusted realms

Two IPA realms that trust each other let each other's users log in. kuipa
makes the hosts of realm A able to accept users of realm B safely: A's
servers vouch for B's anchors, and A's hosts install B's KDCs and PKINIT
chain only after verifying them through A.

## Establishing a trust

Both realms must have IPA domain level 2 or higher. Upgrade the servers in
both realms and raise each domain level before issuing or accepting an
invitation; a peer that does not send its level is refused.

B invites, A answers:

```sh
# On a server of B: an invitation, valid 7 days by default.
kuipad trust-invitation --days 2
#   ipa-ku-trust1:B.TEST:<B anchor>:<direction>:<one-time secret>

# On a server of A, with the invitation in a file:
kuipad establish-trust --invitation-file invite.txt --server ipa1.b.test
#   confirmation code: 1234-5678

# On a server of B, with the code A's administrator read out:
kuipad confirm-trust --domain a.test --code 1234-5678
```

`--invitation-file -` reads the invitation from standard input, so it need
not touch a file or the command line.

An invitation is one-way by default: B's users can authenticate to A, not
the reverse. For a two-way trust both administrators ask for it explicitly,
B with `kuipad trust-invitation --two-way` and A with
`kuipad establish-trust --two-way`; A refuses an invitation whose
direction does not match its option, and a realm that already has a trust
with a partner must delete it before changing its direction.

Hand the invitation over through a channel you trust, as you would an
enrollment string, and keep it secret until it is used: whoever holds it
can use it up in A's place. `establish-trust` verifies B's
advertisement against the invitation's anchor, proves to B that it is a server of A, and both sides
derive a shared trust secret that neither chose alone.

B cannot tell from the exchange alone that it came from A rather than from
whoever else got hold of the invitation, so it keeps the trust pending:
nothing is published and no keys exist on B's side until B's
administrator confirms it. `establish-trust` prints an 8-digit
confirmation code that both sides derive from the exchange and both
realms' anchors. A's administrator passes it to B's administrator, by
phone or another channel where each knows who they are talking to; it
need not be kept secret. B's `confirm-trust` records the trust only if
the code matches. A code that does not match confirms nothing: check the
code and the domain, and if they are right, B may have answered someone
else, so issue a new invitation. A pending trust expires after 7 days.
Confirming refuses to replace an existing trust with the same realm or
domain unless kuipa recorded it and the partner keeps one of its anchors;
delete the old trust first.

Once confirmed, each realm
records the other as FreeIPA records a trust (a trusted domain object under
`cn=ad,cn=trusts`, with the cross-realm `krbtgt` principals below it, keyed
from that secret), so that FreeIPA and SSSD see it as they would one made by
`ipa trust-add --trust-secret`.

A realm with a domain SID (FreeIPA with SID support, the default) includes
it in the description it advertises and sends in the exchange, and each
realm puts the other's on its trusted domain object: FreeIPA's KDC checks
the PAC of the other realm's tickets against it. A realm without one
advertises none. `kuipad.json` can set `"sid"` to override what kuipad
reads from the directory.

A realm also sends its local POSIX ID ranges (FreeIPA's `ipa-local` ID
ranges), at most 16 that do not overlap; FreeIPA turns them into the ID
range of the trusted domain. They are kept in the partner's record, not in
a separate place, and refreshed with it. The description in the exchange
grew with the SID and the ranges, so servers of an older version cannot
establish a trust with newer ones: upgrade both realms' servers first.

From then on, each realm's servers advertise the other's anchors, and
refresh the partner's servers and anchors every ten exchange rounds.

A trust can also be configured by hand in `kuipad.json`:

```json
"trusts": [
  { "realm": "B.TEST", "domain": "b.test",
    "servers": ["ipa1.b.test"], "anchors": ["<B anchor thumbprint>"],
    "sid": "S-1-5-21-1-2-3" }
]
```

`sid` is optional.

## On the hosts

```sh
kuipa trusted-realms
```

installs every realm the host's own realm trusts, verified through it, and
removes those it no longer trusts. Run it after enrollment and
periodically (for example from `kuipa-rotate.timer`). Until it has run,
the host has no configuration that would accept B's users. Details are in
[Day-to-day host care](../host/care.md#trusted-realms).

## Users of a trusted realm

In FreeIPA, an Active Directory user with an ID override in the default
trust view is a user of the IPA directory, and kuipad finds that override
for them. Their override's groups decide their roles, and they may be named
as `user@AD.REALM`. Such a user can enroll hosts with their ticket (kuipad
acts with the ticket they presented, by S4U2Proxy), and take part in seals,
signing and pins as a member, manager, depositor, approver, requester or
signer. They own a seal only where the realm's
[`trusted_owners` limit](limits.md#seals-of-trusted-realm-users) allows it. A user with no override is refused as
unknown, and a bare name in the signing policy stays the realm's own, so
`alice` does not admit `alice@AD.REALM`. AD holds the real lock state: a
disabled AD user stays admitted until their ticket expires.

## Reaching a KDC through an HTTPS proxy

Some realms expose only HTTPS: their KDCs are not reachable from other
realms' hosts. Such a realm names its KDC proxies (MS-KKDCP, FreeIPA's
`/KdcProxy`) in its own `kuipad.json`:

```json
"kdc_proxy": { "urls": ["https://ipa1.example.test/KdcProxy"], "ca": "system" }
```

`ca` says what authenticates the proxies' TLS certificates: `realm` (the
default, and then absent) for that realm's IPA CA, `system` for the
host's trust store — for a front end with a public certificate. A trust
recorded by hand can name proxies of its own (`kdc_proxy` in a `trusts`
entry), which is how you point your hosts at a proxy that realm B does
not advertise. A trust established with `establish-trust` takes B's own
`kdc_proxy` from B's verified advertisement.

`kuipa trusted-realms` then writes the Kerberos snippet for B with those
URLs as its `kdc`s:

```mermaid
flowchart TD
    A["kuipa trusted-realms"] --> B["verify an advertisement of this realm<br/>against its own pins"]
    B --> C["read the trusts member:<br/>B.TEST's anchors, servers, kdc_proxy"]
    C --> D["fetch B.TEST's advertisement<br/>verify it with those anchors, as realm B.TEST"]
    D --> E{B.TEST names KDC proxies?}
    E -- "what this realm's configuration names<br/>first, else B's own advertisement" --> F["a krb5 snippet with proxy URLs as kdc=<br/>and http_anchors = the installed CA"]
    E -- "no proxies, or Heimdal" --> G["a krb5 snippet with B.TEST's KDCs"]
    F --> H["write, in order:<br/>…/ku/trusts/B.TEST/pkinit-anchors.pem<br/>…/ku/trusts/B.TEST/ca.crt<br/>/etc/krb5.conf.d/kuipa_trust_B_TEST<br/>/etc/ipa/ku-anchors.d/B.TEST"]
    G --> H
    H --> I["the anchors file is written last:<br/>its presence marks B.TEST installed"]
```

The generated snippet keeps Kerberos authenticating the KDC the same way
it does without a proxy — `pkinit_anchors` and `pkinit_pool` still name
B's chain — and adds `http_anchors = FILE:…/ku/trusts/B.TEST/ca.crt`
only when the proxies are authenticated by B's CA. MIT Kerberos only:
Heimdal does not speak MS-KKDCP, and a realm installed there keeps
B's direct KDCs. The proxy adds no trust: it hides the exchange from the
network, and B's anchors and PKINIT chain are still what authenticates
it.

To a host, reaching a proxy also means the HTTP requests themselves can
go through the environment's proxy: `kuipa` and `kuipad` honour
`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`. List your own
realm's servers in `NO_PROXY` when only other realms are behind it.

## Limits

* Trusts with Active Directory are not covered: AD runs no kuipa.
* kuipa authenticates the PKINIT chains and protects the trust secret in
  transit. Cross-realm Kerberos and PKINIT themselves stay what Kerberos
  makes them.
* In FreeIPA the commands are `ipa trust-invite` and
  `ipa trust-add DOMAIN --kuipa-invitation --server=SERVER`, which call
  these daemon commands and print the confirmation code. Both one-way and
  two-way trusts need the ID range of the other realm's users.
  `ipa trust-add --kuipa-invitation` creates it on the realm that answers,
  once the issuer has advertised its SID and ranges; the realm that issued
  the invitation then runs `ipa trust-add DOMAIN --type ipa
  --kuipa-confirm CODE` once (designed; the FreeIPA side is not
  implemented yet), which confirms the trust and creates its
  own. `ipa trust-del` removes the partner as well as the trusted domain
  object.

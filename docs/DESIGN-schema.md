# LDAP schema for kuipa

Status: implemented on a FreeIPA development branch, in no FreeIPA release:
the schema in `install/share/schema.d/74-kuipa.ldif`, the containers, ACIs
and indexes in `install/updates/74-kuipa.update`, and the managed
permissions in `ipaserver/plugins/`. Those files are what a server gets,
and this document matches them; what is not implemented yet is marked.
The names are the ones the daemon reads and writes
(`crates/kuipad/src/directory.rs`), and for the approval workflow the ones
FreeIPA uses (`ipaserver/plugins/approval.py`). See §19.1 of `DESIGN.md`.

## 1. OID allocation

The schema uses the following arcs of the Red Hat OID registry:

* attributes: `2.16.840.1.113730.3.8.32.1` ...`.32.39` — kuipa schema
  attributes
* objectClasses: `2.16.840.1.113730.3.8.33.1` ... `.33.11` — kuipa schema
  objectClasses

These two arcs must be recorded in the registry file itself before a
FreeIPA release ships the schema.

Naming follows the code exactly: `ipaKU` + CamelCase, objectClasses
`ipaKUSeal`, `ipaKUDeposit`, `ipaKURelease`, all paired with `top`.
The existing `ipaSeal` / `ipaSealContainer` classes (IPA v4.2, the
KRA/Custodia vaults) are deliberately not extended: kuipa seals have
a different layout (flat under `cn=seals,cn=kuipa,cn=etc`, per-device
ML-KEM escrow, add-only approvals for MMR merge), and reusing the name
`ipaSeal` would collide. The LDIF says `X-ORIGIN 'IPA v4.14'`.

## 2. Syntax and matching choices

Two decisions drive everything else:

* **Binary vs text.** `ipaKUEscrowBinding`, `ipaKUEscrowFileBinding`
  and `ipaKUSealBinding` hold raw 32-byte hashes `H(ct)`; the daemon
  compares them as binary values (`bin_attrs` in `directory.rs`
  `escrow_allowed`). They get syntax
  `1.3.6.1.4.1.1466.115.121.1.40` (Octet String) with `octetStringMatch`,
  like `ipaSealPublicKey`. Everything else is a string: JSON blobs and
  the space-separated `<server> <count>` / `<approver> <time>` /
  `<hex hash> <not-after>` records get `DirectoryString`
  (`1.3.6.1.4.1.1466.115.121.1.15`) with `caseExactMatch` (they are
  machine-written, never case-folded; the daemon parses them with
  `split_once(' ')` / `from_json` and compares byte-exactly).
  `ipaKULease` is an INTEGER (Unix seconds, parsed with `u64::from_str`);
  `ipaKUVoucherHost` and `ipaKUVoucherRedeemer` are host names and use
  `caseIgnoreMatch`.
* **Equality indexing.** The daemon equality-searches: `ipaKUSealOwner`
  (`seals_of`), `ipaKUSealManager`, `ipaKUSealMember`,
  `ipaKUSealDepositor`, `ipaKUSealApprover` (`seals_shared_with`,
  `seals_approved_by`), `ipaKUVoucherSpent` (spent-salt check, and as a
  range for the lease purge). `ipaKUServerEscrowKey` is searched
  by presence over `cn=masters`. TODO.md explicitly requires
  `ipaKUSealApprover` and `ipaKUSealDepositor` indexed for equality.
  All `caseExactMatch` attributes are indexable with `eq`; the index
  LDIF is §5.

Replication semantics the schema must not break: approvals
(`ipaKUReleaseApproval`, `ipaKUReleaseDenied`) are **add-only** so
389-ds MMR merges values without conflict; `ipaKUSealUnlocks` and
`ipaKUReleaseUses` are per-server `<server> <count>` values updated by
delete-own-value + add in one modify, which also merges cleanly. These
are ACI/protocol properties, but the schema keeps all four
multi-valued with no ordering and no single-value constraint.

## 3. attributeTypes

```
attributeTypes: (
  2.16.840.1.113730.3.8.32.1
  NAME 'ipaKUEscrowBinding'
  DESC 'Registered escrow binding hashes of sealed keytabs, H(ct)'
  EQUALITY octetStringMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.40
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.2
  NAME 'ipaKUEscrowFileBinding'
  DESC 'Registered escrow binding hashes of sealed files, H(ct)'
  EQUALITY octetStringMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.40
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.3
  NAME 'ipaKUStaged'
  DESC 'JSON record of a staged enrollment (not_after, recipient)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.4
  NAME 'ipaKUVoucherSpent'
  DESC 'Hex salt of the voucher spent to create this host'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.5
  NAME 'ipaKUSealOwner'
  DESC 'Principal name of the seal owner'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.6
  NAME 'ipaKUSealName'
  DESC 'Owner-assigned seal name, unique per owner'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.7
  NAME 'ipaKUSealPolicy'
  DESC 'Seal policy, JSON'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.8
  NAME 'ipaKUSealDevice'
  DESC 'Registered seal device, JSON, one value per device'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.9
  NAME 'ipaKUSealState'
  DESC 'Seal state: enabled or revoked'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.10
  NAME 'ipaKUSealUnlocks'
  DESC 'Offline unlock count of one server: "<server fqdn> <count>", one value per server'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.11
  NAME 'ipaKUSealSessionKey'
  DESC 'Sealed offline-session key, JSON, one value per epoch'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.12
  NAME 'ipaKUSealBinding'
  DESC 'Registered binding of a seal file, hex H(ct)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.13
  NAME 'ipaKUSealManager'
  DESC 'Seal manager, kind:name (user, group, host, service principal)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.14
  NAME 'ipaKUSealMember'
  DESC 'Seal member, kind:name (user, group, host, service principal)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.15
  NAME 'ipaKUSealDepositor'
  DESC 'Seal depositor, kind:name, may deposit without opening'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.16
  NAME 'ipaKUSealApprover'
  DESC 'Seal release approver, kind:name, drawn from the policy'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.17
  NAME 'ipaKUDepositData'
  DESC 'Seal deposit, JSON, including the sealed IPUF payload'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.18
  NAME 'ipaKUReleaseRequest'
  DESC 'Seal release request, JSON'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.19
  NAME 'ipaKUReleaseApproval'
  DESC 'Release approval: "<approver kind:name> <unix time>", add-only'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.20
  NAME 'ipaKUReleaseDenied'
  DESC 'Release denial: "<approver kind:name> <unix time>"'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.21
  NAME 'ipaKUReleaseUses'
  DESC 'Release use count of one server: "<server fqdn> <count>", one value per server'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.22
  NAME 'ipaKUDeviceEscrow'
  DESC 'Device-key recovery escrow, JSON, one value per device'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.23
  NAME 'ipaKURecovery'
  DESC 'Realm device-key recovery settings, JSON'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.24
  NAME 'ipaKULease'
  DESC 'End of a leased host lease, seconds since epoch'
  EQUALITY integerMatch
  ORDERING integerOrderingMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.27
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.25
  NAME 'ipaKUVouchers'
  DESC 'Realm voucher settings, JSON (max_lease)'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.26
  NAME 'ipaKUServerEscrowKey'
  DESC 'Current seal escrow key of a server: "<KEM id> <base64url key>"'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.27
  NAME 'ipaKUSealLimits'
  DESC 'Realm seal limits, JSON'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.28
  NAME 'ipaKUSignPolicy'
  DESC 'Realm signing policy, JSON'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.29
  NAME 'ipaKUTrustInvitation'
  DESC 'Trust invitation: "<hex secret hash> <not after unix seconds>", consumed by deleting the exact value'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.30
  NAME 'ipaKUTrustedRealm'
  DESC 'Trusted partner realm, JSON, one value per realm'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.31
  NAME 'ipaKUVoucherHost'
  DESC 'FQDN of the host a spent voucher salt was spent for'
  EQUALITY caseIgnoreMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.32
  NAME 'ipaKUVoucherRedeemer'
  DESC 'FQDN of the IPA server that took the join a voucher salt was spent for'
  EQUALITY caseIgnoreMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.33
  NAME 'ipaKUApprovalData'
  DESC 'Workflow data of an approval request, JSON: what was sealed'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.34
  NAME 'ipaKUApprovalSeal'
  DESC 'kuipa seal, OWNER/NAME, whose approvals gate use of this entry'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.35
  NAME 'ipaKUApprovalKind'
  DESC 'Workflow of an approval request, e.g. cert-request'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.36
  NAME 'ipaKUApprovalRequester'
  DESC 'Principal that asked for approval'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.37
  NAME 'ipaKUApprovalRelease'
  DESC 'ID of the kuipa release request of an approval request'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.38
  NAME 'ipaKUApprovalSealed'
  DESC 'Base64 of the sealed file that kuipa releases once approved'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  SINGLE-VALUE
  X-ORIGIN 'IPA v4.14' )

attributeTypes: (
  2.16.840.1.113730.3.8.32.39
  NAME 'ipaKUTrustPending'
  DESC 'Trust awaiting confirmation, JSON with the trust secret, confirmed by deleting the exact value'
  EQUALITY caseExactMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15
  X-ORIGIN 'IPA v4.14' )
```

`.32.33`–`.32.38` belong to FreeIPA's approval workflow (`ipa approval-*`):
FreeIPA reads and writes them, kuipad does not.

The `ipaKUVouchers` JSON holds more than its `DESC` says: `max_lease`, and
`keys`, a redemption profile per signing-key thumbprint. A key without a
profile is refused.

## 4. objectClasses

Three structural classes for the seal tree (seal, deposit, release
entries are created by the daemon as `top` + class, `cn` the RDN), and
one auxiliary class per place attributes land on existing entries.

```
objectClasses: (
  2.16.840.1.113730.3.8.33.1
  NAME 'ipaKUSeal'
  DESC 'kuipa seal with per-device escrow'
  SUP top STRUCTURAL
  MUST ( cn $ ipaKUSealOwner $ ipaKUSealName )
  MAY ( ipaKUSealPolicy $ ipaKUSealManager $ ipaKUSealMember $
        ipaKUSealDepositor $ ipaKUSealApprover $ ipaKUSealDevice $
        ipaKUSealState $ ipaKUSealUnlocks $ ipaKUSealSessionKey $
        ipaKUSealBinding $ description )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.2
  NAME 'ipaKUDeposit'
  DESC 'kuipa seal deposit'
  SUP top STRUCTURAL
  MUST ( cn $ ipaKUDepositData )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.3
  NAME 'ipaKURelease'
  DESC 'kuipa seal release request'
  SUP top STRUCTURAL
  MUST ( cn $ ipaKUReleaseRequest )
  MAY ( ipaKUReleaseApproval $ ipaKUReleaseDenied $ ipaKUReleaseUses )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.4
  NAME 'ipaKUPrincipalEscrow'
  DESC 'kuipa escrow bindings on a host, service or user entry'
  SUP top AUXILIARY
  MAY ( ipaKUEscrowBinding $ ipaKUEscrowFileBinding $ ipaKUStaged $
        ipaKUVoucherSpent $ ipaKULease $ ipaKUDeviceEscrow )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.5
  NAME 'ipaKUSealContainer'
  DESC 'kuipa seal container'
  SUP top STRUCTURAL
  MUST ( cn )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.6
  NAME 'ipaKURealmConfig'
  DESC 'kuipa realm-wide configuration entry'
  SUP top AUXILIARY
  MAY ( ipaKURecovery $ ipaKUVouchers $ ipaKUSealLimits $
        ipaKUSignPolicy )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.7
  NAME 'ipaKUTrust'
  DESC 'kuipa trust invitations and partners'
  SUP top AUXILIARY
  MAY ( ipaKUTrustInvitation $ ipaKUTrustedRealm $ ipaKUTrustPending )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.8
  NAME 'ipaKUMasterEscrow'
  DESC 'kuipa server escrow key on a master entry'
  SUP top AUXILIARY
  MAY ( ipaKUServerEscrowKey )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.9
  NAME 'ipaKUVoucherSpentRecord'
  DESC 'kuipa spent voucher salt, kept until the voucher expires'
  SUP top STRUCTURAL
  MUST ( cn )
  MAY ( ipaKUVoucherSpent $ ipaKUVoucherHost $ ipaKUVoucherRedeemer $ ipaKULease )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.10
  NAME 'ipaKUApprovalRequest'
  DESC 'request waiting for approval by a kuipa seal; for any workflow'
  SUP top STRUCTURAL
  MUST ( cn $ ipaKUApprovalKind $ ipaKUApprovalRequester $
         ipaKUApprovalSeal $ ipaKUApprovalRelease $
         ipaKUApprovalSealed $ ipaKUApprovalData )
  X-ORIGIN 'IPA v4.14' )

objectClasses: (
  2.16.840.1.113730.3.8.33.11
  NAME 'ipaKUApprovalGated'
  DESC 'entry whose use needs approval by a kuipa seal; for any workflow'
  SUP top AUXILIARY
  MAY ( ipaKUApprovalSeal )
  X-ORIGIN 'IPA v4.14' )
```

Rationale for the classes:

* `ipaKUPrincipalEscrow` (auxiliary) collects everything the daemon
  writes on existing host/service/user entries (§7.5): the two binding
  sets, staging, the spent voucher salt, the lease, device escrow.
  Hosts and services get it at enrollment; users at first device
  escrow. One class instead of several keeps `host-add --stage`
  and the voucher join each adding a single objectClass.
* `ipaKURealmConfig` sits on the `cn=<name>,cn=kuipa,cn=etc,$SUFFIX`
  settings entries (`recovery`, `vouchers`, `seal-limits`,
  `sign-policy`) as `nsContainer` + auxiliary. `ipaKUSealOwner` is
  deliberately **not** on it: the owner search must only match seals.
* `ipaKUTrust` on `cn=trusts,cn=kuipa,cn=etc,$SUFFIX`.
* `ipaKUMasterEscrow` on `cn=<server>,cn=masters,cn=ipa,cn=etc`.
* `ipaKUSealContainer` mirrors FreeIPA's `ipaSealContainer` shape
  (STRUCTURAL, MUST cn) for the `cn=seals` root and any future
  sub-containers.
* `ipaKUVoucherSpentRecord` (STRUCTURAL, MUST cn) is one spent voucher
  salt, a child of `cn=vouchers,cn=kuipa,cn=etc,$SUFFIX` named by the
  hex salt. Only the voucher's home server writes it (§9 of DESIGN.md):
  adding it is the single-use gate, and `ipaKUVoucherHost` and
  `ipaKUVoucherRedeemer` name the host and the server that took the join,
  so a repeated request for the same join is answered ok and a release
  is refused for any other. It outlives the host entry, so deleting the host (lease
  purge, `host-del`) does not make the voucher usable again. Its
  `ipaKULease` is the voucher's `not_after`; the daemon purges the
  record an hour after it.
* `ipaKUApprovalRequest` (STRUCTURAL) is one pending request, a child of
  `cn=approvals,cn=kuipa,cn=etc,$SUFFIX` created by FreeIPA for the
  requester.
* `ipaKUApprovalGated` (auxiliary) marks an entry, such as a certificate
  profile or a CA, whose use needs the approvals of the seal named in
  `ipaKUApprovalSeal`.
* `ipaKUSealUnlocks`/`ipaKUReleaseUses` stay MAY and multi-valued —
  the per-server counter idiom (§7.6.7) depends on per-value
  add/delete, which SINGLE-VALUE would forbid.

## 5. Entry and index layout

The containers `74-kuipa.update` creates (nothing in kuipa or FreeIPA uses
`cn=keys` today):

```
dn: cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
cn: kuipa

dn: cn=keys,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
cn: keys

dn: cn=seals,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKUSealContainer
cn: seals

dn: cn=trusts,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKUTrust
cn: trusts

dn: cn=recovery,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKURealmConfig
cn: recovery

dn: cn=vouchers,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKURealmConfig
cn: vouchers

dn: cn=seal-limits,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKURealmConfig
cn: seal-limits

dn: cn=sign-policy,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
objectClass: ipaKURealmConfig
cn: sign-policy
ipaKUSignPolicy: {"purposes": {"ipa-backup": {"groups": ["ipaservers"]}}}

dn: cn=approvals,cn=kuipa,cn=etc,$SUFFIX
objectClass: top
objectClass: nsContainer
cn: approvals

dn: cn=KUIPA Seal Administrators,cn=privileges,cn=pbac,$SUFFIX
objectClass: top
objectClass: groupOfNames
objectClass: nestedGroup
cn: KUIPA Seal Administrators
description: Manage kuipa seals and realm limits
member: cn=admins,cn=groups,cn=accounts,$SUFFIX
```

The signing policy shown is the default: it lets the IPA servers sign
backups. Each server's installer also adds `ipaKUMasterEscrow` to
its own `cn=$FQDN,cn=masters,cn=ipa,cn=etc,$SUFFIX` entry. The delegation
entries under `cn=s4u2proxy` are in §8.7.

Index entries (389-ds `cn=config` LDIF, presence+eq as noted):

```
dn: cn=ipaKUSealOwner,cn=index,cn=userRoot,cn=ldbm database,cn=plugins,cn=config
objectClass: top
objectClass: nsIndex
cn: ipaKUSealOwner
nsSystemIndex: false
nsIndexType: eq

dn: cn=ipaKUSealManager,cn=index,...   nsIndexType: eq
dn: cn=ipaKUSealMember,cn=index,...    nsIndexType: eq
dn: cn=ipaKUSealDepositor,cn=index,... nsIndexType: eq
dn: cn=ipaKUSealApprover,cn=index,...  nsIndexType: eq
dn: cn=ipaKUVoucherSpent,cn=index,...   nsIndexType: eq
dn: cn=ipaKULease,cn=index,...          nsIndexType: eq,pres
dn: cn=ipaKUEscrowBinding,cn=index,...  nsIndexType: eq
dn: cn=ipaKUEscrowFileBinding,cn=index,... nsIndexType: eq
dn: cn=ipaKUServerEscrowKey,cn=index,...   nsIndexType: pres
```

The escrow-binding indexes serve `escrow_allowed`, which the daemon
answers per unlock; without them every unlock is a full entry scan of
the binding set. The purge sweep finds leased hosts by the range
`(ipaKUVoucherSpent>=0)`, not by `ipaKULease`: 389-ds can deadlock on the
first use of an index whose attribute has an ordering rule.

## 6. Attributes deliberately NOT defined

* Anchor keys, epoch log, delegation, peer state, voucher/witness keys,
  transparency-log leaves: server-local files under `/var/lib/ipa/ku`,
  never in the directory (§18, `keystore.rs`/`ledger.rs`).
* The keys operation (§18) stores nothing of its own; its policy reads
  existing `cn=masters` and `ipaConfigString` entries.
* `krbPrincipalExpiration`, `nsAccountLock`, `ipaPassKey`,
  `ipaRequireUserVerification`, `member`, `memberOf`, `fqdn`,
  `ipaUniqueID`: existing FreeIPA schema, used as-is. The daemon's
  staging writes GeneralizedTime `krbPrincipalExpiration` exactly as
  `host-add --stage` will.
* `cn=lwca,cn=kuipa,cn=etc` (secrets transport, TODO.md) needs only a
  container when that lands; no new attributeTypes today.

## 7. Sizing note

Per-value sizes the schema must tolerate (docs/src/reference/sizing.md):
binding hashes 43 bytes (binary 32), device records ~1.8 KB, deposits
~6.3 KB (sealed IPUF ≤ 16 KiB), release requests ≤ 1 KB, seal
bindings up to 4096 values. `DirectoryString` (max 2 GB in 389-ds)
covers all of these; only the 16 KiB deposits approach any practical
limit.

## 8. Access control

### 8.1 The actor model, restated

Every operation names the identity the directory sees (DESIGN.md §18,
the table at "OTP join / Kerberos join / rekey / …"), and the ACIs
follow from it — the daemon never gets more than its operations need:

| Operation | Binds as | Writes it must be allowed |
|---|---|---|
| OTP join (`--ldap-otp`) | the host entry itself (simple bind) | none new: FreeIPA's join/`KEYTAB_GET` ACIs already apply |
| Kerberos join, rekey | the caller, via S4U2Self + S4U2Proxy (the delegation rule of `docs/src/realm/deploy.md`) | rekey deletes `ipaKUStaged`, `krbPrincipalExpiration`, `userPassword` — but as the daemon, not the caller (§18) |
| stage | the caller (an admin authorised to stage) | `ipaKUStaged`, `krbPrincipalExpiration` on the host |
| escrow bookkeeping | the daemon (`ipa-ku/<server>`) | `ipaKUEscrowBinding` replace; reads both binding attrs and `nsAccountLock` |
| registration (§7.5, `protect --keytab/--file`) | the principal itself (daemon proxies its token) | its own `ipaKUEscrowBinding` / `ipaKUEscrowFileBinding` values |
| voucher join (§9) | the daemon | add the whole host entry (as `host-add` lays out) with `ipaKUVoucherSpent` and `ipaKULease`; `member` on the voucher's host group; `krbPrincipalKey` via `KEYTAB_GET` |
| lease purge (`DESIGN-ci.md` §1) | the daemon | **delete** host entries, but only those carrying `ipaKULease` |
| seals, deposits, releases (§7.6) | the daemon, after accepting the owner's token | the whole `cn=seals,cn=kuipa,cn=etc` subtree |
| device escrow (`DESIGN-recovery.md` §2) | the daemon | `ipaKUDeviceEscrow` on the user's entry |
| server escrow key (§7.6.6) | each server's daemon | `ipaKUServerEscrowKey` on **its own** `cn=masters` entry |
| trusts (§17.4) | the daemon | add/delete exact `ipaKUTrustInvitation` and `ipaKUTrustPending` values, `ipaKUTrustedRealm`; add trusted domain objects and cross-realm `krbtgt` principals under `cn=ad,cn=trusts`, and set their keys; reads ID ranges and the fallback primary group |
| trust removal (`ipa trust-del`) | the caller, a member of `trust admins` | `ipaKUTrustedRealm` |
| anchor exchange (§4.2) | the daemon | none — reads the replication topology segments |
| approval requests (`ipa approval-*`) | the caller, through the IPA API | add an entry under `cn=approvals,cn=kuipa,cn=etc` |
| realm settings (`recovery`, `vouchers`, `seal-limits`, `sign-policy`) | the daemon reads; the framework writes | daemon: read only; administrators: write |
| keys operation (§18) | the daemon reads | none — reads `cn=masters` and `ipaConfigString`, both already readable |

### 8.2 The daemon principals

Every IPA server runs kuipad, so every IPA server's `ipa-ku/<fqdn>`
service principal is a daemon; there is no separate group. The installer
(`kuipadinstance`) creates the principal with `service-add`, so it is
managed by that server's host, and a replica gets its own at
`ipa-replica-install`. Every ACI below binds with a wildcard `userdn`
over `ipa-ku/*`, as FreeIPA's CIFS ACIs do for `cifs/*`.

An ACI cannot follow `managedBy` to the `ipaservers` host group, and
FreeIPA's "Hosts can add own services" ACI lets any enrolled host create
`ipa-ku/<its fqdn>`, which the wildcard would then trust. So two deny ACIs
bound the name: adding or changing an `ipa-ku/*` principal is refused to
everyone outside the `ipaservers` host group, administrators included, so
only an IPA server's host can create one, and by FreeIPA's own rule only
for its own fqdn; deleting is refused to hosts outside `ipaservers`, so
administrators can still remove a removed server's principals. A deny
overrides every allow; the Directory Manager (the first master's
installer) is not subject to ACIs.

```
aci: (target = "ldap:///krbprincipalname=ipa-ku/*@$REALM,cn=services,cn=accounts,$SUFFIX")
  (targetattr = "*")
  (version 3.0; acl "only IPA server hosts add or change ipa-ku principals";
  deny (add, write)
  groupdn != "ldap:///cn=ipaservers,cn=hostgroups,cn=accounts,$SUFFIX";)

aci: (target = "ldap:///krbprincipalname=ipa-ku/*@$REALM,cn=services,cn=accounts,$SUFFIX")
  (targetattr = "*")
  (version 3.0; acl "only IPA server hosts delete ipa-ku principals";
  deny (delete)
  userdn = "ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX" and
  groupdn != "ldap:///cn=ipaservers,cn=hostgroups,cn=accounts,$SUFFIX";)
```

### 8.3 ACIs for the daemon

Raw ACIs from `74-kuipa.update`, on the `$SUFFIX` entry unless noted.
They are wrapped here for reading. `$SUFFIX` is the base DN; the daemon
principals are abbreviated `$KUIPA_DAEMONS` =
`krbprincipalname=ipa-ku/*@$REALM,cn=services,cn=accounts,$SUFFIX`.

**Escrow bindings on principal entries** (hosts by FQDN, services and
users by principal name under `cn=accounts`; §7.5). These entries do not
carry the class until the daemon first writes escrow state, so it may add
that one class value, and no other, to any principal entry:

```
aci: (targetfilter = "(objectClass=ipaKUPrincipalEscrow)")
  (targetattr = "ipaKUEscrowBinding || ipaKUEscrowFileBinding ||
                 ipaKUStaged || ipaKUVoucherSpent || ipaKULease ||
                 ipaKUDeviceEscrow")
  (version 3.0; acl "kuipa daemons manage escrow state on principals";
  allow (write, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)

aci: (targetfilter = "(objectClass=krbPrincipalAux)")
  (targattrfilters = "add=objectClass:(objectClass=ipaKUPrincipalEscrow)")
  (version 3.0; acl "kuipa daemons add the escrow class to principals";
  allow (write)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**First contact and staging on host entries** (the OTP as Kerberos key
is consumed by deleting `userPassword`; staging replaces
`krbPrincipalExpiration`; the ACI also covers `enrolledBy`, which first
contact does not set yet, see TODO.md):

```
aci: (target = "ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX")
  (targetattr = "userPassword || krbPrincipalExpiration || enrolledBy")
  (version 3.0; acl "kuipa daemons finish enrollment on hosts";
  allow (write, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Voucher joins** — adding hosts exactly as `host-add` lays them out,
into the voucher's host group, and creating their keys:

```
aci: (target = "ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX")
  (targetattr = "objectClass || cn || fqdn || serverHostName ||
                 ipaUniqueID || managedBy || userPassword ||
                 krbPrincipalName || krbCanonicalName ||
                 krbPrincipalExpiration || krbPrincipalKey ||
                 ipaKUVoucherSpent || ipaKULease || enrolledBy ||
                 memberOf || userClass || ipaClientVersion")
  (version 3.0; acl "kuipa daemons add hosts for voucher joins";
  allow (add, write)
  userdn = "ldap:///$KUIPA_DAEMONS";)

aci: (target = "ldap:///cn=*,cn=hostgroups,cn=accounts,$SUFFIX")
  (targetattr = "member")
  (version 3.0; acl "kuipa daemons add voucher hosts to host groups";
  allow (write)
  userdn = "ldap:///$KUIPA_DAEMONS";)

aci: (target = "ldap:///cn=*,cn=vouchers,cn=kuipa,cn=etc,$SUFFIX")
  (targetattr = "objectClass || cn || ipaKUVoucherSpent || ipaKUVoucherHost || ipaKUVoucherRedeemer || ipaKULease")
  (version 3.0; acl "kuipa daemons record and purge spent voucher salts";
  allow (add, delete, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

`KEYTAB_GET` checks the virtual attribute `ipaProtectedOperation;write_keys`,
not `krbPrincipalKey`. The daemon gets it only on hosts that carry a voucher
salt:

```
aci: (target = "ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX")
  (targetfilter = "(ipaKUVoucherSpent=*)")
  (targetattr = "ipaProtectedOperation;write_keys")
  (version 3.0; acl "kuipa daemons create the keys of voucher hosts";
  allow (write)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Lease purge** — the delete right is narrowed by `targetfilter` to
entries carrying the lease, which only the daemon sets
(`DESIGN-ci.md` §1):

```
aci: (target = "ldap:///fqdn=*,cn=computers,cn=accounts,$SUFFIX")
  (targetfilter = "(ipaKULease=*)")
  (version 3.0; acl "kuipa daemons purge expired leases";
  allow (delete)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**The seal subtree** — full control of seals, deposits and releases;
nothing else in `cn=kuipa` is touched by these:

```
aci: (target = "ldap:///cn=seals,cn=kuipa,cn=etc,$SUFFIX")
  (targetattr = "objectClass || cn || ipaKUSealOwner ||
                 ipaKUSealName || ipaKUSealPolicy || ipaKUSealManager ||
                 ipaKUSealMember || ipaKUSealDepositor || ipaKUSealApprover ||
                 ipaKUSealDevice || ipaKUSealState || ipaKUSealUnlocks ||
                 ipaKUSealSessionKey || ipaKUSealBinding || ipaKUDepositData ||
                 ipaKUReleaseRequest || ipaKUReleaseApproval ||
                 ipaKUReleaseDenied || ipaKUReleaseUses")
  (version 3.0; acl "kuipa daemons manage seals";
  allow (add, delete, write, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Server escrow keys** — a daemon replaces only its own key. The `cn`
of a master entry is the server's FQDN and the binding principal's
name embeds the same FQDN, but 389-ds ACI expressions cannot relate
the two, so each server's installer or upgrade adds one ACI naming that
server:

```
aci: (target = "ldap:///cn=$FQDN,cn=masters,cn=ipa,cn=etc,$SUFFIX")
  (targetattr = "ipaKUServerEscrowKey")
  (version 3.0; acl "kuipa daemon $FQDN sets its escrow key";
  allow (write, read, search, compare)
  userdn = "ldap:///krbprincipalname=ipa-ku/$FQDN@$REALM,cn=services,cn=accounts,$SUFFIX";)
```

**Trusts** — an invitation, and a pending trust awaiting its confirmation
code, are consumed by deleting one exact value, so the daemons get `write`
(add + delete) on the three attributes only. A pending trust holds the
trust secret, so no other ACI covers `ipaKUTrustPending`:

```
aci: (target = "ldap:///cn=trusts,cn=kuipa,cn=etc,$SUFFIX")
  (targetattr = "ipaKUTrustInvitation || ipaKUTrustedRealm || ipaKUTrustPending")
  (version 3.0; acl "kuipa daemons manage trust invitations and partners";
  allow (write, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)

# on cn=trusts,cn=kuipa,cn=etc,$SUFFIX:
aci: (targetattr = "ipaKUTrustedRealm")
  (version 3.0; acl "trust admins forget the kuipa partners of deleted trusts";
  allow (read, write, search, compare)
  groupdn = "ldap:///cn=trust admins,cn=groups,cn=accounts,$SUFFIX";)
```

The trust itself is recorded as `ipa trust-add` records one: a trusted
domain object under `cn=ad,cn=trusts`, which SSSD reads, with the
cross-realm `krbtgt` principals as its children, given keys with
`KEYTAB_GET` as `ipa-getkeytab -P` does. The daemons add and replace, but
never delete: `ipa trust-del` removes a trust.

```
# on cn=ad,cn=trusts,$SUFFIX:
aci: (targetattr = "objectClass || cn || uid || uidNumber || gidNumber ||
                 homeDirectory || ipaNTFlatName || ipaNTTrustPartner ||
                 ipaNTTrustedDomainSID || ipaNTTrustType ||
                 ipaNTTrustAttributes || ipaNTTrustDirection ||
                 ipaNTTrustPosixOffset || ipaNTSupportedEncryptionTypes ||
                 ipaNTTrustAuthIncoming || ipaNTTrustAuthOutgoing ||
                 ipaPartnerTrustType || krbPrincipalName ||
                 krbCanonicalName || krbTicketFlags || krbPrincipalKey ||
                 krbPasswordExpiration || krbLastPwdChange ||
                 ipaAllowedToPerform")
  (version 3.0; acl "kuipa daemons record trusted domain objects and cross-realm principals";
  allow (add, write, read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)

aci: (targetattr = "ipaProtectedOperation;write_keys")
  (version 3.0; acl "kuipa daemons set the keys of cross-realm principals";
  allow (write)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

Those objects need values from the realm's configuration, which the
daemons may only read:

```
aci: (target = "ldap:///cn=*,cn=*,cn=etc,$SUFFIX")
  (targetattr = "ipaNTFallbackPrimaryGroup || ipaNTSecurityIdentifier")
  (version 3.0; acl "kuipa daemons read the fallback primary group of trusted domain objects";
  allow (read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)

aci: (target = "ldap:///cn=*,cn=ranges,cn=etc,$SUFFIX")
  (targetattr = "objectClass || cn || ipaBaseID || ipaIDRangeSize ||
                 ipaRangeType")
  (version 3.0; acl "kuipa daemons read the ID ranges of the realm";
  allow (read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Topology — read only.** The anchor exchange (§4.2) talks to the servers
this one replicates with; without this a server finds no neighbours:

```
aci: (target = "ldap:///cn=*,cn=*,cn=topology,cn=ipa,cn=etc,$SUFFIX")
  (targetfilter = "(objectClass=ipaReplTopoSegment)")
  (targetattr = "objectClass || cn || ipaReplTopoSegmentLeftNode ||
                 ipaReplTopoSegmentRightNode")
  (version 3.0; acl "kuipa daemons read topology segments";
  allow (read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Seal administrators** — the daemon checks that a caller of an
administrative operation is a member of the privilege:

```
# on cn=KUIPA Seal Administrators,cn=privileges,cn=pbac,$SUFFIX:
aci: (targetattr = "cn || objectClass || member")
  (version 3.0; acl "kuipa daemons check seal administrator privilege";
  allow (read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

**Realm settings — read only.** The daemon reads `ipaKURecovery`,
`ipaKUVouchers`, `ipaKUSealLimits`, `ipaKUSignPolicy`, but never
writes them (administrators do, §8.6):

```
aci: (target = "ldap:///cn=*,cn=kuipa,cn=etc,$SUFFIX")
  (targetattr = "ipaKURecovery || ipaKUVouchers || ipaKUSealLimits ||
                 ipaKUSignPolicy")
  (version 3.0; acl "kuipa daemons read realm settings";
  allow (read, search, compare)
  userdn = "ldap:///$KUIPA_DAEMONS";)
```

### 8.4 Self-service ACIs

Registration (§7.5, `protect --keytab/--file`) arrives as the
principal itself, proxied by the daemon's delegated ticket, and must be
allowed on the caller's **own** entry:

```
# on cn=accounts,$SUFFIX:
aci: (target = "ldap:///cn=*,cn=accounts,$SUFFIX")
  (targetfilter = "(objectClass=ipaKUPrincipalEscrow)")
  (targetattr = "ipaKUEscrowBinding || ipaKUEscrowFileBinding")
  (version 3.0; acl "principals register their own escrow bindings";
  allow (write)
  userdn = "ldap:///self";)
```

Any authenticated user may add an approval request and read the pending
ones. A forged entry is harmless: before acting, a workflow opens the
sealed request again and compares it with the entry and with what it is
about to do.

```
# on cn=approvals,cn=kuipa,cn=etc,$SUFFIX:
aci: (targetattr = "objectClass || cn || ipaKUApprovalKind ||
                 ipaKUApprovalRequester || ipaKUApprovalSeal ||
                 ipaKUApprovalRelease || ipaKUApprovalSealed ||
                 ipaKUApprovalData")
  (version 3.0; acl "users add and read approval requests";
  allow (add, read, search, compare)
  userdn = "ldap:///all";)
```

Staging will run as the admin who stages (`host-add --stage`, not
implemented yet), which is an authorisation decision, not self-service: it
is to be a framework permission (§8.6), not a raw ACI, so administrators
can delegate it to helpdesk without touching `cn=etc`.

### 8.5 Read posture

FreeIPA's default "Enable Anonymous access" ACI exposes a fixed list of
common attributes; none of the `ipaKU*` attributes are in it, so a kuipa
attribute is readable only where an ACI above or a permission of §8.6 says
so:

* **Seal subtree** (`cn=seals` and children): the raw ACIs let only the
  daemons read it — seal entries carry sealed session keys and
  per-device public keys, and the owner's access path is the protocol,
  not the directory. Seal administrators read six attributes of a seal
  through a permission (§8.6): `cn`, `objectClass`, owner, name, state
  and policy. The keys, devices, members, deposits and releases stay with
  the daemons.
* **Approval requests**: every authenticated user reads them (§8.4),
  including `ipaKUApprovalData`, the request in the clear.
* **Device escrow** (`ipaKUDeviceEscrow` on user entries): daemon-only;
  the values are sealed to device keys, but they are nobody else's
  business either.
* **Binding hashes, staging, voucher salts, leases** on principal
  entries: daemon-only reads suffice today. If the framework grows
  `host-find`-style display of escrow state, it should come as a read
  permission granted to a privilege, never as a subtree-wide
  authenticated-read ACI.

### 8.6 FreeIPA permissions (framework layer)

Administrator-facing access is granted with managed permissions, so it can
be delegated through roles instead of editing ACIs. FreeIPA defines these
in `ipaserver/plugins/seal.py`, for the `KUIPA Seal Administrators`
privilege:

| permission | on | rights | attributes |
|---|---|---|---|
| `System: Read kuipa Seals` | `ipaKUSeal` entries in `cn=seals,cn=kuipa,cn=etc` | read, search, compare | `cn`, `objectClass`, `ipaKUSealOwner`, `ipaKUSealName`, `ipaKUSealState`, `ipaKUSealPolicy` |
| `System: Read kuipa Seal Limits` | `cn=seal-limits,cn=kuipa,cn=etc` | read, search, compare | `cn`, `objectClass`, `ipaKUSealLimits` |
| `System: Modify kuipa Seal Limits` | `cn=seal-limits,cn=kuipa,cn=etc` | write | `ipaKUSealLimits` |

There is no permission to write a seal: `ipa seal-revoke` asks the daemon,
which checks the privilege itself and logs the revocation.

`ipaKUApprovalSeal` is part of the existing read and modify permissions of
the entries it can gate: `System: Read CAs` and `System: Modify CA`,
`System: Read Certificate Profiles` and `System: Modify Certificate
Profile`, `System: Read Vaults` and `System: Modify Vaults`.

Not implemented yet:

* a permission for the other realm settings, `ipaKURecovery`,
  `ipaKUVouchers` and `ipaKUSignPolicy`;
* a permission to stage hosts, writing `ipaKUStaged` and
  `krbPrincipalExpiration`, for `host-add --stage`.

The raw daemon ACIs of §8.3 stay out of the permission framework
deliberately: they are infrastructure, installed and upgraded by the
server packages (as Custodia's and Dogtag's are), not delegatable
administrator surface.

### 8.7 Prerequisite outside the directory

The Kerberos half of "the daemon acts for callers" is not an ACI at
all: the servicedelegation rule of `docs/src/realm/deploy.md`
(`ipa-ku/<server>` → target `kuipa-ldap` → `ldap/<fqdn>`) is what
lets the daemon obtain the proxied ticket an LDAP SASL GSSAPI bind
accepts. The ACIs in §8.4 then see the *caller's* identity. Without
the rule, Kerberos joins and registrations fail closed before any
directory check runs.

The second rule lets the IPA API call kuipad as the user who runs an `ipa`
command, for `seal-revoke` and `approval-*`. Each server's installer adds
its own principals to these entries:

```
dn: cn=kuipa,cn=s4u2proxy,cn=etc,$SUFFIX
objectClass: ipaKrb5DelegationACL
objectClass: groupOfPrincipals
objectClass: top
cn: kuipa
memberPrincipal: ipa-ku/$FQDN@$REALM
ipaAllowedTarget: cn=kuipa-ldap,cn=s4u2proxy,cn=etc,$SUFFIX

dn: cn=kuipa-ldap,cn=s4u2proxy,cn=etc,$SUFFIX
objectClass: groupOfPrincipals
objectClass: top
cn: kuipa-ldap
memberPrincipal: ldap/$FQDN@$REALM

dn: cn=kuipa-http-targets,cn=s4u2proxy,cn=etc,$SUFFIX
objectClass: groupOfPrincipals
objectClass: top
cn: kuipa-http-targets
memberPrincipal: ipa-ku/$FQDN@$REALM

# added to the existing entry:
dn: cn=ipa-http-delegation,cn=s4u2proxy,cn=etc,$SUFFIX
ipaAllowedTarget: cn=kuipa-http-targets,cn=s4u2proxy,cn=etc,$SUFFIX
```

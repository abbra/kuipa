# Voucher hardening plan

Keep the salted external-μ voucher format and stock ML-DSA signing service. The issuer authorizes a count, not the contents of a blinded request. The realm must decide whether the verified key may authorize these claims. Scope: voucher issuance, redemption and recovery; not a new signature scheme.

## 1. Bound the authority of each issuer key

Start in [`voucher_join`, `spend_for_peer`, and `voucher_lease`](../crates/kuipa-enroll/src/server.rs). Today `voucher_join` verifies the voucher before reserving its salt. `voucher_lease` applies the realm cap to positive leases, but zero explicitly means an unleased host. A cap alone cannot express “CI hosts must expire.”

- Associate redemption policy with the **verified key thumbprint**, under realm administrator control. Give differently trusted provisioners different keys; redemption cannot distinguish provisioners sharing a key. Start with one real CI profile: permitted DNS subtree and host groups, required host-key binding, maximum signed validity interval, and mandatory positive lease bounded by both key and realm caps. Define empty group and DNS label-boundary semantics explicitly.
- Apply one claim-policy decision before any local or forwarded spend. The home checks the same signed claims before recording a peer spend; only the redeemer checks the actual enrollment key against the binding. Keep authorized cleanup separate from authorization for a new spend.
- Acceptance: an allowed voucher enrolls locally and through a peer. Correctly signed vouchers outside each limit (including zero lease, absent binding, a suffix lookalike and a privileged group) create no host, group membership or spent record. An unavailable or malformed required policy fails closed.

## 2. Establish single use under failure

Extend the existing [voucher integration tests](../crates/kuipa-tools/tests/voucher.rs) and [spend model](../contrib/tamarin/peer-voucher-spent.spthy) rather than adding another redemption mechanism. Cover concurrent local/peer claims, lost acknowledgement, delayed or repeated release after a retry by the same redeemer, ambiguous host creation, host deletion, and home-server outage. Exercise the decisive race with two directory replicas, not just an in-memory spender.

- Acceptance: at most one successful enrollment per salt, including after host deletion; an old release cannot free a later reservation. Unknown host-creation outcomes stay spent. Home unavailable means no enrollment, never local fallback. If the current protocol cannot distinguish release attempts, prefer retaining the spend and reissuing over unsafe rollback.

## 3. Protect issuance and delivery

- Make bound vouchers the normal provisioning workflow. Generate the ephemeral private key on the destination host and authenticate its public key before requesting the voucher. Retain bearer issuance only for explicitly authorized profiles. Test that substituting the enrollment key yields no keytab and does not consume an otherwise valid voucher at an honest redeemer.
- Inspect quota reservation, locking and durability at the issuer. Test parallel signing at the last quota slot, process termination across reservation/signature delivery, and restart. Acceptance: no more usable signatures than authorized; a lost response may consume a slot. Use one authoritative quota state per signing key; exclude old copies and backups from active signing. Keep voucher keys purpose-specific and restrict signing access independently of private-key export.

## 4. Roll out and rehearse recovery

- Inventory current keys, unspent vouchers, bearer deployments and intentionally unleased hosts. Install explicit policies preserving intended legacy uses, deploy enforcement on **every** redeeming and home server, then enable restricted keys. An older accepting replica is not a safe fallback. Verify stale replicas cannot serve after withdrawal before declaring revocation complete.
- Drill issuer compromise and restoration of stale quota or spent state. Disable affected signing/redemption until authoritative state is recovered, or withdraw affected keys realm-wide and reissue under fresh keys. Review hosts already enrolled; key withdrawal does not revoke their credentials. Do not retry an uncertain redemption by clearing its spent record manually.
- Record key thumbprint, outcome and refusal category; exclude raw vouchers, external μ, private keys and keytabs. Alert on repeated policy refusals and spends without completed enrollment. Document that a compromised realm member can burn a voucher and that message hiding is not unlinkability.
- Release gate: a mixed-version rollout, key withdrawal and stale-backup drill demonstrate fail-closed behavior; record the actual provider certificates and approved configurations for requester SHAKE256 and issuer external-μ SigGen. Update [the voucher design and operator workflow](DESIGN.md#9-vouchers) with the verified behavior.

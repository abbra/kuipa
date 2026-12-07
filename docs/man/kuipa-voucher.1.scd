KUIPA-VOUCHER(1) "kuipa" "User Commands"

# NAME

kuipa-voucher - issue enrollment vouchers with blind signatures

# SYNOPSIS

*kuipa-voucher* _command_ [_flags_]

# DESCRIPTION

*kuipa-voucher* issues single-use enrollment vouchers for *kuipa*(1).
The provisioner blinds a voucher request for one host; the issuer signs
the blinded request with a post-quantum (ML-DSA) blind-signature key:
it sees neither the voucher's claims nor the secret the host will prove. The
host enrolls with the finished voucher using the *--voucher-file* flag
of *kuipa*(1).

Generate the ephemeral private key on the destination host with *kuipa
voucher-key* and authenticate its printed binding before requesting a voucher.
The voucher works only with that key. *--bearer* permits an unbound voucher
only when the realm's profile explicitly authorizes bearer issuance.

The issuer's public JWK must be accepted on the servers first:
*kuipad*(8) *add-voucher-key*.

# ISSUER COMMANDS

## keygen --key _FILE_ [--alg _ALG_]

Write a new voucher key and print its public JWK, for *kuipad*(8)'s
*add-voucher-key*.  _ALG_ is *ml-dsa-44*, *ml-dsa-65* (default) or
*ml-dsa-87*.

## quota --quota _FILE_ --limit _N_

Set how many vouchers may be issued in all.  *sign* counts against the
quota file. Use one authoritative quota file per signing key and restrict
access to both files and the signing operation. Never run old issuers or
activate copies or backups of the quota alongside the authoritative state.
Stop all issuers before upgrading: older versions lock the quota file itself.
Do not delete or replace the quota file or its *.lock* file while in use.
After loss or restoration of uncertain quota state, disable the key until
the authoritative state is recovered, or withdraw it and use a fresh key.
The filesystem must provide durable local file and directory sync and locking.
A failed or lost response may consume a quota slot.

## sign --key _FILE_ --quota _FILE_

Count, then sign the blinded request on standard input; print the
response for *finish*.

# PROVISIONER COMMANDS

## request --public _FILE_ --realm _REALM_ --fqdn _FQDN_ --server _FQDN_ [_flags_]

Blind a voucher for one host; print the request for *sign*.

*--public* _FILE_
	The issuer's public JWK (printed by *keygen*).

*--realm* _REALM_
	The realm the voucher admits a host to.

*--fqdn* _FQDN_
	The host the voucher admits.

*--server* _FQDN_
	The IPA server that owns the voucher's single use. Any server
	can take the join, but it asks this one to record the voucher as
	spent, so the voucher can be redeemed only while this server is
	up and a member of the realm.

*--hostgroup* _GROUP_
	Only hosts of this IPA host group.

*--days* _N_
	Days the voucher is valid (default 7), counted from 300 seconds before
	it is issued to allow clock skew; the signed interval is exactly this
	long, which is what a realm profile's *max_validity* limits.

*--lease-hours* _N_
	The host lives _N_ hours from its join: the KDC issues it no
	ticket after that, and the realm removes it an hour later. The
	realm caps the lease (*max_lease* in *ipaKUVouchers*, default 7
	days) and refuses a longer one at the join. For CI runners.

*--binding* _BASE64_
	Binding from *kuipa voucher-key*, base64; the voucher then
	works only with that host's ephemeral key. Authenticate this value
	before using it.

*--bearer*
	Request an unbound voucher, only for an explicitly authorized profile;
	mutually exclusive with *--binding*.

*--state* _FILE_
	State file *finish* needs: the unblinding is kept there, not on
	the issuer.

## finish --state _FILE_

Unblind the response on standard input; print the voucher.

# ANYONE

## show

Print the claims of the voucher on standard input, as JSON.

# EXIT STATUS

*0*	Success.

*1*	Error.

*2*	Usage error.

# EXAMPLES

Issuer, once:

	kuipa-voucher keygen --key voucher.jwk > voucher.pub
	kuipa-voucher quota --quota voucher.quota --limit 100
	kuipad add-voucher-key --file voucher.pub

Issue one voucher for one host:

	# on the host: the ephemeral key and its binding
	kuipa voucher-key --out eph.key
	# authenticate the binding received from this host
	# provisioner: blind the request
	kuipa-voucher request --public voucher.pub --realm EXAMPLE.TEST --fqdn web1.example.test --server ipa1.example.test --binding <BINDING> --state st.json > req
	# issuer: sign it
	kuipa-voucher sign --key voucher.jwk --quota voucher.quota < req > resp
	# provisioner: unblind and hand over the voucher
	kuipa-voucher finish --state st.json < resp > voucher

Enroll with it:

	kuipa enroll --voucher-file voucher --ephemeral-key eph.key

# SEE ALSO

*kuipa*(1), *kuipad*(8)

# AUTHORS

The kuipa project contributors.

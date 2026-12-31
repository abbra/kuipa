#!/bin/bash
# Run as a regular user with systemd-userdbd and MIT krb5 1.22+.
# Build kuipad and kuipa-tools first. No IPA, root or system changes.
set -euo pipefail
umask 077
bin=${1:-target/debug}
user=$(id -un)
(( EUID >= 1000 && EUID != 65534 )) || { echo 'Run as a regular UNIX user' >&2; exit 1; }
d=$(mktemp -d "${TMPDIR:-$HOME/tmp}/kuipa-local.XXXXXXXX")
cleanup() {
    if [[ -n ${daemon:-} ]]; then kill "$daemon" 2>/dev/null || :; fi
    if [[ -n ${kdc:-} ]]; then kill "$kdc" 2>/dev/null || :; fi
    wait || :
    rm -rf -- "$d"
}
trap cleanup EXIT
export KUIPA_REALM=LOCAL.TEST KUIPA_ROOT=$d KUIPA_USER_DIR=$d/user KUIPA_RUNTIME_DIR=$d/runtime
export KUIPA_CONFIG_DIR=$d/public KUIPA_STATE_DIR=$d/state
export KRB5_CONFIG=$d/krb5.conf KRB5_KDC_PROFILE=$d/kdc.conf KRB5CCNAME=FILE:$d/ccache KRB5RCACHEDIR=$d
server=test.localkdc.site
principal=ipa-ku/$server@$KUIPA_REALM
public=$KUIPA_CONFIG_DIR/$KUIPA_REALM
state=$KUIPA_STATE_DIR/$KUIPA_REALM
mkdir -p "$public" "$state"
cat > "$KRB5_CONFIG" <<EOF
[libdefaults]
 default_realm = OTHER.TEST
 dns_lookup_kdc = false
 rdns = false
[realms]
 LOCAL.TEST = {
  kdc = $d/kdc.sock
 }
EOF
cat > "$KRB5_KDC_PROFILE" <<EOF
[kdcdefaults]
 kdc_listen = $d/kdc.sock
 kdc_tcp_listen = ""
[realms]
 LOCAL.TEST = {
  database_name = $d/db
  key_stash_file = $d/stash
  kdc_listen = $d/kdc.sock
  kdc_tcp_listen = ""
  supported_enctypes = aes256-cts-hmac-sha384-192:normal aes128-cts-hmac-sha256-128:normal
 }
[logging]
 kdc = FILE:$d/kdc.log
EOF
kdb5_util -r LOCAL.TEST create -s -P ephemeral
for service in "$principal" "$user@LOCAL.TEST"; do
    kadmin.local -r LOCAL.TEST addprinc -randkey "$service"
done
kadmin.local -r LOCAL.TEST ktadd -norandkey -k "$d/server.kt" "$principal"
kadmin.local -r LOCAL.TEST ktadd -norandkey -k "$d/user.kt" "$user@LOCAL.TEST"
krb5kdc -n -r LOCAL.TEST & kdc=$!
cat > "$d/config" <<EOF
{"realm":"LOCAL.TEST","domain":"localkdc.site","server":"$server","principal":"$principal",
 "service":"ipa-ku@$server","keytab":"$d/server.kt","key_dir":"$d/keys","listen":"unix:$d/ku.sock","local":{}}
EOF
cat > "$public/realm.json" <<EOF
{"realm":"LOCAL.TEST","fqdn":"$server","servers":["$server"],"endpoint":"unix:$d/ku.sock"}
EOF
cp "$public/realm.json" "$state/state.json"
# .protection must exist before generation: the daemon's local gate rejects
# generation without an independently provisioned protection state.
mkdir -p "$d/keys"
printf 'plaintext\n' > "$d/keys/.protection"
sed -i 's/"local":{}/"local":{"allow_plaintext_keys":true}/' "$d/config"
"$bin/kuipad" generate-keys --config "$d/config" > "$public/ku-anchors"
thp=$("$bin/kuipad" tang-keygen --config "$d/config")
start() {
    "$bin/kuipad" serve --config "$d/config" & daemon=$!
    curl -fsS --retry 5 --retry-all-errors --retry-delay 1 --unix-socket "$d/ku.sock" http://localhost/ipa/ku/tang/adv > /dev/null
}
start
# Exercise the exact socket allowed in Clevis metadata, in a private /run.
if command -v bwrap >/dev/null; then
    tang() {
        bwrap --ro-bind / / --tmpfs /run --ro-bind "$d/ku.sock" /run/kuipad-local.sock "$bin/tang-pqc" "$@"
    }
    printf token | tang encrypt "{\"url\":\"unix:/run/kuipad-local.sock\",\"thp\":\"$thp\"}" > "$d/jwe"
    [[ $(tang decrypt < "$d/jwe") == token ]]
fi
kinit -kt "$d/user.kt" "$user@LOCAL.TEST"
"$bin/kuipa" seal create demo --require device
printf '%s\n' 'local device test password' > "$d/pass"
"$bin/kuipa" seal device add demo --passphrase-file "$d/pass"
printf 'local secret' > "$d/file"
"$bin/kuipa" seal file demo "$d/file"
cp "$d/file" "$d/file2"
"$bin/kuipa" protect --file "$d/file2" --keytab "$d/user.kt"
"$bin/kuipa" protect --keytab "$d/user.kt"
kill "$daemon"; wait "$daemon" || :; unset daemon
start
KRB5CCNAME=FILE:$d/empty "$bin/kuipa" seal open "$d/file.sealed" --passphrase-file "$d/pass" --out "$d/result"
cmp "$d/file" "$d/result"
rm -- "$(readlink "$d/file2")" "$(readlink "$d/user.kt")"
"$bin/kuipa-unseal" --all
cmp "$d/file" "$d/file2"
"$bin/kuipa" unprotect --keytab "$d/user.kt"
"$bin/kuipa" unprotect --file "$d/file2"
"$bin/kuipa" seal revoke demo
if "$bin/kuipa" seal open "$d/file.sealed" --passphrase-file "$d/pass" --out "$d/denied"; then
    echo 'Revoked seal opened' >&2; exit 1
fi
# Direct clients must not evade the source bucket by changing proxy headers.
for i in {1..65}; do
    code=$(curl -sS -o /dev/null -w '%{http_code}' --unix-socket "$d/ku.sock" -H "X-Forwarded-For: 192.0.2.$i" http://localhost/ipa/ku/adv)
    [[ $code != 429 ]] || break
done
[[ $code == 429 ]]

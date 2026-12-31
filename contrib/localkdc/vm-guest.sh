#!/bin/bash
# The guest side of vm-test.sh: root on a disposable VM, never a real host.
set -Eeuo pipefail
umask 077
mkdir -p ~/tmp
export TMPDIR=~/tmp
keys=/var/lib/kuipad-local
config=/etc/kuipa/kuipad-local.json
trap 'echo "FAILED at line $LINENO: $BASH_COMMAND" >&2; journalctl -u kuipad-local -n 20 --no-pager -o cat >&2' ERR
pass() { echo "PASS $*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
if [[ -r /etc/localkdc/realm ]]; then
    KUIPA_REALM=$(</etc/localkdc/realm)
    export KUIPA_REALM
    service=HTTP/$(hostname --short).localkdc.site@$KUIPA_REALM
fi
as() {
    (cd "/home/$1" && runuser -u "$1" -- env HOME="/home/$1" KRB5CCNAME="FILE:/home/$1/cc" "${@:2}")
}
# The command must fail, and say why.
refused() {
    local out
    if out=$("${@:2}" 2>&1); then die "unexpected success: ${*:2}"; fi
    [[ $out == *"$1"* ]] || die "expected '$1' from: ${*:2}: $out"
}
configure() {
    jq "$1" "$config" > ~/config
    cat ~/config > "$config"
    systemctl restart kuipad-local.service
}
# "false 1 0": retired, escrowed device keys, file bindings.
escrow() {
    jq -r "select(.principal == \"$1\") | \"\(.retired) \(.devices | length) \(.files | length)\"" "$keys"/local/principal-*.json
}
# No ticket: only the device key and the running server.
reopen() {
    rm -f /home/alice/opened
    as alice env KRB5CCNAME=FILE:/nonexistent kuipa seal open file.sealed --passphrase-file pass --out opened
    cmp /home/alice/file /home/alice/opened
}
pinned() {
    [[ $(/usr/libexec/kuipad anchor --config "$config") == "$(cat "/etc/kuipa/realms/$KUIPA_REALM/ku-anchors")" ]]
}

setup() { # tpm2|plaintext
    [[ $(getenforce) == Enforcing ]]
    (umask 022; dnf -qy install localkdc localkdc-selinux sssd-proxy sssd-krb5 krb5-pkinit krb5-server \
        policycoreutils audit libfido2 openldap jq tpm2-tools)
    cd ~/pkg
    sha256sum -c --quiet ../sha256
    install -m 0755 kuipad kuipa-unseal /usr/libexec/
    install -m 0755 kuipa tang-pqc /usr/bin/
    install -m 0755 kuipa-local-setup /usr/sbin/
    install -m 0644 ./*.service ./*.socket /usr/lib/systemd/system/
    systemctl daemon-reload
    semodule -i kuipad.pp vm-localkdc.cil
    restorecon /usr/libexec/{kuipad,kuipa-unseal} /usr/bin/{kuipa,tang-pqc} /usr/sbin/kuipa-local-setup
    # The default KCM cache can fail in the middle of the setup.
    (umask 022; KRB5CCNAME=FILE:/run/setup.cc lkdcctl setup)
    restorecon -R /var/kerberos/localkdc
    systemctl restart localkdc.service localkdc-pam-auth.socket

    kuipa-local-setup /run/backup.tar
    KUIPA_REALM=$(</etc/localkdc/realm)
    [[ $(<"$keys/.protection") == "$1" ]] || die "keys are not $1"
    [[ $(tar -xOf /run/backup.tar ./.protection) == plaintext ]]
    [[ $(tar -xOf /run/backup.tar ./anchor.jwk) == '{'* ]] || die 'the backup is sealed'
    pinned
    pass "setup with $1 keys"
}

check() {
    # No supplementary groups: userdb answers NoRecordFound for them.
    for user in alice bob; do
        useradd -m "$user"
        openssl rand -hex 18 > ~/password
        echo "$user:$(<~/password)" | chpasswd
        as "$user" timeout 20 lkdcctl kinit "$user" < ~/password
        as "$user" sh -c 'umask 077; openssl rand -hex 12 > pass; openssl rand 64 > file'
    done
    as alice kuipa seal create team --require device
    as alice kuipa seal device add team --passphrase-file pass
    as alice kuipa seal share team --group bob
    as bob kuipa seal device add "alice@$KUIPA_REALM/team" --passphrase-file pass
    as alice kuipa seal share team --user bob
    as alice kuipa seal file team file
    as alice kuipa seal recovery-code --passphrase-file pass > /dev/null
    reopen
    pass 'sharing with a primary group, device-only open'

    as bob kuipa seal create other --require device
    as bob kuipa seal share other --user alice
    sleep 30 # refill the rate limit
    local jobs=() job user
    for _ in {1..6}; do
        for user in alice bob; do
            as "$user" kuipa seal list > /dev/null & jobs+=($!)
        done
    done
    as alice kuipa seal policy team --require device --max-unlocks 50 & jobs+=($!)
    as bob kuipa seal policy other --require device --max-unlocks 50 & jobs+=($!)
    for job in "${jobs[@]}"; do wait "$job"; done
    pass 'overlapping requests of users who share with each other'

    local uid
    uid=$(id -u alice)
    userdel alice
    sleep 3 # userdb answers are cached for 2 s
    refused 'policy refused' setpriv --reuid "$uid" --regid "$uid" --clear-groups \
        env HOME=/home/alice KRB5CCNAME=FILE:/nonexistent \
        kuipa seal open /home/alice/file.sealed --passphrase-file /home/alice/pass --out /home/alice/denied
    [[ $(escrow "alice@$KUIPA_REALM") == 'false 1 0' ]] || die 'a missing account lost its escrow'
    useradd -M -u "$uid" alice
    sleep 3
    reopen
    pass 'a missing account is denied but keeps its escrow'

    # lkdcctl setup made this principal.
    lkdcctl kadmin ktadd -norandkey -k ~/http.kt "$service"
    openssl rand 64 > ~/secret
    cp ~/secret ~/app
    configure ".local.services = [\"$service\"]"
    kuipa protect --file ~/app --keytab ~/http.kt
    rm "$(readlink ~/app)"
    configure '.local.services = []'
    refused 'no server could unseal' /usr/libexec/kuipa-unseal --client-realm "$KUIPA_REALM" --all
    [[ $(escrow "$service") == 'false 0 1' ]] || die 'a removed service lost its escrow'
    configure ".local.services = [\"$service\"]"
    /usr/libexec/kuipa-unseal --client-realm "$KUIPA_REALM" --all
    cmp ~/app ~/secret
    pass 'a removed service is denied but keeps its escrow'

    install -o bob -g bob -m 0600 ~/http.kt /home/bob/http.kt
    as_service() { as bob env KRB5CCNAME=FILE:/home/bob/service "$@"; }
    as_service kinit -kt http.kt "$service"
    refused 'refused the request' as_service kuipa seal list
    configure ".local.service_uids = {\"$service\": [$(id -u bob)]}"
    as_service kuipa seal list
    pass 'service_uids admits only the listed UID'

    refused 'lock acquisition failed' /usr/libexec/kuipad retire-local --principal "bob@$KUIPA_REALM" --config "$config"
    systemctl stop kuipad-local.socket kuipad-local.service
    /usr/libexec/kuipad retire-local --principal "bob@$KUIPA_REALM" --config "$config"
    mv "$keys/.protection" ~/protection
    refused '.protection: No such file' /usr/libexec/kuipad anchor --config "$config"
    cp ~/protection "$keys/.protection"
    restorecon "$keys/.protection"
    systemctl start kuipad-local.socket
    refused 'refused the request' as bob kuipa seal list
    reopen
    pass 'retire-local, and no start without .protection'
    denials
}

# Lose the TPM, then restore the backup on stdin as deploy.md describes.
recover() {
    systemctl stop kuipad-local.socket kuipad-local.service
    tpm2_clear -c p || tpm2_clear
    refused 'unseal' /usr/libexec/kuipad anchor --config "$config"
    mkdir /run/restore
    tar -C /run/restore -xf -
    (cd /run/restore && find . -name '*.jwk' -exec install -m 0600 {} "$keys/{}" \;)
    rm -r /run/restore "$keys/.tpm2"
    refused 'does not match the keys' /usr/libexec/kuipad anchor --config "$config"
    echo plaintext > "$keys/.protection"
    restorecon -R "$keys"
    jq '.local.allow_plaintext_keys = true' "$config" > ~/config
    cat ~/config > "$config"
    systemctl start kuipad-local.socket
    pinned
    reopen
    pass 'recovery from the backup after TPM loss'
    denials
}

denials() {
    if ausearch -m AVC -ts boot --raw 2>/dev/null | grep kuipad_t; then die 'SELinux denied kuipad'; fi
    pass 'no SELinux denials'
}

case $1 in
    setup | check | recover) "$@" ;;
    reopen) reopen; pass 'device-only open after a reboot' ;;
    *) echo "Usage: $0 setup tpm2|plaintext | check | reopen | recover" >&2; exit 2 ;;
esac

#!/bin/bash
# Test the working tree with the real localkdc on two qemu VMs (vm.yaml), one
# with a TPM.  Copies binaries, units and SELinux policy: not a package test.
#
#   contrib/localkdc/vm-test.sh [WORKDIR]
#
# Run on Fedora 45, as the VMs do, with /dev/kvm, qemu, swtpm, edk2-ovmf and
# selinux-policy-devel.  FREEIPA_ENV names ci-freeipa's env/freeipa-env
# (default: in a checkout next to this one).  KEEP=1 leaves the VMs running.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
cli=${FREEIPA_ENV:-../ci-freeipa/env/freeipa-env}
preset=contrib/localkdc/vm.yaml
[[ -x $cli ]] || { echo "no $cli: set FREEIPA_ENV" >&2; exit 1; }
mkdir -p "${1:-$HOME/tmp}"
work=$(realpath "${1:-$(mktemp -d "$HOME/tmp/kuipa-localkdc.XXXXXXXX")}")
pkg=$work/pkg
if [[ -e $work/env || -e $pkg ]]; then echo "$work is already in use" >&2; exit 1; fi
guest() { ssh -F "$work/env/inner/ssh_config" "$1.ipa.test" "${@:2}"; }
finish() {
    status=$?
    rm -f "$work/backup.tar"
    echo "== exit $status, logs in $work"
    if [[ -n ${KEEP:-} ]]; then
        echo "VMs kept: ssh -F $work/env/inner/ssh_config master1.ipa.test"
        echo "Remove them: $cli down $preset --workdir $work/env"
    else
        "$cli" down "$preset" --workdir "$work/env" > "$work/down.log" 2>&1 || echo "down failed: $work/down.log" >&2
    fi
}

cargo build -p kuipad -p kuipa-tools -p tang-pqc-clevis
mkdir "$pkg"
for bin in kuipad kuipa kuipa-unseal tang-pqc; do
    strip -o "$pkg/$bin" "${CARGO_TARGET_DIR:-target}/debug/$bin"
done
cp contrib/localkdc/{kuipa-local-setup,*.service,*.socket,vm-guest.sh,vm-localkdc.cil} contrib/selinux/kuipad.* "$pkg"
make -s -C "$pkg" -f /usr/share/selinux/devel/Makefile kuipad.pp
rm -rf "$pkg/tmp"
(cd "$pkg" && sha256sum -- * > ../sha256)

trap finish EXIT
"$cli" up "$preset" --workdir "$work/env" 2>&1 | tee "$work/up.log"

# Run a phase of vm-guest.sh, which stops at the first failure.
phase() {
    echo "== $1: ${*:2}"
    guest "$1" /root/pkg/vm-guest.sh "${@:2}" 2>&1 | tee "$work/$1-$2.log"
}
for host in master1:tpm2 client1:plaintext; do
    tar -C "$work" -cf - pkg sha256 | guest "${host%:*}" 'tar -C /root --no-same-owner -xf -'
    phase "${host%:*}" setup "${host#*:}"
    phase "${host%:*}" check
done

# The offline medium.  /run, where setup left it, does not survive the reboot.
guest master1 cat /run/backup.tar > "$work/backup.tar"
boot=$(guest master1 cat /proc/sys/kernel/random/boot_id)
guest master1 systemctl reboot || :
for _ in {1..60}; do
    sleep 3
    now=$(guest master1 -o ConnectTimeout=5 cat /proc/sys/kernel/random/boot_id 2>/dev/null) || continue
    [[ $now == "$boot" ]] || break
done
[[ -n ${now:-} && $now != "$boot" ]] || { echo 'master1 did not reboot' >&2; exit 1; }
phase master1 reopen
phase master1 recover < "$work/backup.tar"
echo '== all passed'

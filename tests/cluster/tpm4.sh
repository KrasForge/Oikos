#!/usr/bin/env bash
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
install() { :; }
start_talos || fail=1
for n in controlplane-1 worker-1; do echo "#### $n"; sudo head -c 600 "$work/talos/oikos/oikos-$n-tpm/swtpm.log"; sudo python3 tests/lib/tpmlog.py "$work/talos/oikos/oikos-$n-tpm/swtpm.log"
sudo grep -aE 'BdsDxe|nroll|SecureBoot|Linux version|starting qemu|starting /|swtpm|digest does not match|encrypted volume|install' "$work/talos/oikos/oikos-$n.log" | cut -c1-260 | uniq | head -60; done
finish

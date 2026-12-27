#!/bin/sh
# Prints this server's SSH fingerprint and basic facts, for comparison with a decoy
# (decoy_check.py compare). Port 22 of the prod VM is closed to the outside, so this runs on the
# VM itself, through the Azure control plane, and connects to its own sshd:
#   az vm run-command invoke -g <rg> -n vm-prod-web --command-id RunShellScript \
#     --scripts "@infra/checks/ssh_facts.sh" --query "value[0].message" -o tsv > prod.txt
# It changes nothing: it stops after the server lists its login methods. Output is kept short
# because run-command returns only the last 4 KB.
. /etc/os-release
echo "fact os: $PRETTY_NAME"
echo "fact kernel: $(uname -r)"
echo "fact cpu: $(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)"
echo "fact cpus: $(nproc)"
echo "fact memory GiB: $(awk '/^MemTotal/ {printf "%.1f", $2 / 1048576}' /proc/meminfo)"
ssh -vv -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -p "${1:-22}" probe@127.0.0.1 true 2>&1 </dev/null |
  sed -n '/remote software version/p; /peer server KEXINIT/,/compression stoc/p; /can continue/p'

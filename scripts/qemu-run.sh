#!/usr/bin/env bash
# Boot a mkqnximage-built QNX 8.0 x86_64 image under QEMU without root.
# Uses QEMU user-mode networking with SSH forwarded to localhost:<port>,
# so no bridge / sudo / dnsmasq setup is needed (unlike mkqnximage --run).
#
#   scripts/qemu-run.sh <image-dir> [ssh-port] [serial-port]
#
# The VM runs in the background; its serial console is reachable with
#   nc 127.0.0.1 <serial-port>     (default 5555)
# and its pid is written to <image-dir>/output/qemu.pid.
set -euo pipefail
IMG=${1:?usage: qemu-run.sh <image-dir> [ssh-port] [serial-port]}
SSH_PORT=${2:-2222}
SERIAL_PORT=${3:-5555}
cd "$IMG"

# shellcheck disable=SC1091
source output/options
if [ -f output/qemu.pid ] && kill -0 "$(cat output/qemu.pid)" 2>/dev/null; then
  echo "VM already running (pid $(cat output/qemu.pid))"; exit 0
fi

ACCEL=(-cpu max)
if [ -w /dev/kvm ]; then ACCEL=(-enable-kvm -cpu host); else
  echo "warning: /dev/kvm not writable, falling back to slow TCG emulation" >&2; fi

qemu-system-x86_64 \
  -smp "$OPT_CPU" -m "$OPT_RAM" "${ACCEL[@]}" \
  -kernel output/ifs.bin \
  -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$SSH_PORT"-:22 \
  -device virtio-net-pci,netdev=net0,mac="$OPT_MACADDR" \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -display none -serial telnet:127.0.0.1:"$SERIAL_PORT",server,nowait \
  -pidfile output/qemu.pid -daemonize

echo "QNX VM started: ssh -p $SSH_PORT root@127.0.0.1   (serial: nc 127.0.0.1 $SERIAL_PORT)"

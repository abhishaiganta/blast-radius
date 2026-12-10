# Shared helpers for Blast Radius scripts.  source this; needs qnxsdp-env.sh.
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=6 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o LogLevel=ERROR"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

br_quiet() { grep -v -E "post-quantum|store now|openssh.com/pq|may need to be upgraded|Permanently added|WARNING: connection"; }

# boot an image dir on given ssh/serial ports, wait for ssh
br_boot() {  # dir sshport serialport
  local dir=$1 sp=$2 se=$3
  [ -f "$dir/output/qemu.pid" ] && kill "$(cat "$dir/output/qemu.pid")" 2>/dev/null || true
  bash "$REPO/scripts/qemu-run.sh" "$dir" "$sp" "$se" >/dev/null
  local i
  for i in $(seq 1 50); do
    ssh $SSHO -p "$sp" root@127.0.0.1 true 2>/dev/null && return 0
    sleep 2
  done
  echo "boot failed for $dir on port $sp" >&2; return 1
}

br_stop() { local dir=$1; [ -f "$dir/output/qemu.pid" ] && kill "$(cat "$dir/output/qemu.pid")" 2>/dev/null || true; }

# cross-compile the target binaries once into $1
br_build_targets() {  # outdir
  local out=$1; mkdir -p "$out"
  qcc -Vgcc_ntox86_64 -O2 -o "$out/br-probe"  "$REPO/target/probes/br_probe.c"
  qcc -Vgcc_ntox86_64 -O2 -o "$out/br-hog"    "$REPO/target/probes/br_hog.c"
  qcc -Vgcc_ntox86_64 -O2 -o "$out/br-victim" "$REPO/target/probes/br_victim.c"
}

# upload the target binaries + guest attack script to a booted VM
br_upload() {  # bindir sshport
  scp $SSHO -P "$2" "$1/br-probe" "$1/br-hog" "$1/br-victim" "$REPO/scripts/attack.sh" \
      root@127.0.0.1:/data/home/qnxuser/ >/dev/null
  ssh $SSHO -p "$2" root@127.0.0.1 'chmod 755 /data/home/qnxuser/br-* /data/home/qnxuser/attack.sh'
}

# run the probe, echo its JSON
br_scan() {  # sshport uid
  ssh $SSHO -p "$1" root@127.0.0.1 "/data/home/qnxuser/br-probe --uid $2" 2>/dev/null
}

# echo the per-beat latency waveform the victim recorded (comma-separated ms).
# Call AFTER br_timing (the VM is up again) and BEFORE br_stop.
br_samples() {  # sshport
  ssh $SSHO -o ConnectTimeout=6 -p "$1" root@127.0.0.1 \
    'cat /data/home/qnxuser/t.samples 2>/dev/null' 2>/dev/null
}

# run the timing attack, echo the victim's result line for the under-attack run.
#
# The stock freeze is strong enough to starve the guest sshd itself -- any SSH
# connected when the priority-63 hog fires gets wedged and does not recover.  So
# the result cannot be read back live.  Instead: fire the attack detached (it
# traps SIGHUP, so the victim finishes and writes its result to t.out on the
# PERSISTENT /data qnx6 partition even after our session dies), wait for it to
# complete on the guest, then REBOOT to a fresh sshd and read t.out off the disk.
# This makes the measurement immune to the very freeze it measures.
br_timing() {  # dir sshport serialport victim_prio hog_prio
  local dir=$1 sp=$2 se=$3 vp=$4 hp=$5 i out=""
  ssh $SSHO -p "$sp" root@127.0.0.1 'rm -f /data/home/qnxuser/t.out /data/home/qnxuser/t.done' 2>/dev/null || true
  # Run the attack in the FOREGROUND of the ssh (no detach race -- attack.sh
  # definitely starts).  On the hardened image there is no freeze, so this returns
  # in ~11s.  On the stock image the freeze wedges the session; timeout tears the
  # ssh down, but attack.sh's `trap '' HUP` keeps the victim alive to finish
  # writing t.out to the persistent /data partition.
  timeout 30 ssh $SSHO -p "$sp" root@127.0.0.1 \
    "cd /data/home/qnxuser && sh attack.sh $vp $hp" 2>/dev/null || true
  # Fast path: if sshd survived (hardened, or stock after the hog released), read
  # the result live.
  for i in $(seq 1 10); do
    out=$(ssh $SSHO -o ConnectTimeout=5 -p "$sp" root@127.0.0.1 \
          'test -f /data/home/qnxuser/t.done && cat /data/home/qnxuser/t.out 2>/dev/null' 2>/dev/null)
    case "$out" in *worst_gap=*) printf '%s' "$out"; return 0;; esac
    sleep 2
  done
  # Slow path: the freeze left sshd wedged -- reboot to a fresh sshd and read
  # t.out straight off the persistent disk.  Immune to the freeze.
  br_stop "$dir"; sleep 2
  br_boot "$dir" "$sp" "$se" >/dev/null || { printf ''; return 1; }
  ssh $SSHO -o ConnectTimeout=6 -p "$sp" root@127.0.0.1 \
    'cat /data/home/qnxuser/t.out 2>/dev/null' 2>/dev/null
}

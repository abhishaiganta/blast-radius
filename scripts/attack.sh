#!/bin/sh
# Guest-side timing attack, run on the QNX target.
#   usage: sh attack.sh <victim_prio> <hog_prio> [workdir]
#
# workdir defaults to /data/home/qnxuser (the standard mkqnximage layout);
# pass a different writable dir to attack an arbitrary image.
#
# The stock freeze is strong enough to starve the guest sshd, which tears down
# the SSH session we launched from. `trap '' HUP` makes this script ignore the
# resulting SIGHUP, and an ignored-signal disposition is inherited across
# fork+exec, so the victim and hog keep running and the victim still writes its
# result to t.out. The host then reads t.out over a fresh connection once the VM
# recovers (~4s after the hog releases). This is why the measurement survives the
# very freeze it is measuring -- `nohup` on QNX is only a shell alias and does not
# apply in a non-interactive ssh command shell.
trap '' HUP
cd "${3:-/data/home/qnxuser}" || exit 1
rm -f t.out t.done t.samples
# t.samples = the real per-beat wake-gap waveform the report plots
./br-victim "$1" 10 7 attack t.samples > t.out 2>&1 &
V=$!
sleep 2
./br-hog 1000 "$2" 4 >/dev/null 2>&1 &
wait "$V"
echo done > t.done

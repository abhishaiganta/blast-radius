#!/usr/bin/env bash
# Blast Radius - full pipeline, one command.
#
#   1. build the STOCK developer image            (mkqnximage --secpol=no)
#   2. build an OPEN image, harvest a baseline security policy via secpolgenerate
#   3. harden that policy  (blastradius harden)    -> hardened.secpol + flags
#   4. build the HARDENED image (procnto -P + secure /proc + root drop)
#   5. scan + time-attack BOTH images on real QNX under QEMU
#   6. render the self-contained HTML report
#
# Everything measured here runs on a live QNX 8.0 target - nothing is simulated.
#
# Prereqs: QNX SDP 8.0 installed; `source $QNX/qnxsdp-env.sh`; an ssh pubkey at
# ~/.ssh/id_ed25519.pub; qemu-system-x86_64 with access to /dev/kvm.
set -euo pipefail
: "${QNX_TARGET:?source qnxsdp-env.sh first}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
source "$REPO/scripts/lib.sh"
WORK=${BR_WORK:-$HOME/qnxhack/br}
CAP=${BR_PRIORITY_CAP:-20}
mkdir -p "$WORK" "$REPO/report"

echo "### 0/6  cross-compiling target agents"
br_build_targets "$WORK/bin"

echo "### 1/6  building STOCK image"
bash "$REPO/scripts/build-image.sh" stock "$WORK/stock" 2>&1 | br_quiet | tail -2

echo "### 2/6  building OPEN image + harvesting baseline policy"
bash "$REPO/scripts/build-image.sh" open "$WORK/open" 2>&1 | br_quiet | tail -2
br_boot "$WORK/open" 2322 5655
br_upload "$WORK/bin" 2322
# exercise an unprivileged user so secpolgenerate learns a user type
ssh $SSHO -p 2322 root@127.0.0.1 'su user1 -c "/data/home/qnxuser/br-victim 15 10 1 warm 2>/dev/null; true" 2>/dev/null; sleep 2; cat /dev/secpolgenerate/policy' 2>/dev/null > "$WORK/generated.secpol" || true
echo "  harvested $(wc -l < "$WORK/generated.secpol") policy lines, $(grep -c '^type ' "$WORK/generated.secpol" || echo 0) types"
br_stop "$WORK/open"

echo "### 3/6  hardening the policy"
python3 -m blastradius harden --policy "$WORK/generated.secpol" \
   --out "$WORK/hardened.secpol" --cap "$CAP" --flags-out "$WORK/flags.json" | tail -6
cp "$WORK/generated.secpol" "$REPO/images/generated.secpol"
cp "$WORK/hardened.secpol"  "$REPO/images/hardened.secpol"

echo "### 4/6  building HARDENED image (procnto -P $CAP + secure /proc + root drop)"
bash "$REPO/scripts/build-image.sh" hardened "$WORK/hardened" "$WORK/hardened.secpol" "$CAP" 2>&1 | br_quiet | tail -3

echo "### 5/6  measuring on live QNX"
br_boot "$WORK/stock" 2222 5555;  br_upload "$WORK/bin" 2222
# timing BEFORE scan: the probe wedges sshd on the secure image, and the stock
# freeze path reboots to a fresh sshd -- so the scan always runs on a live sshd.
STOCK_T=$(br_timing "$WORK/stock" 2222 5555 21 63)
br_samples 2222 > "$WORK/stock_samples.csv"
STOCK_SCAN=$(br_scan 2222 1000)
br_stop "$WORK/stock"

# the hardened image uses secpol=secure; measure the global hardening (priority,
# /proc, root) as uid 1000. For the secpol-gated channels we also run the probe
# so the report shows what the policy layer still needs to close.
br_boot "$WORK/hardened" 2622 5955; br_upload "$WORK/bin" 2622
HARD_T=$(br_timing "$WORK/hardened" 2622 5955 21 63)
br_samples 2622 > "$WORK/hardened_samples.csv"
HARD_SCAN=$(br_scan 2622 1000)
br_stop "$WORK/hardened"

echo "### 6/6  assembling results + rendering report"
python3 "$HERE/assemble.py" \
  --stock-scan <(printf '%s' "$STOCK_SCAN") \
  --hardened-scan <(printf '%s' "$HARD_SCAN") \
  --stock-timing "$STOCK_T" --hardened-timing "$HARD_T" \
  --stock-samples "$WORK/stock_samples.csv" --hardened-samples "$WORK/hardened_samples.csv" \
  --flags "$WORK/flags.json" --cap "$CAP" \
  --out "$WORK/results.json"
python3 -m blastradius report --results "$WORK/results.json" --out "$REPO/report/index.html"
cp "$WORK/results.json" "$REPO/report/results.json"
echo
echo "DONE. Open $REPO/report/index.html"

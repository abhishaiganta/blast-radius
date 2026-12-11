#!/usr/bin/env bash
# Blast Radius — audit YOUR OWN running QNX target in one command.
#
# This is the product, not the demo: no mkqnximage, no bundled images. Point it
# at any QNX 8.0 system you can reach over SSH and get a real blast-radius score,
# a SARIF file for your dashboards, and (optionally) a host-side prediction of
# what hardening would buy you — all measured live on YOUR image.
#
#   source $QNX/qnxsdp-env.sh                 # for the one-time probe build
#   scripts/audit.sh --host 10.0.0.5          # audit an ARM/x86 target over ssh
#
# Options (all optional except --host):
#   --host H          target host/IP           (required)
#   --port N          ssh port                 (default 22)
#   --user U          ssh user                 (default root)
#   --key  F          ssh private key          (default: ssh-agent / default key)
#   --uid  N          drop the probe to uid N  (default 1000; use -1 to stay root)
#   --arch A          QNX cpu for the probe    (default x86_64; e.g. aarch64le)
#   --probe P         prebuilt br-probe binary (skip the build if given)
#   --remote-dir D    writable dir on target   (default /tmp)
#   --policy F        secpolgenerate policy -> also predict the hardened score
#   --fail-over N     exit 1 if the score is above N (CI gate)
#   --out DIR         where to write scan.json + sarif (default ./br-audit)
#
# Needs: python3 with the host package importable (pip install -e host, or
# PYTHONPATH=host). The probe build needs the QNX SDP (qcc) sourced; skip it with
# --probe if you already built one.
#
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"

HOST="" PORT=22 USER_=root KEY="" UID_=1000 ARCH=x86_64
PROBE="" REMOTE_DIR=/tmp POLICY="" FAIL_OVER="" OUT="./br-audit"
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST=$2; shift 2;;
    --port) PORT=$2; shift 2;;
    --user) USER_=$2; shift 2;;
    --key) KEY=$2; shift 2;;
    --uid) UID_=$2; shift 2;;
    --arch) ARCH=$2; shift 2;;
    --probe) PROBE=$2; shift 2;;
    --remote-dir) REMOTE_DIR=$2; shift 2;;
    --policy) POLICY=$2; shift 2;;
    --fail-over) FAIL_OVER=$2; shift 2;;
    --out) OUT=$2; shift 2;;
    -h|--help) sed -n '2,30p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[ -n "$HOST" ] || { echo "error: --host is required" >&2; exit 2; }
mkdir -p "$OUT"
# absolute, so 'make -C target/probes OUT=...' resolves it from here, not from
# the probes dir.
OUT="$(cd "$OUT" && pwd)"

# ---- presentation helpers (so a live demo reads clearly) ----------------
if [ -t 1 ]; then B=$'\033[1m'; DIM=$'\033[2m'; CYN=$'\033[36m'; GRN=$'\033[32m'; RST=$'\033[0m'
else B=""; DIM=""; CYN=""; GRN=""; RST=""; fi
rule() { printf '%s%s%s\n' "$DIM" "────────────────────────────────────────────────────────────" "$RST"; }
step() { printf '\n%s%s  %s%s\n' "$CYN$B" "$1" "$2" "$RST"; }

printf '%s\n' "$B"
rule
printf '  BLAST RADIUS — isolation audit of a live QNX 8.0 target\n'
printf '  target %s@%s:%s   uid %s   probe arch %s\n' "$USER_" "$HOST" "$PORT" "$UID_" "$ARCH"
rule
printf '%s' "$RST"

# python entry: prefer an installed package, else the repo's host/ on PYTHONPATH.
PY=(python3 -m blastradius)
if ! python3 -c "import blastradius" >/dev/null 2>&1; then
  export PYTHONPATH="$REPO/host${PYTHONPATH:+:$PYTHONPATH}"
fi

# 1) build the probe for the target arch, unless one was supplied.
if [ -z "$PROBE" ]; then
  command -v qcc >/dev/null 2>&1 || {
    echo "error: qcc not found and no --probe given." >&2
    echo "       run 'source \$QNX/qnxsdp-env.sh', or pass --probe <prebuilt br-probe>." >&2
    exit 2; }
  step "[1/4]" "Cross-compiling the probe for $ARCH"
  make -C "$REPO/target/probes" ARCH="$ARCH" OUT="$OUT" br-probe >/dev/null
  PROBE="$OUT/br-probe"
  printf '      built %s\n' "$PROBE"
else
  step "[1/4]" "Using supplied probe $PROBE"
fi

KEYARG=(); [ -n "$KEY" ] && KEYARG=(--key "$KEY")
REMOTE_PROBE="$REMOTE_DIR/br-probe"

# 2) scan the live target (upload + run), save the raw JSON.
step "[2/4]" "Measuring 11 isolation channels on the live target"
printf '      %severy channel is a real syscall on %s@%s — nothing is simulated%s\n' \
  "$DIM" "$USER_" "$HOST" "$RST"
set +e
"${PY[@]}" scan --host "$HOST" --port "$PORT" --user "$USER_" "${KEYARG[@]}" \
  --uid "$UID_" --upload "$PROBE" --probe "$REMOTE_PROBE" --out "$OUT/scan.json"
rc=$?
set -e
[ $rc -eq 0 ] || { echo "scan failed (rc=$rc)" >&2; exit $rc; }

# 3) SARIF for GitHub code scanning / dashboards.
step "[3/4]" "Exporting SARIF for your GitHub Security tab"
"${PY[@]}" sarif "$OUT/scan.json" --out "$OUT/blastradius.sarif" \
  --target "$USER_@$HOST"

# 4) optional: predict the hardened score from a secpolgenerate policy.
if [ -n "$POLICY" ]; then
  step "[4/4]" "Predicting the hardened score (host-side, no image rebuild)"
  "${PY[@]}" predict --scan "$OUT/scan.json" --policy "$POLICY"
else
  step "[4/4]" "Skipping prediction (pass --policy <secpolgenerate> to enable it)"
fi

# optional CI gate on the score.
GATE_RC=0
if [ -n "$FAIL_OVER" ]; then
  echo
  "${PY[@]}" score "$OUT/scan.json" --fail-over "$FAIL_OVER" || GATE_RC=$?
fi

# ---- highlighted summary -------------------------------------------------
SCORE=$(python3 -c "import json;d=json.load(open('$OUT/scan.json'));fs=d['findings'];w={0:0,1:1,2:3,3:6};num=sum(w[f['severity']] for f in fs if f['reachable']);den=sum(w[f['severity']] for f in fs) or 1;print(round(100*num/den))" 2>/dev/null || echo "?")
OPEN=$(python3 -c "import json;d=json.load(open('$OUT/scan.json'));print(sum(1 for f in d['findings'] if f['reachable']))" 2>/dev/null || echo "?")
TOT=$(python3 -c "import json;d=json.load(open('$OUT/scan.json'));print(len(d['findings']))" 2>/dev/null || echo "?")

printf '%s\n' "$B"
rule
printf '  RESULT   %s%s@%s%s\n' "$CYN" "$USER_" "$HOST" "$RST$B"
printf '  blast-radius score   %s%s/100%s   (%s of %s channels reachable)\n' \
  "$GRN" "$SCORE" "$RST$B" "$OPEN" "$TOT"
printf '  scan JSON            %s/scan.json\n' "$OUT"
printf '  SARIF (code-scan)    %s/blastradius.sarif\n' "$OUT"
rule
printf '%s' "$RST"
printf '  next: commit scan.json as your baseline, then gate CI:\n'
printf '        %sblastradius gate --host %s --upload %s --baseline %s/scan.json --fail-over %s%s\n\n' \
  "$DIM" "$HOST" "$PROBE" "$OUT" "${FAIL_OVER:-25}" "$RST"
exit $GATE_RC

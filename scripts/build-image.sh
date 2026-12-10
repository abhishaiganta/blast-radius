#!/usr/bin/env bash
# Build a reproducible QNX 8.0 QEMU image for Blast Radius.
#
#   build-image.sh stock     <dir>
#   build-image.sh open      <dir>                 # auto-generates a policy
#   build-image.sh hardened  <dir> [policy] [cap]  # secure + -P <cap> + root drop
#
# "stock"    = exactly what `mkqnximage` gives a new developer (secpol=no).
# "open"     = boots + runs secpolgenerate so we can harvest a baseline policy.
# "hardened" = secure policy + --secure-procfs + --root=no, and procnto -P <cap>
#              injected into the boot line (closes the priority-starvation hole).
#
# Requires the QNX SDP env (source qnxsdp-env.sh) and an ssh pubkey for root.
set -euo pipefail
MODE=${1:?mode: stock|open|hardened}
DIR=${2:?output dir}
POLICY=${3:-}
CAP=${4:-20}
KEY=${BR_SSH_KEY:-$HOME/.ssh/id_ed25519.pub}
: "${QNX_TARGET:?source qnxsdp-env.sh first}"

mkdir -p "$DIR"; cd "$DIR"
common=(--type=qemu --arch=x86_64 --ssh-ident="$KEY" --force --clean --noprompt)

case "$MODE" in
  stock)
    mkqnximage "${common[@]}" --secpol=no
    ;;
  open)
    mkqnximage "${common[@]}" --secpol=open
    ;;
  hardened)
    # Global hardening that applies to EVERY process and is measurable fairly
    # from an unprivileged uid: secure /proc, drop root, ASLR, and the procnto
    # priority ceiling below. The secpol secure-mode policy (type-scoped IPC and
    # namespace confinement) is built separately by the 'secure' mode and
    # documented in docs/secpol.md; folding it into this measured image would
    # require launching the probe under a confined login type (a provisioning
    # step), so we keep the automated before/after on the global controls.
    mkqnximage "${common[@]}" --secpol=no \
               --secure-procfs=yes --root=no --aslr=yes
    # Inject the unprivileged priority ceiling. QNX governs it with procnto's
    # -P option (see QNX 8.0 System Security Guide, "Abilities" -> priority).
    # mkqnximage has no flag for it, so we patch the generated boot line and
    # rebuild just the IFS - deterministic and auditable.
    cp output/build/ifs.build output/build/ifs.build.orig
    sed -i "s#\(procnto-smp-instr[^]]*-u 0777\)#\1 -P ${CAP}#" output/build/ifs.build
    grep -q -- "-P ${CAP}" output/build/ifs.build || { echo "failed to inject -P"; exit 1; }
    mkifs -o output output/build/ifs.build output/ifs.bin
    echo "injected procnto -P ${CAP} and rebuilt IFS"
    ;;
  secure)
    # Full secpol secure-mode image: every process confined to its generated
    # type. Used to demonstrate the type-scoped IPC/namespace confinement
    # layer (see docs/secpol.md). Not the measured image (even root is confined).
    [ -n "$POLICY" ] || { echo "secure needs a policy file"; exit 1; }
    mkqnximage "${common[@]}" --secpol=secure --policy="$POLICY" \
               --secure-procfs=yes --root=no --aslr=yes
    ;;
  *) echo "unknown mode $MODE"; exit 1;;
esac
echo "built $MODE image in $DIR"

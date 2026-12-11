# Blast Radius target agents — cross-compile for a QNX 8.0 target.
#
#   source $QNX/qnxsdp-env.sh        # put qcc on PATH first
#   make                             # x86_64  (QEMU, most dev boards)
#   make ARCH=aarch64le              # 64-bit ARM (most automotive/robotics boards)
#   make ARCH=x86_64 OUT=/tmp/br     # choose an output dir
#   make clean
#
# ARCH is the QNX CPU tag; it maps to the qcc compiler variant gcc_nto<ARCH>.
# QNX 8.0 ships x86_64 and aarch64le. (32-bit armle/x86 are not built here.)
#
# Output: $(OUT)/br-probe, br-hog, br-victim — scp these to your target, then
#   python3 -m blastradius scan --host <target> --upload $(OUT)/br-probe
#
# SPDX-License-Identifier: Apache-2.0

ARCH ?= x86_64
OUT  ?= .
CC    = qcc -V gcc_nto$(ARCH)
CFLAGS = -O2 -Wall

AGENTS = $(OUT)/br-probe $(OUT)/br-hog $(OUT)/br-victim

.PHONY: all clean check
all: check $(AGENTS)

# Fail early with a readable message if the QNX toolchain isn't sourced.
check:
	@command -v qcc >/dev/null 2>&1 || { \
	  echo "error: qcc not found. Run 'source \$$QNX/qnxsdp-env.sh' first." >&2; \
	  exit 1; }

$(OUT)/br-probe: br_probe.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

$(OUT)/br-hog: br_hog.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

$(OUT)/br-victim: br_victim.c
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(OUT)/br-probe $(OUT)/br-hog $(OUT)/br-victim

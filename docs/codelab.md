# Codelab: Find and fix a real-time starvation hole in QNX 8.0

**Time:** ~45 minutes (or ~10 for Step 7 alone, no QNX) · **Hardware:** none (QEMU)
· **You will:** boot QNX 8.0, watch a process that has *already dropped root* freeze
a real-time control loop, close the hole with QNX’s own `procnto -P` and `secpol`,
prove the fix, then predict and certify it on the host.

This is the exact exercise Blast Radius automates. Doing it by hand once makes
the tool — and QNX’s isolation model — click.

## What you need

- QNX SDP 8.0 (free via [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)),
  with the *QNX Image Builder* and *Security Policies* packages installed.
- A Linux host with `qemu-system-x86_64` and `/dev/kvm` (WSL2 Ubuntu works).
- An ssh key: `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519`.

```bash
source /path/to/qnx800/qnxsdp-env.sh
```

## Step 1 — Build and boot the stock image

```bash
mkdir -p ~/lab/stock && cd ~/lab/stock
mkqnximage --type=qemu --arch=x86_64 --secpol=no \
           --ssh-ident=$HOME/.ssh/id_ed25519.pub --force --clean --noprompt
```

Boot it without needing root/bridges by using QEMU user-mode networking:

```bash
qemu-system-x86_64 -smp 2 -m 1G -enable-kvm -cpu host \
  -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=net0 -display none \
  -serial telnet:127.0.0.1:5555,server,nowait -pidfile output/qemu.pid -daemonize

ssh -p 2222 root@127.0.0.1 uname -a      # QNX noname 8.0.0 … x86_64
```

## Step 2 — See the services’ priorities

```bash
ssh -p 2222 root@127.0.0.1 'pidin -F "%N %p" | sort -u | grep -E "io-sock|devb|sshd"'
```

You’ll see drivers and services at priority **10–21**. Remember 21.

## Step 3 — Build the two tiny programs

Copy `br_victim.c` (a priority-21, 10 ms control loop that counts missed
deadlines) and `br_hog.c` (raises its own priority and spins on every CPU) from
this repo, then:

```bash
qcc -Vgcc_ntox86_64 -O2 -o br-victim target/probes/br_victim.c
qcc -Vgcc_ntox86_64 -O2 -o br-hog    target/probes/br_hog.c
scp -P 2222 br-victim br-hog root@127.0.0.1:/data/home/qnxuser/
ssh -p 2222 root@127.0.0.1 'chmod 755 /data/home/qnxuser/br-*'
```

## Step 4 — The attack

Baseline — the loop alone:

```bash
ssh -p 2222 root@127.0.0.1 '/data/home/qnxuser/br-victim 21 10 5 alone'
# alone: … missed_deadlines=0 worst_gap=14.9ms
```

Now, as an **unprivileged** user (uid 1000), start the hog mid-run:

```bash
ssh -p 2222 root@127.0.0.1 '
  /data/home/qnxuser/br-victim 21 10 7 attack & V=$!
  sleep 2; /data/home/qnxuser/br-hog 1000 63 4 & wait $V'
# attack: … worst_gap=3635.4ms
```

**An unprivileged process just froze a priority-21 loop for 3.6 seconds.** Why?
Because QNX lets unprivileged processes raise themselves to SCHED_FIFO **63** by
default — far above the service band. The hog outranks every driver. Note it is
already running at **uid 1000**: on QNX, dropping root is not containment —
isolation is governed by the secpol *type*, not the uid.

## Step 5 — The fix: `procnto -P`

QNX governs the unprivileged priority ceiling with procnto’s `-P` option
([System Security Guide → Abilities → priority](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities.html)).
Patch the boot line and rebuild just the IFS:

```bash
cd ~/lab/stock
sed -i 's#\(procnto-smp-instr -mr -d 0777 -u 0777\)#\1 -P 20#' output/build/ifs.build
mkifs -o output output/build/ifs.build output/ifs-hardened.bin
```

Boot with the hardened kernel (reuse the same disk, new ports), then rerun the
attack:

```bash
# … boot with -kernel output/ifs-hardened.bin on port 2522 …
ssh -p 2522 root@127.0.0.1 '/data/home/qnxuser/br-hog 1000 63 2'
# hog: … main setsched rc=1   +   thread setsched(63) failed
ssh -p 2522 root@127.0.0.1 '
  /data/home/qnxuser/br-victim 21 10 6 hardened & V=$!
  sleep 1; /data/home/qnxuser/br-hog 1000 63 4 >/dev/null & wait $V'
# hardened: … worst_gap≈47ms
```

The hog **can no longer acquire priority 63**. Worst-case stall drops from
3,635 ms to ~37.5 ms — about **97×**.

## Step 6 — Go deeper: security policies

Priority is one channel. To see (and close) the rest — unbounded `/dev/shmem`,
messaging system servers, global-name squatting — generate a policy by watching
the system, then enforce it:

```bash
# build with --secpol=open, boot, then:
ssh -p <port> root@127.0.0.1 'cat /dev/secpolgenerate/policy' > generated.secpol
# harden + rebuild with --secpol=secure (see host/blastradius/harden.py)
```

Compare the confined login type to the stock reach:

```
user_user1_t: channel_connect:devb_t,pipe_t     # 2 servers, not 14
              (no public_channel -> no name squatting)
```

## Step 7 — Predict and certify (host only, no QNX needed)

You don't have to rebuild an image to see whether a hardening change works. Predict
the post-hardening blast radius on the host in milliseconds:

```bash
pip install -e host
python -m blastradius predict --results report/results.json
# Predicted blast radius: 33 -> 7/100 (grade B)
#   proven closed  : priority_ceiling        (re-measured)
#   policy-pending : ipc_reach, pathspace_gns (needs confined-type launch)
#   residual open  : shmem_quota
```

Then emit a hash-stamped ISO 26262 freedom-from-interference evidence bundle, and
verify it hasn't drifted:

```bash
python -m blastradius evidence --results report/results.json --out evidence.json
python -m blastradius verify  --bundle evidence.json --results report/results.json
# VERIFIED: bundle matches its inputs
```

That bundle — scans + prediction + ISO 26262 mapping + policy hash + reproduction
command under one SHA-256 manifest — is the archivable artifact a safety assessor
actually files.

## What you learned

- QNX isolation is real, but the **default developer image is deliberately open**,
  and **dropping to an unprivileged uid does not contain a process** — the secpol
  *type* does.
- A single unprivileged process can violate real-time freedom-from-interference
  through the **priority ceiling** — and QNX gives you `procnto -P` and `secpol`
  to close it.
- You can measure all of this on a live system. That’s what
  [`blastradius scan`](../README.md) automates — and it scores and reports it
  for you.

## Next

Run the whole thing in one command: `bash demo/run_all.sh`, then open
`report/index.html`.

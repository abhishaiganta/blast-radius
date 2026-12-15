# Blast Radius — measure, predict, and prove containment on QNX 8.0

> **On QNX, dropping to an unprivileged uid does not contain a process —
> isolation is governed by the secpol *type*, not the uid.** Blast Radius proves
> this empirically on a live QNX 8.0 image: a process that has already dropped
> root still freezes a safety loop for 3.6 seconds and reaches 14 of 20 servers.
> It then scores the blast radius, auto-generates the secpol policy that closes
> the gap, **predicts the resulting score on the host without rebuilding the
> image**, and emits a hash-stamped **ISO 26262 freedom-from-interference
> evidence bundle**. Measure → predict → prove.

[![blast-radius CI](https://github.com/abhishaiganta/blast-radius/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishaiganta/blast-radius/actions/workflows/ci.yml)

**Category:** Developer Tooling & Host Tools
**Target:** QNX SDP 8.0.6, x86-64, QEMU (KVM) — no hardware required
**License:** Apache-2.0 · **Use it:** audit your own QNX and [gate it in CI](#use-it-on-your-own-system--and-gate-it-in-ci)

### ▶ See it now

- **Live interactive report** (real captured data — toggle Stock/Hardened, replay the attack beat-by-beat): **https://abhishaiganta.github.io/blast-radius/**
- **Run it yourself in 60 seconds, no QNX needed** — render the real capture that the live report is built from:

  ```bash
  git clone https://github.com/abhishaiganta/blast-radius && cd blast-radius
  pip install -e host
  python -m blastradius report  --results report/results.json --out report/index.html
  python -m blastradius score   examples/stock-scan.json     # 33/100 grade C, 4/11 reachable
  python -m blastradius predict --results report/results.json # host what-if: 33 -> 7, no rebuild
  python -m blastradius evidence --results report/results.json --out evidence.json
  python -m blastradius verify  --bundle evidence.json --results report/results.json
  # then open report/index.html in a browser
  ```

  Everything above runs on the committed, measured JSON — the scan/gate/monitor commands add `--host <your-qnx>` when you point it at a live target.

---

## The headline, measured on real QNX (not simulated)

On the **stock** QNX 8.0 developer image that every QNX Everywhere user builds
with `mkqnximage`, a process that has **already dropped to an unprivileged uid**
(1000, no special permissions) can still raise its own real-time priority to
**SCHED_FIFO 63** while every driver and system service runs at priority **≤ 21**.
So it can preempt *all of them*. We measured what that does to a 10 ms control
loop:

| | control loop alone | with an unprivileged priority-63 CPU hog |
|---|---|---|
| **Stock image** | worst wake gap **~10 ms** | worst gap **3,635 ms** (multi-second freeze) |
| **Hardened image** (`procnto -P 20`) | worst gap **~10 ms** | the hog **can’t get priority 63 at all**; worst gap **37.5 ms** |

A priority-21 safety loop **frozen for 3.6 seconds** by a user with no privileges —
on a car, a robot, or an infusion pump, that is a safety incident. Blast Radius
finds it, scores it, fixes it with one documented QNX knob, and re-measures to
prove the fix — a **~97× reduction in worst-case stall** (3,635 ms → 37.5 ms,
measured live).

> **Why worst-case stall, not missed-deadline count?** The signal is the
> *magnitude* of the worst stall (seconds vs tens of ms), which is immune to host
> jitter. Under QEMU a handful of beats on *either* image cross the 20 ms (2×
> period) miss threshold purely from host-scheduler jitter, so the raw miss
> *count* is not comparable between images and is never used as the headline.

### Dropping root is not containment — and that is the whole point

The subtle, QNX-specific truth most audits miss: the priority freeze happens even
though the attacker is at **uid 1000**. QNX isolation is enforced by the secpol
**type** a process runs under, not its uid. So Blast Radius reports containment in
three honest tiers (its **containment ledger**):

- **Proven** — re-measured on the hardened image (`priority_ceiling`: the kernel
  `procnto -P` cap drops the hog from 63 → 19, and the freeze from 3,635 ms → 37.5 ms).
- **Policy-pending** — the generated secpol policy closes it (`ipc_reach`,
  `pathspace_gns`), but *only once the element is launched under the confined
  type*. A uid drop is not enough.
- **Residual** — not yet closed by the generated hardening (`shmem_quota` — needs
  an RLIMIT/tmpfs).

`blastradius predict` computes the post-hardening score on the host — **33 → 7** —
in milliseconds, so you can iterate on a policy inside a pull request instead of
waiting minutes for a `mkqnximage` + QEMU rebuild.

![Blast Radius report: the measured per-beat scope capture with the 3,635 ms freeze caused by a process that had already dropped to an unprivileged uid, and the before/after worst-case-stall readouts (3,635 ms stock → 37.5 ms hardened)](docs/report-screenshot.jpg)

## Why this matters, and why QNX specifically

QNX’s whole value proposition is *isolation and determinism*: a microkernel
where drivers and services are ordinary user-space processes, protected by
message passing, per-process **abilities**, and **security policies** (secpol).
But isolation is only real if it’s *configured* — and the default developer
image ships wide open so people can get started. Today the only ways to know
your real system is actually contained are to read config by hand or to buy a
[QNX professional penetration test](https://blackberry.qnx.com/content/dam/qnx/v3/professional-services/qnx-penetration-testing-datasheet.pdf).
Linux developers have `systemd-analyze security`; **QNX has nothing like it.**

Blast Radius is that missing tool — and it’s *empirical*, not static: it
actually *tries* each interference channel on the running system and reports
what QNX allowed, then closes the gaps with QNX’s own mechanisms (`procnto -P`,
`secpolgenerate` → secure policy, `--secure-procfs`, root-drop). This is exactly
the **freedom from interference** argument every ISO 26262 / IEC 62304 integrator
on QNX has to make, turned into a tool. Each channel is mapped to the ISO 26262
interference category it violates — see
[docs/freedom-from-interference.md](docs/freedom-from-interference.md) — so the
report is usable as **evidence for a safety case**, not just a security scan.

## Use it on your own system — and gate it in CI

Blast Radius isn't just a demo of our two images; it's a tool you point at **your**
QNX. The stock→hardened story is the *proof*; the *product* is auditing and
regression-gating a real image.

```bash
# build the probe once for your target CPU (x86_64 by default; aarch64le for most
# automotive/robotics boards). Needs the QNX SDP sourced (source $QNX/qnxsdp-env.sh).
make -C target/probes                 # x86_64
make -C target/probes ARCH=aarch64le  # 64-bit ARM

# audit any running QNX target in ONE command: build + upload + scan + SARIF
# (+ optional predict/gate). No mkqnximage, no bundled image — it measures YOURS.
scripts/audit.sh --host 10.0.0.5 --arch aarch64le --fail-over 25

# or drive the CLI directly (--upload ships the probe for you)
python3 -m blastradius scan --host 10.0.0.5 --upload ./target/probes/br-probe --uid 1000

# fail a build if the blast radius is too high, or if a channel re-opened vs a
# known-good baseline — this is the CI gate
python3 -m blastradius gate --host 10.0.0.5 --upload ./br-probe \
        --baseline examples/hardened-baseline.json --fail-over 25
#   exit 0 = contained · exit 1 = an isolation channel regressed · exit 2 = error

# watch a live system and alert when its isolation posture drifts
python3 -m blastradius monitor --host 10.0.0.5 --upload ./br-probe \
        --baseline examples/hardened-baseline.json --interval 60 \
        --alert-cmd 'curl -X POST "$SLACK_WEBHOOK" -d "drift: $BR_DRIFT"'

# emit SARIF so findings land in your GitHub Security tab / code-scanning dashboard
python3 -m blastradius sarif scan.json --out blastradius.sarif

# predict the post-hardening score on the host — no image rebuild, runs in a PR
python3 -m blastradius predict --scan scan.json --policy images/hardened.secpol

# emit a hash-stamped ISO 26262 freedom-from-interference evidence bundle, and verify it
python3 -m blastradius evidence --results report/results.json --policy images/hardened.secpol --out evidence.json
python3 -m blastradius verify  --bundle evidence.json --results report/results.json
```

Commit a baseline scan of your hardened image, add the `gate` step to your
pipeline, and **the day someone loosens a secpol rule or drops a `procnto -P`
flag, the build fails** with the exact channel that re-opened. The included
[GitHub Actions workflow](.github/workflows/ci.yml) runs the unit tests, proves
the gate catches a regression, and uploads SARIF to code scanning.

**Adopt it in one step.** Blast Radius ships as a reusable GitHub Action
([`action.yml`](action.yml)), so any QNX project gates its isolation posture with
a few lines:

```yaml
- uses: abhishaiganta/blast-radius@v1
  with:
    host: 10.0.0.5          # your QNX 8.0 target (hardware or QEMU)
    baseline: hardened.json # your approved baseline scan (committed)
    fail-over: '25'         # also fail if the blast-radius score exceeds this
```

> The probe is non-destructive — it tests reachability (e.g. `ConnectAttach`
> without sending a message) so it is safe to run on a live system and to poll on
> an interval. One caveat specific to **QEMU user-mode networking**: QNX's `sshd`
> tolerates only a handful of rapid short-lived connections before it needs a
> reboot, so under QEMU prefer `gate` / `monitor --once`, or a longer
> `--interval`. On a real target over a real network this isn't a constraint.

## What it measures

The on-target probe ([`target/probes/br_probe.c`](target/probes/br_probe.c))
runs each of these as a **bounded, safe, reversible** experiment and emits JSON:

| Channel | Category | What it tries |
|---|---|---|
| `priority_ceiling` | timing | how high can this process set its own SCHED_FIFO priority vs. the service band |
| `shmem_quota` | memory | allocate RAM via `/dev/shmem` with no quota |
| `proc_mem_read` | memory | read other processes’ address space via `/proc/<pid>/as` |
| `signal_reach` | ipc | signal processes across uid boundaries |
| `ipc_reach` | ipc | `ConnectAttach` to system servers’ channels (past the channel-connect guard; non-destructive — no message is sent) |
| `pathspace_dev` | namespace | `resmgr_attach` a path under `/dev` (impersonate a device) |
| `pathspace_gns` | namespace | `name_attach` a global name (impersonate a service) |
| `phys_mem` / `io_priv` / `clock_set` / `mem_lock` | privilege | privileged ops that must be denied |

Each result is scored by severity into a single **blast-radius score** (0 =
fully contained). The host CLI renders a self-contained HTML report with the
before/after score, the timing collapse, a channel map, and the exact config
lines that closed each hole.

**It doesn't stop at a number — it names the hazard.** Every reachable channel is
mapped to its concrete consequence on a live QNX system: the capability it hands a
compromised process and the subsystems it endangers (control loops, `io-sock`,
`devb`, device impersonation). The terminal output, the report's *"What a
compromised process can do"* section, and the evidence bundle all state the impact
in the language a safety case speaks — e.g. *a priority-63 spin freezes every
real-time task; an unquota'd `/dev/shmem` allocation browns out the ECU; a fake
`/dev/can0` feeds forged CAN frames.* That is the difference between a security
scan and freedom-from-interference evidence.

## How the loop works

```mermaid
flowchart LR
  A[Stock QNX image<br/>mkqnximage] -->|br-probe + timing attack| B[Measure blast radius<br/>11 channels + 97x freeze]
  B --> C[Score 0-100<br/>+ findings]
  O[Open image<br/>secpolgenerate] -->|harvest baseline policy| H[harden.py<br/>cap priority, deny channels<br/>+ procnto -P, secure-procfs, root-drop]
  H --> D[Hardened QNX image]
  D -->|re-probe + re-attack| E[Measure again<br/>radius shrinks, freeze gone]
  C --> R[(Self-contained<br/>HTML report)]
  E --> R
```

Everything in the grey path runs on a **live QNX target under QEMU** — the probe,
the timing attack, and the re-measurement are all empirical.

## How the hardening works

1. `mkqnximage --secpol=open` boots a system that runs QNX’s **`secpolgenerate`**,
   which watches every real process and writes a baseline security policy
   (types + abilities for each driver/service).
2. [`host/blastradius/harden.py`](host/blastradius/harden.py) transforms that
   baseline: caps the `default`/login types’ `priority` ability, denies
   `public_channel`/`mem_lock` to untrusted types, and emits the companion
   image flags.
3. The hardened image is rebuilt with `--secpol=secure`, `--secure-procfs=yes`,
   `--root=no`, and the unprivileged **priority ceiling set via `procnto -P`**
   (the QNX-documented governor of unprivileged priority — see the
   [System Security Guide, *Abilities → priority*](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities.html)).
4. Blast Radius scans and time-attacks the hardened image and shows the radius
   shrink — on the same live QNX.

## Where the QNX-specific code is (for reviewers)

This project is QNX to the core; it cannot run on anything else:

- **[`target/probes/br_probe.c`](target/probes/br_probe.c)** — QNX microkernel
  APIs throughout: `ConnectAttach`/`ConnectDetach`, `resmgr_attach`/`name_attach`,
  `ThreadCtl(_NTO_TCTL_IO)`, `mmap_device_memory`,
  `devctl(DCMD_PROC_INFO`/`DCMD_PROC_STATUS)` on `/proc/<pid>/as`, QNX ability
  semantics. The probes are bounded, reversible, and non-destructive — safe on a
  live system.
- **[`target/probes/br_hog.c`](target/probes/br_hog.c)** /
  **[`br_victim.c`](target/probes/br_victim.c)** — QNX `SCHED_FIFO` scheduling,
  `_syspage_ptr`, `clock_nanosleep(TIMER_ABSTIME)` deadline measurement.
- **[`scripts/build-image.sh`](scripts/build-image.sh)** — `mkqnximage`,
  `mkifs`, `procnto -P` injection, `--secpol`/`--secure-procfs`/`--root` flags.
- **[`images/generated.secpol`](images/generated.secpol)** /
  **[`images/hardened.secpol`](images/hardened.secpol)** — real QNX security
  policies (secpol language) produced and hardened by this tool.
- **[`host/blastradius/harden.py`](host/blastradius/harden.py)** — understands
  the QNX secpol ability model.

## Build & run

**Prerequisites:** QNX SDP 8.0 (tested on 8.0.6) with the *QNX Image Builder*
and *Security Policies* packages; a Linux host (tested: Ubuntu 24.04/26.04,
incl. WSL2) with `qemu-system-x86_64` and access to `/dev/kvm`; Python 3.11+;
an ssh key at `~/.ssh/id_ed25519.pub`.

```bash
source /path/to/qnx800/qnxsdp-env.sh         # QNX toolchain
export PYTHONPATH=$PWD/host
pip install -e host                           # optional; or just use PYTHONPATH

# one command: build stock + hardened images, measure both on QEMU, render report
bash demo/run_all.sh
# -> opens report/index.html
```

### Scan your own running QNX

Blast Radius is not limited to the demo images — point it at **any** QNX target
you can reach over SSH and get a blast-radius score in under a minute. The probe
measures live kernel state (reachable priority, `/proc`, `ConnectAttach`,
`mmap_device_memory`, …) on whatever image it lands on; it reads none of our
config, so the number you get is **your** system's. One command does everything:

```bash
source $QNX/qnxsdp-env.sh                        # qcc, one-time, for the build
scripts/audit.sh --host 10.0.0.5 --arch aarch64le   # build+upload+scan+SARIF your board
```

Or step by step (choose the `ARCH` your board uses — `x86_64` or `aarch64le`):

```bash
make -C target/probes ARCH=aarch64le             # build the probe for your CPU
python3 -m blastradius scan --host 10.0.0.5 --port 22 --user root \
        --upload ./target/probes/br-probe --uid 1000
```

If your image has no `/data/home/qnxuser`, point the probe at any writable dir
with `--probe /tmp/br-probe` (that is what `scripts/audit.sh` does by default).

**Run the real attack on your own target too.** The scan is non-destructive, but
the freeze is a live, measured starvation run — and you can reproduce it on your
own QNX, not just our capture:

```bash
# DISRUPTIVE: this deliberately freezes the target, so it needs --confirm and a
# target you own and can reboot (a QEMU VM or lab board — never production).
scripts/live-attack.sh --host 127.0.0.1 --port 2222 --confirm
```

It builds the `br-victim`/`br-hog` agents for your CPU, runs the control loop alone,
then under an unprivileged priority-63 hog, and prints the worst-case wake stall for
each — the same before/after you see in the report, measured on **your** image.

Individual steps:

```bash
# scan a running QNX target (ssh) and print the blast-radius score
python3 -m blastradius scan --port 2222 --uid 1000

# harden a secpolgenerate policy
python3 -m blastradius harden --policy images/generated.secpol --out hardened.secpol --cap 20

# render the HTML report from collected results
python3 -m blastradius report --results report/results.json --out report/index.html
```

The probe/hog/victim build with `make -C target/probes` (`qcc`, any QNX 8.0
arch). Networking uses QEMU
user-mode forwarding (`ssh -p 2222 root@127.0.0.1`), so **no root/bridge setup
is needed** — see [`scripts/qemu-run.sh`](scripts/qemu-run.sh).

## Scope & honesty

Honesty is a feature here, not a footnote — every closure is labelled by the
strength of its evidence, which is exactly what a safety assessor needs.

- The scans and the timing trace are measured on a live QNX 8.0.6 target under
  QEMU/KVM. Nothing is simulated or hard-coded.
- **Proven** closures are re-measured on the hardened image. The kernel
  `procnto -P` priority cap is enforced for every process regardless of type, so
  it is measurable against a uid-1000 process directly — this closes the
  highest-severity channel and drives the **~97× timing result** (3,635 → 37.5 ms).
- **Policy-pending** closures (`ipc_reach`, `pathspace_gns`) are closed by the
  **secpol secure-mode** policy this tool generates — but only once the untrusted
  element runs *under the confined type*. On QNX a uid drop does not change type,
  and launching under a type is a genuine system-integration step (`on -T` is not
  supported on the stock image). So Blast Radius **predicts** these with
  `blastradius predict` and flags them, rather than claiming them as measured.
  The mechanism and the generated policy are shown in [`docs/secpol.md`](docs/secpol.md).
- **Residual** channels (`shmem_quota`) are reported as still-open, so the score
  never flatters itself.
- The worst-case-stall *magnitude* is the headline metric; the >20 ms miss
  *count* is host-jitter under QEMU and is deliberately not used for comparison.
- Blast Radius is a measurement, prediction, and evidence aid, **not** a
  certification. It helps you build and verify a freedom-from-interference
  argument; it does not make one for you.

See [`docs/why-different.md`](docs/why-different.md) for an honest comparison with
the other QNX isolation/auditing tools.

## Repo layout

```
target/probes/     QNX target agents (C): br_probe, br_hog, br_victim + Makefile (make ARCH=x86_64|aarch64le)
host/blastradius/  host CLI: scan / score / gate / monitor / sarif / harden / predict / evidence / verify / report + impact model (Python, no deps)
host/tests/        unit tests (run: python3 host/tests/test_core.py)
scripts/           audit.sh (own-image audit), live-attack.sh (real freeze on your target), build-image.sh, qemu-run.sh, lib.sh, attack.sh
images/            generated + hardened secpol policies
examples/          sample scans (stock + hardened baseline) for the CI gate demo
action.yml          reusable GitHub Action: one-step isolation gate for any QNX project
.github/workflows/ CI: unit tests + isolation gate + SARIF upload
demo/              run_all.sh (full pipeline) + assemble.py
report/            generated HTML report + results.json
docs/              why-different (prior art), secpol deep-dive, FFI/ISO 26262 mapping, codelab, video script + record-ready teleprompter, Devpost copy, progress log
```

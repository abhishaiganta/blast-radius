# Blast Radius — measure (and shrink) what one bad process can reach on QNX 8.0

> **If any single process on your QNX system is compromised or simply buggy,
> what else can it break?** Blast Radius answers that empirically, on a *live*
> QNX 8.0 image, then generates the hardening that shrinks the answer — and
> proves the fix on the same running system.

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
  python -m blastradius report --results report/results.json --out report/index.html
  python -m blastradius score examples/stock-scan.json   # 33/100 grade C, 4/11 reachable
  # then open report/index.html in a browser
  ```

  Everything above runs on the committed, measured JSON — the scan/gate/monitor commands add `--host <your-qnx>` when you point it at a live target.

---

## The headline, measured on real QNX (not simulated)

On the **stock** QNX 8.0 developer image that every QNX Everywhere user builds
with `mkqnximage`, an **ordinary unprivileged process** (uid 1000, no special
permissions) can raise its own real-time priority to **SCHED_FIFO 63** while
every driver and system service runs at priority **≤ 21**. So it can preempt
*all of them*. We measured what that does to a 1 kHz-class control loop:

| | control loop alone | with an unprivileged priority-63 CPU hog |
|---|---|---|
| **Stock image** | 0 missed deadlines, worst gap **~10 ms** | worst gap **3,600 ms** (multi-second freeze) |
| **Hardened image** (`procnto -P 20`) | 0 missed | the hog **can’t get priority 63 at all**; worst gap **tens of ms** |

A priority-21 safety loop **frozen for over 3 seconds** by a user with no
privileges — on a car, a robot, or an infusion pump, that is a safety incident.
Blast Radius finds it, scores it, fixes it with one documented QNX knob, and
re-measures to prove the fix — a **~100× reduction in worst-case stall** (the
freeze is always multi-second; the hardened case is always tens of ms, with the
exact figures measured live each run and shown in the report's raw capture).

![Blast Radius report: the measured 3,635 ms freeze on the stock image, the interactive stock/hardened scope, and the before/after blast-radius map](docs/report-screenshot.jpg)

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
# build the probe once with the QNX cross-compiler
qcc -Vgcc_ntox86_64 -o br-probe target/probes/br_probe.c

# audit any running QNX target in one command (--upload ships the probe for you)
python3 -m blastradius scan --host 10.0.0.5 --upload ./br-probe --uid 1000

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
```

Commit a baseline scan of your hardened image, add the `gate` step to your
pipeline, and **the day someone loosens a secpol rule or drops a `procnto -P`
flag, the build fails** with the exact channel that re-opened. The included
[GitHub Actions workflow](.github/workflows/ci.yml) runs the unit tests, proves
the gate catches a regression, and uploads SARIF to code scanning.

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

## How the loop works

```mermaid
flowchart LR
  A[Stock QNX image<br/>mkqnximage] -->|br-probe + timing attack| B[Measure blast radius<br/>11 channels + 300x freeze]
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
you can reach over SSH and get a blast-radius score in under a minute. `--upload`
ships the probe for you, so it's one command:

```bash
qcc -Vgcc_ntox86_64 -o br-probe target/probes/br_probe.c   # build the probe once
python3 -m blastradius scan --host 10.0.0.5 --port 22 --user root \
        --upload ./br-probe --uid 1000
```

Individual steps:

```bash
# scan a running QNX target (ssh) and print the blast-radius score
python3 -m blastradius scan --port 2222 --uid 1000

# harden a secpolgenerate policy
python3 -m blastradius harden --policy images/generated.secpol --out hardened.secpol --cap 20

# render the HTML report from collected results
python3 -m blastradius report --results report/results.json --out report/index.html
```

The probe/hog/victim build with `qcc -Vgcc_ntox86_64`. Networking uses QEMU
user-mode forwarding (`ssh -p 2222 root@127.0.0.1`), so **no root/bridge setup
is needed** — see [`scripts/qemu-run.sh`](scripts/qemu-run.sh).

## Scope & honesty

- Everything in the report is measured on a live QNX 8.0.6 target under QEMU/KVM.
  Nothing is simulated or hard-coded.
- The automated before/after uses global hardening (`procnto -P`,
  `--secure-procfs`, `--root=no`) that a process at uid 1000 can be measured
  against fairly — this closes the highest-severity channel (the real-time
  priority ceiling) and is what drives the ~300× timing result. The IPC- and
  namespace-reach channels are closed by the **secpol secure-mode** policy this
  tool generates, but demonstrating that in the *measured* numbers requires
  launching the probe under a confined type — and on QNX that is a genuine
  system-integration step, not a flag: `on -T` is not supported on the stock
  image and `su` into a confined login is governed by the policy. So we measure
  what a global knob closes and **document** the policy layer in
  [`docs/secpol.md`](docs/secpol.md), rather than overstating the score.
- Blast Radius is a measurement and configuration aid, **not** a certification.
  It helps you build and verify a freedom-from-interference argument; it does
  not make one for you.

## Repo layout

```
target/probes/     QNX target agents (C): br_probe, br_hog, br_victim
host/blastradius/  host CLI: scan / score / gate / monitor / sarif / harden / report (Python, no deps)
host/tests/        unit tests (run: python3 host/tests/test_core.py)
scripts/           build-image.sh, qemu-run.sh, lib.sh, attack.sh
images/            generated + hardened secpol policies
examples/          sample scans (stock + hardened baseline) for the CI gate demo
.github/workflows/ CI: unit tests + isolation gate + SARIF upload
demo/              run_all.sh (full pipeline) + assemble.py
report/            generated HTML report + results.json
docs/              secpol deep-dive, codelab, video script, Devpost copy, progress log
```

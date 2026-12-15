# Blast Radius — Devpost submission

> Submission copy for the QNX Everywhere Global Hackathon. Paste into the Devpost
> fields; each `##` maps to a Devpost section. All numbers are measured on a live
> QNX 8.0.6 target under QEMU/KVM — nothing here is simulated.

**Tagline (one line):**
On QNX, dropping root isn't containment — Blast Radius proves it, scores it, auto-generates the secpol fix, predicts the result, and stamps the ISO 26262 evidence.

**Category:** Developer Tooling & Host Tools
**Also competing for:** Best Use of QNX-specific Technologies · Best Codelab/Tutorial
**Try it:** `bash demo/run_all.sh` → opens a self-contained HTML report (or, no QNX needed, `pip install -e host && python -m blastradius report --results report/results.json --out report/index.html`).

---

## Inspiration

QNX's whole reason to exist is **isolation and determinism**: a microkernel where
drivers and services are ordinary user-space processes, fenced off by message
passing, per-process **abilities**, and **security policies**. That's why it runs
cars, surgical robots, and infusion pumps.

But isolation is only real if it's *configured* — and the stock developer image
everyone builds with `mkqnximage` ships wide open so people can get started. We
asked a simple question: **if any one process on a QNX system is compromised or
just buggy, what else can it break?** On Linux you can at least run
`systemd-analyze security` to get a feel for it. On QNX there is **nothing** like
that — your only options are to read config by hand or buy a professional QNX
penetration test. That gap is what we built into a tool.

## What it does

Blast Radius drops a tiny agent onto a **running** QNX target and empirically
measures the "blast radius" of a single process: for each of **11 isolation
channels** it actually *tries* the thing — raise real-time priority, read another
process's memory via `/proc`, connect-and-message system servers, squat a global
name, map physical memory, set the clock, pin RAM, and more — and reports what
QNX **actually allowed** next to what a contained task **should** be allowed.

It then:
1. **Scores** the result into a single 0–100 blast-radius number (lower = better),
   weighted by severity — and **names the hazard behind the score**: each reachable
   channel is mapped to its concrete consequence on a live QNX system (preempt every
   driver, exhaust RAM, reach the network stack, impersonate a `/dev/can0`), stated
   in the language a safety case speaks.
2. **Auto-generates the hardening** from QNX's own mechanisms: it harvests a
   baseline policy with `secpolgenerate`, transforms it (caps the untrusted
   priority ability, denies name-squatting / RAM-pinning), and emits the
   companion `mkqnximage` flags (`--secpol=secure`, `--secure-procfs=yes`,
   `--root=no`) plus the unprivileged priority ceiling via `procnto -P`.
3. **Re-measures on the hardened image** and renders a self-contained HTML report
   showing the before/after score, the channel map, and the exact config lines
   that closed each hole — each labelled **proven / policy-pending / residual** by
   the strength of its evidence.
4. **Predicts** the post-hardening score on the host (`blastradius predict`), in
   milliseconds, with no image rebuild — so a policy change can be gated in a pull
   request (here: 33 → 7). Nobody else in the QNX tooling space does this.
5. **Emits a hash-stamped ISO 26262 freedom-from-interference evidence bundle**
   (`blastradius evidence` / `verify`) — the archivable, traceable artifact a
   safety assessment is actually built from.

And it's built to be *used*, not just watched. The probe measures **live kernel
state** — it reads none of our config — so it works on **your own image, not our
demo**. One command audits any board you can reach: `scripts/audit.sh --host
<ip> --arch aarch64le` builds the probe for your CPU (x86_64 or 64-bit ARM),
scans your running system, and hands you *your* score plus a SARIF file. Nothing is
simulated — you can even reproduce the live freeze on your own target with
`scripts/live-attack.sh --host <ip> --confirm`. Then
**gate it in CI**: commit a baseline scan, add one step — `blastradius gate
--host <target> --upload … --baseline hardened.json --fail-over 25` — and the day
someone loosens a secpol rule or drops a `procnto -P` flag, the build fails with
the exact channel that re-opened. It ships as a **reusable GitHub Action**
(`action.yml`), so a QNX team adopts the gate in a few lines, and SARIF puts the
findings in your GitHub Security tab alongside your other code-scanning results.

## The headline (measured, not simulated)

The subtle, QNX-specific part: the attacker has **already dropped to uid 1000** — no
special permissions — and *still* wins, because QNX isolation is enforced by the
secpol **type**, not the uid. It raises its own real-time priority to **SCHED_FIFO
63** while every driver and service runs at **≤ 21**, and preempts all of them. We
ran a priority-21, 10 ms control loop (a stand-in for a safety task) and let that
unprivileged process grab the CPU:

| | worst-case stall |
|---|---|
| **Stock image** | **3,635 ms** (multi-second freeze) |
| **Hardened image** (`procnto -P 20`) | **37.5 ms** |

A safety loop **frozen for 3.6 seconds** by a user with no privileges. On a car,
a robot, or an infusion pump, that's a safety incident. One documented QNX knob
shuts it down — **a ~97× reduction in worst-case stall** (3,635 → 37.5 ms,
measured live). (We headline worst-stall *magnitude*, not missed-deadline count:
under QEMU the count is host-jitter-dominated and not comparable between images.)

Blast Radius then **scores** the containment (33 → 20 measured, **→ 7 predicted**
under the confined type), **auto-generates** the secpol policy that closes the rest,
**predicts** that result on the host with no image rebuild, and **stamps** it as a
hash-verifiable ISO 26262 evidence bundle.

## How we built it

- **On-target agents in C** (`target/probes/`), built with `make -C target/probes`
  (`qcc`, any QNX 8.0 arch — `x86_64` or `aarch64le`): a probe that exercises each channel with real QNX microkernel
  APIs (`ConnectAttach`/`MsgSend` with `TimerTimeout`, `resmgr_attach`,
  `name_attach`, `ThreadCtl(_NTO_TCTL_IO)`, `mmap_device_memory`,
  `devctl(DCMD_PROC_INFO)` on `/proc/<pid>/as`), plus a scheduling "hog" and a
  deadline-measuring "victim" using `SCHED_FIFO` and
  `clock_nanosleep(TIMER_ABSTIME)`. Every probe is bounded, reversible, and safe
  to run on a live system.
- **A dependency-free Python host tool** (`host/blastradius/`): scan / score /
  gate / monitor / sarif / harden / **predict** / **evidence** / **verify** /
  report, driven over SSH. `predict.py` is the host-side containment what-if
  engine; `evidence.py` builds and verifies the hash-stamped FFI bundle.
- **A reproducible pipeline** (`scripts/`, `demo/run_all.sh`): builds the stock,
  policy-generating, and hardened images with `mkqnximage` + `mkifs`, boots them
  under QEMU user-mode networking (no root/bridge needed), measures both, and
  renders the report — all from one command.

## Challenges we ran into

The best one: **the attack is so effective it kills your own measurement.** When
the unprivileged hog grabs FIFO 63, it starves *everything* — including the
`sshd` we were reading results through. Our harness would hang forever on the very
freeze it was trying to measure. We fixed it the way you'd harden a real system:
the attack script `trap`s `SIGHUP` and writes its result to the **persistent
`/data` partition**, then we **reboot** to a fresh `sshd` and read the number off
the disk. The measurement is now immune to the freeze it measures.

The second: honestly separating what a **global knob** closes (priority ceiling,
secure `/proc`, root-drop — measurable against any uid) from what the **secpol
policy** closes (which requires launching untrusted code under a confined type).
We measure the first directly and document the second, rather than overstating.

## Accomplishments we're proud of

- It's **empirical, on real QNX** — not a static config linter, not a simulation.
- A complete, one-command loop: measure → score → auto-harden → re-measure →
  report.
- It's a **tool teams can adopt**, not just a demo: a CI gate that fails the build
  on an isolation regression, SARIF output for the Security tab, and a one-command
  scan of any running QNX target.

## What we learned

How deep QNX's ability/secpol model really goes, how `procnto -P` governs the
unprivileged priority ceiling, and how fragile "freedom from interference" is
until you actually configure it — the stock image hands an unprivileged process
the keys to the scheduler.

## What's next

- Launch the probe **under the confined secpol type** so the policy-pending
  closures (`ipc_reach`, `pathspace_gns`) move from *predicted* to *measured* — the
  `predict` engine already models the expected result, so this closes the loop.
- Close the **residual** `shmem_quota` channel by emitting an RLIMIT / size-limited
  tmpfs for untrusted types in the generated hardening.
- **Adaptive Partitioning (APS)** — measure QNX's CPU-budget FFI lever: a hog in a
  budget-limited partition should be contained even when `-P` can't stop it. (Needs
  an APS-enabled image; see `docs/freedom-from-interference.md`.)
- More interference channels (fd/thread exhaustion, message-queue flooding). The
  probe already cross-compiles for `aarch64le`; next is validating the full
  before/after on a physical ARM board (we developed on x86_64 under QEMU).

## Built with

QNX SDP 8.0.6 · C · `qcc` · `mkqnximage` / `mkifs` · `secpolgenerate` / secpol ·
`procnto -P` · Python 3 (no deps) · QEMU/KVM · a lot of `SCHED_FIFO`.

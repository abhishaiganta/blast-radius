# Blast Radius — Devpost submission

> Submission copy for the QNX Everywhere Global Hackathon. Paste into the Devpost
> fields; each `##` maps to a Devpost section. All numbers are measured on a live
> QNX 8.0.6 target under QEMU/KVM — nothing here is simulated.

**Tagline (one line):**
Measure — and shrink — what one compromised process can reach on QNX 8.0, empirically, on a live system.

**Category:** Developer Tooling & Host Tools
**Try it:** `bash demo/run_all.sh` → opens a self-contained HTML report.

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
   weighted by severity.
2. **Auto-generates the hardening** from QNX's own mechanisms: it harvests a
   baseline policy with `secpolgenerate`, transforms it (caps the untrusted
   priority ability, denies name-squatting / RAM-pinning), and emits the
   companion `mkqnximage` flags (`--secpol=secure`, `--secure-procfs=yes`,
   `--root=no`) plus the unprivileged priority ceiling via `procnto -P`.
3. **Re-measures on the hardened image** and renders a self-contained HTML report
   showing the before/after score, the channel map, and the exact config lines
   that closed each hole.

And it's built to be *used*, not just watched: point it at **your own** running
QNX, and **gate it in CI**. Commit a baseline scan of your hardened image, add one
step to your pipeline — `blastradius gate --host <target> --upload … --baseline
hardened.json --fail-over 25` — and the day someone loosens a secpol rule or drops
a `procnto -P` flag, the build fails with the exact channel that re-opened. It
also emits **SARIF**, so findings show up in your GitHub Security tab alongside
your other code-scanning results.

## The headline (measured, not simulated)

On the stock image, an **ordinary unprivileged process** (uid 1000, no special
permissions) can raise its own real-time priority to **SCHED_FIFO 63** while every
driver and service runs at **≤ 21** — so it can preempt all of them. We ran a
priority-21, 10 ms control loop (a stand-in for a safety task) and let that
unprivileged process grab the CPU:

| | worst-case stall | missed deadlines |
|---|---|---|
| **Stock image** | **3219 ms** | 1 |
| **Hardened image** (`procnto -P 20`) | **11 ms** | 0 |

A safety loop **frozen for 3.2 seconds** by a user with no privileges. On a car,
a robot, or an infusion pump, that's a safety incident. One documented QNX knob
shuts it down — **a ~300× improvement in worst-case stall** — and Blast Radius
finds it, scores it, fixes it, and proves the fix on the same live system.

## How we built it

- **On-target agents in C** (`target/probes/`), built with `qcc
  -Vgcc_ntox86_64`: a probe that exercises each channel with real QNX microkernel
  APIs (`ConnectAttach`/`MsgSend` with `TimerTimeout`, `resmgr_attach`,
  `name_attach`, `ThreadCtl(_NTO_TCTL_IO)`, `mmap_device_memory`,
  `devctl(DCMD_PROC_INFO)` on `/proc/<pid>/as`), plus a scheduling "hog" and a
  deadline-measuring "victim" using `SCHED_FIFO` and
  `clock_nanosleep(TIMER_ABSTIME)`. Every probe is bounded, reversible, and safe
  to run on a live system.
- **A dependency-free Python host tool** (`host/blastradius/`): scan / score /
  harden / report, driven over SSH.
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

- **Adaptive Partitioning (APS)** — measure QNX's CPU-budget FFI lever: a hog in a
  budget-limited partition should be contained even when `-P` can't stop it. (Needs
  an APS-enabled image; see `docs/freedom-from-interference.md`.)
- Launch the probe under a confined secpol type to close the IPC/namespace
  channels in the *measured* score (not just the documented policy).
- More interference channels (fd/thread exhaustion, message-queue flooding) and
  aarch64 targets.

## Built with

QNX SDP 8.0.6 · C · `qcc` · `mkqnximage` / `mkifs` · `secpolgenerate` / secpol ·
`procnto -P` · Python 3 (no deps) · QEMU/KVM · a lot of `SCHED_FIFO`.

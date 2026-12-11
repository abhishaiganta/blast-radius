# Why Blast Radius is different

QNX isolation and real-time-interference tooling is a crowded space — including in
this hackathon. We think the honest thing, and the stronger thing, is to say so and
then show exactly what Blast Radius does that the others don't. We read the closest
projects' source before writing this.

## The landscape

| Project | Approach | Timing | Auto-generated fix | Predicts a fix | Score | SARIF | Evidence bundle |
|---|---|---|---|---|---|---|---|
| **Blast Radius** | empirical probe of one process's reach + host prediction | ✅ measured freeze | ✅ secpol + flags | ✅ `predict` | ✅ 0–100 | ✅ | ✅ hash-stamped |
| siege-qnx | stress-test a pipeline, replay under profiles | ✅ measured | ✖ hand-written | ✖ | ✖ | ✖ | ✖ ("does not certify anything") |
| Tail-Hunter | statistical worst-case timing (EVT) | ✅ (mock/synthetic data) | ✖ | ✖ | ✖ | ✖ | ✖ |
| secpol-audit / qnx-guard / QNXLens | **static** secpol/IFS linters | ✖ | partial (policy gen) | ✖ | ✖ | some | ✖ |

(Competitor capabilities are from their public READMEs/source as of December 2026;
treat them as a snapshot.)

## What is genuinely ours

1. **The insight, proven: on QNX, dropping to an unprivileged uid is not
   containment.** Isolation is enforced by the secpol *type*, not the uid. Blast
   Radius *measures* that a uid-1000 process still freezes a priority-21 loop for
   3.6 s and reaches 14 of 20 servers, and quantifies the gap. Most audits — and
   most "an auditor" clones — assume unprivileged = contained. It isn't.

2. **A single blast-radius score (0–100) for one compromised process.** Everyone
   else attacks a *pipeline*. We enumerate what *one* process can reach across 11
   isolation channels and collapse it to one comparable number — the
   `systemd-analyze security` model, which QNX lacks.

3. **The closed loop: measure → auto-generate the secpol policy → predict → prove.**
   siege's fixes are hand-written; Tail-Hunter has none. We harvest
   `secpolgenerate`, transform it, and re-measure.

4. **`blastradius predict` — a host-side containment what-if.** Rebuilding an image
   to test a hardening change takes minutes; we predict the resulting score in
   milliseconds, so policy changes can be gated in a pull request. No competitor
   does this.

5. **A hash-stamped ISO 26262 freedom-from-interference evidence bundle.** Safety
   assessments are built from archivable, traceable evidence artifacts. siege
   explicitly "does not certify anything." `blastradius evidence` + `verify`
   produce and re-check exactly that artifact.

6. **Honesty tiers (proven / policy-pending / residual).** We never report one rosy
   number. Each closure is labelled by the strength of its evidence — which is the
   discipline a safety case actually requires, and which turns our one measurement
   limitation (confined-type launch) into a clearly-scoped, predicted result rather
   than an overclaim.

7. **It runs on *your* image, not a fixed demo.** The probe measures live kernel
   state — it calls `pthread_setschedparam`, walks the real `/proc`, `ConnectAttach`s
   to real channels, tries `mmap_device_memory` — on whatever QNX 8.0 target it is
   dropped onto, and reads none of our configuration. `scripts/audit.sh --host
   <board>` builds the probe for your CPU (x86_64 or aarch64le), scans your running
   system, and hands you *your* score and a SARIF file. Our stock→hardened images
   are only the reproducible *proof*; the deliverable is a general-purpose auditor
   for the image you actually ship. Several isolation entries only ever run against
   their own canned scenario — this one gives a judge a real number on their own BSP
   during judging.

## What we deliberately do *not* claim

- We do not claim the IPC/namespace channels are *measured* closed — they are
  *predicted* closed under the confined type, and flagged as such.
- We do not use the raw missed-deadline count as a headline; under QEMU it is
  host-jitter-dominated. The worst-stall magnitude is the signal.
- We are measurement, prediction, and evidence — not certification.

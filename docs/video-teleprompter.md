# Demo video — record-ready teleprompter (target 2:45, hard limit 3:00)

Read the **SAY** lines verbatim; do the **[DO]** action beside each. Everything on
screen is real QNX 8.0.6 under QEMU/KVM — show the live terminal, never cut away
from live output. Numbers below are the committed capture; use your own run's
numbers if you re-measure (they vary slightly). Two panes: terminal (WSL) left,
`report/index.html` right.

> The one rule: when the hog fires, the terminal **visibly stalls ~3 seconds**
> before the result prints. Do **not** cut that pause — it *is* the demo.

---

### 0:00 – 0:18 · Hook
**[DO]** Booted QNX prompt. Run `ssh -p 2222 root@127.0.0.1 'uname -a'`.
**SAY:** "This is QNX 8.0 — the real-time microkernel in over 275 million vehicles,
plus surgical robots and infusion pumps. Its whole promise is *isolation*: one bad
process can't take down the rest. I'm going to show you that on the stock image,
that promise isn't kept — and then keep it, in one command."

### 0:18 – 0:52 · The live attack (the freeze)
**[DO]** Run `./br-victim 21 10 5` alone → `worst_gap ≈ 10 ms`.
**SAY:** "Here's a priority-21 control loop — a stand-in for a brake or motor task.
On its own it holds its 10-millisecond beat."
**[DO]** Run the victim, then `./br-hog 1000 63 4`. **Let the terminal freeze.**
**SAY:** "Now an ordinary process — one that's *already dropped root*, unprivileged
uid 1000 — just raises its own SCHED_FIFO priority to 63 and spins every CPU…"
**[DO]** Result prints: `worst_gap ≈ 3635 ms`.
**SAY:** "…and the safety loop is frozen for **three-point-six seconds**. That's a
missed brake command. A classic priority-inversion starvation — live, measured, not
simulated."

### 0:52 – 1:05 · The QNX-specific insight
**SAY:** "Here's the part most people miss: it still won *after* dropping root.
On QNX, isolation is governed by the secpol **type**, not the uid. Dropping
privileges is **not** containment — and almost every audit assumes it is."

### 1:05 – 1:32 · Measure the blast radius + impact
**[DO]** Run `python3 -m blastradius scan --port 2222`.
**SAY:** "Blast Radius drops a probe on the live target and *tries* every isolation
channel — eleven of them — and reports what QNX actually allowed. It scores the
containment into one number: this image is a **33 out of 100**, grade C."
**[DO]** Point at the "What a compromised process can do to this system" block.
**SAY:** "And it names the hazard, not just the score: this process can preempt every
driver, exhaust RAM, reach 14 of 20 servers, and impersonate a device. That's
freedom-from-interference — the ISO 26262 and IEC 62304 argument — in plain terms."

### 1:32 – 2:00 · Fix it with QNX's own mechanisms
**[DO]** Run `blastradius harden --policy generated.secpol --out hardened.secpol`.
**SAY:** "The fix uses QNX's own tools. `secpolgenerate` learns what every real
service legitimately needs; Blast Radius hardens that policy — caps the untrusted
`priority` ability, denies the dangerous ones — and sets the system-wide
unprivileged priority ceiling with `procnto -P`."
**[DO]** Show the changelog, then the hardened image booting.
**SAY:** "One command rebuilds a hardened image — secure secpol, locked-down procfs,
root dropped, priority ceiling enforced by the kernel."

### 2:00 – 2:22 · Prove it (re-attack)
**[DO]** Run the same attack on the hardened target → `setsched(63) failed`,
`worst_gap ≈ 37.5 ms`.
**SAY:** "Same attack, hardened image. The unprivileged process **can't get high
priority at all** — the kernel denies it. Worst-case stall drops from three-point-six
seconds to **thirty-seven milliseconds** — about **97 times** — re-measured on the
same running system."
**[DO]** Cut to `report/index.html`: scope freeze, score 33 → 20, containment ledger.
**SAY:** "And it's honest: the priority fix is *proven*, re-measured. The IPC and
name-squatting fixes are *policy-pending* — closed by the generated policy, once you
launch under the confined type. Nothing is overstated."

### 2:22 – 2:40 · Predict + certify
**[DO]** Run `blastradius predict` (33 → 7), then `blastradius evidence` + `verify`
(VERIFIED).
**SAY:** "It even **predicts** the hardened score on the host — 33 to 7 — with no
image rebuild, so you can gate a policy change inside a pull request. And it emits a
**hash-stamped ISO 26262 evidence bundle** that `verify` re-checks — the artifact a
safety assessor actually files."

### 2:40 – 2:55 · Run it on your own system + close
**[DO]** Show `scripts/audit.sh --host <board> --arch aarch64le` (score banner), and
`scripts/live-attack.sh --host <board> --confirm`.
**SAY:** "This isn't tied to our image. The probe measures live kernel state, so one
command audits **your own** QNX board — x86 or ARM — and one runs the real attack on
it. Drop the gate into CI as a GitHub Action and the day someone loosens a rule, the
build fails. Measure, predict, prove. Thank you."

---

## Buzzwords / specifics to make sure land (all true, say at least once)
- real-time **microkernel** RTOS; **275M+ vehicles**; safety-critical (automotive, medical, robotics)
- **SCHED_FIFO priority-63** starvation / **priority inversion**; **3,635 ms → 37.5 ms ≈ 97×**
- **uid ≠ containment**; isolation by **secpol type**, per-process **abilities**
- **11 isolation channels**; **blast-radius score 33→20→7**; grade C→B
- **freedom-from-interference (FFI)**, **ISO 26262-6 Annex D**, **IEC 62304** segregation
- QNX mechanisms: **`secpolgenerate`**, **`procnto -P`** priority ceiling, **`--secure-procfs`**, root-drop, ASLR
- **non-destructive probe** (safe on a live system) vs the **live, opt-in attack**
- host-side **`predict`** (no rebuild, gate in a PR); **hash-stamped evidence bundle** + `verify`
- **SARIF** → GitHub Security tab; **GitHub Action** one-step CI gate; **x86_64 + aarch64**
- the honesty tiers: **proven / policy-pending / residual**

## Capture these shots in advance (so the live take is smooth)
1. Stock attack — the visible hang + `worst_gap≈3635ms`.
2. `scan` table + the "what a compromised process can do" impact block.
3. `harden` changelog.
4. Hardened re-attack — `setsched(63) failed` + `≈37.5ms`.
5. `predict` (33→7) and `evidence` + `verify` (VERIFIED).
6. Report scroll — scope, impact cards, score, containment ledger, evidence.
7. `audit.sh` + `live-attack.sh` score/result banners on a target.

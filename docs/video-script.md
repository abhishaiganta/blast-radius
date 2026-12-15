# Demo video script (target: 2:45, hard limit 3:00)

> **Recording?** Use [`video-teleprompter.md`](video-teleprompter.md) — the
> word-for-word, timed, read-and-run version. This file is the storyboard behind it.

Judges may stop at 3:00. Lead with the result. Everything shown is real QNX
8.0.6 under QEMU — show the terminal, don't cut away from live output. Use the
numbers from *your* run (they vary a little); the ones below are representative.

**Recording setup:** terminal (WSL) on the left running the commands, the
generated `report/index.html` open in a browser on the right. 1080p, no
copyrighted music (silence or a CC0/royalty-free track you have rights to).

> Tip: the single most visceral moment is the live freeze — when you launch the
> unprivileged hog, the terminal itself stalls for ~3 seconds before the result
> prints. Don't cut that pause; it *is* the demo.

---

### 0:00–0:20 — The hook (talk over a booted QNX prompt)
> "This is QNX 8.0 — the real-time OS in over 275 million vehicles — booted here
> on QEMU. QNX's whole promise is isolation: if one process misbehaves, it can't
> take down the rest. Let me show you what the *stock* developer image actually
> allows an unprivileged process to do."

Show: `ssh -p 2222 root@127.0.0.1 'uname -a'` → QNX banner.

### 0:20–1:05 — The attack (live)
> "Here's a priority-21 control loop — the kind that runs a brake or a motor. On
> its own, it holds its ~10 ms beat."

Run `br-victim` alone → `worst gap ~10 ms`.

> "Now an **ordinary user who has already dropped to an unprivileged uid** — 1000,
> no special permissions — starts a background task that just raises its own
> real-time priority and spins on every CPU."

Run the victim + `br-hog 1000 63 4`. **Let the terminal visibly hang**, then show
the result line: `attack: … worst_gap≈3635ms`.

> "The control loop was frozen for **3.6 seconds** — by a process that had already
> given up root. On QNX, dropping root is *not* containment: isolation is governed
> by the security *type*, not the uid. And this is the image every QNX developer
> starts from."

### 1:05–1:40 — Measure the blast radius
> "Blast Radius measures this empirically. It drops a probe on the live target
> that *tries* every isolation channel and reports what QNX actually allowed."

Run `python3 -m blastradius scan --port 2222`. Show the table: priority ceiling
OPEN (high), shmem OPEN, ipc-reach OPEN, name-squat OPEN — and the ones QNX
*does* contain (process memory, signals, physical memory, I/O) in green.

> "It scores the containment into one number. The stock image scores a 33 — and
> the worst channel, the real-time priority ceiling, is wide open. That's the
> one that just froze our safety loop."

Point at the terminal's **"What a compromised process can do to this system"**
block (printed right under the table).

> "And it doesn't stop at a score — it spells out the hazard: this process can
> preempt every driver, exhaust RAM, reach 14 of 20 servers, and impersonate a
> device. That's freedom-from-interference stated in safety-case language, not just
> a security scan."

### 1:40–2:15 — Fix it with QNX's own mechanisms
> "The fix uses QNX's own tools. `secpolgenerate` learns what every real process
> legitimately needs; Blast Radius hardens that policy, denies the dangerous
> abilities to untrusted types, and sets the unprivileged priority ceiling with
> `procnto -P`. One command rebuilds a hardened image."

Show `blastradius harden …` output (the changelog: "cap priority to 0-20…"),
then the hardened image booting.

### 2:15–2:45 — Prove the fix, show the report
> "Same attack, hardened image."

Run the hog on the hardened target → `thread setsched(63) failed` + victim
`worst_gap ≈ 37.5 ms`.

> "The unprivileged process can't get high priority at all. Worst-case stall drops
> from 3.6 seconds to 37.5 milliseconds — about **97×** — measured on the same
> running system."

Cut to `report/index.html`: the before/after scope (full red → a sliver of green),
the score 33 → 20, and the **containment ledger** — proven, policy-pending,
residual.

> "And here's the honest part that wins trust: Blast Radius never reports one rosy
> number. The priority fix is *proven*, re-measured. The IPC and name-squatting
> fixes are *policy-pending* — the secpol policy it generated closes them, but only
> once you launch under the confined type. One channel is still *residual*. It even
> **predicts** the hardened score on the host — 33 to 7 — with no image rebuild, so
> you can gate a policy change in a pull request."

Show `blastradius predict` (33 → 7) and `blastradius evidence` + `verify` (the
hash-stamped bundle, "VERIFIED").

> "Measure, predict, prove — with a hash-stamped ISO 26262 evidence bundle. That's
> the freedom-from-interference check QNX's safety customers need."

Show, for ~4 seconds, one command and its highlighted score banner:
`scripts/audit.sh --host <your-board> --arch aarch64le`

> "And it's not limited to our image — the probe measures live kernel state, so
> one command audits *your own* QNX board, x86 or ARM, and hands you your score.
> Point it at the system you actually ship. Thanks."

---

**Shots to capture in advance** (so the live take is smooth):
1. Stock attack result — the visible hang + the `~3635 ms` line.
2. `blastradius scan` table on stock (grade C, priority ceiling OPEN).
3. `blastradius harden` changelog.
4. Hardened attack (`setsched(63) failed` + `~37.5 ms`).
5. `blastradius predict` (33 → 7) and `blastradius evidence` + `verify` (VERIFIED).
6. Slow scroll of `report/index.html` — scope, score, containment ledger, evidence.
7. `scripts/audit.sh --host <board> --arch aarch64le` — the highlighted score
   banner, proving the one-command "audit your own image" claim.

# Demo video script (target: 2:45, hard limit 3:00)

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
> its own, it never misses a deadline."

Run `br-victim` alone → `0 missed deadlines, worst gap ~15 ms`.

> "Now an **ordinary unprivileged user** — uid 1000, no special permissions —
> starts a background task that just raises its own real-time priority and spins
> on every CPU."

Run the victim + `br-hog 1000 63 4`. **Let the terminal visibly hang**, then show
the result line: `attack: … missed_deadlines=1 worst_gap≈3200ms`.

> "The control loop was frozen for **over three seconds** — by a user with no
> privileges. On a car or an infusion pump, that's a safety incident. And it's
> the image every QNX developer starts from."

### 1:05–1:40 — Measure the blast radius
> "Blast Radius measures this empirically. It drops a probe on the live target
> that *tries* every isolation channel and reports what QNX actually allowed."

Run `python3 -m blastradius scan --port 2222`. Show the table: priority ceiling
OPEN (high), shmem OPEN, ipc-reach OPEN, name-squat OPEN — and the ones QNX
*does* contain (process memory, signals, physical memory, I/O) in green.

> "It scores the containment into one number. The stock image scores a 33 — and
> the worst channel, the real-time priority ceiling, is wide open. That's the
> one that just froze our safety loop."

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
`worst_gap ≈ 11 ms, 0 missed`.

> "The unprivileged process can't get high priority at all. Worst-case stall
> drops from over three seconds to about eleven milliseconds — nearly **300×** —
> measured on the same running system."

Cut to `report/index.html`: the before/after timing bars (full red → a sliver of
green), and the blast-radius map — the priority-ceiling tile flips from red
"reachable" to amber "closed by hardening".

> "Blast Radius: find what one bad process can reach on QNX, score it, and shrink
> it — proven on the running system. You can point it at your own QNX target in
> one command. It's the freedom-from-interference check QNX's safety customers
> need, as a tool. Thanks."

---

**Shots to capture in advance** (so the live take is smooth):
1. Stock attack result — the visible hang + the `~3200 ms` line.
2. `blastradius scan` table on stock (grade C, priority ceiling OPEN).
3. `blastradius harden` changelog.
4. Hardened attack (`setsched(63) failed` + `~11 ms, 0 missed`).
5. Slow scroll of `report/index.html` — dials, timing bars, before/after map.

# Demo video teleprompter (target 2:45, Devpost limit: under 3:00)

Devpost requires the demo video to be public on YouTube and **under 3 minutes**.
This script lands at about **2:45**, which leaves a safety margin.

How to use this: read the **SAY** lines out loud, word for word. Do the **DO** line
beside each. Everything on screen is real QNX 8.0.6 under QEMU. Show the live
terminal and never cut away from live output.

**The one rule:** when the hog fires, the terminal visibly stalls for about three
seconds before the result prints. Do not cut that pause. It is the whole demo.

Two panes while recording: terminal on the left, `report/index.html` on the right.
Spoken pace is about 150 words a minute, so keep it relaxed and let the pauses land.

---

## 0:00 - Hook

**DO:** Booted QNX prompt. Run `ssh -p 2222 root@127.0.0.1 'uname -a'`.

**SAY:**
> This is QNX 8.0. It runs inside more than 275 million vehicles, plus surgical
> robots and infusion pumps. QNX is built on one promise: isolation. One bad
> process should never take down the rest. I'm going to show you that on the
> default image, that promise breaks. Then I'll fix it in one command, with
> Blast Radius.

## 0:18 - The attack, live

**DO:** Run `./br-victim 21 10 5` alone. It prints `worst_gap ≈ 10 ms`.

**SAY:**
> Here is a safety loop running at priority 21, the same band as QNX's own drivers.
> Think of it as a brake controller. On its own, it hits its 10 millisecond beat
> every time.

**DO:** Start the victim again, then run `./br-hog 1000 63 4`. Let the terminal freeze.

**SAY:**
> Now watch. This process has already given up root. It's just a normal,
> unprivileged user. All it does is raise its own priority to 63 and spin the CPU.

**DO:** The result prints: `worst_gap ≈ 3635 ms`.

**SAY:**
> And the brake loop just froze for three and a half seconds. That is a missed
> brake command. No exploit. No root. Just the scheduler, used exactly how QNX
> allows.

## 0:52 - The insight

**SAY:**
> Here's the part most teams miss. It won after dropping root. On QNX, isolation
> comes from the security type a process runs under, not its user ID. So dropping
> privileges does not contain anything. That insight is what Blast Radius is built
> on.

## 1:05 - Measure the blast radius

**DO:** Run `python3 -m blastradius scan --port 2222`. Show the table and score.

**SAY:**
> Blast Radius drops a tiny probe onto the live target and actually tries every
> isolation channel. Eleven of them. It reports what QNX really allowed, and rolls
> it into one number. This image scores 33 out of 100.

**DO:** Point at the "What a compromised process can do to this system" block.

**SAY:**
> A score alone isn't enough, so Blast Radius spells out the blast radius itself.
> This one process can preempt every driver, exhaust memory, reach 14 of 20
> servers, and impersonate a device. That's the freedom from interference story
> that ISO 26262 and IEC 62304 actually ask for.

## 1:32 - Fix it with QNX's own tools

**DO:** Run `blastradius harden --policy generated.secpol --out hardened.secpol`.
Show the changelog.

**SAY:**
> The fix uses QNX's own mechanisms. Blast Radius takes the policy that
> secpolgenerate learns from your running system, and hardens it. It caps the
> priority ability for untrusted code, locks down the dangerous ones, and sets the
> kernel's unprivileged priority ceiling with procnto dash P.

**DO:** Show the hardened image booting.

**SAY:**
> One command rebuilds a hardened image. Secure policy, locked down proc, root
> dropped, and that priority ceiling enforced by the kernel.

## 2:00 - Prove the fix

**DO:** Run the same attack on the hardened target. Show `setsched(63) failed` and
`worst_gap ≈ 37.5 ms`.

**SAY:**
> Same attack, hardened image. This time the unprivileged process can't raise its
> priority at all. The kernel denies it. The worst case stall drops from three and
> a half seconds to 37 milliseconds. That's about 97 times better, re-measured on
> the same running system.

**DO:** Cut to `report/index.html`. Scroll the scope, the score 33 to 20, and the
containment ledger.

**SAY:**
> And Blast Radius stays honest. The priority fix is proven, because we re-measured
> it. The IPC and name squatting fixes are policy pending. The generated policy
> closes them once you launch under the confined type. We call that the containment
> ledger.

## 2:22 - Predict and certify

**DO:** Run `blastradius predict` (33 to 7), then `blastradius evidence` and
`blastradius verify` (VERIFIED).

**SAY:**
> Two features turn this into a real workflow. The predict feature computes the
> hardened score on your laptop, 33 down to 7, with no image rebuild. So you catch a
> regression inside a pull request. And the evidence bundle stamps the whole result
> with a hash that verify can re-check. That's the artifact a safety assessor files.

## 2:40 - Run it on your own system, and close

**DO:** Show `scripts/audit.sh --host <board> --arch aarch64le` and
`scripts/live-attack.sh --host <board> --confirm`.

**SAY:**
> And none of this is tied to our image. Point Blast Radius at your own QNX board,
> x86 or ARM. One command audits it, one command runs this real attack on it, and
> the GitHub Action fails your build the day someone weakens a rule. Measure,
> predict, prove. That's Blast Radius.

---

## Buzzwords and specifics to land (all true, say each at least once)

Real time microkernel RTOS, 275 million plus vehicles, safety critical.
SCHED_FIFO priority 63 starvation, a priority inversion. 3,635 ms down to 37.5 ms,
about 97 times. Dropping root is not containment: isolation by secpol type, not
user ID, with per process abilities. Eleven isolation channels, blast radius score
33 to 20 to 7. Freedom from interference, ISO 26262-6 Annex D, IEC 62304
segregation. QNX mechanisms: secpolgenerate, procnto -P priority ceiling,
secure-procfs, root drop. Non destructive probe versus the live opt-in attack.
The predict feature (no rebuild, gate in a PR). The hash stamped evidence bundle
plus verify. SARIF into the GitHub Security tab. One step GitHub Action. x86_64 and
aarch64. The honesty tiers: proven, policy pending, residual.

## Shots to capture in advance (so the live take is smooth)

1. Stock attack: the visible hang, then `worst_gap ≈ 3635 ms`.
2. `scan` table plus the "what a compromised process can do" impact block.
3. `harden` changelog.
4. Hardened re-attack: `setsched(63) failed` plus `≈ 37.5 ms`.
5. `predict` (33 to 7), and `evidence` plus `verify` (VERIFIED).
6. Report scroll: scope, impact cards, score, containment ledger, evidence.
7. `audit.sh` and `live-attack.sh` result banners on a target.

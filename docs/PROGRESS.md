# Blast Radius — engineering progress log

A running record of what's built, decided, and still open. Newest at top.

## 2026-12-14 — Live attack on your own target + record-ready teleprompter (DONE)

- [x] **`scripts/live-attack.sh`** — run the REAL priority-starvation freeze on any
      QNX target over SSH, not just our capture. Builds br-victim/br-hog for the
      chosen arch, runs the control loop alone, then under an unprivileged
      priority-63 hog, and prints worst-case stall before/after. Clearly flagged
      DISRUPTIVE: requires `--confirm` (it deliberately freezes the target), loud
      warnings, and a graceful "the freeze wedged sshd — reboot and read t.out off
      disk" path (that IS the attack working). Reuses the proven guest `attack.sh`.
- [x] **Generalized `scripts/attack.sh`** to take an optional workdir ($3, default
      /data/home/qnxuser) so it runs on arbitrary images; demo/run_all.sh (2-arg
      call) unchanged. Still POSIX `sh`-compatible.
- [x] **`docs/video-teleprompter.md`** — record-ready, timed (2:45), word-for-word
      SAY/[DO] lines, with a buzzword/specifics checklist (microkernel, SCHED_FIFO,
      priority inversion, uid≠containment, FFI/ISO 26262/IEC 62304, procnto -P,
      secpolgenerate, 97×, predict, hash-stamped evidence, SARIF, Action, aarch64)
      and the shot list. video-script.md now points to it as the storyboard.
- [x] Docs: README (live-attack section + repo layout), devpost ("nothing is
      simulated — reproduce the freeze on your own target"). bash -n + sh -n clean.

## 2026-12-14 — Core additions: impact model + one-step CI Action (DONE)

Beyond UI: made the demo prove impact/scale/use, hitting the judging axes. All
host-side so it is testable before the deadline (no untested C shipped).

- [x] **Impact model (`host/blastradius/impact.py`).** Maps each of the 11 channels
      to its concrete QNX consequence: the capability it grants, the subsystems it
      endangers (control loops, io-sock, devb, device impersonation), and a grounded
      automotive/medical scenario. Honest — describes the consequence of what the
      probe measured, invents nothing. `hazards(findings)` returns one record per
      reachable channel, worst-severity first.
- [x] **Surfaced everywhere the score appears:** the `scan`/`score` terminal output
      now prints "What a compromised process can do to this system" + a bottom-line
      verdict (makes the live demo self-selling); the report has a new **"What a
      compromised process can do"** section (severity-coded hazard cards); the
      evidence bundle gains a `hazards` list (VERSION 1.2.0) so the safety artifact
      names the hazard, which is what ISO 26262 hazard analysis wants.
- [x] **Reusable GitHub Action (`action.yml`).** One-step adoption: `uses:
      abhishaiganta/blast-radius@v1` with host/baseline/fail-over runs the gate +
      SARIF. Concrete developer-tooling adoption story. README + devpost updated.
- [x] Used ASCII (not em-dash) in impact strings so the terminal output is clean on
      any console. Tests 17/17 (added impact + hazards + bundle-hazards tests).
      Report re-rendered (76 KB) and verified in-browser; no console errors.

## 2026-12-14 — Report UI reskin: light test-&-measurement datasheet (DONE)

The report read as the classic AI cluster (near-black ground + one bright
acid-green accent + monospace on every label). Reskinned it, in `report.py`
CSS/HTML only — no data or interaction logic touched — into a credible light
engineering datasheet:

- Cool paper ground (#eef1f5), ink text (#15202b), white instrument panels with
  graph-paper grids and corner ticks. Flipped all `:root` vars + the handful of
  hardcoded dark hexes (log hover, stat tints, code, diff cells, score-bar text,
  pulse, raw block).
- Colour is now strictly semantic: red = reached/alarm, green = contained/safe,
  amber = policy-pending, blue = code/flags. No decorative accent.
- Monospace confined to actual data (numeric readouts, status table, raw capture,
  code chips, figure refs). Prose, labels, controls, section eyebrows → IBM Plex
  Sans. Toggle/Replay are now sans dark pills.
- Nameplate: a signal-red mark + "Blast Radius — isolation auditor for QNX 8.0"
  (sans), replacing the mono tracked eyebrow.
- Verified in-browser section by section (hero, scope freeze, radial, score bar,
  ledger, findings, diff, raw) — no console errors, 14/14 tests still pass.
- Refreshed docs/report-screenshot.jpg to the new light hero (scope freeze +
  3,635→37.5 ms readouts) and updated the README caption.

Rationale: user flagged the dark theme as an AI tell; a light T&M-datasheet look
is more distinctive and more credible to the safety/automotive judges. See
[[qnx-hackathon-user-prefs]].

## 2026-12-11 — "Runs on your own image" finalization (DONE)

Verified end-to-end that Blast Radius is a genuine general-purpose auditor, not a
staged demo, and made the bring-your-own-image path first-class.

- [x] **Confirmed the probe measures live kernel state, not our config.** Re-read
      `br_probe.c`: every channel is a real syscall against whatever target it lands
      on — `pthread_setschedparam` sweeps the reachable priority, it walks the real
      `/proc` via `devctl(DCMD_PROC_STATUS/INFO)`, real `ConnectAttach`, real
      `mmap_device_memory`/`ThreadCtl`/`mlockall`. Nothing reads our image. The
      "stock" image is just the literal `mkqnximage --secpol=no` default every new
      QNX dev gets — the real out-of-box posture, not a contrived victim. So the
      answer to "can a judge run it on their own image?" is yes, and that's the point.
- [x] **Added `target/probes/Makefile`** — `make ARCH=x86_64|aarch64le OUT=…`
      builds br-probe/hog/victim for the target CPU. Real embedded QNX is mostly
      ARM, and the docs previously only showed x86_64; this unblocks a judge with an
      ARM board. (Tabs verified; GNU make.)
- [x] **Added `scripts/audit.sh`** — one command to audit ANY reachable QNX target:
      build the probe for the chosen arch, upload+scan live (uid 1000), write
      scan.json + SARIF, optional `predict` (with a policy) and `--fail-over` gate.
      No mkqnximage, no bundled image. Defaults the remote probe to `/tmp` so it
      works on images without `/data/home/qnxuser`. `bash -n` clean.
- [x] **Docs threaded the general-purpose framing:** README (two own-image sections
      now show `make`/ARM + the `audit.sh` one-liner + the `--probe /tmp` note; repo
      layout updated), why-different.md (new differentiator #7: "runs on *your*
      image, not a fixed demo"), devpost.md ("built to be used" rewritten around
      live-state/any-arch/one-command; `qcc` → `make`; aarch64 moved out of
      "what's next" since the probe now cross-compiles for it).
- [x] Re-verified: 14/14 tests, score 33, predict 33→7, evidence digest + verify
      VERIFIED. Report unchanged (already carries the own-image note + ledger).

## 2026-12-10 — Design overhaul (de-"AI-slop") + sharpened winning point

Studied the judging (4 equally-weighted axes: tech/QNX use, design & completeness,
impact, innovation) and pulled design guidance from the Anthropic frontend article,
the taste-skill, vercel web-design-guidelines, and the image-to-code skill. Then
re-executed the report so it reads as a real instrument, not a generated page.

- [x] **Off the AI-default fonts.** The report used Space Grotesk — which the
      Anthropic article explicitly names as a *current* AI-convergence tell.
      Switched to **IBM Plex** (Sans + Condensed for the engineering-nameplate
      hero, Mono for the instrument readouts): a real technical typeface, coherent
      one-family system.
- [x] **Removed the generated-page tells:** ALL-CAPS tracked labels → sentence
      case; middle-dot meta strings ("A · B · C") → a clean key/value status
      readout; kept red/green only because they are *domain-semantic* (alarm vs
      contained), not decoration; warm near-black ground, not #000.
- [x] **Hero leads with the undeniable claim** ("An unprivileged process froze a
      safety loop for 3.6 seconds") in a condensed display face, with the live
      interactive scope as the proof directly under it. One bold moment; quiet
      everywhere else. Generous vertical rhythm (72px section gaps, ≤62ch lines).
- [x] **New "Reproduce this capture" section** closes the loop claim → proof →
      verify-it-yourself: the exact no-QNX commands, plus the real product point
      that the probe is **non-destructive / safe to run on a live system** (unlike
      a pentest). This is the credibility differentiator for judges reviewing 1000s.
- [x] Refreshed the README screenshot to the new design; fixed stale caption
      numbers. 9/9 tests still pass; no console errors; live site redeploys on push.

## 2026-12-10 — Interactive report + live hosting + install fix (stand-out pass)

Making it instantly tryable by a judge and more alive, without faking anything.

- [x] **Interactive report.** The scope hero now has a Compare / Stock / Hardened
      view toggle and a "Replay the attack" control that sweeps a playhead across
      the REAL captured samples beat-by-beat (live "beat N/337 · X ms" readout,
      alarm colour when latency blows past 3× the deadline). Both endpoints are
      measured, so the interactivity is honest — no interpolated states. Respects
      prefers-reduced-motion (shows the full static trace instead).
- [x] **Live hosted report** via `.github/workflows/pages.yml`: GitHub Pages
      rebuilds the report from `report/results.json` with the same CLI and
      publishes it, so the URL is reproducible proof. Enabled Pages (workflow
      build). Live: https://abhishaiganta.github.io/blast-radius/ (results.json
      served next to it for verification). "See it live" — real data, zero setup.
- [x] **Fixed `pip install -e host`** — it had NEVER worked (`readme="../README.md"`
      points outside the package dir; setuptools refuses it). CI used PYTHONPATH so
      it was never hit, but a judge cloning the repo would hit it immediately.
      Removed the readme field; verified `pip install -e host` + `python -m
      blastradius …` works from a clean clone.
- [x] **README "See it now"** block at the top: live link + a verified 60-second,
      no-QNX quickstart (render the real capture, score a shipped example).
- [x] Stopped tracking `*.egg-info/` (added to .gitignore). CI + Pages both green.

## 2026-12-10 — Real measured waveform + raw-capture evidence (validity)

Feedback: the graphs "looked made up" because the trace was a sine wave *drawn*
from the numbers. Fixed by plotting genuine measured data.

- [x] `br-victim` now records per-beat wake latency (ms) to a file; `attack.sh`
      captures it, `br_samples()` reads it back, `assemble.py` stores it (capped
      ~600 pts, spike preserved) in `results.json` timing.{stock,hardened}_samples.
- [x] Report scope plots the REAL waveform: flat ~10 ms baseline with one genuine
      multi-second spike (the freeze); hardened line stays low. No synthesis.
- [x] New "Raw capture" section: the probe's verbatim lines (real `reachable=…`
      findings, real `worst_gap=…ms`, actual `t.samples[] ms: …`) so judges can
      see nothing is mocked; full results.json ships in the repo.
- [x] Honest framing: hardened residual (tens of ms) labelled QEMU host jitter;
      ratio stated as ~100× (varies per run; freeze always multi-second).
- [x] Representative run: stock 3635 ms / hardened 37.5 ms. 9/9 tests pass.

## 2026-12-10 — Runtime drift monitor + end-to-end verification (DONE)

- [x] `blastradius monitor`: periodically re-scans a live target, compares to a
      known-good baseline, and alerts on drift (channel re-opened or score climb).
      Flags: `--interval`, `--once`, `--max-checks`, `--fail-over`, `--alert-cmd`
      (gets `BR_DRIFT`/`BR_SCORE`/`BR_HOST` env for webhooks), `--out`. Exit 1 if
      drift was seen. This is the *runtime* FFI monitor, complementary to the
      build-time `gate`.
- [x] Fixed README: `--upload` must point at a *compiled* br-probe; docs now show
      `qcc -o br-probe …` first (was pointing at the source dir — would not work).
- [x] End-to-end live verification (scan/gate/monitor/sarif) against a booted VM —
      all work. scan=33/C, gate FAIL exit1, monitor --once DRIFT exit1, sarif 4
      results.
- [x] **Issue found + fixed: probe made non-destructive.** The old `ipc_reach`
      probe sent a bogus `MsgSend` into every server; that violated the probe's
      "safe on a live system" promise. Rewrote it to measure IPC reach with
      `ConnectAttach` alone (which is exactly what secpol `channel_connect` gates;
      attach-then-detach never messages the server). Reachability/score unchanged;
      observed text now "opened a connection to N of M servers' channels".
- [x] **Monitor robustness:** repeated scans under QEMU user-net occasionally hit
      QNX sshd/slirp banner-exchange timeouts (a known QEMU limitation, not the
      probe — removing MsgSend didn't change it). Added retry (3 attempts) per
      check so transient hiccups don't show as drift. On a real target with real
      networking this isn't an issue.
- [x] Fixed test-VM disk corruption from heavy reboot/write churn by rebuilding
      the stock image (`build-image.sh stock`). Regenerated scan artifacts
      (results.json scans + examples + report) with the non-destructive probe;
      kept the valid timing numbers (timing uses hog/victim, not the probe).

## 2026-12-10 — FFI / ISO 26262 framing + bad-PR demo (DONE)

Positioning the tool for QNX's actual market: safety teams must argue
**freedom from interference** (ISO 26262-6 Annex D / Part 9 §6; IEC 62304
segregation). Made the output speak that language.

- [x] `scoring.FFI_CATEGORY` / `ffi_category()`: each channel mapped to Timing &
      execution / Memory / Exchange of information.
- [x] `docs/freedom-from-interference.md`: full mapping table + how to use the
      output as safety-case evidence + honest "measurement not certification".
- [x] Report shows an "ISO 26262 FFI" column; footer frames it as FFI evidence.
- [x] SARIF rules carry `ffiCategory` + iso26262 tags.
- [x] Bad-PR demo: CI gates `examples/candidate-scan.json` vs the hardened
      baseline. **PR #1** (`demo/isolation-regression`) swaps the candidate to the
      regressed stock scan → CI goes **red** on the gate step naming
      `priority_ceiling`; master stays green. Left open as a permanent demo.
      https://github.com/abhishaiganta/blast-radius/pull/1
- [x] Explored QNX Adaptive Partitioning (APS): **not present in the stock
      `mkqnximage` build** (no `aps` util; `on -X` → "no extended scheduler
      installed"; APS is historically a separately-licensed component). Enabling it
      is a large/uncertain build effort — not worth rabbit-holing pre-deadline.
      Documented accurately as the flagship roadmap lever in
      `docs/freedom-from-interference.md` (the FFI four-lever table) so the project
      shows awareness of QNX's full FFI toolkit without overclaiming.

## 2026-12-10 — CI gate + "audit your own QNX" reframe (DONE)

Turned Blast Radius from an impressive demo into a tool teams *adopt* — a gate you
run against your own QNX image, in CI, that fails the build when an isolation
channel regresses. Biggest lever for "genuinely useful" and for winning vs
one-shot demos.

- [x] `blastradius sarif <scan.json>` → SARIF 2.1.0 (`host/blastradius/sarif.py`):
      findings show in GitHub's Security tab. 11 rules, one result per *reachable*
      channel, severity→level (high=error/med=warning/low=note).
- [x] `blastradius score --fail-over N` and `--baseline <scan.json>`: exit codes
      0 pass / 1 regression-or-over-threshold / 2 error. `scoring.regressions()`
      flags channels reachable now but contained in the baseline.
- [x] `blastradius gate` one-command CI entry: scan a target (with `--upload`) +
      apply threshold/baseline → exit code.
- [x] `.github/workflows/ci.yml`: runs unit tests, proves the gate rejects a
      regressed image (stock vs hardened baseline) while a good image passes, and
      uploads SARIF via `github/codeql-action/upload-sarif@v3`. Runs on
      GitHub-hosted runners (host logic needs no QNX); live scans run on a
      self-hosted runner / build box via `blastradius gate --host …`.
- [x] `examples/stock-scan.json` + `examples/hardened-baseline.json` committed for
      the gate demo.
- [x] Unit tests now 9/9 (added regression + SARIF tests).
- [x] Reframed README ("Use it on your own system — and gate it in CI" section)
      and Devpost around audit-your-own-QNX + CI; stock→hardened is the proof.

Verified exit codes: stock `--fail-over 25` → 1; hardened → 0; stock vs hardened
baseline → 1 (flags priority_ceiling); hardened vs stock baseline → 0.

## 2026-12-10 — Measurement, report, publish (DONE)

- **Final measured result (live QNX 8.0.6):** unprivileged uid-1000 process →
  SCHED_FIFO 63 → freezes a priority-21 control loop **3189 ms / 1 missed**;
  `procnto -P 20` denies it → **10.5 ms / 0 missed** (~300×). Scores: stock
  33/100 grade C (4/11 reachable, 1 high-sev) → hardened 20/100 grade C (3/11,
  0 high-sev).
- **Freeze-robust timing harness:** the FIFO-63 freeze starves the guest `sshd`,
  so results can't be read over the same SSH (it wedges). Fix: `scripts/attack.sh`
  runs the attack guest-side with `trap '' HUP`, writes to the persistent `/data`
  qnx6 partition; `br_timing` reboots to a fresh `sshd` and reads it off disk.
  Also: the probe wedges `sshd` on the secure image, so timing runs *before* scan.
- **Probe reads live service priorities** now (`devctl(DCMD_PROC_STATUS)`), no
  hardcoded value.
- **Report:** self-contained HTML with before/after score dials, timing bars, and
  a stock→hardened channel map (priority tile flips red→amber "closed").
- **Product:** `scan --upload` ships the probe and scans *any* QNX target in one
  command.
- **Repo quality:** unit tests (7/7), mermaid pipeline diagram, README screenshot,
  `.gitattributes` (LF), secret-clean.
- **Published:** https://github.com/abhishaiganta/blast-radius (public), topics set.
- **Docs:** `secpol.md`, `codelab.md`, `video-script.md` (real numbers),
  `devpost.md` (submission copy).

### Decision: confined-launch (item 1) abandoned — honest scoping
Closing the IPC/namespace channels in the *measured* hardened score needs the
probe launched under a confined secpol type. Both paths are blocked on this
image: `on -T user_user1_t` → "on: Not supported"; `su user1` hangs under secure
mode. So we measure what a global knob closes (the priority ceiling — the
high-severity channel that drives the 300× result) and **document** the secpol
policy layer in `docs/secpol.md`, rather than overstating the score.

## 2026-12-10 — Novelty pivot: measure → predict → prove (DONE)

Prior-art check (read competitors' source): the "QNX isolation auditor" space is
crowded (siege-qnx, Tail-Hunter, secpol-audit, qnx-guard, QNXLens, …). Repositioned
Blast Radius on what is genuinely ours and reframed the whole product around the
real, measured insight.

- **New thesis (true, measured): on QNX, dropping to an unprivileged uid is NOT
  containment** — isolation is governed by the secpol *type*, not the uid. A uid-1000
  process still freezes the loop and reaches 14/20 servers. Now the hero of README,
  report, devpost, video.
- **New module `predict.py` + `blastradius predict`** — host-side containment
  what-if: predicts the post-hardening score with no image rebuild, labelling every
  channel by enforcement basis (measured / kernel / image / secpol-type / residual).
  Shipped result: **33 → 7**.
- **New module `evidence.py` + `blastradius evidence` / `verify`** — hash-stamped
  ISO 26262 FFI evidence bundle (scans + prediction + ISO mapping + policy hash +
  reproduction, under a SHA-256 manifest) with a drift-detecting verifier.
- **Report overhaul:** added the **containment ledger** (proven / policy-pending /
  residual) and an evidence-bundle section; hero reframed to the uid-insight.
- **Honesty fixes (credibility):** (1) killed the false "~300× fewer missed
  deadlines" claim — the committed capture is **3,635 ms → 37.5 ms = ~97×**, and
  hardened actually has *more* sub-threshold host-jitter beats, so worst-stall
  *magnitude* (not miss count) is the headline everywhere now; (2) fixed the report
  changelog that visually claimed to close `pathspace_gns`/`mem_lock` while the
  hardened scan showed them open — now rendered as policy-pending with its basis;
  (3) `results.json` changelog annotated with `basis` per change.
- **Tests:** 9 → **14/14** (added predict basis/score + evidence digest/verify/drift).
- **New doc `docs/why-different.md`** — honest prior-art comparison table.
- Standardised every doc number to the committed capture (97×, 3,635/37.5, 33→20→7).

> Note: the 2026-12-10 "Measurement, report, publish" entry above quotes an earlier
> run (3189 ms / ~300×); the committed `report/results.json` is the current capture
> (3,635 → 37.5 ms = ~97×). The confined-launch item it marked "abandoned" is now
> handled honestly by the predict/ledger model (policy-pending), not by overstating.

## Still open (user actions)
- Change the GitHub repo "About" description (remove "~300x fewer missed deadlines";
  use "measure, predict & prove containment on QNX 8.0; ~97× smaller worst-case stall").
- Record the <3-min demo video (`docs/video-script.md`).
- Submit on Devpost by **2026-12-15 11:00 PST** (`docs/devpost.md`).

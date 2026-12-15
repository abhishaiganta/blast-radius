"""
Blast Radius command-line interface.

  blastradius scan    --port 2222 [--uid 1000] [--upload br-probe] [--out stock.json]
  blastradius score   stock.json [--fail-over N] [--baseline hardened.json]
  blastradius gate    --host H --upload br-probe --baseline b.json --fail-over N
  blastradius monitor --host H --baseline good.json --interval 60 [--alert-cmd ...]
  blastradius sarif   stock.json [--out blastradius.sarif]
  blastradius harden  --policy generated.secpol --out hardened.secpol [--cap 20]
  blastradius predict --results results.json         (or: --scan stock.json --policy p.secpol)
  blastradius evidence --results results.json --out evidence.json [--policy hardened.secpol]
  blastradius verify  --bundle evidence.json [--results results.json] [--policy hardened.secpol]
  blastradius report  --results results.json --out report/index.html

Exit codes for score/gate: 0 = contained, 1 = over threshold or a channel
regressed vs baseline (fails a CI build), 2 = error.

The heavy orchestration (building images, booting QEMU, running the timing
attack) lives in demo/run_all.sh, which calls `scan`/`report` here for the
analysis and rendering. Keeping that split means the Python stays pure and
testable while the shell owns the QNX toolchain.
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from shlex import quote as shlex_quote

from .target import Target
from .scoring import Finding, summarize, regressions, CATEGORY_LABEL
from .harden import harden
from .report import build as build_report
from .sarif import dumps as sarif_dumps
from .predict import predict, BASIS
from .evidence import build_bundle, verify_bundle
from .impact import hazards

# exit codes: 0 pass, 1 gate failed (over threshold / regression), 2 error
EXIT_PASS, EXIT_GATE_FAIL, EXIT_ERROR = 0, 1, 2


def _print_scan(scan: dict) -> None:
    findings = [Finding.from_json(f) for f in scan["findings"]]
    s = summarize(findings)
    print(f"\nBlast-radius score: {s['score']}/100  grade {s['grade']}  "
          f"({s['reachable']}/{s['total']} channels reachable, {s['high']} high)\n")
    w = max(len(f.title) for f in findings) + 2
    for f in findings:
        mark = "OPEN " if f.reachable else "  ok "
        sev = {3: "HIGH", 2: "med", 1: "low", 0: "-"}[f.severity] if f.reachable else "-"
        print(f"  [{mark}] {f.title:<{w}} {sev:>4}  {f.observed}")
    print()

    # Impact: translate the reachable channels into what they actually let a
    # compromised process do to this QNX system -- the hazard, not just the score.
    hz = hazards(findings)
    if hz:
        tagmap = {3: "CRITICAL", 2: "serious", 1: "minor", 0: "info"}
        print("What a compromised process can do to this system:")
        for h in hz:
            print(f"  ! [{tagmap.get(h['severity'],''):>8}] {h['cap']}")
            print(f"               at risk: {h['at_risk']}")
        worst = next((h for h in hz if h["severity"] >= 3), hz[0])
        print(f"\n  Bottom line: blast radius {s['score']}/100 (grade {s['grade']}) -- "
              f"{worst['scenario']}.")
        print("  Run `blastradius harden` to generate the QNX policy that closes this.\n")


def cmd_scan(a) -> int:
    import os
    t = Target(host=a.host, port=a.port, user=a.user, key=a.key)
    if a.upload:
        remote_dir = os.path.dirname(a.probe) or "/data/home/qnxuser"
        up = t.upload([a.upload], remote_dir)
        if up.returncode != 0:
            print(f"upload failed: {up.stderr.strip()}", file=sys.stderr)
            return 2
        t.run(f"chmod 755 {shlex_quote(a.probe)}")
    scan = t.probe(remote_probe=a.probe, uid=(None if a.uid < 0 else a.uid))
    if a.out:
        Path(a.out).write_text(json.dumps(scan, indent=2))
        print(f"wrote {a.out}")
    _print_scan(scan)
    return 0


def _gate_check(scan: dict, fail_over, baseline_path) -> int:
    """Apply CI gate rules to a scan; return an exit code and print the verdict."""
    findings = [Finding.from_json(f) for f in scan["findings"]]
    s = summarize(findings)
    rc = EXIT_PASS
    if fail_over is not None and s["score"] > fail_over:
        print(f"GATE FAIL: blast-radius score {s['score']} exceeds threshold {fail_over}")
        rc = EXIT_GATE_FAIL
    if baseline_path:
        base = [Finding.from_json(f) for f in json.loads(Path(baseline_path).read_text())["findings"]]
        regs = regressions(base, findings)
        if regs:
            print(f"GATE FAIL: {len(regs)} isolation channel(s) regressed vs baseline:")
            for f in regs:
                print(f"  - {f.id}: {f.title}  ({f.observed})")
            rc = EXIT_GATE_FAIL
        else:
            print("baseline check: no isolation regressions")
    if rc == EXIT_PASS:
        print(f"GATE PASS: blast-radius score {s['score']}/100 (grade {s['grade']})")
    return rc


def cmd_score(a) -> int:
    scan = json.loads(Path(a.file).read_text())
    _print_scan(scan)
    if a.fail_over is not None or a.baseline:
        return _gate_check(scan, a.fail_over, a.baseline)
    return EXIT_PASS


def cmd_gate(a) -> int:
    """Scan a target and apply the CI gate in one command (for pipelines)."""
    import os
    t = Target(host=a.host, port=a.port, user=a.user, key=a.key)
    try:
        if a.upload:
            remote_dir = os.path.dirname(a.probe) or "/data/home/qnxuser"
            up = t.upload([a.upload], remote_dir)
            if up.returncode != 0:
                print(f"upload failed: {up.stderr.strip()}", file=sys.stderr)
                return EXIT_ERROR
            t.run(f"chmod 755 {shlex_quote(a.probe)}")
        scan = t.probe(remote_probe=a.probe, uid=(None if a.uid < 0 else a.uid))
    except Exception as e:
        print(f"scan error: {e}", file=sys.stderr)
        return EXIT_ERROR
    if a.out:
        Path(a.out).write_text(json.dumps(scan, indent=2))
    _print_scan(scan)
    return _gate_check(scan, a.fail_over, a.baseline)


def cmd_monitor(a) -> int:
    """Watch a running QNX target and alert when its isolation posture drifts.

    Periodically re-runs the probe, compares to a known-good baseline, and raises
    an alert the moment a channel re-opens or the score climbs. This is runtime
    FFI monitoring: a config pushed to a live system, a service restarted with the
    wrong abilities, or a new process that grabs high priority all show up here,
    between releases -- complementary to the build-time `gate`.
    """
    import os, time, datetime, subprocess
    t = Target(host=a.host, port=a.port, user=a.user, key=a.key)
    if a.upload:
        remote_dir = os.path.dirname(a.probe) or "/data/home/qnxuser"
        up = t.upload([a.upload], remote_dir)
        if up.returncode != 0:
            print(f"upload failed: {up.stderr.strip()}", file=sys.stderr)
            return EXIT_ERROR
        t.run(f"chmod 755 {shlex_quote(a.probe)}")

    baseline = None
    if a.baseline:
        baseline = [Finding.from_json(f) for f in json.loads(Path(a.baseline).read_text())["findings"]]

    print(f"monitoring {a.user}@{a.host}:{a.port} every {a.interval}s "
          f"(baseline: {a.baseline or 'none'}) — Ctrl-C to stop")
    checks, drift_seen = 0, False
    try:
        while True:
            checks += 1
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            # Retry transient failures (a QNX sshd/slirp hiccup under rapid
            # connections) so they don't register as noise. A genuinely down
            # target still errors out after the retries.
            scan, last_err = None, None
            for attempt in range(3):
                try:
                    scan = t.probe(remote_probe=a.probe, uid=(None if a.uid < 0 else a.uid),
                                   timeout=20)
                    break
                except Exception as e:
                    last_err = e
                    if attempt < 2:
                        time.sleep(3)
            if scan is None:
                print(f"[{ts}] scan error (after retries): {last_err}", file=sys.stderr)
                if a.once or (a.max_checks and checks >= a.max_checks):
                    break
                time.sleep(a.interval)
                continue

            findings = [Finding.from_json(f) for f in scan["findings"]]
            s = summarize(findings)
            regs = regressions(baseline, findings) if baseline is not None else []
            over = a.fail_over is not None and s["score"] > a.fail_over

            if regs or over:
                drift_seen = True
                detail = []
                if regs:
                    detail.append(f"{len(regs)} channel(s) re-opened: " +
                                  ", ".join(r.id for r in regs))
                if over:
                    detail.append(f"score {s['score']} over {a.fail_over}")
                print(f"[{ts}] DRIFT — {'; '.join(detail)}")
                if a.alert_cmd:
                    env = {**os.environ,
                           "BR_DRIFT": ",".join(r.id for r in regs),
                           "BR_SCORE": str(s["score"]), "BR_HOST": a.host}
                    subprocess.run(a.alert_cmd, shell=True, env=env)
            else:
                print(f"[{ts}] OK — score {s['score']}/100 grade {s['grade']}, "
                      f"{s['reachable']}/{s['total']} channels reachable")

            if a.out:
                Path(a.out).write_text(json.dumps(scan, indent=2))
            if a.once or (a.max_checks and checks >= a.max_checks):
                break
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print("\nmonitor stopped")
    return EXIT_GATE_FAIL if drift_seen else EXIT_PASS


def cmd_sarif(a) -> int:
    scan = json.loads(Path(a.file).read_text())
    out = sarif_dumps(scan, target=a.target)
    if a.out:
        Path(a.out).write_text(out)
        print(f"wrote SARIF -> {a.out}")
    else:
        print(out)
    return EXIT_PASS


def cmd_harden(a) -> int:
    policy = Path(a.policy).read_text()
    res = harden(policy, priority_cap=a.cap)
    Path(a.out).write_text(res.policy_text)
    print(f"wrote hardened policy -> {a.out}  (priority cap {a.cap})\n")
    print("companion mkqnximage flags:")
    for k, v in res.image_flags.items():
        print(f"  {k}={v}")
    print("\nchangelog:")
    for c in res.changelog:
        closes = f"  closes {c['closes']}" if c["closes"] != "-" else ""
        print(f"  - {c['change']}{closes}")
    if a.flags_out:
        Path(a.flags_out).write_text(json.dumps(
            {"flags": res.image_flags, "changelog": res.changelog,
             "priority_cap": a.cap}, indent=2))
        print(f"\nwrote {a.flags_out}")
    return 0


def _load_stock_and_closes(a):
    """Return (stock_findings, hardened_findings_or_None, closes_set) from either a
    full results.json or a stock scan + a policy to harden."""
    if a.results:
        r = json.loads(Path(a.results).read_text())
        stock = [Finding.from_json(f) for f in r["stock_scan"]["findings"]]
        hard = [Finding.from_json(f) for f in r.get("hardened_scan", {}).get("findings", [])] or None
        closes = {c["closes"] for c in r.get("changelog", [])
                  if c.get("closes") and c["closes"] != "-"} or None
        return stock, hard, closes
    stock = [Finding.from_json(f) for f in json.loads(Path(a.scan).read_text())["findings"]]
    closes = None
    if a.policy:
        res = harden(Path(a.policy).read_text(), priority_cap=a.cap)
        closes = {c["closes"] for c in res.changelog if c.get("closes") and c["closes"] != "-"}
    return stock, None, closes


def cmd_predict(a) -> int:
    """Predict the post-hardening blast radius on the host, no image rebuild."""
    if not a.results and not a.scan:
        print("predict: give --results results.json, or --scan stock.json [--policy p.secpol]",
              file=sys.stderr)
        return EXIT_ERROR
    stock, hard, closes = _load_stock_and_closes(a)
    p = predict(stock, closes=closes, hardened_findings=hard)
    print(f"\nPredicted blast radius: {p.stock_score} -> {p.predicted_score}/100 "
          f"(grade {p.grade})\n")
    for c in p.channels:
        if not c.was_reachable:
            continue
        mark = "RESIDUAL" if c.predicted_reachable else "closes  "
        print(f"  [{mark}] {c.title:<42} {BASIS[c.basis][0]}")
    prov = [c.id for c in p.proven]
    pol = [c.id for c in p.policy_pending]
    res = [c.id for c in p.residual]
    print(f"\n  proven closed    : {', '.join(prov) or '-'}")
    print(f"  policy-pending   : {', '.join(pol) or '-'}  (needs confined-type launch)")
    print(f"  residual open    : {', '.join(res) or '-'}\n")
    return EXIT_PASS


def cmd_evidence(a) -> int:
    """Emit a hash-stamped ISO 26262 FFI evidence bundle."""
    results = json.loads(Path(a.results).read_text())
    policy = Path(a.policy).read_text() if a.policy else None
    bundle = build_bundle(results, policy_text=policy)
    out = json.dumps(bundle, indent=2)
    if a.out:
        Path(a.out).write_text(out)
        print(f"wrote evidence bundle -> {a.out}")
        print(f"  bundle digest: {bundle['bundle_sha256']}")
        s = bundle["summary"]
        print(f"  stock {s['stock_score']} -> predicted {s['predicted_score']} "
              f"(grade {s['predicted_grade']}); residual: {', '.join(s['residual_open']) or 'none'}")
    else:
        print(out)
    return EXIT_PASS


def cmd_verify(a) -> int:
    """Recompute the bundle digest + manifest hashes and report drift."""
    bundle = json.loads(Path(a.bundle).read_text())
    results = json.loads(Path(a.results).read_text()) if a.results else None
    policy = Path(a.policy).read_text() if a.policy else None
    rep = verify_bundle(bundle, results=results, policy_text=policy)
    for c in rep["checks"]:
        print(f"  [{'ok  ' if c['ok'] else 'FAIL'}] {c['name']:<16} {c['detail']}")
    print(f"\n{'VERIFIED: bundle matches its inputs' if rep['ok'] else 'DRIFT DETECTED'}\n")
    return EXIT_PASS if rep["ok"] else EXIT_GATE_FAIL


def cmd_report(a) -> int:
    results = json.loads(Path(a.results).read_text())
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_report(results), encoding="utf-8")
    print(f"wrote report -> {a.out}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="blastradius", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run the probe on a QNX target over SSH")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=2222)
    s.add_argument("--user", default="root")
    s.add_argument("--key", default=None)
    s.add_argument("--uid", type=int, default=1000, help="-1 to stay root")
    s.add_argument("--probe", default="/data/home/qnxuser/br-probe")
    s.add_argument("--upload", default=None,
                   help="scp this local br-probe binary to the target before scanning "
                        "(makes 'scan your own QNX' one command)")
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("score", help="print the score for a saved scan JSON; optionally gate on it")
    s.add_argument("file")
    s.add_argument("--fail-over", type=int, default=None, metavar="N",
                   help="exit non-zero if the blast-radius score is above N (CI gate)")
    s.add_argument("--baseline", default=None, metavar="SCAN",
                   help="exit non-zero if any channel regressed vs this baseline scan JSON")
    s.set_defaults(fn=cmd_score)

    s = sub.add_parser("gate", help="scan a target and apply the CI gate in one command")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=2222)
    s.add_argument("--user", default="root")
    s.add_argument("--key", default=None)
    s.add_argument("--uid", type=int, default=1000, help="-1 to stay root")
    s.add_argument("--probe", default="/data/home/qnxuser/br-probe")
    s.add_argument("--upload", default=None, help="scp this local br-probe to the target first")
    s.add_argument("--fail-over", type=int, default=None, metavar="N",
                   help="fail if the blast-radius score is above N")
    s.add_argument("--baseline", default=None, metavar="SCAN",
                   help="fail if any channel regressed vs this baseline scan JSON")
    s.add_argument("--out", default=None, help="also write the raw scan JSON here")
    s.set_defaults(fn=cmd_gate)

    s = sub.add_parser("monitor", help="watch a running QNX target and alert on isolation drift")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=2222)
    s.add_argument("--user", default="root")
    s.add_argument("--key", default=None)
    s.add_argument("--uid", type=int, default=1000, help="-1 to stay root")
    s.add_argument("--probe", default="/data/home/qnxuser/br-probe")
    s.add_argument("--upload", default=None, help="scp this local br-probe to the target first")
    s.add_argument("--baseline", default=None, metavar="SCAN",
                   help="known-good scan JSON to compare each check against")
    s.add_argument("--fail-over", type=int, default=None, metavar="N",
                   help="also alert if the score climbs above N")
    s.add_argument("--interval", type=int, default=60, help="seconds between checks")
    s.add_argument("--once", action="store_true", help="run a single check and exit")
    s.add_argument("--max-checks", type=int, default=None, help="stop after N checks")
    s.add_argument("--alert-cmd", default=None,
                   help="shell command to run on drift (env: BR_DRIFT, BR_SCORE, BR_HOST)")
    s.add_argument("--out", default=None, help="write the latest scan JSON here each check")
    s.set_defaults(fn=cmd_monitor)

    s = sub.add_parser("sarif", help="export a scan as SARIF 2.1.0 for GitHub code scanning")
    s.add_argument("file")
    s.add_argument("--out", default=None, help="write SARIF here (default: stdout)")
    s.add_argument("--target", default="QNX target", help="label for the scanned target")
    s.set_defaults(fn=cmd_sarif)

    s = sub.add_parser("harden", help="transform a secpolgenerate policy into a hardened one")
    s.add_argument("--policy", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--cap", type=int, default=20, help="unprivileged priority cap")
    s.add_argument("--flags-out", default=None)
    s.set_defaults(fn=cmd_harden)

    s = sub.add_parser("predict", help="predict the post-hardening blast radius on the host (no rebuild)")
    s.add_argument("--results", default=None, help="full results.json (uses its changelog)")
    s.add_argument("--scan", default=None, help="a stock scan JSON (alternative to --results)")
    s.add_argument("--policy", default=None, help="a secpolgenerate policy to harden + predict from")
    s.add_argument("--cap", type=int, default=20, help="unprivileged priority cap for --policy")
    s.set_defaults(fn=cmd_predict)

    s = sub.add_parser("evidence", help="emit a hash-stamped ISO 26262 FFI evidence bundle")
    s.add_argument("--results", required=True)
    s.add_argument("--policy", default=None, help="hardened secpol to hash into the bundle")
    s.add_argument("--out", default=None, help="write the bundle here (default: stdout)")
    s.set_defaults(fn=cmd_evidence)

    s = sub.add_parser("verify", help="recompute an evidence bundle's digest + manifest hashes")
    s.add_argument("--bundle", required=True)
    s.add_argument("--results", default=None, help="re-hash these inputs against the manifest")
    s.add_argument("--policy", default=None, help="re-hash this policy against the manifest")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("report", help="render the self-contained HTML report")
    s.add_argument("--results", required=True)
    s.add_argument("--out", default="report/index.html")
    s.set_defaults(fn=cmd_report)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

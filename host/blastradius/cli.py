"""
Blast Radius command-line interface.

  blastradius scan    --port 2222 [--uid 1000] [--out stock.json]
  blastradius score   stock.json
  blastradius harden  --policy generated.secpol --out hardened.secpol [--cap 20]
  blastradius report  --results results.json --out report/index.html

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
from .scoring import Finding, summarize, CATEGORY_LABEL
from .harden import harden
from .report import build as build_report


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


def cmd_score(a) -> int:
    scan = json.loads(Path(a.file).read_text())
    _print_scan(scan)
    return 0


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

    s = sub.add_parser("score", help="print the score for a saved scan JSON")
    s.add_argument("file")
    s.set_defaults(fn=cmd_score)

    s = sub.add_parser("harden", help="transform a secpolgenerate policy into a hardened one")
    s.add_argument("--policy", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--cap", type=int, default=20, help="unprivileged priority cap")
    s.add_argument("--flags-out", default=None)
    s.set_defaults(fn=cmd_harden)

    s = sub.add_parser("report", help="render the self-contained HTML report")
    s.add_argument("--results", required=True)
    s.add_argument("--out", default="report/index.html")
    s.set_defaults(fn=cmd_report)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

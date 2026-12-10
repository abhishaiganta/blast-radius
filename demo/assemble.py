#!/usr/bin/env python3
"""Assemble scan + timing + hardening data into a single results.json for the report."""
import argparse, json, re, datetime, sys
from pathlib import Path


def parse_timing(line: str) -> dict:
    # "attack: prio=21 period=10ms beats=365 missed_deadlines=3 worst_gap=3363.2ms"
    out = {}
    for key, pat in [("beats", r"beats=(\d+)"),
                     ("missed", r"missed_deadlines=(\d+)"),
                     ("worst_ms", r"worst_gap=([\d.]+)ms"),
                     ("prio", r"prio=(\d+)"),
                     ("period", r"period=(\d+)ms")]:
        m = re.search(pat, line or "")
        if m:
            out[key] = float(m.group(1)) if "." in m.group(1) else int(m.group(1))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock-scan", required=True)
    ap.add_argument("--hardened-scan", required=True)
    ap.add_argument("--stock-timing", default="")
    ap.add_argument("--hardened-timing", default="")
    ap.add_argument("--stock-samples", default=None)
    ap.add_argument("--hardened-samples", default=None)
    ap.add_argument("--flags", default=None)
    ap.add_argument("--cap", type=int, default=20)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    stock = json.loads(Path(a.stock_scan).read_text())
    hard = json.loads(Path(a.hardened_scan).read_text())
    st, ht = parse_timing(a.stock_timing), parse_timing(a.hardened_timing)

    def samples(path):
        if not path or not Path(path).exists():
            return []
        txt = Path(path).read_text().strip()
        out = []
        for tok in txt.split(","):
            tok = tok.strip()
            if tok:
                try:
                    out.append(round(float(tok), 2))
                except ValueError:
                    pass
        # cap the series so results.json stays small; keep the shape + the spike
        if len(out) > 600:
            step = len(out) / 600.0
            kept = [out[int(i * step)] for i in range(600)]
            mx = max(out)
            if mx not in kept:                 # never drop the freeze spike
                kept[kept.index(max(kept))] = mx
            out = kept
        return out
    changelog = []
    if a.flags and Path(a.flags).exists():
        changelog = json.loads(Path(a.flags).read_text()).get("changelog", [])

    results = {
        "meta": {
            "qnx": "8.0.6", "target": "QEMU x86_64 (KVM)",
            "uid": stock.get("uid", 1000),
            "date": datetime.date.today().isoformat(),
        },
        "stock_scan": stock,
        "hardened_scan": hard,
        "timing": {
            "victim_prio": st.get("prio", 21),
            "period_ms": st.get("period", 10),
            "priority_cap": a.cap,
            "stock_worst_ms": st.get("worst_ms"),
            "stock_missed": st.get("missed"),
            "hardened_worst_ms": ht.get("worst_ms"),
            "hardened_missed": ht.get("missed"),
            "stock_samples": samples(a.stock_samples),
            "hardened_samples": samples(a.hardened_samples),
        },
        "changelog": changelog,
    }
    Path(a.out).write_text(json.dumps(results, indent=2))
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()

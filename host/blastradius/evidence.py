"""
Freedom-from-interference evidence bundle.

A safety assessor does not want a web page; they want an **evidence artifact** they
can archive, diff between releases, and trust was not edited after the fact. ISO
26262 and IEC 62304 assessments are built from exactly these: timestamped,
traceable records of what was observed on the actual target.

`blastradius evidence` emits one self-describing JSON bundle that ties together,
in the vocabulary an assessor reads:

  * the measured scans (stock + hardened) and the timing capture,
  * the containment prediction, with the enforcement basis for every channel,
  * the ISO 26262-6 Annex D freedom-from-interference mapping, per category,
  * the generated hardening (changelog + image flags + policy hash),
  * the exact command that reproduces the capture, and
  * a SHA-256 manifest of every input, plus a digest over the whole bundle.

`blastradius verify` recomputes the digest and the manifest hashes and reports
whether the bundle still matches its inputs -- so a reviewer can confirm nothing
drifted. This is integrity checking for a safety case, not cryptographic signing:
it proves the bundle is internally consistent and matches the files on disk, which
is what a regression gate and an audit trail need.
"""
from __future__ import annotations
import datetime
import hashlib
import json
from pathlib import Path

from .scoring import Finding, summarize, ffi_category, FFI_TIMING, FFI_MEMORY, FFI_INFO
from .predict import predict
from .impact import hazards as impact_hazards

SCHEMA = "blastradius/evidence/1"
VERSION = "1.2.0"
FFI_ORDER = [FFI_TIMING, FFI_MEMORY, FFI_INFO]


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(obj) -> str:
    """Stable JSON for hashing: sorted keys, no incidental whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _ffi_rollup(stock: list[Finding], pred) -> list[dict]:
    """Per ISO 26262 interference category: what was open on stock, and what the
    hardening closes vs leaves residual."""
    by_cat: dict[str, dict] = {c: {"category": c, "channels": [], "open_on_stock": 0,
                                   "residual": 0} for c in FFI_ORDER}
    pmap = {c.id: c for c in pred.channels}
    for f in stock:
        cat = ffi_category(f.id)
        row = by_cat.setdefault(cat, {"category": cat, "channels": [], "open_on_stock": 0, "residual": 0})
        p = pmap.get(f.id)
        status = ("open" if f.reachable else "contained")
        if f.reachable and p is not None:
            status = "residual-open" if p.predicted_reachable else "closed-by-hardening"
        row["channels"].append({"id": f.id, "title": f.title, "status": status,
                                 "basis": getattr(p, "basis", "baseline")})
        if f.reachable:
            row["open_on_stock"] += 1
            if p is not None and p.predicted_reachable:
                row["residual"] += 1
    return [by_cat[c] for c in FFI_ORDER if by_cat.get(c)]


def build_bundle(results: dict, policy_text: str | None = None,
                 repo: str = "https://github.com/abhishaiganta/blast-radius") -> dict:
    stock = [Finding.from_json(x) for x in results["stock_scan"]["findings"]]
    hardened_raw = results.get("hardened_scan", {}).get("findings", [])
    hardened = [Finding.from_json(x) for x in hardened_raw]
    changelog = results.get("changelog", [])
    closes = {c["closes"] for c in changelog if c.get("closes") and c["closes"] != "-"}

    pred = predict(stock, closes=closes or None,
                   hardened_findings=hardened or None)

    s_stock = summarize(stock)
    s_hard = summarize(hardened) if hardened else None

    manifest = {
        "stock_scan": _sha256_text(_canonical(results["stock_scan"])),
    }
    if hardened_raw:
        manifest["hardened_scan"] = _sha256_text(_canonical(results["hardened_scan"]))
    if results.get("timing"):
        manifest["timing"] = _sha256_text(_canonical(results["timing"]))
    if policy_text is not None:
        manifest["hardened_policy"] = _sha256_text(policy_text)

    timing = results.get("timing", {})
    sw, hw = timing.get("stock_worst_ms"), timing.get("hardened_worst_ms")
    ratio = round(sw / hw) if sw and hw else None

    bundle = {
        "schema": SCHEMA,
        "tool": {"name": "BlastRadius", "version": VERSION, "repository": repo},
        "generated_utc": datetime.datetime.now(datetime.timezone.utc)
                                  .replace(microsecond=0).isoformat(),
        "target": results.get("meta", {}),
        "summary": {
            "stock_score": s_stock["score"], "stock_grade": s_stock["grade"],
            "hardened_measured_score": s_hard["score"] if s_hard else None,
            "predicted_score": pred.predicted_score,
            "predicted_grade": pred.grade,
            "proven_closed": [c.id for c in pred.proven],
            "policy_pending": [c.id for c in pred.policy_pending],
            "residual_open": [c.id for c in pred.residual],
        },
        "timing_evidence": {
            "victim_priority": timing.get("victim_prio"),
            "period_ms": timing.get("period_ms"),
            "stock_worst_stall_ms": sw,
            "hardened_worst_stall_ms": hw,
            "worst_stall_reduction_x": ratio,
            "note": ("Headline metric is worst-case stall magnitude (seconds vs tens "
                     "of ms), which is immune to host-scheduler jitter. Under QEMU a "
                     "few beats on either image exceed the 2x-period miss threshold "
                     "purely from host jitter; that count is not the signal."),
        },
        "containment_prediction": pred.to_json(),
        "hazards": impact_hazards(stock),
        "iso26262_ffi": {
            "standard": "ISO 26262-6 Annex D / Part 9 §6; IEC 62304 segregation",
            "categories": _ffi_rollup(stock, pred),
        },
        "hardening": {
            "changelog": changelog,
            "image_flags": results.get("image_flags", {}),
            "policy_sha256": manifest.get("hardened_policy"),
        },
        "reproduction": {
            "no_qnx_required": [
                "git clone " + repo + " && cd blast-radius",
                "pip install -e host",
                "python -m blastradius report --results report/results.json --out report/index.html",
                "python -m blastradius predict --results report/results.json",
                "python -m blastradius verify --bundle evidence.json",
            ],
            "against_your_own_qnx": [
                "qcc -Vgcc_ntox86_64 -o br-probe target/probes/br_probe.c",
                "python -m blastradius scan --host <target> --upload ./br-probe --uid 1000 --out scan.json",
            ],
        },
        "manifest": manifest,
    }
    # digest over everything except the digest field itself
    bundle["bundle_sha256"] = _sha256_text(_canonical(bundle))
    return bundle


def verify_bundle(bundle: dict, results: dict | None = None,
                  policy_text: str | None = None) -> dict:
    """Recompute the digest and (if the inputs are supplied) the manifest hashes.

    Returns {ok, checks:[{name, ok, detail}]}. A reviewer runs this to confirm the
    bundle still matches the capture it was built from.
    """
    checks = []
    stated = bundle.get("bundle_sha256")
    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    recomputed = _sha256_text(_canonical(body))
    checks.append({"name": "bundle digest", "ok": stated == recomputed,
                   "detail": "matches" if stated == recomputed
                             else f"stated {stated} != recomputed {recomputed}"})

    manifest = bundle.get("manifest", {})
    if results is not None:
        pairs = [("stock_scan", results.get("stock_scan")),
                 ("hardened_scan", results.get("hardened_scan")),
                 ("timing", results.get("timing"))]
        for name, obj in pairs:
            if name in manifest and obj is not None:
                got = _sha256_text(_canonical(obj))
                checks.append({"name": name, "ok": got == manifest[name],
                               "detail": "matches" if got == manifest[name]
                                         else "DRIFTED since the bundle was made"})
    if policy_text is not None and "hardened_policy" in manifest:
        got = _sha256_text(policy_text)
        checks.append({"name": "hardened_policy", "ok": got == manifest["hardened_policy"],
                       "detail": "matches" if got == manifest["hardened_policy"]
                                 else "DRIFTED since the bundle was made"})
    return {"ok": all(c["ok"] for c in checks), "checks": checks}


def dumps(results: dict, policy_text: str | None = None) -> str:
    return json.dumps(build_bundle(results, policy_text), indent=2)

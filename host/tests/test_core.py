"""
Unit tests for the Blast Radius scoring and hardening logic.

Run from the repo root:
    PYTHONPATH=host python3 -m pytest host/tests        # with pytest
    PYTHONPATH=host python3 host/tests/test_core.py      # plain, no deps
"""
from blastradius.scoring import Finding, score, grade, summarize, regressions, SEVERITY_WEIGHT
from blastradius.harden import harden
from blastradius.sarif import to_sarif
from blastradius.predict import predict, CHANNEL_ENFORCEMENT
from blastradius.evidence import build_bundle, verify_bundle
from blastradius.impact import IMPACT, impact, hazards


def _f(id, reachable, severity):
    return Finding(id=id, title=id, category="timing", reachable=reachable,
                   severity=severity, observed="", expected="", fix="")


def test_score_bounds():
    # all contained -> 0 ; all reachable -> 100
    fs = [_f("a", False, 3), _f("b", False, 2), _f("c", False, 1)]
    assert score(fs) == 0
    fs = [_f("a", True, 3), _f("b", True, 2), _f("c", True, 1)]
    assert score(fs) == 100


def test_score_is_severity_weighted():
    # closing the high-severity channel moves the needle more than a low one
    hi_open = [_f("hi", True, 3), _f("lo", False, 1)]
    lo_open = [_f("hi", False, 3), _f("lo", True, 1)]
    assert score(hi_open) > score(lo_open)


def test_score_denominator_is_intrinsic():
    # severity is reported whether or not reachable, so stock and hardened
    # scans over the same channels share a denominator and are comparable
    stock = [_f("p", True, 3), _f("q", True, 2)]
    hardened = [_f("p", False, 3), _f("q", True, 2)]
    worst = SEVERITY_WEIGHT[3] + SEVERITY_WEIGHT[2]
    assert score(stock) == round(100 * worst / worst)            # 100
    assert score(hardened) == round(100 * SEVERITY_WEIGHT[2] / worst)


def test_grade_boundaries():
    assert grade(0) == "A"
    assert grade(10) == "B"
    assert grade(20) == "C"
    assert grade(50) == "D"
    assert grade(80) == "F"


def test_summarize_counts_high():
    fs = [_f("a", True, 3), _f("b", True, 2), _f("c", False, 3)]
    s = summarize(fs)
    assert s["reachable"] == 2 and s["contained"] == 1 and s["high"] == 1


def test_harden_caps_priority_and_logs():
    policy = "type user_user1_t;\n"
    res = harden(policy, priority_cap=20)
    assert "priority:0-20" in res.policy_text
    assert res.image_flags["--secpol"] == "secure"
    assert res.image_flags["--root"] == "no"
    assert any(c["closes"] == "priority_ceiling" for c in res.changelog)


def test_harden_declares_default_type():
    # containment rules need the 'default' type declared
    res = harden("type user_user1_t;\n", priority_cap=20)
    assert "type default;" in res.policy_text


def test_regressions_flags_reopened_channel():
    baseline = [_f("prio", False, 3), _f("ipc", True, 2)]
    current = [_f("prio", True, 3), _f("ipc", True, 2)]   # prio re-opened
    regs = regressions(baseline, current)
    assert [r.id for r in regs] == ["prio"]               # only the new opening
    # no false positive when nothing regresses
    assert regressions(baseline, baseline) == []


def _scan(findings):
    return {"uid": 1000, "findings": [f.__dict__ for f in findings]}


def test_sarif_shape_and_level_mapping():
    fs = [_f("hi", True, 3), _f("med", True, 2), _f("shut", False, 3)]
    s = to_sarif(_scan(fs), target="demo")
    assert s["version"] == "2.1.0"
    run = s["runs"][0]
    # a rule per channel, a result only per *reachable* channel
    assert len(run["tool"]["driver"]["rules"]) == 3
    assert len(run["results"]) == 2
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["hi"] == "error" and levels["med"] == "warning"


def _real(id, reachable, severity):
    return Finding(id=id, title=id, category="", reachable=reachable,
                   severity=severity, observed="", expected="", fix="")


def test_predict_labels_basis_per_channel():
    # priority is kernel-enforced; ipc/gns are secpol-type; shmem is residual
    stock = [_real("priority_ceiling", True, 3), _real("ipc_reach", True, 2),
             _real("pathspace_gns", True, 2), _real("shmem_quota", True, 2)]
    p = predict(stock)
    bybasis = {c.id: c.basis for c in p.channels}
    assert bybasis["priority_ceiling"] == "kernel"
    assert bybasis["ipc_reach"] == "secpol-type"
    assert bybasis["shmem_quota"] == "residual"
    # residual stays open; the rest are predicted closed
    assert p.residual and p.residual[0].id == "shmem_quota"
    assert {c.id for c in p.policy_pending} == {"ipc_reach", "pathspace_gns"}


def test_predict_measured_upgrade_from_hardened_scan():
    # a re-scan that shows priority contained upgrades its basis to 'measured'
    stock = [_real("priority_ceiling", True, 3)]
    hardened = [_real("priority_ceiling", False, 3)]
    p = predict(stock, hardened_findings=hardened)
    pc = next(c for c in p.channels if c.id == "priority_ceiling")
    assert pc.basis == "measured" and pc.measured is True and pc.closed


def test_predict_score_monotonic():
    stock = [_real("priority_ceiling", True, 3), _real("shmem_quota", True, 2)]
    p = predict(stock)
    # closing priority but leaving shmem residual must lower (not zero) the score
    assert p.predicted_score < p.stock_score
    assert p.predicted_score > 0


def _results():
    stock = [_real("priority_ceiling", True, 3), _real("ipc_reach", True, 2),
             _real("shmem_quota", True, 2), _real("phys_mem", False, 3)]
    hardened = [_real("priority_ceiling", False, 3), _real("ipc_reach", True, 2),
                _real("shmem_quota", True, 2), _real("phys_mem", False, 3)]
    return {
        "meta": {"qnx": "8.0.6"},
        "stock_scan": {"uid": 1000, "findings": [f.__dict__ for f in stock]},
        "hardened_scan": {"uid": 1000, "findings": [f.__dict__ for f in hardened]},
        "timing": {"victim_prio": 21, "period_ms": 10,
                   "stock_worst_ms": 3635.4, "hardened_worst_ms": 37.5},
        "changelog": [{"change": "procnto -P 20", "closes": "priority_ceiling",
                       "basis": "measured", "detail": "x"},
                      {"change": "confined type channel_connect", "closes": "ipc_reach",
                       "basis": "secpol-type", "detail": "x"}],
    }


def test_evidence_bundle_has_digest_and_buckets():
    b = build_bundle(_results(), policy_text="type default;\n")
    assert b["schema"].startswith("blastradius/evidence")
    assert b["bundle_sha256"].startswith("sha256:")
    s = b["summary"]
    assert "priority_ceiling" in s["proven_closed"]
    assert "ipc_reach" in s["policy_pending"]
    assert "shmem_quota" in s["residual_open"]
    assert b["timing_evidence"]["worst_stall_reduction_x"] == round(3635.4 / 37.5)


def test_evidence_verify_roundtrips_and_detects_drift():
    results = _results()
    b = build_bundle(results, policy_text="type default;\n")
    ok = verify_bundle(b, results=results, policy_text="type default;\n")
    assert ok["ok"] is True
    # mutate an input -> manifest hash must no longer match
    results["stock_scan"]["findings"][0]["severity"] = 1
    drift = verify_bundle(b, results=results, policy_text="type default;\n")
    assert drift["ok"] is False
    # tamper with the bundle body -> digest must fail
    b2 = build_bundle(_results(), policy_text="type default;\n")
    b2["summary"]["stock_score"] = 999
    assert verify_bundle(b2)["ok"] is False


_ALL_CHANNELS = {"priority_ceiling", "shmem_quota", "proc_mem_read", "signal_reach",
                 "ipc_reach", "pathspace_dev", "pathspace_gns", "phys_mem",
                 "io_priv", "clock_set", "mem_lock"}


def test_impact_covers_every_channel():
    # every probe channel must have a complete impact record, so a reachable
    # finding is never shown without its concrete consequence.
    assert set(IMPACT) == _ALL_CHANNELS
    for cid, rec in IMPACT.items():
        assert rec["cap"] and rec["at_risk"] and rec["scenario"], cid


def test_hazards_only_reachable_sorted_by_severity():
    fs = [_real("mem_lock", True, 1), _real("priority_ceiling", True, 3),
          _real("phys_mem", False, 3)]
    hz = hazards(fs)
    assert [h["id"] for h in hz] == ["priority_ceiling", "mem_lock"]  # reachable, sev desc
    assert all(h.get("scenario") for h in hz)


def test_evidence_bundle_lists_hazards():
    b = build_bundle(_results(), policy_text="type default;\n")
    ids = [h["id"] for h in b["hazards"]]
    assert "priority_ceiling" in ids and "ipc_reach" in ids
    assert "phys_mem" not in ids   # a contained channel is not a hazard


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1; print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)

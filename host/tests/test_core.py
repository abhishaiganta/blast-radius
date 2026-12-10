"""
Unit tests for the Blast Radius scoring and hardening logic.

Run from the repo root:
    PYTHONPATH=host python3 -m pytest host/tests        # with pytest
    PYTHONPATH=host python3 host/tests/test_core.py      # plain, no deps
"""
from blastradius.scoring import Finding, score, grade, summarize, regressions, SEVERITY_WEIGHT
from blastradius.harden import harden
from blastradius.sarif import to_sarif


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

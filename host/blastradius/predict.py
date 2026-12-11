"""
Containment predictor — the blast-radius "what-if" engine.

Rebuilding a QNX image to see whether a hardening change actually contains an
untrusted element takes minutes (mkqnximage + mkifs + a QEMU boot). That is too
slow to sit in a pull request. This module answers the same question on the host,
in milliseconds, from a scan plus a generated hardening: **if you apply this
policy, what will the blast radius become, and on what authority do we claim
each channel closes?**

The honesty lives in the *basis* attached to every predicted closure. QNX closes
different channels through different mechanisms, and those mechanisms have very
different strength of evidence:

  measured      We re-ran the probe on the hardened image and watched the channel
                close. (In the shipped capture: priority_ceiling, 63 -> 19.)
  kernel        procnto enforces it at the scheduler for *every* process, whatever
                its security type. A boot-line flag, not a policy promise.
  image         An image build flag (e.g. --secure-procfs, --root=no) that applies
                to every process regardless of type.
  secpol-type   Only takes effect when the element actually runs *under* the
                confined secpol type (channel_connect allow-list, absent
                public_channel). Dropping to an unprivileged uid is NOT enough on
                QNX -- the type must change. Predicted, not yet re-measured.
  baseline      Already contained on the stock image (the ability is root-only and
                the probe runs unprivileged); hardening keeps it shut.
  residual      The generated hardening does NOT close this channel. Reported as
                still-open so the prediction never flatters itself.

So the predictor does not output a single rosy number. It splits the result into
what is *proven*, what is *policy-pending* (needs the confined-type launch), and
what is *residual* -- which is exactly the breakdown a safety integrator needs,
and exactly what a compromised-process audit on QNX actually looks like.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Iterable

from .scoring import Finding, score as _score, grade as _grade, ffi_category

# basis -> (human label, confidence 0..3, one-line justification)
BASIS = {
    "measured":    ("measured on the hardened image", 3),
    "kernel":      ("kernel-enforced (procnto -P)", 3),
    "image":       ("image build flag", 2),
    "secpol-type": ("secpol type (needs confined-type launch)", 2),
    "baseline":    ("already contained on stock", 3),
    "residual":    ("not closed by this hardening", 0),
}

# How QNX closes each channel, and therefore how strong our claim is. This is the
# core knowledge table: it encodes which mechanism governs each interference path.
CHANNEL_ENFORCEMENT = {
    "priority_ceiling": ("kernel",
        "procnto -P caps the unprivileged real-time priority ceiling at the "
        "scheduler; enforced for every process regardless of security type"),
    "proc_mem_read": ("image",
        "--secure-procfs=yes restricts /proc/<pid> for every process"),
    "signal_reach": ("image",
        "--root=no gives services distinct uids, so cross-uid signalling is denied"),
    "ipc_reach": ("secpol-type",
        "the confined type's channel_connect allow-list limits which servers it may "
        "reach; takes effect only when the element runs under that type"),
    "pathspace_gns": ("secpol-type",
        "the confined type omits the public_channel ability, so a global name cannot "
        "be squatted; takes effect only under that type"),
    "shmem_quota": ("residual",
        "the generated policy does not yet cap /dev/shmem; set an RLIMIT or a "
        "size-limited tmpfs for untrusted types to close it"),
    # root-only abilities: already contained from an unprivileged uid, kept shut
    "phys_mem":     ("baseline", "MEM_PHYS is root-only; the unprivileged element never had it"),
    "io_priv":      ("baseline", "the IO ability is root-only"),
    "clock_set":    ("baseline", "CLOCKSET is root-only"),
    "mem_lock":     ("baseline", "MEM_LOCK is root-only / denied to the untrusted type"),
    "pathspace_dev": ("baseline", "PATHSPACE is root-only"),
}


@dataclass
class ChannelPrediction:
    id: str
    title: str
    ffi: str
    severity: int
    was_reachable: bool          # on the stock image
    predicted_reachable: bool    # after the hardening
    basis: str                   # key into BASIS
    rationale: str
    measured: bool = False       # confirmed by a re-scan on the hardened image

    @property
    def closed(self) -> bool:
        return self.was_reachable and not self.predicted_reachable


@dataclass
class Prediction:
    channels: list = field(default_factory=list)
    stock_score: int = 0
    predicted_score: int = 0
    grade: str = "A"

    def to_json(self) -> dict:
        return {
            "stock_score": self.stock_score,
            "predicted_score": self.predicted_score,
            "grade": self.grade,
            "proven": [c.id for c in self.proven],
            "policy_pending": [c.id for c in self.policy_pending],
            "residual": [c.id for c in self.residual],
            "channels": [
                {
                    "id": c.id, "title": c.title, "ffi": c.ffi, "severity": c.severity,
                    "was_reachable": c.was_reachable,
                    "predicted_reachable": c.predicted_reachable,
                    "basis": c.basis, "basis_label": BASIS[c.basis][0],
                    "confidence": BASIS[c.basis][1],
                    "measured": c.measured, "rationale": c.rationale,
                }
                for c in self.channels
            ],
        }

    # convenience views ---------------------------------------------------
    @property
    def proven(self):
        return [c for c in self.channels if c.closed and c.basis in ("measured", "kernel", "image")]

    @property
    def policy_pending(self):
        return [c for c in self.channels if c.closed and c.basis == "secpol-type"]

    @property
    def residual(self):
        return [c for c in self.channels if c.was_reachable and c.predicted_reachable]


def predict(stock_findings: Iterable[Finding],
            closes: set | None = None,
            hardened_findings: Iterable[Finding] | None = None) -> Prediction:
    """Predict the post-hardening blast radius.

    stock_findings    the baseline scan (what is open now)
    closes            channel ids the generated hardening claims to close
                      (from harden()'s changelog); defaults to every channel the
                      enforcement table can close
    hardened_findings optional real re-scan of the hardened image; when a channel
                      is contained there, its basis is upgraded to 'measured'
    """
    stock = list(stock_findings)
    hardened_map = {f.id: f.reachable for f in (hardened_findings or [])}
    if closes is None:
        closes = {cid for cid, (b, _) in CHANNEL_ENFORCEMENT.items() if b != "residual"}

    preds: list[ChannelPrediction] = []
    for f in stock:
        basis, rationale = CHANNEL_ENFORCEMENT.get(
            f.id, ("residual", "no known QNX mechanism mapped for this channel"))
        measured = False
        if not f.reachable:
            # already contained on stock; keep it shut
            basis, rationale = "baseline", CHANNEL_ENFORCEMENT.get(f.id, ("baseline", "already contained"))[1]
            predicted = False
        elif basis == "residual" or f.id not in closes:
            predicted = True                      # hardening does not address it
            basis = "residual"
            rationale = CHANNEL_ENFORCEMENT.get(f.id, ("residual", rationale))[1]
        else:
            predicted = False                     # the hardening closes it
            if f.id in hardened_map and hardened_map[f.id] is False and basis in ("kernel", "image"):
                basis, measured = "measured", True
        preds.append(ChannelPrediction(
            id=f.id, title=f.title, ffi=ffi_category(f.id), severity=f.severity,
            was_reachable=f.reachable, predicted_reachable=predicted,
            basis=basis, rationale=rationale, measured=measured))

    # predicted score: re-run the scorer over the predicted-reachable set, reusing
    # the real severities so the denominator matches the stock/hardened scores.
    predicted_findings = [
        Finding(id=c.id, title=c.title, category="", reachable=c.predicted_reachable,
                severity=c.severity, observed="", expected="", fix="")
        for c in preds
    ]
    ps = _score(predicted_findings)
    return Prediction(channels=preds,
                      stock_score=_score(stock),
                      predicted_score=ps,
                      grade=_grade(ps))

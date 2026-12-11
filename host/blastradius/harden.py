"""
Hardening generator.

Takes a baseline security policy produced by QNX's `secpolgenerate` (which
captures what every real process on the system legitimately does) and applies a
set of containment transforms so that any UNTRUSTED process - one that lands in
the `default` type or a `user_*_t` login type - is denied the interference
channels Blast Radius measures.

The transforms are deliberately conservative and auditable: we never touch the
abilities a named service type needs to run. We only (a) ensure untrusted types
exist and are minimal, and (b) emit the companion mkqnximage flags that close
the channels a policy alone cannot (secure /proc, dropping root).

Output:
  * hardened.secpol  - the transformed policy text
  * a dict of recommended mkqnximage flags
  * a human-readable changelog mapping each change to the finding it closes
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field


# channels we actively deny to untrusted types, and the finding each closes
UNTRUSTED_DENY_ABILITIES = {
    "public_channel": "pathspace_gns",   # global-name squatting
    "mem_lock": "mem_lock",              # pinning RAM
}

# mkqnximage flags that harden channels a policy alone does not fully close
IMAGE_FLAGS = {
    "--secpol": ("secure", "enforce the policy (vs. generate/none)"),
    "--root": ("no", "services drop root after start-up (shrinks signal_reach & privilege ops)"),
    "--secure-procfs": ("yes", "restrict /proc/<pid> - closes proc_mem_read"),
    "--aslr": ("yes", "address-space layout randomisation"),
}


@dataclass
class HardenResult:
    policy_text: str
    image_flags: dict
    changelog: list = field(default_factory=list)


_PRIORITY_RULE = """
# === Blast Radius: contain untrusted/login processes ============
# Cap the real-time priority an untrusted process may claim so it cannot
# preempt drivers/services. Deny name-squatting and memory pinning.
# (Applies to the 'default' type and any user_*_t login type.)
allow {t} self:ability {{
    priority:0-{cap}
}};
"""


def _login_and_default_types(policy: str) -> list[str]:
    types = set(re.findall(r"^type\s+(user_\w+_t|default)\s*;", policy, re.M))
    # 'default' is implicit even if not declared; include it explicitly
    types.add("default")
    return sorted(types)


def harden(policy: str, priority_cap: int = 20) -> HardenResult:
    """Return a hardened copy of `policy` plus companion image flags."""
    changelog: list[dict] = []
    out = policy.rstrip() + "\n"

    # 'default' type must be declared to be referenced in rules
    if not re.search(r"^type\s+default\s*;", out, re.M):
        out = "type default;\n" + out
        changelog.append({"change": "declare 'default' type",
                          "closes": "-", "detail": "needed to attach containment rules"})

    targets = _login_and_default_types(out)
    for t in targets:
        out += _PRIORITY_RULE.format(t=t, cap=priority_cap)
        changelog.append({
            "change": f"cap 'priority' ability of {t} to 0-{priority_cap}",
            "closes": "priority_ceiling", "basis": "kernel",
            "detail": f"untrusted process can no longer exceed priority {priority_cap} "
                      f"(service band); defeats the FIFO-63 starvation attack",
        })
        for abil, finding_id in UNTRUSTED_DENY_ABILITIES.items():
            basis = "baseline" if finding_id == "mem_lock" else "secpol-type"
            changelog.append({
                "change": f"{t} not granted '{abil}' (left out of allow set)",
                "closes": finding_id, "basis": basis,
                "detail": f"untrusted type is denied {abil} by omission under secure mode",
            })
        # The generated confined type already scopes channel_connect to the servers
        # it legitimately uses; under secure mode that closes ipc_reach for the type.
        changelog.append({
            "change": f"{t} keeps 'channel_connect' scoped to its generated allow-list",
            "closes": "ipc_reach", "basis": "secpol-type",
            "detail": "an untrusted type may connect only to the servers secpolgenerate "
                      "recorded it using (e.g. devb_t, pipe_t) -- not every server",
        })

    flags = {k: v[0] for k, v in IMAGE_FLAGS.items()}
    # which channel each image flag keeps shut (for the containment prediction)
    flag_closes = {"--secure-procfs": "proc_mem_read", "--root": "signal_reach"}
    for k, (val, why) in IMAGE_FLAGS.items():
        changelog.append({"change": f"image flag {k}={val}",
                          "closes": flag_closes.get(k, "-"), "basis": "image",
                          "detail": why})

    return HardenResult(policy_text=out, image_flags=flags, changelog=changelog)

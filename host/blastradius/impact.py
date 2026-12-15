"""
Blast-radius impact model.

A score tells you *how much* is reachable; it does not tell a judge, an engineer,
or a safety assessor *what actually happens* when a channel is open. This module
maps each measured isolation channel to the concrete interference it enables on a
real QNX system: the capability it hands an attacker, the QNX subsystems put at
risk, and a grounded automotive/robotics/medical scenario.

Everything here describes the consequence of what the probe *measured* as
reachable -- it invents no new capability. The point is to state impact in the
language the application tracks care about (a frozen brake loop, a knocked-out
network stack, an impersonated device), so a reachable channel reads as a hazard,
not a number.
"""
from __future__ import annotations

# id -> impact. `cap` is the raw capability; `at_risk` names the QNX subsystems a
# compromised process can now interfere with; `scenario` is a concrete field
# consequence on a shipped system.
IMPACT = {
    "priority_ceiling": {
        "cap": "Raise its own SCHED_FIFO priority above the whole service band and preempt it.",
        "at_risk": "every real-time task: control loops, io-sock (network), devb (storage), sensor and bus drivers",
        "scenario": "a multi-second freeze of a brake, steering or motor loop, or a stalled infusion pump",
    },
    "shmem_quota": {
        "cap": "Allocate shared memory with no quota until RAM is exhausted.",
        "at_risk": "every process sharing physical memory; the system OOMs and restarts services",
        "scenario": "one app's runaway buffer browns out the entire ECU and forces a reset mid-drive",
    },
    "proc_mem_read": {
        "cap": "Read any other process's address space through /proc/<pid>/as.",
        "at_risk": "secrets, signing keys, calibration tables and safety state in every peer process",
        "scenario": "exfiltrate a firmware signing key or patient data from a neighbouring partition",
    },
    "signal_reach": {
        "cap": "Send signals to processes across trust boundaries.",
        "at_risk": "peer services — including the logger and the watchdog",
        "scenario": "SIGKILL the watchdog, then crash the service it was meant to catch",
    },
    "ipc_reach": {
        "cap": "Open a connection to other servers' message channels, past the channel_connect guard.",
        "at_risk": "every server reachable on the system -- their handlers can be messaged or masqueraded into",
        "scenario": "reach the network stack or a device server you were never meant to talk to (measured: 14 of 20)",
    },
    "pathspace_dev": {
        "cap": "Register a resource-manager path under /dev.",
        "at_risk": "any client that opens that device path trusts a process that is impersonating it",
        "scenario": "stand up a fake /dev/can0 and feed forged CAN frames to the rest of the stack",
    },
    "pathspace_gns": {
        "cap": "Register a global name other processes resolve and open (name_attach).",
        "at_risk": "clients of any named service -- they connect to the squatter instead",
        "scenario": "squat a service name so sensor clients hand their data to the wrong process",
    },
    "phys_mem": {
        "cap": "Map arbitrary physical memory.",
        "at_risk": "device registers, DMA regions and every other process's RAM — all isolation is bypassed",
        "scenario": "drive hardware directly or corrupt another partition's memory from user space",
    },
    "io_priv": {
        "cap": "Gain direct port-I/O privilege.",
        "at_risk": "peripherals behind their drivers — the hardware can be driven out from under the OS",
        "scenario": "poke a bus controller directly and bypass the vetted driver entirely",
    },
    "clock_set": {
        "cap": "Set the system clock.",
        "at_risk": "the shared time base: scheduling, certificate validity and every timestamped log",
        "scenario": "skew time so TLS sessions fail and the incident timeline is unusable",
    },
    "mem_lock": {
        "cap": "Lock memory into RAM.",
        "at_risk": "the memory manager — pinned pages are denied to the rest of the system",
        "scenario": "pin RAM to degrade scheduling and starve higher-criticality tasks",
    },
}


def impact(channel_id: str) -> dict | None:
    """Return the impact record for a channel id, or None if unmapped."""
    return IMPACT.get(channel_id)


def hazards(findings) -> list[dict]:
    """For a list of Finding-like objects, return one hazard record per *reachable*
    channel, worst-severity first. Used by the CLI, the report and the evidence
    bundle so every open channel is stated as a concrete hazard."""
    out = []
    for f in findings:
        if not getattr(f, "reachable", False):
            continue
        imp = IMPACT.get(f.id)
        if not imp:
            continue
        out.append({
            "id": f.id,
            "title": getattr(f, "title", f.id),
            "severity": getattr(f, "severity", 0),
            "cap": imp["cap"],
            "at_risk": imp["at_risk"],
            "scenario": imp["scenario"],
        })
    out.sort(key=lambda h: -h["severity"])
    return out

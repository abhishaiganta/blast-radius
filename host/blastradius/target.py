"""
Talk to a QNX target over SSH and run the probe/demo binaries on it.

We keep SSH usage deliberately light (QNX's sshd under QEMU user-mode
networking does not love bursts of short-lived connections): one connection to
upload, one to run. The probe prints JSON on stdout; we parse it here.
"""
from __future__ import annotations
import json
import shlex
import subprocess
from dataclasses import dataclass

SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=8",
    "-o", "ServerAliveInterval=5",
    "-o", "ServerAliveCountMax=2",   # tear a dead session down fast, don't hang
    "-o", "LogLevel=ERROR",
]


@dataclass
class Target:
    host: str = "127.0.0.1"
    port: int = 2222
    user: str = "root"
    key: str | None = None

    def _base(self, tool: str) -> list[str]:
        cmd = [tool, *SSH_OPTS]
        if self.key:
            cmd += ["-i", self.key]
        return cmd

    def run(self, remote_cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
        cmd = self._base("ssh") + ["-p", str(self.port),
                                   f"{self.user}@{self.host}", remote_cmd]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def upload(self, local_paths: list[str], remote_dir: str,
               timeout: int = 120) -> subprocess.CompletedProcess:
        cmd = self._base("scp") + ["-P", str(self.port), *local_paths,
                                   f"{self.user}@{self.host}:{remote_dir}/"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def probe(self, remote_probe: str = "/data/home/qnxuser/br-probe",
              uid: int | None = 1000, timeout: int = 60) -> dict:
        """Run the probe and return its parsed JSON result."""
        arg = f" --uid {uid}" if uid is not None else ""
        # run via su so an unprivileged login type is exercised when uid given
        inner = f"{remote_probe}{arg}"
        cp = self.run(inner, timeout=timeout)
        out = cp.stdout.strip()
        start = out.find("{")
        if start < 0:
            raise RuntimeError(f"probe produced no JSON:\nstdout={out!r}\nstderr={cp.stderr!r}")
        return json.loads(out[start:])

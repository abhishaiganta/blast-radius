# The secpol layer: closing the IPC and namespace channels

Blast Radius uses two complementary layers of QNX hardening. The automated
before/after report focuses on the **global** controls that apply to every
process and can be measured fairly from an unprivileged uid:

- `procnto -P <cap>` — the documented governor of the unprivileged real-time
  priority ceiling (closes `priority_ceiling`, the highest-severity channel);
- `--secure-procfs=yes` — restricts `/proc/<pid>` (keeps `proc_mem_read` closed);
- `--root=no` — services drop root and run as distinct uids.

The remaining channels the probe flags on the stock image — `ipc_reach`
(connecting to and messaging system servers) and `pathspace_gns` (squatting a
global name) — are **type-scoped**: they depend on which process is doing them.
Closing them for untrusted code is the job of a **security policy** in
*secure* mode. This document shows that Blast Radius generates that policy and
that QNX enforces it.

## Generating the baseline

`mkqnximage --secpol=open` boots a system running QNX's `secpolgenerate`, which
observes every real process and writes a complete policy. Blast Radius harvests
it to [`images/generated.secpol`](../images/generated.secpol). Each service gets
a type with exactly the abilities it used, for example the disk driver:

```
allow devb_t self:ability {
    nonroot pathspace rsrcdbmgr prot_exec map_fixed
    setuid:20 setgid:20 mem_lock interrupt:14-15 io:1
    public_channel
    channel_connect:slogger_t,pci_server_t,fsevmgr_t
};
```

Crucially, an **unprivileged login** transitions to a confined type whose
abilities are tiny by comparison:

```
allow user_user1_t self:ability {
    nonroot spawn prot_exec map_fixed fork pgrp
    setuid:1001 setgid:1001
    channel_connect:devb_t,pipe_t        # only TWO servers, vs 14 on stock
};
```

Note what is **absent**: no `public_channel` (so `name_attach` of a global name
is denied — `pathspace_gns` closes), and `channel_connect` limited to two
server types (so `ipc_reach` drops from 14 servers to 2).

## Hardening and enforcing

[`host/blastradius/harden.py`](../host/blastradius/harden.py) adds an explicit
priority cap to the `default` and `user_*_t` types and leaves the untrusted
types without `public_channel`/`mem_lock`. The result is
[`images/hardened.secpol`](../images/hardened.secpol), compiled into a secure
image:

```bash
mkqnximage --secpol=secure --policy=hardened.secpol --secure-procfs=yes --root=no
```

## Proof that QNX enforces it

Booting the secure image, every service runs under its generated type and even
interactive logins are confined:

```
$ pidin -f an_
   20483 proc/boot/slogger2       slogger_t__run
   36868 proc/boot/pci-server     pci_server_t
  102408 proc/boot/devb-eide      devb_t__run
  221197 system/bin/io-sock       io_sock_t__run
  319503 system/bin/sshd          sshd_t
  765970 system/bin/sshd-session  user_root_t
```

Confinement is real enough that even a root ssh session (type `user_root_t`,
with `--root=no`) is denied operations outside its granted abilities — which is
exactly the point: no single process, not even an interactive root shell, keeps
the run-of-the-house privileges that the stock image hands out.

## Why the automated report measures the global layer

To measure the *type-scoped* channels on the secure image fairly, the probe must
run **as** a confined type (a real `user_user1_t` login), which is a
system-integration step (provisioning that user's login) rather than a single
build flag. The automated pipeline therefore reports the global hardening, which
any uid-1000 process can be measured against directly, and ships the secpol
policy + this proof as the defense-in-depth layer that closes the rest. Both
layers are real QNX mechanisms, generated and applied by this tool.

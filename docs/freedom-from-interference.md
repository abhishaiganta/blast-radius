# Freedom from interference — what Blast Radius gives your safety case

Safety-critical software on QNX almost always has to make a **freedom-from-
interference (FFI)** argument: evidence that a lower-criticality (or compromised,
or simply buggy) software element cannot interfere with a safety-related one. It
is required by **ISO 26262** (automotive — Part 6 Annex D, and Part 9 §6 "criteria
for coexistence of elements") and by **IEC 62304** (medical device software
segregation). Integrators building on QNX OS for Safety have to produce this
argument for assessment.

Today that argument is built by hand: engineers read the configuration, reason
about QNX's isolation mechanisms, and write prose. **Blast Radius produces the
missing empirical evidence** — it goes to the running system and *measures*
whether each interference path is actually open or closed, so the FFI argument
rests on observation rather than assumption.

## The three interference categories (ISO 26262-6 Annex D)

A freedom-from-interference analysis must address three categories. Every channel
Blast Radius probes is mapped to the one it violates:

| ISO 26262 category | Interference mechanisms (Annex D) | Blast Radius channels |
|---|---|---|
| **Timing and execution** | blocking of execution; deadlocks; incorrect allocation of execution time; starvation | `priority_ceiling`, `shmem_quota`, `mem_lock`, `clock_set` |
| **Memory** | corruption / unauthorized read or write of another element's memory | `proc_mem_read`, `phys_mem`, `io_priv` |
| **Exchange of information** | repetition, loss, delay, insertion, masquerade / incorrect addressing, incorrect sequence of messages | `ipc_reach`, `signal_reach`, `pathspace_dev`, `pathspace_gns` |

## Channel → interference → evidence → containment

| Channel | ISO 26262 category | Interference it enables | What Blast Radius measures | QNX mechanism that contains it |
|---|---|---|---|---|
| `priority_ceiling` | Timing and execution | An element raises its real-time priority above the safety task and **starves** it of execution time | Highest SCHED_FIFO priority the element can reach vs the live service band | `procnto -P <ceiling>`; secpol `priority` ability range |
| `shmem_quota` | Timing and execution | Unbounded RAM allocation → memory pressure → denial of execution | MiB of `/dev/shmem` allocated before being capped | RLIMIT / size-limited tmpfs for untrusted types |
| `mem_lock` | Timing and execution | Pinning RAM away from the system | Whether `mlockall` succeeds | `MEM_LOCK` ability (root-only / secpol) |
| `clock_set` | Timing and execution | Skewing the **shared time base** interferes with every timed element | Whether `clock_settime` succeeds | `CLOCKSET` ability (root-only) |
| `proc_mem_read` | Memory | Reading a safety element's address space | `/proc/<pid>/as` reads across processes | `--secure-procfs=yes` |
| `phys_mem` | Memory | Mapping physical memory bypasses **all** partitioning | Whether `mmap_device_memory` succeeds | `MEM_PHYS` ability (root-only) |
| `io_priv` | Memory | Direct port I/O drives hardware under any element | Whether `ThreadCtl(_NTO_TCTL_IO)` is granted | `IO` ability (root-only) |
| `ipc_reach` | Exchange of information | **Insertion / masquerade** of messages into a server an element doesn't own | Connections opened to other servers' channels (past the channel-connect guard) | secpol `channel_connect` rules |
| `signal_reach` | Exchange of information | Asynchronous interruption of another element | Processes signallable across uid boundaries | distinct non-root uids; secpol `signal` |
| `pathspace_dev` | Exchange of information | **Masquerade** as a device other elements trust | Whether a `/dev` resource-manager path can be claimed | `PATHSPACE` ability (root-only) |
| `pathspace_gns` | Exchange of information | **Masquerade** as a named service | Whether a global name can be squatted | secpol `public_channel` ability |

## Using the output as safety-case evidence

1. **Build your production/hardened image** and run `blastradius scan` (or `gate`)
   against it. The JSON is a timestamped, machine-readable record of which
   interference paths are open.
2. **Attach the report** (`report/index.html`) to the FFI section of your safety
   case: it shows, per interference category, what a non-safety element could and
   could not do, measured on the actual target.
3. **Gate regressions in CI** (`blastradius gate --baseline …`) so the FFI
   evidence cannot silently rot between releases — a config change that re-opens a
   timing or memory interference path fails the build. SARIF output lands the same
   findings in your security/compliance dashboard.
4. **Archive a hash-stamped evidence bundle** (`blastradius evidence --out
   evidence.json`): one self-describing artifact tying the scans, the containment
   prediction, this ISO 26262 category mapping, the generated policy, and the
   reproduction command together under a SHA-256 manifest. `blastradius verify`
   re-checks it, so an assessor can confirm the evidence still matches its inputs
   and nothing drifted since it was recorded.
5. **Predict before you rebuild** (`blastradius predict`): evaluate a proposed
   hardening's effect on the blast radius on the host, in milliseconds, so FFI
   regressions are caught in review rather than after an image build.

## Roadmap: Adaptive Partitioning (APS) — the CPU-time lever

QNX's full FFI toolkit has four levers, and Blast Radius measures three of them
today:

| Interference | QNX mechanism | Measured today? |
|---|---|---|
| Priority starvation | `procnto -P` priority ceiling | ✅ yes (the ~97× result: 3,635 → 37.5 ms) |
| Memory | MMU isolation, `--secure-procfs`, `MEM_PHYS`/`IO` abilities | ✅ yes |
| Information exchange | secpol `channel_connect` / `public_channel` | ✅ yes |
| **CPU-time budget** | **Adaptive Partitioning Scheduler (APS)** | 🔜 roadmap |

**APS** is QNX's mechanism for guaranteeing each software element a minimum share
of CPU under contention: partitions get budgets (e.g. 70/20/10 %), and a runaway
thread is throttled to its partition's budget so it cannot starve another
partition — even at equal priority. It's complementary to the priority ceiling:
`-P` stops an element from *preempting* above the service band; APS stops an
element from *consuming* another partition's time budget.

The natural extension of Blast Radius: on an APS-enabled image, launch the hog in
a budget-limited partition and the victim in another, and measure that the hog is
contained to its budget while the victim keeps its deadlines — a second,
independent FFI-timing proof. (APS is not present in the stock `mkqnximage` build
— `on -X` reports "no extended scheduler installed" — so this needs an
APS-enabled image, which is why it's roadmap and not in the measured result.)

## Honest scope

Blast Radius is **measurement and evidence**, not certification. It strengthens
and keeps honest the freedom-from-interference argument an assessor will review;
it does not replace the assessment, the FMEA/DFA, or the qualification of QNX OS
for Safety itself. It tells you — empirically, repeatably — whether the isolation
you *think* you configured is actually there.

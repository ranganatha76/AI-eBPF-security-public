# System Architecture & Security Design

## 1. Why Kernel-Level Guardrails?

Prompt classifiers, regex filters, and framework callbacks see the prompts, responses, and tool calls routed through them. An autonomous agent can also invoke a shell, start a helper process, open files, or make API calls. An instruction hidden in a webpage or tool response can induce those actions, and a helper process can make its own system calls outside the framework's visibility.

Linux eBPF hooks enforce covered executable, file, network, and accelerator operations. The collector attaches the programs and publishes rules into kernel maps. Each hook matches the workload’s PID, UID, or managed cgroup and reads its active policy. Process tracepoints track lineage, supported OpenSSL uprobes sample writes for audit, and the event ring carries observations to Go. The AI and MCP gateway adds application-level authorization for supported requests. [Linux BPF LSM documentation](https://docs.kernel.org/bpf/prog_lsm.html)

The [security features](#3-security-features) describe what the workload controls cover. [Enterprise hardening](#4-self-protection--enterprise-hardening) describes how the guardrail and its release artifacts are protected.

## 2. End-to-End System Overview

```mermaid
flowchart TD
    subgraph control["Console and control plane"]
        operator["Named operator or reviewer"]
        ci["Git CI"]
        console["React UI and Go API"]
        database[("Profiles, fleet access, signed evidence and incident index")]
        tools["Prometheus, OTLP, OCSF and OpenReports"]
        operator --> console
        ci -->|"Stage a policy candidate"| console
        console -->|"Metrics and incident delivery"| tools
        console <-->|SQL| database
    end
    subgraph user["User space"]
        agent["Python agent and child tools"]
        loader["Privileged Linux BPF loader"]
        subgraph daemon["Linux collector"]
            rollout["Assigned profile poller or local policy files"]
            registration["Peer authentication and DNS resolution"]
            audit["Event decoder, DLP scanner, and alert log"]
            recorder["Receipt recorder and signer"]
        end
        receipt["Signed checkpoints and final receipts"]
        gateway["HTTPS and AI / MCP gateway"]
    end
    subgraph kernel["Linux kernel"]
        lineage["Fork, exec, and exit tracepoints"]
        maps["Host UID, cgroup, or PID policy and feature switches"]
        lsm["Exec, file, device, and network LSM hooks"]
        sensitivity["Sensitivity labels and IPv4/IPv6 receiver rules"]
        file_io["Regular-file read and write probes"]
        tls["Optional OpenSSL uprobes"]
        events["events ring buffer"]
    end
    rollout <-->|HTTPS policy fetch and status| console
    rollout -->|Validate and publish revisions| maps
    agent -->|Optional SDK or launcher enrollment| registration
    agent -->|Application evidence over Unix socket| registration
    agent -->|"Configured HTTPS requests"| gateway
    gateway <-->|"Authorize and record AI / MCP decisions"| registration
    loader -->|Attach programs and retain links| lsm
    loader -->|Pass registration socket and runtime map descriptors| registration
    registration -->|Install explicit cgroup or root TGID policy| maps
    agent -->|Process creation, exec, and exit| lineage
    agent -->|File opens, reads, mappings, connects, and sends| lsm
    agent -->|File reads and writes| file_io
    agent -->|OpenSSL writes| tls
    lineage -->|Maintain process and inherited UID membership| maps
    maps -->|Read process policy| lsm
    lsm <-->|Read labels and mark enrollments| sensitivity
    maps -->|Check process enrollment| tls
    lineage -->|Process events| events
    lsm -->|Policy decisions| events
    file_io -->|Transfer counts and file identity| events
    tls -->|Bounded plaintext samples| events
    events -->|Read records| audit
    audit -->|Decoded events and redacted TLS findings| recorder
    registration -->|Application evidence and agent exit| recorder
    recorder -->|"Sign checkpoints and seal at completion"| receipt
    receipt -->|"Authenticated outbox or manual import"| console
    audit -->|"Report redacted live denials and Monitor impact"| console
```

1. **Start the collector.** A collector uses root-owned local files or fetches the profile assigned to its credential. The privileged loader attaches the kernel hooks and enabled probes. The local file deployment can also use the split-loader service with an unprivileged worker. [Daemon startup](internal/daemon/run_linux.go), [BPF loader](internal/kernel/kernel_linux.go)
2. **Select workload scope.** Automatic UID monitoring uses the configured host UIDs and reads process identity at the kernel hook. For explicit enrollment, the launcher or SDK sends a request over the group-restricted socket. The daemon verifies its PID and UID with kernel peer credentials and uses a `pidfd` for identity and exit tracking. A configured OCI hook can enroll the Kubernetes cgroup before the container starts. [Registration server](internal/registration/server_linux.go), [Peer credentials](internal/registration/peer_linux.go), [Policy settings](internal/policy/runtime.go)
3. **Install the policy.** The collector resolves approved destinations, prepares address and service rules, and publishes the active UID, cgroup, or PID scope. The launcher and SDK wait for `{"status":"protected"}` before the workload proceeds. A selected UID covers existing processes on their next hooked operation and follows forks. [DNS resolver](internal/policy/resolve.go), [Map updates](internal/kernel/policy_linux.go), [Kernel lookup](bpf/guardrail.bpf.c)
4. **Enforce and audit.** The kernel makes file and connection decisions in the calling path. The ring buffer carries process events, file and network observations, and TLS samples to the daemon. The daemon decodes the events, scans TLS samples in memory, and writes alerts to its log. [Kernel hooks](bpf/guardrail.bpf.c), [Event decoder](internal/audit/event.go)
5. **Seal a receipt.** The daemon groups observations and SDK submissions by enrollment. During an eligible recording, it seals signed checkpoints and writes the final receipt when the recording ends. Private local storage and optional automatic delivery serve both. [Receipt recorder](internal/receipt/recorder.go)

| BPF map | Type and capacity | Contents |
| --- | --- | --- |
| `managed_cgroups` | `BPF_MAP_TYPE_HASH`, initially 1,024 entries | Cgroup ID → enrollment policy in managed mode |
| `tracked_pids` | `BPF_MAP_TYPE_HASH`, initially 10,240 entries with bounded live growth | Host thread group ID (`TGID`) → enrollment policy in standalone mode |
| `monitored_uids` | One active hash snapshot with up to 1,024 entries | Host UID → automatic enrollment policy |
| `inherited_uid_pids` | `BPF_MAP_TYPE_HASH`, initially 10,240 entries with bounded live growth | Child TGID → original UID and membership identity |
| `allowed_egress` | `BPF_MAP_TYPE_LPM_TRIE`, initially 4,096 entries | Prefix length, shared address-set ID, address family, and 16-byte IP address → `1` |
| `allowed_services` | `BPF_MAP_TYPE_HASH`, 10,240 entries | Policy ID → up to 16 approved TCP or UDP port entries |
| `recordings` | `BPF_MAP_TYPE_HASH`, 10,240 entries | Policy ID → root PID, root exit time, and separate event drop and PID tracking failure counters |
| `events` | `BPF_MAP_TYPE_RINGBUF`, 4–32 MiB at startup | Fixed-size process events, file observations, dual-stack connection decisions, and TLS samples |

`session_id` is the client-chosen label shown in logs. `policy_id` is the daemon-assigned identifier used for enforcement and recording. Separate registrations can share a session label and still have independent allowlists and receipts. [BPF map definitions](bpf/guardrail.bpf.c), [Event and recording maps](bpf/events.bpf.h), [Policy ID allocation](internal/registration/server_linux.go)

<a name="3-security-layers"></a>

## 3. Security features

### What the features address

The console uses feature names. The layer IDs below identify the same controls in `disabled_layers` and receipt metadata.

| Feature | Layer ID | Risk addressed | Implemented control and boundary |
| --- | --- | --- | --- |
| [Workload enrollment](#workload-enrollment) | 1 | An agent's shell or helper process can act outside the AI framework. | Collector-scoped UID monitoring covers the selected account. PID enrollment and executable discovery can cover running process trees. The optional launcher and OCI hook support enrollment before workload code starts. Managed scopes use a dedicated cgroup. |
| [File protection](#file-protection) | 2 | An agent can read or change credentials and other sensitive files using its ordinary Linux permissions. | Protects built-in private-key identities and configured files or directory trees. Rules distinguish read, write, create, delete, rename, and link. Access already granted through a memory mapping is outside this control. |
| [Network egress](#network-egress) | 3 | An enrolled workload can connect or send to unexpected services. | Checks covered IPv4 and IPv6 connections and sends using allow and deny rules, protocol and ports, and Kubernetes Service addresses. Resolver evidence is observational. The HTTPS egress gateway authorizes hostnames that share an IP. |
| [TLS audit](#tls-audit) | 4 | Sensitive content can be handed to TLS even on a permitted connection. | Redacted audit findings come from up to 512 bytes per supported OpenSSL write. Sampling is optional. The finding does not determine whether the write completed, and other TLS implementations and split or unsampled content can escape observation. |
| [Signed receipts](#signed-receipts) | 5 | Reviewers need an integrity-checked record of what happened during a run. | Ed25519 signs final receipts and running checkpoints that carry events, application reports, enrollment metadata, and coverage counters. Checkpoints link to their predecessors and the console tracks a verified head. |
| [Sensitive data egress](#sensitive-data-egress) | 6 | An approved destination may be inappropriate after a workload reads sensitive data. | Operator file and source labels accumulate for the enrollment. Covered IPv4 and IPv6 receivers must permit all held labels. The rule governs the enrollment and does not track the exact bytes from a file into a request. |
| [Accelerator access](#accelerator-access) | 7 | A workload can attempt to access another device or exceed expected accelerator usage. | Enforces covered device access and audits selected vendor runtime calls. Configured responses can quarantine and terminate a managed workload. Hard quotas and hardware erasure depend on the accelerator platform. |
| [Runtime findings](#runtime-findings) | 8 | Security teams need to identify and investigate risky runtime behavior. | Optional detection covers 12 scenario categories using kernel signals, application metadata, or timing correlations. Findings can be reviewed in a signed receipt with optional local model triage. Some categories require application adapters, and an indicator alone does not establish exploitation. |
| [Executable allowlists](#executable-allowlists) | 9 | A workload can launch an unexpected helper or binary. | Verifies executable identity on the host. An explicit block wins, and the profile specifies what happens when neither list matches. |

Follow one Python agent through the security features. Its task is to send a status update to `api.example.com`. The agent uses an AI model to help decide what to do, and it can run other programs as tools. The guardrail needs to recognize both the agent and the programs it starts.

Before running tools, the agent uses the **SDK**, a helper in its Python code, to enroll with the **daemon**, the Go program running in the background. The **kernel** is the part of Linux that manages processes, files, and network connections. **eBPF** lets the guardrail load small, checked programs into the kernel. A **hook** is a point where Linux can run one of those programs. The guardrail uses **BPF maps** as lookup tables shared by the kernel and daemon. It uses a **ring buffer**, a fixed-size queue in memory, to pass event records back to the daemon for logging.

<a name="layer-1-process-tree-and-subshell-containment"></a>

### Workload enrollment

A **process** is a running instance of a program. Linux gives it a process ID, or **PID**. The example involves three processes. The Python agent starts a command shell, which runs commands. That shell starts `cat`, which reads and displays files. The agent is the parent of the shell, and the shell is the parent of `cat`. Those relationships form the **process tree**. A **subshell** is a shell started by another program to run commands.

The file and network hooks make decisions about whichever process asks Linux to do something. If `cat` asks to open a file, the kernel sees `cat` as the caller. In managed mode, hooks select the policy by cgroup membership. A child inherits that membership at fork and needs no PID policy entry. The walk-through below shows the standalone PID fallback.

```text
Enrolled agent (TGID 1000)       tracked_pids[1000] = {777, 42}
    │
    ├─ New thread               Shares TGID 1000 and its existing entry
    │
    └─ New shell (TGID 1001)    Fork hook copies {777, 42} before wakeup
         │
         └─ Tool (TGID 1002)    Fork hook copies the same policy again

Last thread exits in a group  ──► Exit hook removes that group's entry
```

1. **Record the first process.** The agent is the root of this process tree. At enrollment, the daemon puts `{session_id: 777, policy_id: 42}` in `tracked_pids` under `1000`, the process's ID as seen by the host. A process may have several threads, which are separate paths of execution within the same program. They share a **thread group ID (TGID)**, the process-level number the guardrail uses as its lookup key.
2. **Copy the policy when a child starts.** Linux provides a **tracepoint**, a named point that reports a kernel event, when it creates a child. The guardrail hook `tp_btf/sched_process_fork` reads the parent and child TGIDs from Linux's task records. It finds the parent's entry and copies the session and policy IDs under the child's new TGID if the map has room. This happens before Linux schedules the child to run. Starting another thread leaves the existing process entry in use. [Lineage hook](bpf/guardrail.bpf.c)
3. **Follow the next tool through the tree.** The shell at `1001` inherits policy `42`. When it starts `cat` at `1002`, the same lookup and copy happen again. If a tracked process replaces its running program with another executable through `exec`, the process keeps its identity for these checks.
4. **Remove entries after exit.** Linux recycles process IDs. `tp_btf/sched_process_exit` removes a TGID entry when its last thread exits, so normal cleanup happens before the ID is reused. The daemon also checks the original agent's `pidfd`, a handle tied to that process, once per second. After the agent exits, the daemon removes its network allowlist. Any surviving tracked children still have file protection, and their future non-loopback IPv4 and IPv6 connections are denied once the allowlist is removed. [Exit hook](bpf/guardrail.bpf.c), [Registration cleanup](internal/registration/server_linux.go)

For automatic monitoring, the collector publishes a host UID snapshot. The hooks first look for an explicit cgroup or PID enrollment, then check inherited UID membership and the current UID from `bpf_get_current_uid_gid()`. Changing `monitor_uids` takes effect on the next covered operation for existing and new processes. A fork inherits the selected account's membership while that membership remains active. Adding a UID needs no workload registration request. [Kernel selection and fork tracking](bpf/guardrail.bpf.c), [UID publication](internal/kernel/policy_linux.go)

<a name="layer-2-deterministic-filesystem-data-loss-prevention"></a>

### File protection

File protection covers installed OpenSSH host private keys, the Debian/Ubuntu snakeoil TLS private key, and the collector’s receipt signing key by device and inode. Public certificates and ordinary `.env` files follow normal Linux permissions. Add an explicit path for an application private key, a certificate bundle that includes a private key, or an environment file that contains secrets. A service that needs its own key can run outside the monitored workload scope.

#### Example. The agent tries to read a protected `.env`

An operator adds `/srv/app/.env` with `deny_access: true`. The app account has Linux permission to read it. When the agent starts `cat`, the workload’s enrollment covers the child. File protection denies its open with `EPERM` because the resolved inode is on the deny list.

#### Protect other files and directories

Load an operator policy with `-sensitivity-policy /etc/agent-guardrail/sensitivity.json`. Each entry in `paths` uses an absolute path. Set `deny_access` when the workload should have no covered access to the file or directory. Use `tags` without `deny_access` when the workload needs to read the data and its egress should be restricted.

```json
{
  "paths": [
    {"path": "/home/agent/.ssh/id_ed25519", "deny_access": true},
    {"path": "/var/lib/myapp/secrets", "deny_access": true},
    {"path": "/srv/reports/customers.csv", "tags": ["customer_info"]}
  ],
  "trusted_receivers": [
    {"cidr": "2001:db8::10/128", "tags": ["customer_info"]}
  ]
}
```

The first two entries deny covered file opens, file I/O, and file-backed mappings in enrolled workloads. The third entry allows a read if other rules permit it and adds the `customer_info` label to the enrollment. Later covered sends require a receiver that permits every label the enrollment holds, as well as permission under Network egress. The receiver entry alone does not add that address to the enrollment's network allowlist.

The loader resolves the configured paths at startup and pins their file identities. An explicit file rule follows the same inode across renames and hard links. A replacement at the same path has a new identity, so reload the policy to protect it unless a matching directory rule already covers it. Directory rules inspect up to 32 ancestors in the resolved file's directory tree. The guardrail does not scan local files and decide which ones are secrets. [Policy loader](internal/sensitivity/policy_linux.go), [Filesystem hooks](bpf/sensitivity.bpf.h), [Sensitive data egress](#sensitive-data-egress)

#### Where Linux applies the rule

In the diagram, `openat()` is the request to open the file. `lsm/file_open` is the point where Linux runs the guardrail's check. Linux denies the open even if the Go daemon is still waiting to read the alert.

```text
┌─ USER SPACE · TRACKED CHILD ───────────────────────────────────────────────────────┐
│ 1. cat requests openat(".env", O_RDONLY).                                          │
└────────────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌─ LINUX KERNEL · FILE OPEN ─────────────────────────────────────────────────────────┐
│ 2. Linux reserves an fd number. The VFS resolves the target and checks access.     │
│    The Linux user running cat owns the file, so these checks pass.                 │
│                                                                                    │
│ 3. security_file_open() calls the BPF LSM hook lsm/file_open.                      │
│    • The caller's cgroup or standalone TGID selects the policy.                    │
│    • The resolved file identity matches a deny rule.                            │
│                                                                                    │
│ 4. The hook returns -EPERM. It emits FILE BLOCKED if the event buffer has room.    │
│    Linux releases the reserved fd slot without installing the opened file.         │
└────────────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌─ USER SPACE · OPEN DENIED ─────────────────────────────────────────────────────────┐
│ 5. openat() returns -1 with errno = EPERM. The child receives no file descriptor.  │
│    cat reports "Operation not permitted".                                          │
└────────────────────────────────────────────────────────────────────────────────────┘
```

1. **Find the file and identify the caller.** `openat()` is the system call, or request to the kernel, shown in the diagram. The **Virtual File System (VFS)** is Linux's common interface for resolving paths and opening files. Once it has resolved this existing file and checked access, `security_file_open()` calls the **Linux Security Module (LSM)** hook. The eBPF program selects the caller's cgroup, PID, or UID policy. It preserves earlier BPF LSM denials and adds the enabled Guardrail file restrictions for enrolled callers. [File-open hook](bpf/guardrail.bpf.c)
2. **Check the file identity.** The hook reads the resolved inode and filesystem device from Linux’s `struct file` and looks up that pair in the active policy. Directory rules can also match ancestors. The event path is recorded separately for diagnostics. [Identity lookup](bpf/sensitivity.bpf.h)
3. **Return the error as part of the open.** A match returns `-EPERM` from the kernel hook for both read and write opens that reach it. Linux may already have reserved a descriptor number. On denial it releases that reservation without installing the file. The program receives `EPERM`, which `cat` prints as `Operation not permitted`. The kernel makes that decision immediately, even when the event queue is full or the Go daemon has yet to read the event. [Kernel hook and cleanup, v6.12](https://github.com/torvalds/linux/blob/v6.12/fs/open.c#L907-L965), [Descriptor reservation and installation, v6.12](https://github.com/torvalds/linux/blob/v6.12/fs/open.c#L1399-L1425)

**Coverage.** Default and operator file rules apply to covered opens, I/O, and file-backed mappings in managed and standalone mode. A hard link and a normal open through a symlink resolve to the protected inode. An atomic replacement creates a new inode, so reload the policy or restart after key rotation. Bytes already in memory and metadata-only `O_PATH` handles remain outside these checks. [Linux pathname resolution, v6.12](https://github.com/torvalds/linux/blob/v6.12/fs/namei.c#L3709-L3779), [Linux `O_PATH` handling, v6.12](https://github.com/torvalds/linux/blob/v6.12/fs/open.c#L907-L926)

<a name="layer-3-intent-bound-network-egress-control"></a>

### Network egress

An operator can bind network egress grants to a managed systemd unit or an exact Kubernetes namespace and Pod name. For systemd, the collector matches the service’s direct child cgroup under its configured root. For Kubernetes, the root OCI hook forwards containerd’s Pod metadata and the collector checks the Pod UID against the validated container cgroup. Bound sessions use operator-controlled grants. If a later revision removes the binding, their egress grants are revoked. The receipt records the binding identity. [Workload binding setup](README.md#bind-network-egress-to-a-workload) · [Selection logic](internal/registration/workload_policy_linux.go)

#### Example. The agent tries to connect to another server

**Egress** means network traffic going out. Suppose the agent needs to send a status update to `api.example.com`. Your machine may be able to connect to many servers. The agent declares the status server as the destination it needs, and the guardrail ties the session's network policy to that declaration. That is what **intent-bound** means here.

1. **The agent declares an approved name when it enrolls.** It lists `api.example.com` in `allowed_domains`. A name like this is called a **hostname**.
2. **The daemon looks up the server's address.** It uses the **Domain Name System (DNS)** to look up the hostname. In this example it gets `192.0.2.10`, an IPv4 address. The daemon saves that address in the session's **allowlist**, the list of approved addresses for this check.
3. **A tool started by the agent asks to connect somewhere else.** It calls `connect()` with `192.0.2.20:443`. The tool inherits the agent's policy, so Linux checks this address against the same list the daemon installed at enrollment.
4. **Linux refuses the connection.** The approved address is `192.0.2.10`. The tool requested `192.0.2.20`, which is absent from the list. `connect()` returns `Operation not permitted` before Linux sends the first TCP setup packet for that attempt.

If the tracked tool asks to connect to `192.0.2.10`, the guardrail lets the request continue. The connection can then succeed if the server is reachable and other network rules permit it.

The connection hook checks the destination when the agent calls `connect()`. Managed workloads also recheck covered sends, even when the socket was opened before enrollment.

The SDK requests destinations through `allowed_domains`. The operator controls the outer limit per UID in the registration policy. An optional `allowed_services` list adds up to 16 TCP or UDP port restrictions for that UID. For example, `[{"protocol":"tcp","port":443}]` permits covered HTTPS connections and sends only when the destination also passes the IP rule. This list applies across the enrollment's approved addresses. If agents use a local DNS stub and services are restricted, account for the resolver's TCP or UDP port in the policy. [Registration policy](internal/registration/authorization_linux.go), [Setup example](README.md#build-and-run)

#### Where Linux applies the rule

A **socket** is a kernel object a program uses to communicate. `connect()` asks Linux to set up the connection on that socket. The **port** in `192.0.2.20:443` is `443`, the number commonly used for HTTPS. In the diagram, `lsm/socket_connect` is where Linux runs the guardrail before TCP sends its first setup packet, called a **SYN**.

```text
┌─ USER SPACE · SDK AND GO DAEMON ───────┐   ┌─ USER SPACE · TRACKED TOOL ───────────┐
│ 1. Enroll with session label 777.      │   │ 3. Call connect() on a TCP socket.    │
│    Declare ["api.example.com"].        │   │    The sockaddr_in contains           │
│ 2. Resolve to 192.0.2.10.              │   │    destination 192.0.2.20:443.        │
│    Assign policy ID 42.                │   │                                       │
└────────────────────────────────────────┘   └───────────────────────────────────────┘
                     │                                           │
                     ▼                                           ▼
┌─ LINUX KERNEL · POLICY MAP AND CONNECT HOOK ───────────────────────────────────────┐
│ Enrollment writes allowed_egress[{set_id, 192.0.2.10}] = 1 before tracking starts.     │
│                                                                                    │
│ 4. security_socket_connect() calls the BPF LSM hook lsm/socket_connect.            │
│    • The caller's managed cgroup or standalone TGID selects policy ID 42.                     │
│    • Loopback passes the address check. Service rules can still restrict it.   │
│    • The key {42, 192.0.2.20} is absent. The port is used for the event only.      │
│                                                                                    │
│ 5. The hook returns -EPERM before TCP starts. No SYN is sent for this attempt.     │
└────────────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌─ USER SPACE · CONNECT DENIED ──────────────────────────────────────────────────────┐
│ 6. connect() returns -1 with errno = EPERM.                                        │
└────────────────────────────────────────────────────────────────────────────────────┘
```

The addresses are illustrative. Each registration accepts up to 16 hostnames or IP literals and 64 distinct IPv4 or IPv6 addresses. An unresolved hostname fails the registration. [Hostname resolver](internal/policy/resolve.go)

1. **Save the approved addresses.** The daemon uses the host's name resolver through `LookupNetIP(..., "ip", host)` and removes duplicate answers. It writes family-tagged address keys to `allowed_egress` and publishes the enrollment’s reference before marking the agent as tracked. Go and the kernel program store address bytes in network byte order, the standard ordering used for network addresses. Policy ID `42` identifies this registration. Session label `777` is the value the reader sees in alerts, and two registrations can share that label while keeping independent references and service restrictions. [Hostname resolver](internal/policy/resolve.go), [Allowlist installation](internal/kernel/policy_linux.go), [Registration server](internal/registration/server_linux.go)
2. **Compare the requested address.** During `connect()`, `lsm/socket_connect` selects policy by cgroup, PID, or host UID. It preserves any earlier BPF LSM denial and checks valid `AF_INET` and `AF_INET6` addresses when Network egress is enabled. A request to `192.0.2.10` with a matching entry can continue to normal connection setup. An unlisted non-loopback address is denied. IPv4 and IPv6 loopback addresses pass the address check. Service rules can restrict TCP and UDP ports, including loopback. [Socket-connect hook](bpf/guardrail.bpf.c)
3. **Stop a denied connection before the handshake.** A TCP connection starts with a handshake, a short exchange of setup packets. The first packet is a **SYN**. Linux calls `security_socket_connect()` before it calls the TCP code that starts this exchange. When the guardrail returns `-EPERM`, the tool sees `Operation not permitted` and that attempt sends no SYN. The guardrail attempts to queue `[EGRESS BLOCKED]` for logging. Earlier operations, such as a separate DNS lookup, can already have happened. [Linux connect implementation, v6.12](https://github.com/torvalds/linux/blob/v6.12/net/socket.c#L1935-L1969), [Linux IPv4 TCP connect, v6.12](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/tcp_ipv4.c#L277-L324)

**Coverage.** DNS answers are fixed at enrollment. Managed workloads and enrollments with a service policy also check covered IP sends, including explicit UDP destinations and existing sockets. An egress gateway is needed for hostname-level authorization on shared IPs.

| Production concern | Proposed control |
| --- | --- |
| DNS and CDN address changes | Refresh approved names through a trusted resolver that exposes record TTLs. Publish replacement address sets consistently, expire stale entries, and define behavior when the resolver is unavailable. Keep updates tied to the declared policy and authenticated resolver path. Packet observations can provide diagnostics. [DNS resource record TTL](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.1) |
| Hostname-level policy on shared IPs | Use an approved egress proxy or equivalent control that can authorize the destination hostname. Apply port restrictions there or extend the address key when a workload requires an IP-and-port policy. |
| DNS policy | Network egress checks covered sends in managed mode. If DNS is required, combine resolver-only transport access with a resolver policy for permitted query domains. [Linux send-time LSM hook, v6.12](https://github.com/torvalds/linux/blob/v6.12/net/socket.c#L688-L730), [Enterprise enforcement coverage](#pillar-3-enforcement-coverage-and-tamper-resistance) |

<a name="layer-4-pre-encryption-https-payload-inspection"></a>

### Privilege and process protection

Two independent profile controls govern changes to host effective UID 0 and process memory access across an enrollment boundary. The kernel resolves the caller using the active cgroup, tracked PID, or UID enrollment and reads the selected policy snapshot. For memory authorization it applies the same enrollment lookup to the target task. A same-enrollment match leaves Linux's usual permissions in effect. Unknown or different target membership produces the configured would-deny or deny decision. A UID enrollment is one boundary for its tracked membership.

The privilege checks cover a proposed effective UID 0 during UID changes or executable credential preparation. The process memory check runs on new attach-mode authorization requests, including debugger attachment, cross-process memory system calls, and opening a process memory file. Existing access and capability changes without a host root transition remain outside the checks. Run workloads under an unprivileged account for the host root control to guard a transition. [Operator workflow](README.md#control-privilege-changes-and-process-memory-access)

### TLS audit

#### Example. The agent sends a status update over HTTPS

Suppose the agent connects to the approved status server and prepares a message that says `Backup complete`. A message to an approved server can still contain sensitive information. This example uses a synthetic `AWS_SECRET` marker to show what happens when the scanner finds a match.

1. **The agent prepares the message.** At this point it is **plaintext**, the original bytes before encryption.
2. **The agent hands the bytes to OpenSSL.** OpenSSL is the software library that handles **Transport Layer Security (TLS)**, the protocol that protects the HTTPS request in transit. The application calls `SSL_write()` or `SSL_write_ex()` to ask OpenSSL to send the bytes on the connection.
3. **The guardrail takes a small sample before encryption.** At the start of a monitored call, it copies up to the first 512 bytes into a queue in memory for the daemon to read.
4. **The daemon can report a match while OpenSSL continues the write.** If the sample contains the synthetic marker, the scanner can log `Pattern=AWS_SECRET`, leaving the message contents out of the log. OpenSSL continues processing the write independently of that alert.

The probes are enabled by default. Start the loader with `-tls-audit=false` to disable OpenSSL sampling while leaving kernel policy checks and signed receipts active. The SDK can still submit application evidence, so use sanitized inputs when creating receipts. [Application evidence](README.md#application-evidence-and-offline-mcp-replay)

#### Where the guardrail observes the message

In the diagram, the **uprobe** is what lets Linux run the guardrail when a function in OpenSSL starts. The left branch shows OpenSSL continuing the attempt. The right branch shows the daemon reading its own copy of the sample. An alert tells you what the program handed to OpenSSL, while the write's result comes from OpenSSL itself. The application still sets up TLS and verifies the server under its own trust configuration. [Linux uprobe documentation](https://docs.kernel.org/trace/uprobetracer.html), [OpenSSL write API](https://docs.openssl.org/3.5/man3/SSL_write/)

```text
┌─ USER SPACE · APPLICATION USING THE ATTACHED OPENSSL OBJECT ───────────────────────┐
│ 1. Prepare plaintext application data, such as an HTTP request.                    │
│ 2. Call SSL_write(ssl, buf, num) or SSL_write_ex(ssl, buf, num, &written).         │
└────────────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌─ LINUX KERNEL · OPENSSL ENTRY UPROBE ──────────────────────────────────────────────┐
│ 3. The function-entry probe looks up the caller's host TGID in tracked_pids.       │
│ 4. Read the pointer and length from the architecture's argument registers.         │
│    • amd64 uses RSI and RDX. Arm64 uses X1 and X2.                                 │
│ 5. For a tracked caller, bpf_probe_read_user() copies up to 512 bytes.             │
│    On success, submit the sample to the events ring buffer.                        │
└────────────────────────────────────────────────────────────────────────────────────┘
                     │                                           │
                     ▼                                           ▼
┌─ USER SPACE · OPENSSL ─────────────────┐   ┌─ USER SPACE · GO DAEMON ──────────────┐
│ 6a. Resume the attempted write.        │   │ 6b. Read the sample asynchronously.   │
│     Encrypt data for transmission      │   │     Log a DLP pattern label or a      │
│     and return the write status        │   │     recognized HTTP/1.x method.       │
│     to the application.                │   │     Audit is observational.           │
└────────────────────────────────────────┘   └───────────────────────────────────────┘
```

1. **Find the write functions in the library the agent uses.** The daemon looks for the OpenSSL shared library `libssl.so.3` or `libssl.so.1.1`. An operator can choose a specific file with `-libssl`. The loader finds the positions of the `SSL_write` and `SSL_write_ex` functions in that file, using the Linux executable format called **ELF**. Linux sets the probes at those positions when the library is loaded into memory. On x86 the probe uses the `int3` breakpoint instruction. [cilium/ebpf symbol resolution](https://github.com/cilium/ebpf/blob/v0.16.0/link/uprobe.go), [Linux x86 uprobe breakpoint](https://github.com/torvalds/linux/blob/v6.12/arch/x86/include/asm/uprobes.h#L18-L19)

   Coverage depends on the agent calling a probed function in that library file. Attaching one of the two functions provides partial coverage. Startup requires at least one of these probes to attach successfully. [BPF loader and OpenSSL attachment](internal/kernel/kernel_linux.go)
2. **Read the location and size of the message.** The application passes OpenSSL a connection object, a **pointer** to the bytes in memory, and a length. The processor stores these arguments in **registers**, small storage locations used by the CPU. `BPF_KPROBE` reads the architecture's argument registers. The first three are `RDI`, `RSI`, and `RDX` on amd64 and `X0`, `X1`, and `X2` on arm64. `SSL_write` uses the low 32 bits of the length register for its `int` length. `SSL_write_ex` uses a `size_t` length. For an enrolled process with a nonempty buffer, `bpf_probe_read_user()` copies the first 512 bytes or the full buffer if it is shorter. If the queue has no room or the memory read fails, the probe skips that sample. [TLS capture hooks](bpf/guardrail.bpf.c#L712-L787), [libbpf argument macros](https://github.com/libbpf/libbpf/blob/v1.5.0/src/bpf_tracing.h), [OpenSSL write API](https://docs.openssl.org/3.5/man3/SSL_write/), [Linux ring buffer](https://docs.kernel.org/bpf/ringbuf.html)
3. **Look for credential patterns and log a label.** The Go daemon copies the event out of the ring buffer and reads only the captured sample length. Its **Data Loss Prevention (DLP)** scanner checks for fixed patterns for AWS access key IDs, the `AWS_SECRET` marker, OpenAI project keys, and Anthropic API keys. A test message with the synthetic `AWS_SECRET` marker can produce an alert with `Pattern=AWS_SECRET`. A regular HTTP/1.x request with no matching pattern can produce a method such as `Method=POST`. The log omits the URL, headers, body, and matched value. The decoder and daemon clear their sample buffers after processing. The ring buffer and working memory still handle plaintext and require protection. [Ring-buffer reader](https://github.com/cilium/ebpf/blob/v0.16.0/ringbuf/ring.go), [Event decoder](internal/audit/event.go#L88), [DLP scanner](internal/audit/tls.go), [Daemon read loop](internal/daemon/run_linux.go#L784)
4. **Follow the audit and the write separately.** OpenSSL continues the attempted write and returns its own result to the application. The Go daemon reads the event **asynchronously**, so the scanner and OpenSSL can progress independently after the probe returns. An alert means the program handed matching bytes to OpenSSL. The write may succeed, fail, or be retried. Every call is sampled separately, so a retry may produce a second event and a secret split across calls may be missed. [OpenSSL return values and retry behavior](https://docs.openssl.org/3.5/man3/SSL_write/#return-values)

A TLS-terminating proxy is another place to inspect plaintext. In that design the proxy ends the client's TLS connection and can make a policy decision before forwarding data. It has its own certificate and trust configuration. Clients that pin a specific server certificate may reject interception. For this uprobe design, the operational tradeoff is probe and buffer-copy cost plus coverage of the selected libraries. [Linux uprobe documentation](https://docs.kernel.org/trace/uprobetracer.html)

| Production concern | Proposed control |
| --- | --- |
| Preventing a particular write | Use a synchronous plaintext decision point in the application or an approved TLS-terminating egress proxy. An asynchronous finding can trigger containment of subsequent activity. The observed write may have completed by then. [Enterprise response design](#pillar-3-enforcement-coverage-and-tamper-resistance) |
| Large buffers and split writes | Validate an explicit capture budget against workload latency, ring-buffer capacity, and data-handling requirements. Cross-write matching would also require bounded state keyed to the connection and direction. The current 512-byte sample and per-call scanner provide partial coverage of larger application messages. |
| TLS runtime coverage | Inventory the libraries actually loaded by each supported runtime and test the relevant symbol and ABI. A separate adapter or a proxy is needed for stacks such as Go `crypto/tls` and Rustls. Bundled OpenSSL builds require their own verified attachment or an equivalent inspection path. |

<a name="layer-5-signed-execution-receipts-and-replay"></a>

### Signed receipts

#### Example. Review what the agent did after it exits

Imagine you run the Python demo and come back after it finishes. You want to know whether it reached the approved test server, which child tried to open the explicitly protected `.env`, and what Linux blocked. The collector packages that evidence in a signed **execution receipt**. The receipt is a JSON file with a timeline and a digital signature.

| During the demo | What you can see in the receipt |
| --- | --- |
| Python sends `GET /audit` and `POST /dlp` to the local HTTPS test server. | The SDK records both synthetic requests and the server's `204` responses. The daemon records an allowed IPv4 connection and can record a redacted `AWS_SECRET` finding from the test POST. |
| Python starts `cat` to open the explicitly protected fixture `.env`. | Linux records the parent and child process IDs. The file hook records that it blocked `cat` from opening `.env`. The demo records that the child reported `Operation not permitted`. |
| Python tries to connect to the unapproved test address `192.0.2.1:443`. | The network hook records the destination and its block decision. The demo records the `EPERM` error it received. |

#### How the daemon records, signs, and replays the run

```text
┌─ 1. COLLECT KERNEL OBSERVATIONS AND SDK EVIDENCE ──────────────────────────┐
│ Linux hooks → process, file, and network events via the ring buffer        │
│ OpenSSL samples → redacted findings from the Go daemon's scanner           │
│ Python SDK → the demo's prompt, HTTP requests, and check results           │
└────────────────────────────────────────────────────────────────────────────┘
                                       │
                                       ▼
┌─ 2. BUILD ONE TIMELINE FOR THIS ENROLLMENT ────────────────────────────────┐
│ The recorder groups events using the daemon's policy ID.                   │
│ It numbers each entry and links it to the previous entry's hash.           │
└────────────────────────────────────────────────────────────────────────────┘
                                       │
                                       ▼
┌─ 3. WRITE THE SIGNED RECEIPT ──────────────────────────────────────────────┐
│ The root agent exits. The daemon reads the remaining queued events,        │
│ signs the receipt with its private key, and saves it as a JSON file.       │
└────────────────────────────────────────────────────────────────────────────┘
                                       │
                                       ▼
┌─ 4. VERIFY AND REPLAY ─────────────────────────────────────────────────────┐
│ A reviewer supplies the file and a trusted copy of signing.pub.            │
│ Replay checks the chain and the signature before displaying events         │
│ or supplying the recorded results to the Python demo.                      │
└────────────────────────────────────────────────────────────────────────────┘
```

1. **Start a timeline when the agent enrolls.** The daemon initializes the recorder during normal startup. When the demo enrolls as session `777`, the daemon assigns a policy ID and uses it to group the events from that run. A second run using session `777` gets its own timeline. [Daemon startup](internal/daemon/run_linux.go), [Registration and policy ID](internal/registration/server_linux.go)
2. **Keep track of where the evidence came from.** Linux observes child processes, file opens, successful regular-file transfers on the monitored paths, and covered IPv4 and IPv6 connection and send decisions. The daemon adds redacted TLS findings from TLS audit. The Python SDK submits the demo's prompt, synthetic plaintext HTTP requests, and check results as application evidence. For example, Linux supplies the file block, and Python supplies what the child reported back. [Kernel hooks](bpf/guardrail.bpf.c), [Event decoder](internal/audit/event.go), [Python demo](agent_demo.py)
3. **Lock in the timeline when the run ends.** Each entry gets a **hash**, a value calculated from its contents and the previous entry's hash. Changing or removing an entry breaks the chain as written. After the root agent exits, the daemon drains queued events and uses its Ed25519 private key to sign the receipt, including the chain and enrollment details. The standalone default is `/var/lib/agent-guardrail/receipts`. The managed systemd unit uses `/var/lib/agent-guardrail/worker-receipts`. [Receipt recorder](internal/receipt/recorder.go), [Signing and file publication](internal/receipt/signer.go)
4. **Verify first, then replay.** The private signing key stays with the daemon. A reviewer uses a trusted copy of its public key, `signing.pub`, to check the signature. Replay also recalculates the hashes before using the receipt. For the Python demo, the recorded `204` response, file-denial result, and connection error stand in for the live operations. The same Python checks can run again with the daemon stopped and the HTTPS fixture removed. [Receipt verification](internal/receipt/replay.go), [Demo replay](agent_demo.py)

Run `python3 agent_demo.py --protected-file /path/to/demo/.env` with the configured demo fixture to produce a receipt. Once the daemon logs its path, pass that JSON file and a trusted copy of its public key to the replay command.

```sh
python3 agent_demo.py --replay /path/to/receipt.json --receipt-public-key /trusted/path/signing.pub
```

Use the receipt to answer questions about captured activity and decisions. Check the reported lost-event counters before drawing conclusions from gaps in the timeline. New receipts also sign the managed cgroup ID when present, any TCP or UDP service restrictions, the TLS sampling setting, and separate kernel event and PID tracking losses. The signature verifies the integrity and signer of the receipt. Claims about every file access or whether any sensitive data left the host require evidence beyond the monitored paths. [Receipt fields and limits](README.md#signed-receipts)

<a name="layer-6-sensitivity-based-egress-control"></a>

### Sensitive data egress

#### Example. The agent tries to send to Slack after opening a customer file

Suppose an agent can send a public status update to Slack under its Network egress allowlist. The operator classifies `/app/data/users.csv` as `customer_info` and keeps Slack's destination IPv4 addresses outside the trusted receiver ranges. A child opens `users.csv` for reading. From that point on, the agent and all its tracked children share the label. If the agent tries to upload data over the connection it already opened, Linux checks the destination again and denies the send. The included demo uses local sockets to exercise the same decision. [Sensitive data egress demo](sensitivity_demo.py)

#### Where Linux labels the enrollment and blocks the send

```text
┌─ 1. USER SPACE · OPERATOR CLASSIFIES FILES AND DESTINATIONS ───────────────────────────┐
│ /app/data/q4_revenue.csv → user.sensitivity = "finance"                                │
│ /app/data/users.csv      → user.sensitivity = "customer_info"                          │
│ The Go daemon imports selected file labels at startup and loads                        │
│ device-and-inode keys, directory rules, and trusted receiver ranges.                       │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 2. LINUX KERNEL · A TRACKED CHILD OPENS USERS.CSV ────────────────────────────────────┐
│ The child calls openat("/app/data/users.csv", O_RDONLY).                               │
│ file_open finds the label using the device and inode or a directory rule.              │
│ It adds customer_info to session_sensitivity[policy_id].                               │
│ The agent and all tracked children share that accumulated label.                       │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 3. LINUX KERNEL · THE AGENT TRIES TO SEND TO SLACK ───────────────────────────────────┐
│ New connection     → socket_connect checks Network egress and Sensitive data egress.   │
│ Already connected  → socket_sendmsg checks the current Sensitive data egress rule.     │
│ Rule: receiver must permit every label held by the enrollment.                   │
│ Network egress can allow the address while Sensitive data egress denies the operation. │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 4. USER SPACE · THE GO DAEMON RECORDS THE KERNEL DECISION ────────────────────────────┐
│ Signed receipts can record SENSITIVE_FILE_EXPOSURE with the new label.                 │
│ A denied send or connect appears separately as BLOCKED_BY_KERNEL.                      │
│ The operator can verify the signed timeline after the agent exits.                     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

1. **Load classifications before accepting agents.** An extended attribute, or **xattr**, is metadata stored alongside a file. The operator can import `user.sensitivity` from an explicitly selected file or label a regular file or directory directly in JSON. The daemon pins explicit file rules by filesystem device and inode, the identifier Linux uses for the file on that filesystem. The label survives a rename on the same filesystem. Directory rules check up to 32 parent directories in the file's ancestry. The operator also configures trusted IPv4 and IPv6 receiver ranges and the labels they may receive. The Slack example is based on the destination IP, so addresses shared by multiple hostnames receive the same treatment. [Policy loader](internal/sensitivity/policy_linux.go), [Policy format](README.md#sensitive-data-egress)
2. **Accumulate labels under the policy ID.** The kernel adds a label when a tracked process opens a tagged file for reading, requests read permission on an existing descriptor through `file_permission`, or maps a tagged file through `mmap_file`. This is **taint tracking**. The run remains marked after the file closes. An allowed connection attempt to a configured sensitive source can also add a label. Covered writes and potentially writable shared mappings label regular-file output so a later session can inherit the label if it opens or reads the output. [Sensitivity hooks and maps](bpf/sensitivity.bpf.h)
3. **Check new connections and sends separately.** Network egress checks the address and any configured service rules. Sensitive data egress checks that the receiver grants every label held by the workload. Receiver policy supports IPv4 and IPv6 prefixes. The send hook applies both rules to covered activity, including existing sockets in managed mode. [Send gate](bpf/sensitivity.bpf.h)
4. **Record what Linux actually saw.** A signed receipt can show `SENSITIVE_FILE_EXPOSURE` with `customer_info`, followed by `SENSITIVE_EGRESS_SEND` with `BLOCKED_BY_KERNEL` and the destination IP and port. An output label appears as `SENSITIVE_OUTPUT_LABELED`. The kernel applies the network rule to the whole enrollment, so an unrelated message to the same untrusted destination can also be denied after the file is opened. [Event decoder](internal/audit/event.go), [Receipt replay](internal/receipt/replay.go)

Supported labels are `customer_info`, `finance`, and `credentials`. Use `trusted_receivers` to grant specific labels to IPv4 or IPv6 CIDRs. A receiver in overlapping prefixes inherits the union of the labels those prefixes grant. The legacy `trusted_ipv4` field grants all supported labels to its IPv4 CIDRs. The collector reads configured xattrs when compiling a sensitivity snapshot. Runtime output labels live in kernel maps keyed by device and inode. An exposure event records the reason the run was labeled. Linking particular file bytes to a request requires more instrumentation. Pre-existing mappings, other I/O paths, and handoffs to untracked processes also affect coverage. [Sensitivity hooks and maps](bpf/sensitivity.bpf.h), [Sensitivity compiler](internal/sensitivity/policy_linux.go)

#### Proposed extension. Prompt-to-syscall drift detection

The current sensitive data egress policy uses operator-supplied classifications and deterministic kernel rules. The proposed extension would also use the task prompt to narrow what the agent can do during that run and compare runtime activity with that intent. For example, `Summarize today's error logs` could narrow a general-purpose agent to log files and a local destination for that task. An operator policy would set the outer limit on permissions granted to the run.

```text
┌─ 1. USER SPACE · COMPILE A TASK POLICY AT ENROLLMENT ──────────────────────────────────┐
│ Trusted task prompt: "Summarize today’s error logs."                                   │
│ A local small model or embedding classifier proposes an intent profile.                │
│ Files: logs and errors allowed. PII and billing files excluded.                        │
│ Egress: local only. External webhooks excluded. Risk tier: high.                       │
│ The daemon checks the proposal against operator policy and installs                    │
│ the resulting capability mask and destination rules before execution.                  │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 2. LINUX KERNEL · CHECK THE COMPILED POLICY ON EACH HOOK ─────────────────────────────┐
│ File hooks apply file rules. Connect and send hooks apply egress rules.                │
│ The hooks use the compiled map entries and publish observations to Go.                 │
│ TLS audit supplies redacted classifications from monitored TLS writes.                 │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 3. USER SPACE · CHECK THE SEQUENCE FOR OFF-TASK BEHAVIOR ─────────────────────────────┐
│ The scorer compares new events with the enrollment's intent profile.                   │
│ For a broader policy or an observation rollout, a sensitive file read                  │
│ followed by a TLS write attempt to a correlated Slack destination                      │
│ could trigger a drift alert.                                                           │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌─ 4. KERNEL AND DAEMON · APPLY AND RECORD THE APPROVED RESPONSE ────────────────────────┐
│ For a quarantine decision, set a kernel flag to deny covered new                       │
│ connections and sends, then remove the policy ID's egress entries.                     │
│ If authorized, signal the root agent with SIGKILL via its pidfd.                       │
│ The signed receipt records the drift signal, the response, and its outcome.            │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

1. **Compile intent once at enrollment.** The local model or embedding classifier would suggest file and destination categories and a risk tier. An embedding classifier represents the prompt as numbers so it can compare it with known task categories. The daemon would validate the profile against operator policy and turn it into map entries before the agent runs. For the log-summary task, the compiled profile would deny access to customer data at the file hook and deny external connections at the network hooks.
2. **Score sequences asynchronously.** The kernel would apply the compiled policy without waiting for a model. A Go scorer would read file, connection, process, and redacted TLS observations from the event stream. For a broader profile that permits sensitive reads, the scorer could flag a read of `customers_pii.csv` followed by a TLS write attempt to a destination it can correlate with Slack. A TLS write sample is evidence of an attempted write. The proposed scorer would need connection attribution to associate a particular write with a destination. The ~30 ms enrollment and <5 ms scoring figures are targets to benchmark. Syscall overhead needs a separate measurement under load. [Current TLS event decoder](internal/audit/event.go)
3. **Contain future activity and record the result.** The proposed response would set a kernel quarantine flag for covered sends and connects, then remove the policy ID's egress entries. The daemon could signal the enrolled root by its process file descriptor, or **pidfd**, where operator policy authorizes termination. Containing descendants would require a separate control for the process tree. An asynchronous decision can arrive after an earlier send completed. A proposed `SEMANTIC_DRIFT_BLOCKED` receipt entry should identify a confirmed block and distinguish it from the alert or a requested signal. [Linux `pidfd_send_signal` manual](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html)

<a name="layer-7-multi-vendor-accelerator-access-and-runtime-audit"></a>

### Accelerator access

Think of a shared AI server as an apartment building. Each **tenant** is a team or application with its own AI worker. A **GPU** is a chip that helps the workers run AI models. Think of each GPU as a room, **VRAM** as the desk space inside it, and a **buffer** as a reserved section of that desk.

Accelerator access checks which rooms a worker can enter, keeps a running total of the desk space it sees the worker reserve, and records whether it saw the worker ask to wipe that space before giving it back. Linux checks device access as the worker attempts it. The Go daemon handles memory and compute observations after the selected library calls return.

```text
┌─ 1. GO DAEMON · ASSIGN THE WORKER'S POLICY ───────────────────────────────────┐
│ The daemon verifies Agent A's Linux user ID at enrollment.                    │
│ The operator's profile allows GPU 0 and its required support devices.         │
│ Agent A's tracked child processes inherit the policy.                         │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        ▼
┌─ 2. LINUX KERNEL · CHECK WHICH GPU THE WORKER OPENS ──────────────────────────┐
│ GPU 0  →  The accelerator device rule allows access.                          │
│ GPU 1  →  The kernel denies the open with EPERM.                              │
└───────────────┬───────────────────────────────────────────────────┬───────────┘
                │ GPU 0 allowed                                     │ GPU 1 denied
                ▼                                                   │
┌─ 3. RUNTIME PROBES · OBSERVE CALLS ON GPU 0 ───────────────┐      │
│ Watch selected library calls as they return.               │      │
│ Go counts reserved bytes and submitted GPU jobs.           │      │
│ At free, Go records any covering zero-fill call observed.  │      │
└───────────────┬────────────────────────────────────────────┘      │
                │ Runtime observations and alerts                   │
                ▼                                                   ▼
┌─ 4. SIGNED RECEIPTS · WRITE THE SIGNED RECEIPT ───────────────────────────────┐
│ Keep kernel denials and runtime observations as separate entries.             │
└───────────────────────────────────────────────────────────────────────────────┘
```

#### 7.1. Locking the other GPU doors

**What can go wrong.** Agent A is assigned GPU 0, while Agent B runs a banking model on GPU 1. If Agent A's child process tries to open GPU 1, the server needs a way to check which GPU that worker is allowed to use.

**Guardrail’s check.** Linux exposes a GPU to applications through a special file called a **device node**, such as `/dev/nvidia1`. The file protection hook `lsm/file_open` also calls the accelerator device check. It looks up the caller's tracked policy and compares the device's real Linux ID with the allowed list. An attempt to open the managed GPU 1 returns `EPERM` (“Operation not permitted”). The same check applies if another path points to that device. [File-open hook](bpf/guardrail.bpf.c), [Device policy](bpf/gpu.bpf.h)

The device ID has a **major** number identifying a driver interface and a **minor** number identifying a device within it. The operator lists the devices to manage and the devices each Linux user ID may use. The guardrail manages every minor of a listed major and grants only the devices in the worker's profile. Covered operations on an existing device handle also go through the check, including reads, writes, memory mappings, driver commands, and receiving a handle from another process. [Policy loader](internal/gpu/policy_linux.go), [Device hooks](bpf/gpu.bpf.h)

#### 7.2. Watching the memory budget and how often work is submitted

**What can go wrong.** Two agents can be allowed to use the same GPU. If Agent A reserves most of the available VRAM or keeps submitting work, Agent B may have trouble getting enough memory or finishing its requests on time.

**Guardrail’s check.** When a monitored allocation call succeeds, a probe reports the requested size and Go adds it to the enrollment's running total. A **probe** is an observer attached to a selected library function. A successful free removes the recorded allocation from the total. The tracker combines observations from the worker and its tracked children under the same enrollment, while keeping each process's and runtime's allocation handles separate. [Runtime probes](bpf/gpu.bpf.h), [Go tracker](internal/gpu/tracker.go)

```text
Operator sets memory budget                              4.00 GiB
Agent A and its children have reserved                   3.75 GiB
A monitored request for 512 MiB succeeds                +0.50 GiB
                                                         ─────────
Go now observes 4.25 GiB outstanding → GPU_VRAM_OVERAGE
                                       └─ If authorized, quarantine managed
                                          device access and request a stop
                                          of the enrolled root process.
```

The operator sets the budget with `vram_limit_bytes`. In this example, 4 GiB is 4,294,967,296 bytes. The overage is detected after the allocation succeeds. If the operator enables `terminate_on_vram_overage` and the session passes the accounting checks, the daemon can quarantine covered device operations and terminate the managed cgroup. Standalone mode uses a verified root pidfd. The receipt records whether the daemon requested termination. The accelerator platform enforces any hard memory cap. [Go tracker](internal/gpu/tracker.go), [Operator-authorized response](internal/registration/server_linux.go), [Quarantine checks](internal/kernel/gpu_linux.go)

For compute, CUDA and HIP can count successful submissions through selected functions. With `launch_limit_per_second` set to 500, the 501st observed submission in the same one-second window triggers an alert. One submission could be a short job or a long-running job. The accelerator scheduler controls how much compute time each tenant gets. [Runtime adapters](internal/kernel/gpu_linux.go), [Go tracker](internal/gpu/tracker.go)

#### 7.3. Checking for a whiteboard wipe before free

**What can go wrong.** Think of GPU memory as a whiteboard that Agent A used for sensitive information. Marking the whiteboard as free and wiping it clean are separate operations. Safe reuse depends on how the hardware, driver, and memory allocator handle the buffer.

**Guardrail’s check.** When `require_zero_fill` is enabled, the CUDA and HIP adapters look for a successful call that requested zeros across the entire tracked buffer. When the worker successfully frees that buffer, Go records the free and the zero-fill finding in the signed receipt. A free without an observed covering call produces an alert. Other runtime adapters report that zero-fill evidence is unavailable. [Runtime probes](bpf/gpu.bpf.h), [Go tracker](internal/gpu/tracker.go)

```text
Agent A reserves a 512 MiB buffer
    │
    ├─ A monitored zero-fill call covers 512 MiB and returns success, then free succeeds
    │      → GPU_FREE + GPU_ZERO_FILL_OBSERVED
    │
    └─ Free succeeds with no covering zero-fill call observed
           → GPU_FREE + GPU_FREE_WITHOUT_OBSERVED_ZERO_FILL
```

The receipt shows the calls that the guardrail observed. Confirmation that the hardware completed the wipe and that the buffer stayed clear through reuse belongs to the driver or allocator. The alert is evidence of a gap in observed calls. A data leak would need separate evidence. [CUDA memory management](https://docs.nvidia.com/cuda/cuda-driver-api/cuda_driver_api/group__CUDA__MEM.html)

#### 7.4. How the same design works across vendors

A runtime is the vendor's library that a worker calls to reserve memory or submit work. Supply `-gpu-policy` to enable operator-defined device rules and select runtime audit features. Device profiles are selected by the authenticated enrollment UID. The daemon locates libraries in known installation paths or uses the operator's explicit `runtime_libraries` paths. Each adapter reads its own library's argument and return conventions. For example, Level Zero places the allocated address in its sixth argument, while Neuron's free call clears a caller-provided handle. The Linux device check uses the same device IDs regardless of the selected runtime adapter. [Runtime registry](internal/accel/registry.go), [Runtime probes](bpf/gpu.bpf.h)

Use the actual character devices and library files that your host exposes to the workload. Device names in the table are examples. The runtime coverage column lists the selected API functions that this repository can observe.

| Accelerator | Example Linux device interfaces | Runtime adapter and observations |
| --- | --- | --- |
| NVIDIA GPUs, including H100 and L40S | `/dev/nvidia*`, plus applicable control, UVM, and MIG nodes | `cuda` via `libcuda.so.1`. Device allocation, free, selected zero-fills, and kernel submissions. [CUDA reference](https://docs.nvidia.com/cuda/cuda-driver-api/cuda_driver_api/group__CUDA__MEM.html) |
| AMD Instinct GPUs, including MI300X | `/dev/kfd` and `/dev/dri/renderD*` | `hip` via `libamdhip64.so`. `hipMalloc`, `hipFree`, `hipMemsetD8`, and `hipModuleLaunchKernel`. [HIP memory management](https://rocm.docs.amd.com/projects/HIP/en/develop/doxygen/html/group___memory.html) |
| Intel GPUs using Level Zero | `/dev/dri/renderD*` | `level-zero` via `libze_loader.so.1`. `zeMemAllocDevice` and `zeMemFree`. [Level Zero memory API](https://oneapi-src.github.io/level-zero-spec/level-zero/latest/core/api/apis/mem.html) |
| Intel Gaudi | Accelerator character devices exposed by the deployed Gaudi driver | `synapse` via the Synapse runtime. `synDeviceMalloc` and `synDeviceFree`. [Synapse API example](https://github.com/HabanaAI/SynapseAI_Core/blob/main/tests/sin_test.cpp) |
| AWS Trainium and Inferentia | `/dev/neuron*` | `neuron` via `libnrt.so`. Device-placed `nrt_tensor_allocate` and observed handle release through `nrt_tensor_free`. [Neuron Runtime API](https://awsdocs-neuron.readthedocs-hosted.com/en/v2.30.0/neuron-runtime/api/nrt.html) |
| Google Cloud TPU | The accelerator or VFIO character devices exposed by the deployment, where applicable | Configured device access checks. `libtpu` memory activity is outside the current runtime adapter coverage. [GKE TPU documentation](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/tpus) |

On kernels with a probeable `dma_buf_export` symbol, the operator can enable `audit_dma_buf` to record when an enrolled worker's driver exports a buffer for sharing. An export can share memory that has already been allocated. The receipt records it separately as `GPU_DMA_BUF_EXPORT`, with the size when available. The memory total continues to come from allocation and free observations. [Runtime probes](bpf/gpu.bpf.h), [Linux DMA-BUF documentation](https://docs.kernel.org/6.15/driver-api/dma-buf.html)

#### 7.5. How to read the signed receipt

The signed receipt ties the observed actions to the worker's enrollment. These example entries show how to read it. [Event decoder](internal/audit/event.go), [Runtime audit](internal/audit/gpu.go), [Signed receipts and replay](#signed-receipts)

| Receipt entry | What it tells the reader |
| --- | --- |
| `GPU_DEVICE_ACCESS` · `BLOCKED_BY_KERNEL` | Linux refused the worker's attempt to use a managed device such as GPU 1. |
| `GPU_ALLOCATE` · `OBSERVED` | A monitored call successfully reserved the reported number of bytes. The entry identifies the runtime. |
| `GPU_VRAM_OVERAGE` · `ALERT` | The observed outstanding allocation total exceeded the configured budget. |
| `GPU_OVERAGE_RESPONSE` · `SIGNAL_REQUESTED` | The daemon quarantined covered device operations and requested termination of the managed cgroup or standalone root. |
| `GPU_FREE` · `OBSERVED` | A monitored call successfully freed a tracked buffer. |
| `GPU_ZERO_FILL_OBSERVED` · `OBSERVED` | A monitored call requested zero-fill across the tracked buffer and returned success before the observed free. |
| `GPU_FREE_WITHOUT_OBSERVED_ZERO_FILL` · `ALERT` | A tracked buffer was freed without a covering zero-fill call in the observed evidence. |

Separate enrolled workers let the daemon keep separate accounts for each tenant. When many tenants share one inference-server process, that server needs to attribute its own requests and model memory, such as the **KV cache** that holds intermediate state while generating tokens. Receipt coverage depends on the configured hooks, attached functions, and captured events. Use the device rules alongside platform controls that partition and assign accelerators. [Accelerator access configuration](README.md#accelerator-access)

<a name="layer-8-runtime-vulnerability-indicators"></a>

### Runtime findings

Runtime findings are produced by a detector for applications enrolled through the same Linux guardrail. The Go package evaluates selected events from existing security features and validated, structured reports from the authenticated application. It emits categorical alerts and stores them with the signed execution receipt. Two small BPF observers add anonymous writable/executable mapping requests and proposed transitions from nonzero to zero effective UID. The detector does not alter the decisions made by the existing enforcement controls.

#### Vulnerability coverage

The 12 scenarios below are grouped by the risks they help investigate. Each row identifies the signal the runtime findings detector uses today and the additional evidence a reviewer would need. A CWE identifies the class of risk associated with a finding. It does not establish that the application has that weakness or that exploitation succeeded.

##### Cloud and data exposure risks

| Scenario | Implemented signal | How to interpret it |
| --- | --- | --- |
| 1. SSRF and metadata access, CWE-918 | A connection or covered send to `169.254.169.254`, or an observed private, link-local, or loopback destination after a recent external input report. | The destination and observed decision are evidence. Temporal association is at enrollment scope, and does not establish which HTTP request caused the action. |
| 2. Command injection and RCE, CWE-78 | A shell, downloader, or selected interpreter executable observed after exec. Recent application-reported external input adds a correlation signal. | Helper execution may be legitimate. This rule does not collect arguments or predict the outcome of a command. |
| 3. Deserialization and memory safety, CWE-502, CWE-119, CWE-787 | Anonymous writable/executable mapping request, application-reported unsafe deserialization, native fault, or out-of-bounds write. A recent deserialization report can be correlated with a helper exec or a mapping request. | Mapping attempts may be legitimate JIT behavior. Instrument serializers and sanitizers to report their own observations. |
| 4. Exfiltration and data exposure, CWE-200, CWE-359 | A sensitive data egress denial after sensitivity labeling, or a redacted pattern detected in a TLS audit sample. | A denial is a blocked operation. A pattern match records attempted TLS write input and cannot establish delivery. |
| 5. SQL and NoSQL injection, CWE-89, CWE-943 | A reported query error paired with a recent external-input signal carrying the same application request ID. | Instrument HTTP middleware and the database adapter. A query error is a triage signal. Database ports alone carry no injection verdict. |

##### Application, platform, and supply chain risks

| Scenario | Implemented signal | How to interpret it |
| --- | --- | --- |
| 6. Path traversal and arbitrary read, CWE-22 | A covered file-open or file-access denial, a recognized credential path, or an application-reported canonical-path policy violation. | Kernel observations identify file activity. Request-to-path causality requires the application adapter. |
| 7. Affected runtime dependencies, CWE-1395 | A reported loaded package and version match an explicit affected version from an operator-provided OSV snapshot. | Instrument the runtime or inventory adapter to report actual loads. The match identifies an affected version and does not establish that the vulnerable routine ran. |
| 8. Weak crypto and cleartext credentials, CWE-327, CWE-319 | An application or transport adapter reports weak crypto usage or credentials used on a cleartext transport. | The adapter must inspect the actual crypto or transport decision. The runtime findings detector does not collect credentials, decipher traffic, or infer cleartext from a port. |
| 9. Privilege escalation, CWE-269 | A proposed effective UID transition to zero observed by the kernel, or an application-reported privilege policy violation. | The kernel observes a request, and a successful escape would require separate evidence. Mount, ptrace, and capability attempts are outside the dedicated probe's coverage. |

##### AI agent and tenant isolation risks

| Scenario | Implemented signal | How to interpret it |
| --- | --- | --- |
| 10. Prompt injection and tool abuse | A recent untrusted-content report followed by a helper exec, protected file operation, or blocked egress, or a reported tool policy violation. | The correlation shows a change in observed behavior after exposure. The detector does not read prompt text or establish what influenced the model. |
| 11. GPU isolation and VRAM hygiene, CWE-212 | An accelerator device denial or a free without a covering zero-fill observation. | The findings describe device policy or missing runtime evidence. They do not demonstrate cross-tenant reads or physical erasure. |
| 12. BOLA and IDOR, CWE-639 | An application authorization adapter reports a mismatch between the expected object-level decision and the actual outcome. | Requires explicit principal-to-object authorization context at the application. The detector does not guess from ID ordering or collect tokens. |

#### Evidence, correlation, and review

Runtime findings are enabled by default. Set `-layer8=false` or `"layer8": false` in the runtime policy to opt out. Remove any OSV snapshot when disabling Runtime findings. Optional `-layer8-advisories` accepts a local JSON array of OSV records. The loader for that snapshot uses explicit `affected[].versions` and ignores withdrawn records. It does not expand version ranges or fetch feeds. Have a trusted dependency service prepare the snapshot and make it readable by the policy worker. The [OSV schema](https://ossf.github.io/osv-schema/#affectedversions-field) describes explicit affected versions.

The SDK sends fixed event kinds and limited identifiers through the existing authenticated evidence channel. Supply opaque request IDs generated by middleware. Applications must report their own events honestly, and a daemon signature does not turn a self-report into a kernel observation. Kernel correlations use a ten-second window measured when the daemon received events. SQL and NoSQL require a matching application request ID. Kernel observations cannot be linked to an individual application request by time alone. State, request history, alert count, and receipt sizes are bounded. Review event loss and omission counts before drawing conclusions.

The report verifies the receipt with a trusted public key and exports each finding's sequence number, process ID, detector rule, evidence source, basis, and observed decision. Version 2 findings also link to signed trigger and supporting events. The report includes the enforcement rule where recorded, the effective network settings and their SHA-256 fingerprint, separate kernel and recorder loss, whether kernel statistics were read, omitted findings, and incomplete drain status. The full signed receipt is the source of evidence. The exported JSON is a derived view.

| Evidence source | What it means |
| --- | --- |
| `kernel_observed` | A covered kernel hook observed a request, an action, or a policy decision. The recorded decision identifies what happened at that hook. |
| `kernel_derived` | The daemon inferred a finding from captured events, such as a redacted TLS pattern or a free without an observed covering GPU zero-fill call. |
| `application_reported` | The authenticated enrollment root reported a structured observation, such as a query error or an object authorization mismatch. |
| `correlated` | The detector associated a kernel event with recent application context in the same enrollment. Timing is supporting evidence for investigation. |

```sh
./agent-guardrail -layer8-report -replay /path/to/receipt.json \
  -receipt-public-key /trusted/path/signing.pub
```

The report omits application payloads and file paths. An optional `-layer8-triage-model` asks a local Ollama model to suggest priorities for already verified finding references. The model receives only categorical fields and sequence numbers. Its rankings are advisory, are returned separately from the signed findings, and can neither generate new findings nor trigger an action. [Go detector](internal/runtimefindings/engine.go), [Kernel observers](bpf/layer8.bpf.h), [Configuration](README.md#runtime-findings)

#### Customer workflow. Verified incident report

Runtime findings can tie an alert to the evidence in the same signed receipt. During recording, the daemon assigns stable IDs to observations and records which event triggered the finding and which earlier event supported it. Supporting events are labeled as context, including when the association is temporal. Stable IDs survive timeline trimming at seal time. The report verifies the signature, then resolves the IDs to the final receipt sequence numbers. If evidence is missing, the report leaves the link absent and carries the receipt's coverage counters.

| Report item | What it establishes |
| --- | --- |
| Trigger and supporting events | Shows the recorded action and decision. A request error from the application and a kernel denial are separate kinds of evidence. |
| Enforcement rule and policy snapshot | Distinguishes the runtime findings detector rule from a recorded kernel enforcement rule. Examples include `egress_address_allowlist`, `egress_service_allowlist`, `sensitivity_receiver_allowlist`, and `protected_file`. The signed network fingerprint includes managed or standalone mode, resolved addresses, and TCP or UDP service restrictions. The report also displays those settings. Host configuration, file identity rules, and sensitivity policy are outside this fingerprint. |
| Signer and coverage | Shows which trusted key verified the receipt, along with observed loss and omitted findings. Verification applies to the source receipt. The JSON report is a derived view. |

#### Repeatable Linux incident demo

The [demo runner](layer8_demo.py) uses two TCP listeners bound to loopback on a disposable Linux host. Run the fixtures outside the agent's managed cgroup. Configure the demo account to allow `127.0.0.1` on TCP port `18080`. Port `18081` remains listening for the denied connection exercise.

1. **Run the approved workload.** Enable Runtime findings and run the SDK-based demo agent. It enrolls, then completes its normal HTTP requests to port `18080`.
2. **Produce a network denial.** The agent reports a synthetic external-input event, then attempts TCP connects to port `18081`. The runner accepts only `EPERM` or `EACCES` for this step. The runtime findings detector records the denial as the trigger and the application report as timing context.
3. **Verify independently.** After the agent exits, pass the signed receipt and a trusted copy of the public key to the demo verifier. It checks that the finding links to a kernel denial on `127.0.0.1:18081`, that the hook identified `egress_service_allowlist`, and that the supporting event is application-reported. It also prints the effective network policy and coverage counters.

The demo signs its timing results as application-reported evidence. It measures enrollment round-trip time and uses nearest-rank p50, p95, and p99 for approved HTTP requests and denied TCP connects. The default run uses 40 samples in each category. The report places these numbers alongside separate kernel event drops and tracking failures, recorder drops, omitted findings, and incomplete drain status. These timings describe this workload and machine. Use the [runtime overhead qualification procedure](docs/runtime-overhead.md) for the measured Linux file and TLS A/B baseline and the procedure for testing application latency under representative load. [Run and verify instructions](README.md#run-the-signed-network-incident-demo-on-linux)

A later request context adapter can carry a server-generated opaque ID through HTTP, database, and tool operations using OpenTelemetry context propagation. Keep workload-level timing correlation for kernel events without reliable request context. Application context should provide an evidence link only where the instrumentation can preserve it. [OpenTelemetry context propagation](https://opentelemetry.io/docs/concepts/context-propagation/)

## 4. Self-Protection & Enterprise Hardening

Production deployments, especially on regulated or multi-tenant infrastructure, must account for the daemon's privileged access, the availability of its kernel hooks, and the provenance of its code. The current daemon loads and attaches the eBPF programs from a privileged process. The production design limits that privilege, protects policy state, and validates the guardrail under load and during upgrades. Linux capability requirements depend on the kernel, program type, and attachment method. `CAP_BPF` and `CAP_PERFMON` are relevant to privileged BPF and tracing operations. `CAP_NET_ADMIN` is relevant if a deployment adds networking program types that require it. Validate the minimum capability set against the target kernel and container security policy. [Current loader](internal/kernel/kernel_linux.go), [Linux BPF capability checks, v6.12](https://github.com/torvalds/linux/blob/v6.12/kernel/bpf/syscall.c#L2440-L2555), [Linux perf security](https://docs.kernel.org/admin-guide/perf-security.html)

The four pillars below cover kernel safety, privileged enrollment, enforcement scope, and release integrity. Linux AMD64 and ARM64 builds passed with regenerated eBPF bindings. ARM64 Linux VM tests verified live file enforcement, OpenSSL probe attachment, and enforcement continuity for an enrolled systemd cgroup during package upgrade and rollback. Kubernetes lab tests verified cgroup-scoped Pod enforcement during live map growth, policy canary rollout, and rollback with the same Pod and container identities and zero restarts. The Kyverno manifest was checked against its schema. Hardware-specific accelerator qualification and cluster admission cases such as webhook outages and signature rejection with the target registry remain open. [Linux support matrix](deploy/packages/SUPPORT.md) · [Kubernetes and Linux lab results](DETALIED-DESIGN.md#december-18-2026-scale-validation) · [Runtime A/B benchmark](docs/runtime-overhead.md#december-18-2026-linux-ab-results)

### Pillar 1. Kernel Safety and Overload Protection

**Addresses kernel safety and overload.** The Linux verifier checks BPF programs on load. Fixed map capacities and a bounded ring limit storage. If the ring is full, a covered operation can still be denied even when its event cannot be recorded. Counters distinguish dropped telemetry from PID tracking failures.

```text
Compiled eBPF object → BPF_PROG_LOAD → Kernel verifier
    ├─ Rejected → loader reports failure
    └─ Accepted → attach hooks
         │
         ▼
       LSM denies an operation and tries to reserve a record in the collector audit ring
         ├─ Reservation succeeds → publish event and return -EPERM
         └─ Reservation fails    → skip telemetry and return -EPERM
```

1. **Verify before attachment.** The Linux verifier tracks reachable program states, validates pointer and memory accesses, rejects reads of uninitialized registers, and checks that loops are bounded. A rejected `BPF_PROG_LOAD` prevents the program from attaching. The kernel can JIT-compile accepted programs where supported. Verifier acceptance establishes bytecode safety properties, while hooks and helpers still add execution cost that must be measured. [Linux eBPF verifier](https://docs.kernel.org/bpf/verifier.html)
2. **Bound kernel policy and event storage.** Policy maps use bounded entry counts, and the collector sizes its shared `BPF_MAP_TYPE_RINGBUF` from 4 to 32 MiB at startup. The hooks reserve records inside that buffer. If a reservation fails, the hook skips the record without waiting for the Go reader to drain it. Both denial hooks still return `-EPERM`. [Guardrail maps and hooks](bpf/guardrail.bpf.c), [Linux BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html)
3. **Surface overload while the session is live.** The daemon samples separate ring drop and process tracking counters every five seconds. In standalone mode, a PID insertion failure triggers a quarantine attempt. Managed workloads use cgroup policy and do not insert child PID policy entries. [Counters and fork path](bpf/events.bpf.h), [Reporter](internal/daemon/run_linux.go)

**Coverage boundary.** Verifier acceptance does not measure hook latency or eliminate lost telemetry under load. Standalone PID tracking can lose coverage on insertion failure. Managed workloads select policy by cgroup, which avoids per-child policy inserts.

### Pillar 2. Unix Socket and Control Plane Hardening

**Addresses unauthorized enrollment and excessive daemon privilege.** A group-restricted Unix socket uses kernel peer credentials. The worker checks the claimed PID and applies operator-owned UID authorization. In managed deployments, the root loader holds the BPF links while the non-root worker processes registration, audit, and receipts. [Socket and authorization checks](internal/registration/server_linux.go), [Authorization policy](internal/registration/authorization_linux.go)

```text
Agent connection → group-restricted /run socket
        │
        ▼
SO_PEERCRED + pidfd → verify PID and UID
        │
        ▼
Root-managed UID/destination policy → install maps and enroll
```

1. **Bind enrollment to kernel credentials and operator authorization.** The daemon reads PID and UID through kernel peer credentials and rejects a request when the supplied PID differs from the authenticated peer. It checks liveness with a `pidfd`, restricts the socket to group access, and requires an operator-owned JSON policy that maps UIDs to exact approved destinations. Keep the policy root-owned and not group/world writable. [Peer identification](internal/registration/peer_linux.go), [Authorization policy](internal/registration/authorization_linux.go), [Socket setup](internal/registration/server_linux.go)
2. **Separate loading from policy management.** The loader owns program and link descriptors and passes the public listener and selected runtime map descriptors to an unprivileged worker. A private socket coordinates detach before the worker drains and seals receipts. If the worker exits unexpectedly, the loader releases the links and systemd can restart the service. [Supervisor](internal/daemon/supervisor_linux.go)
3. **Enroll before application execution.** Both SDK-free paths use the same daemon policy installation and signed receipt recorder.

| Deployment | Enrollment and trust boundary |
| --- | --- |
| Single Linux server | The systemd workload unit runs the `-enroll-exec` launcher under the workload's account in its managed cgroup. The launcher authenticates the root-bound registration socket. The daemon authenticates the peer PID and UID, checks the requested destinations, and installs policy. After acknowledgement, the launcher replaces itself with the absolute application command using `exec`. The application keeps the same PID and cgroup. |
| Kubernetes | A dedicated containerd RuntimeClass injects a host OCI `createRuntime` hook from a root-owned OCI base spec. Container init waits in runc while the hook validates the scope, grants the worker access to that scope's `cgroup.kill`, authenticates the daemon, and requests enrollment as host root. The daemon checks the runtime's container ID against the expected cgroup under the configured subtree and pins the target PID with a pidfd. Kubernetes uses an operator-selected UID profile for destinations and services. The server acknowledges only after installing policy. |
| Optional Pod selection | Use `runtimeClassName: guardrail` directly or install the Kyverno enrollment policy. The policy selects labeled Pods at creation in an administrator-approved namespace and rejects a conflicting RuntimeClass. The included RuntimeClass selects nodes where the operator has configured the runtime. |

The launcher or hook fails startup if enrollment fails or the socket is unavailable. The Kubernetes hook does not grant write access to cgroup migration or configuration controls. Keep the host registration socket out of workload containers and enforce Restricted Pod Security Admission in the namespaces you enroll. A node can start the daemon before Kubernetes creates its cgroup subtree. The server opens and validates that subtree at container enrollment time. [Launcher](internal/registration/launch_linux.go), [Container enrollment](internal/registration/oci_linux.go), [Deployment guide](README.md#start-a-single-server-workload-without-an-sdk)

**Optional NRI enrollment.** On dedicated nodes, an opt-in containerd NRI plugin adds the same hook when a new container belongs to a Pod labeled `ai-agent: "true"` in an administrator-approved namespace. The default validator requires the plugin for container creation on those nodes. The hook still authenticates the collector and verifies the container before allowing startup. [NRI configuration](deploy/kubernetes/nri) · [Setup](README.md#optional-enrollment-with-containerd-nri)

**Enrollment preview.** An opted-in collector lists running Pods for its own node in approved namespaces and joins their Pod UIDs and container IDs with live enrollments. The console records the latest snapshot under the existing fleet permissions. It distinguishes confirmed enrollment from missing, incomplete, and stale coverage. [Inventory collector](internal/registration/kubernetes_inventory_linux.go) · [Coverage setup](README.md#preview-kubernetes-coverage)

**In-place enrollment.** When explicitly enabled for a namespace, a root collector reconciles running Pods on its node. A Pod becomes eligible through the opt-in label or an operator-published in-place assignment bound to its Pod UID or a verified controller UID. It verifies the exact Pod UID and container cgroup, matches runc's init start time against the pidfd-pinned process, then installs the same cgroup policy as the startup hook. Enforcement and evidence start at attachment. The startup path remains available for workloads that require protection from their first instruction. [In-place enrollment setup](README.md#enroll-running-pods-in-place)

**Coverage boundary.** Kubernetes enrollment targets rootful containerd with runc and systemd-managed cgroup v2 scopes. Pre-start enrollment processes new container starts, including normal container restarts. Opted-in namespaces can also reconcile eligible running containers after the collector recovers. The root loader and OCI runtime remain part of the trusted computing base.

### Pillar 3. Enforcement Coverage and Tamper Resistance

**Addresses gaps in workload enforcement and limits tampering by unprivileged workloads.** Managed file, network, and accelerator hooks select policy from the enrolled cgroup. They enforce configured restrictions at the covered operations, including IPv4 and IPv6 sends. The service restricts its filesystem and capability access, and the worker can use a dedicated cgroup kill handle for authorized responses. [Network hooks](bpf/guardrail.bpf.c), [Send hook](bpf/sensitivity.bpf.h), [Systemd unit](deploy/agent-guardrail.service)

```text
Runtime controls
  File access       → basename and configured file identity rules
  Network activity  → address and optional TCP/UDP service rules
  Workload response → quarantine and authorized cgroup termination
  Service access    → bounded capabilities and restricted filesystem view
  TLS and Runtime findings   → asynchronous audit and signed findings
```

1. **Keep file policy scoped and explicit.** Default private-key denials match the resolved file identity. The operator can deny covered access to configured files and directory trees by identity and ancestry, or apply sensitivity labels where the workload needs access. These mechanisms do not revoke access through every pre-existing descriptor or protect secrets already copied into memory. Use cgroups, namespaces, and workload-level access controls for broader isolation. [File-open hook](bpf/guardrail.bpf.c), [Sensitivity policy](internal/sensitivity/policy_linux.go)
2. **Resolve and enforce both IP families.** The base allowlist covers IPv4 and IPv6 connects and covered sends in managed mode. Operator-configured TCP and UDP service rules narrow the allowed ports. Sensitive data egress receiver policy can grant specific labels to both IP families. [Connect hook](bpf/guardrail.bpf.c), [Send hook](bpf/sensitivity.bpf.h)
3. **Contain the enrolled workload.** The managed worker retains a dedicated cgroup kill handle. It can use that handle for authorized responses and when the enrolled root exits. During normal reaping, the worker waits for the cgroup to empty before retiring its policy. In standalone mode, a PID tracking failure can trigger a termination request for the verified root. [Cgroup containment](internal/registration/cgroup_linux.go)
4. **Protect the guardrail lifecycle.** A hardened systemd unit supplies a bounded capability set, restricted filesystem view, private state directory, and a group-restricted runtime socket. Validate capabilities and sandbox settings on each supported kernel. Daemon self-protection against an authorized root administrator or a process that can alter the host kernel remains outside the guardrail's trust boundary. [Systemd unit](deploy/agent-guardrail.service)

**Coverage boundary.** Existing mappings and bytes already copied into memory, traffic outside the covered hooks, and privileged host administrators are outside these controls. Runtime findings do not change policy or trigger automatic containment.

### Pillar 4. Supply Chain and Cryptographic Integrity

**Addresses tampering with release artifacts and unverified image admission.** The version-tag workflow builds the Linux binary with embedded eBPF, generates a checksum, signs with Cosign, and records GitHub build provenance. It also publishes and signs an AMD64 image by digest. The supplied Kyverno rule verifies this project's image against the expected release workflow identity and pins matching references to their digest. [Release workflow](.github/workflows/release.yml)

```text
Approved CI workflow → Build daemon and embedded BPF objects
    │
    ▼
Publish signed binary, checksum, signature bundle, and build provenance
    │
    ▼
Operator verifies expected repository/workflow identity and provenance
    ├─ Verification fails → reject installation
    └─ Verification passes → install approved binary
```

1. **Sign release artifacts.** The tag workflow builds the daemon and embedded BPF object, generates a checksum, signs the binary with GitHub OIDC through Cosign, and emits GitHub build provenance. The release verification script checks the binary checksum, Cosign signer identity, and GitHub build attestation. [Binary verification script](deploy/verify-release.sh) [Release workflow](.github/workflows/release.yml), [Sigstore signing overview](https://docs.sigstore.dev/cosign/signing/overview/)
2. **Verify container deployments.** The tag workflow pushes the Linux amd64 image, signs its digest using GitHub OIDC, and publishes build provenance. Kyverno verifies the expected workflow identity and pins the project image to its digest at admission. [Admission policy](deploy/kubernetes/verify-image.yaml)
3. **Minimize the runtime image and writable surface.** The container packages the release binary and worker account in a slim runtime image. Host filesystem access and writable mounts depend on the node deployment. [Image definition](deploy/Dockerfile)

**Coverage boundary.** The release workflow starts through manual dispatch and signs artifacts from the selected version tag. The admission policy must be installed in the target cluster and applies to images from this project's configured repository. Runtime receipt signatures are separate from release signatures and use the daemon's trusted public key for verification.

## 5. Security Boundaries and Failure Modes

| Area | Scope and operational consequence |
| --- | --- |
| Enrollment | Automatic UID selection uses host identity at the kernel hook. Explicit SDK, launcher, and OCI enrollment use the host socket and kernel peer identity. Cgroup enrollment covers the selected nondelegated workload cgroup. |
| File access | Managed mode rechecks matching basenames on covered I/O and mappings. Operators can block real file identities and directory trees. Existing memory mappings and already copied data remain outside this control. |
| Egress | Managed mode checks covered IPv4 and IPv6 connections and sends. Address allowlists can be narrowed by operator service rules. Loopback addresses pass the address check. Shared-IP hostname authorization requires an egress gateway. |
| TLS and data handling | Inspection covers individual writes to the selected OpenSSL library. Secrets beyond the sample limit, split across writes, or handled by another TLS implementation can escape detection. Plaintext is present in the ring buffer and daemon memory during inspection, so both are part of the trusted boundary. |
| Availability and capacity | Enforcement depends on attached BPF links. Optional continuity pins the relevant objects across collector replacement for eligible systemd and Kubernetes workloads and verifies their identity before handoff. A reboot clears the pinned state. The managed systemd and Kubernetes startup gates establish new coverage on supported configurations. [Linux startup](README.md#gate-linux-service-startup-on-managed-enforcement) · [Kubernetes startup](README.md#gate-protected-kubernetes-workloads-after-a-worker-reboot) |

The included demo uses a local HTTPS fixture and synthetic data. It exercises successful HTTPS, denial of a child process's open of an explicitly protected `.env`, denial of an unapproved IPv4 connect, and redacted audit output. See the build and run instructions for the Linux prerequisites. [Demo](agent_demo.py), [README](README.md)

## 6. Standalone evidence console

The console has three independently deployable services. React renders the investigation views. A Go API enforces fleet-scoped authorization and verifies signatures and hash chains using trusted public keys. Managed upload credentials are bound to an individual collector and its trusted receipt key. PostgreSQL stores an indexed summary and the exact signed bytes together in one transaction. Signing and enforcement remain with the Linux collector for both standalone and Kubernetes enrollments.

The receipt view includes an evidence timeline, coverage by security feature, and the recorded findings for the 12 runtime finding categories. It links findings to their signed trigger and supporting events where available. Policy and coverage details include the effective network policy fingerprint, applicable rule IDs, kernel event loss, PID tracking failures, recorder loss, and omitted findings. The timeline omits command arguments, paths and application payloads. Authorized readers can download the original receipt for independent verification.

The console indexes signed checkpoints and final receipts submitted through automatic delivery or manual import. Observed activity, a recorded kernel denial, an application report, and a timing correlation carry different evidentiary weight. A receipt that contains no observation for a feature does not establish its configuration or enforcement status. See the [standalone console deployment instructions](README.md#standalone-security-console).

Operators author versioned profiles in the console. **Workloads → Enrollment settings** edits profile-wide monitoring, enrollment roots, and AI discovery. **Policies** contains network egress, executable allowlists, file protection, sensitive data egress, AI and MCP gateway, TLS and receipts, and runtime findings. Accelerator policy remains available through supported configuration and deployment paths. PostgreSQL preserves revisions and rejects stale edits. Operators can export files for manual deployment or assign the profile to connected collectors.

<a name="live-rollout-and-layer-switches"></a>

### Executable allowlists

An operator approves a Linux executable by path. The collector pins the root-managed file and installs its device, inode, and inode change timestamp in the profile’s eBPF snapshot. When it loads a path-based rule again, it resolves the current installation at that path. Existing digest-pinned rules retain content verification. An invalid installation or stored digest mismatch rejects the candidate on that collector.

For a tracked process or descendant, the exec hook selects its active workload profile and checks the file opened by the kernel against the snapshot. A verified match permits the exec check and records the rule ID when signed capture is active. An explicit block wins over an allow. Without a matching rule, the profile decides whether an unlisted executable can run. Block rules include the pinned inode and the name inside its pinned parent directory, so replacements inside the existing directory remain covered. Monitor reports decisions that Enforce would deny. This hook mediates exec attempts, including kernel-selected interpreters. Code loaded inside an already-running interpreter uses other controls.

### Git-managed policy

The control plane accepts CI submissions for configured profile names. The CI credential is separate from the operator credential and grants staging access. An operator reviews the compiled configuration and Git provenance, then uses the regular canary, promotion, and rollback controls. After publication, the profile uses the same revision delivery and collector acknowledgment protocol as console-authored profiles.

Named imports apply shared allows to specified existing enrollment selectors and compile protected paths and destination denies into the profile. The control plane refreshes external deny lists over HTTPS, retains a last valid snapshot, and re-evaluates the staged candidate against that snapshot. Publication verifies the candidate fingerprint again under the same profile lock as other rollout operations. Published revisions keep the Git commit, list digests, and sources of explicit denies.

### Collector map capacity

The root collector budgets map growth from available host and cgroup memory. At about 75% occupancy, the collector can copy the current cgroup or address map into a larger inner map. It publishes the replacement through a single map-in-map slot after copying succeeds. The pinned continuity membership refers to the stable outer map, so a replacement collector can enumerate enrolled cgroups after growth. The loader also reads pins from versions that used a direct membership map. In split mode, the root loader accepts requests for cgroup, egress, and tracked PID growth over its private worker socket. It selects the map and size from the available memory budget, sends one candidate descriptor, and waits for the worker to validate it. The worker holds its policy writer lock until the loader confirms publication. The root loader retains the map-in-map slots.

The base allowlist shares identical normalized IPv4 and IPv6 prefix sets. Each policy ID references its set independently. The collector revokes that reference when the policy retires and deletes the prefix entries after the final reference is removed. Ports, live profile overrides, and scoped exceptions keep their policy identity and lookup paths.

Tracked and inherited PID tables start at 10,240 entries each and allocate entries on demand. Growth makes the previous table readable in a retired slot before switching the write slot to an empty, larger table. No live PID entries are copied. The kernel checks the active and retired tables for enrollment and clears membership on final process exit. Publishing the new write slot waits for non-sleepable BPF programs using its predecessor. The collector can reclaim or reuse retired slots when their tables are empty. The host memory budget and the number of generations bound growth. Fleet Health shows per-map occupancy, historical peak use, and error counts. PID occupancy and peak use are sampled.

### Audit capture under load

Routine observations stop reserving space when the audit ring reaches its routine budget, about half of capacity. Concurrent routine reservations count toward that budget. From one-quarter occupancy, the kernel also applies a per-policy routine limit. Denials, process lifecycle events, and accelerator events can use the remaining capacity. This retains the reservation order used by the DNS and accelerator correlators.

A dedicated reader advances the consumer position and transfers owned records into a bounded Go queue. The queue reserves a quarter of its slots for critical events and counts excess records without blocking kernel intake. The receipt recorder also reserves part of its per-recording and collector-wide limits for critical events. Receipts retain loss counters. A drain boundary includes both ring consumption and completion of queued processing before a receipt is sealed. [Kernel admission](bpf/events.bpf.h) · [Go drain](internal/daemon/audit_stream_linux.go) · [Receipt admission](internal/receipt/recorder.go)

### Failure behavior for enforcement and policy delivery

An explicit enrollment publishes its PID or cgroup identity after staging policy data. If `allowed_egress`, `tracked_pids`, or `managed_cgroups` cannot accept a required entry, installation returns an error and attempts to clean up the staged policy. A required DNS lookup failure also aborts enrollment. The launcher and OCI hook require the acknowledgment before startup. PID lineage insertion during a fork has a different consequence. The kernel attempts quarantine and reports a tracking failure when recording is available. The tracepoint cannot veto the fork, and a child without another matching policy can lose Guardrail coverage. Managed workloads use their enrolled cgroup identity. [Map installation](internal/kernel/policy_linux.go) · [Kernel lookup and fork handling](bpf/guardrail.bpf.c) · [Hostname resolution](internal/policy/resolve.go)

In split mode the root loader owns the BPF links. A hung worker does not detach them, so installed controls continue to evaluate covered operations while the links are attached. New launcher and OCI enrollment attempts fail if the registration socket does not return a protection acknowledgment before the deadline. Userspace reaping, reporting, and receipt processing can stall. Worker exit or a closed control connection takes the loader's detach path. [Split-mode supervisor](internal/daemon/supervisor_linux.go) · [Launcher timeouts](internal/registration/launch_linux.go)

A console-managed collector fetches its startup policy before attaching new hooks. After startup, a control-plane partition leaves the last applied revision in use and delays updates and revocations. The revision has no wall-clock TTL. An explicit enrollment's resolved IP addresses have no per-address DNS TTL in BPF. Temporary scoped exceptions carry a kernel deadline. Once that deadline is reached, the exception stops matching and the underlying policy decides the operation. Consult the [detailed failure table](DETALIED-DESIGN.md#limits-and-what-a-failure-means) for the cold-start and pinned-continuity distinction. [Startup configuration](internal/daemon/deployment_linux.go) · [Revision polling](internal/deployment/poll.go) · [Exception deadline](bpf/exceptions.bpf.h)

### Live rollout and feature switches

Register each collector once with a credential and a default profile. Several collectors can share a default profile, and each registration has a separate UID list. Published workload assignments can select additional profiles on the same collector. The collector requests its assigned profile and UID list at startup and polls about every 30 seconds. The ETag changes when either revision changes. The collector verifies the profile hash and stages host-specific rules before publishing. It reports both applied revisions. A failed update leaves the previous policy active. A collector needs its first successful fetch to start in console-managed mode. Once running, it keeps the last applied policy through control-plane outages.

```mermaid
sequenceDiagram
    actor O as Operator
    participant A as Console API
    participant C as Running Linux collector
    participant K as Host eBPF hooks
    O->>A: Save revision r2 with file protection off
    A-->>O: Latest r2, active r1 until check-in
    C->>A: Poll assigned profile
    A-->>C: Return r2 with the saved file rules and the file-protection switch
    C->>K: Publish the filesystem pause
    C->>A: Report active r2
    O->>A: Save revision r3 with file protection on
    C->>A: Poll assigned profile
    A-->>C: Return r3 with file protection enabled
    C->>K: Restore default private-key protection and saved custom denials
    C->>A: Report active r3
```

| Feature | What turning it off pauses |
| --- | --- |
| Workload enrollment | New workload enrollments and enforcement and monitoring for already enrolled workloads. Existing membership is retained so coverage can resume for workloads still enrolled |
| File protection | File observations, custom path denials, and default private-key protection. Sensitive data egress can still label file access |
| Network egress | Destination and service enforcement on covered connections and sends. Sensitive data egress can still deny traffic |
| TLS audit | OpenSSL sampling and pattern observations, including built-in and custom patterns |
| Signed receipts | Receipt capture. Sessions ending during the pause produce no signed receipt. Enabled live findings can continue |
| Sensitive data egress | Data labeling and label-based receiver restrictions. File protection denials and Network egress rules remain independently controlled |
| Accelerator access | The accelerator device gate and configured runtime probes and responses |
| Runtime findings | Kernel and application-driven findings, including configured dependency advisories |
| Executable allowlists | Executable checks against the allow list, block list, and default action |

For enforcement controls, **Monitor** records would-deny decisions and lets the matched action continue through that control. **Enforce** applies the rule’s decision. **Off** disables the feature and preserves its configured rules. TLS audit and runtime findings observe. Signed receipts control evidence capture.

Feature switches preserve rules in the profile. Save a new revision to toggle them. Editing or deleting a list entry changes that rule. Clearing the section clears its editable rules. Default private-key protection stays on when custom paths are cleared and File protection remains enabled. Resetting the signed receipt directory restores the default output location.

Live egress grants update for automatically monitored UIDs and for existing launcher and OCI enrollments. An explicit session retains its original requested address ceiling and DNS snapshot. Removing its principal revokes covered IP egress while Network egress is enabled. Enrollment root updates apply to future enrollments. Existing managed cgroups keep their pinned scope. Accelerator updates switch device grants and runtime probe generations together. Gaps in allocation accounting can suppress automatic termination after a probe change. [Revision apply](internal/daemon/deployment_linux.go), [Collector polling](internal/deployment/poll.go), [Detailed rollout sequence](DETALIED-DESIGN.md#live-policy-rollout)

The browser uses the central API to show each collector's active revision, latest revision, last check-in, and update error. For hosts on a LAN, point collectors at the same reachable HTTPS endpoint. Each host's loopback address refers to that host. Incident Explorer accepts manual imports and opt-in automatic uploads from managed collectors. A collector can upload only receipts signed by the independently trusted public key an operator bound to that credential. The API verifies the signed bytes before indexing them and records the authenticated collector as delivery metadata. Collectors retry a private on-disk outbox independently of policy polling. [Collector setup](README.md#deliver-signed-receipts-automatically) · [Receipt authorization](controlplane/internal/server/collector_receipts.go) · [Linux uploader](internal/deployment/receipts_linux.go)

Discovered roots report an enrollment identifier generated with 128 random bits, together with the PID, name, and UID. An operator can add an egress override for that identifier in a profile revision. The collector resolves the new destinations and publishes its existing explicit egress update for the matched tree. Removing the rule restores the inherited UID grants. A reused PID or a new collector enrollment gets a different identifier. The receipt identifies the discovered agent and records effective egress updates. [Discovery inventory](internal/registration/discovery_linux.go) · [Live egress updates](internal/registration/server_linux.go)

The Workloads console reads discovered processes in pages of up to 25 rows. The API filters by agent, PID, UID, collector, or profile, and uses the collector ID and PID as a continuation cursor. An open workload page polls only that enrollment and checks its discovery instance ID before showing its current status. The collector and manual enrollment views can fetch collector metadata without agent inventories. The query reads each collector’s bounded inventory from PostgreSQL JSON. The fleet benchmark measures rollout and receipt delivery separately from filtered workload search. [Workload API](controlplane/internal/server/workloads.go)

### Full workload profile assignment

The control-plane API can save up to 128 draft assignments per collector. A draft can target a collector-reported discovery enrollment, a persistent verified executable, an exact systemd unit, or a Kubernetes workload. Kubernetes assignments can target an exact Pod, namespace or Pod label selectors, or a verified Deployment, StatefulSet, DaemonSet, Job, or CronJob. A scheduled Job resolves to its CronJob through the verified owner chain. An in-place Pod assignment binds to the Pod UID so a replacement with the same name needs its own exact assignment. Process drafts use the discovery enrollment ID, so a reused PID cannot select the previous process’s draft. The control plane validates named profiles and serializes draft edits with a revision check. Operators publish a specific draft using its draft revision and the current published base revision. The published manifest carries the assignments and one revision and digest per distinct profile. The collector client can fetch the immutable bytes separately, with collector authentication, assignment revision checks, and SHA-256 verification. Published assignments describe the desired rollout.

**Cluster rollout.** The collector reports the API-verified UID of the `kube-system` namespace with its inventory. An operator can publish a controller assignment across prepared collectors with that cluster UID, host group, default profile, and enabled workload namespace. Publication checks fleet permissions and peer assignment conflicts before committing the update. A newly prepared collector receives matching assignments when its inventory arrives. Preview shows current assignments, Pod-specific overrides, enrollment, and stale or incomplete node reports. Collector acknowledgement confirms the assignment is staged. Per-Pod coverage confirms attachment. [Publication](controlplane/internal/server/kubernetes_profile_groups.go) · [Inventory and preview](controlplane/internal/server/kubernetes_inventory.go)

**Monitor rollout.** A Kubernetes assignment can evaluate its active controls in Monitor mode while retaining the saved policy revision and digest. Monitor and configured enforcement can use separate slots for the same saved profile. Promotion updates the assignment and reroutes enrolled workloads through the existing live publication path. Signed receipts and applied-profile reports identify Monitor assignments. [Scoped rollout](internal/daemon/workload_rollout_linux.go) · [Receipt metadata](internal/receipt/workload_capture.go)

The kernel can select staged executable, file, sensitivity, egress, accelerator, and audit rules by enrollment. Slot zero is the default, and several process trees can share a slot. The collector can stage 128 replacement slots alongside the 128 active slots, then atomically replace the routing map. Each route carries a slot epoch. A hook holding an old route cannot use the replacement rules after the numeric slot is reused. The Lima integration test exercises inheritance, live replacement and removal, scoped TCP and UDP service checks, sensitive data egress, enrollment pause, TLS and runtime findings observations, and stale slot rejection. It uses a character-device fixture and synthetic CUDA symbols to exercise accelerator device gates, linked probes, and generation selection on a VM without an accelerator.

Shared OpenSSL probes can capture scoped workloads while TLS audit is off for the default profile. A scoped sample carries its capture-time matcher identifier. If the matcher has retired, the reader records a coverage gap and discards the sample. Accelerator profiles with matching runtime adapters and requested metrics share a probe set. Events identify a separate accounting generation for each routed profile. The receipt recorder has per-enrollment publication and findings settings and can continue using one collector signing key.

The registration server retains a systemd or Pod selector from the pinned cgroup even when the current profile has no explicit egress binding for that workload. Per-run assignments use an opaque enrollment ID. A persistent native executable assignment uses its verified path and binary fingerprint. An optional administrator-managed upgrade policy accepts a replacement only at the verified path under root-controlled ownership and permissions. After the default policy poll, a managed collector fetches the published assignment manifest, compiles missing revisions, and stages changed profiles in unused slots. It resolves egress grants before taking the enrollment lock, then rechecks the selected enrollments and publishes the routes. Invalid or interrupted staging preserves the prior bindings. The Workloads view displays a discovered process's last acknowledged profile and revision, separately from the desired assignment while rollout is pending. Signed receipts record changes to the applied workload profile. Discovery and cgroup roots, loaded probes, and the signing identity are shared collector resources.

The collector stages profiles for published service and Pod selectors before opening enrollment. New enrollment checks the selector against the pinned cgroup and stages the scope's network grants, accelerator accounting, and receipt settings before exposing the kernel enrollment. The launcher or OCI hook proceeds after the acknowledgement. Stable selector admission does not wait for the next poll, and discovered instance assignments reconcile through the reported process identity. The Collectors page shows rollout acknowledgements and applied revisions for managed services and Pods.

### Safer rollout, exceptions, and quarantine

Operators review scope, rules, impact, and canary status in one workflow. The control plane validates drafts and can replay supported controls against a bounded sample of verified historical runs. Replay can report unknown results when evidence lacks inputs or when the decision needs live state. Monitor mode evaluates new operations with the configured collector rules. The rollout preview shows reported workloads and eligible collectors. A canary targets up to 32 online collectors. Promotion requires every selected collector to acknowledge the revision, even when the rollout view spans pages. Rollback republishes the previous bytes as a new revision and follows the canary or released scope. Monitor impact and signed blocks help an operator assess rollout results.

An approved exception temporarily overrides one matching File protection, Network egress, or Sensitive data egress denial for one workload. The operator records a reason, a different approver approves it, and the kernel checks its deadline on covered operations. The quarantine action freezes one eligible managed systemd cgroup. The control plane records the request and the collector separately reports verification or release. [Scoped exceptions](README.md#temporary-scoped-exceptions) · [Quarantine](README.md#quarantine-a-managed-systemd-workload)

### Evidence, integrations, and fleet operations

```mermaid
flowchart LR
    collector["Linux collector"] -->|"Redacted live outcomes"| live["Live denials and Monitor impact"]
    collector -->|"Signed files through the outbox"| archive["Verified checkpoints and final receipts"]
    archive --> groups["Incident groups and signed sample evidence"]
    traces["Private OTLP receiver"] -->|"Workload and time context or shared gateway trace ID"| groups
    groups -->|"Redacted exports with evidence references"| exports["OTLP logs, signed OCSF and OpenReports"]
    groups -->|"Investigation links"| tools["Bundled or customer-managed dashboards"]
    groups -->|"Bounded fleet metrics"| metrics["Prometheus"]
```

Incident groups replace each recording’s contribution when a newer verified checkpoint or final receipt arrives. Operators can see first and last observation times, counts, and signed samples. For a selected decision, the API derives process attribution from the verified receipt. The console identifies the enrolled workload and the process that attempted the action, then shows the path between them when the recorded fork events establish it. The process tree reflects the signed observations retained for that decision. Historical receipts and recordings with gaps may have incomplete ancestry. A blocked action can still have a verified receipt when its process ancestry is unavailable.

The investigation timeline labels application context by how it was matched. A shared trace ID connects a span to a selected or nearby gateway call from the same workload. A workload and time match gives investigators surrounding activity. Gateway evidence can identify the enrolled workload without identifying the caller process.

The bundled stack includes Prometheus, Grafana, an OpenTelemetry Collector, and Loki. A private tokenless OTLP receiver accepts telemetry, and a signed-in authorized console session opens bundled Grafana in a short-lived viewer session. External destinations and browser links can be configured separately. [Incident integrations](README.md#incident-groups-and-integrations)

Each collector belongs to one host group. Named users can hold different Viewer, Operator, or Approver roles per group. Shared profile changes require authorization across the affected groups. The audit trail records policy, fleet, rollout, and emergency changes with the actor and affected groups. Collector inventory and rollout views use server-side search and pagination. The fleet health report shows queued receipts, oldest pending receipt, and reported event loss alongside check-in and sample timestamps. [Fleet administration](README.md#fleet-and-team-administration) · [Delivery benchmarks](docs/fleet-scale.md)

Signed Linux packages provide enrollment, diagnostics, and upgrades. `guardrail doctor` and host reports record per-feature coverage using host capabilities and the applied policy. The support matrix documents qualified results and remaining platform testing. [Install and enroll](README.md#install-and-enroll-a-linux-collector) · [Support matrix](deploy/packages/SUPPORT.md)

### Agent controls and investigation

Kernel policy covers enrolled Linux and Kubernetes workload operations that reach the attached hooks. The configured model and MCP gateway makes separate request-time decisions for server and tool access, argument restrictions, action approvals, run limits, and prompt or tool-output protection. Agent Tooling records inventory, reviews, and observed MCP tool changes. The approved npm proxy evaluates package versions and release age along its configured request path. Guardrail associates CI evidence with supported self-hosted Linux runner jobs and their repository, workflow, job, and step. [Gateway controls](README.md#manage-ai-and-mcp-gateway-access) · [CI evidence](README.md#protect-agent-steps-on-self-hosted-linux-ci) · [Package Guard](README.md#guard-npm-package-installs)

Agent Runs presents verified receipt events together with available workload telemetry. A decision links to a receipt and event sequence. Delegated identities and data movement reflect the evidence each source can provide. An SDK report can identify a database query or retrieval operation and its reported labels, while a signed kernel block establishes the result of the covered kernel check. An incident case is created by an operator. Verification checks a completed signed run for the exact deployed revision on the same workload. Evidence of a specific remediation outcome depends on what the run exercised and recorded. [Agent Runs](README.md#investigate-an-agent-run) · [Cases](README.md#investigate-an-incident-and-verify-deployment)

Operations Overview and Coverage & risk use the session’s fleet scope for triage. Fleet Health brings together collector freshness, coverage, map capacity, event-pressure counters, and receipt delivery. Deployments compares desired and applied revisions and shows reported readiness and rollback status. The browser workflows live under [React feature modules](ui/src). The Go API uses [control-plane packages](controlplane/internal) for policy parsing, coverage, incident evidence, telemetry, and package events.

### Current scope

SSO, operator credential rotation, and a general-purpose credential broker are deferred. The current gateway can supply the configured upstream credential for its supported integrations. Kubernetes pre-start enforcement and accelerator coverage depend on the configured runtime, kernel, or hardware.

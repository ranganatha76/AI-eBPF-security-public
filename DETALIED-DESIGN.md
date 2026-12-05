# Guardrail detailed design

Guardrail controls what an enrolled Linux workload can do at selected operating-system checkpoints. It can deny covered file and network operations even when those operations come from a child process. It also collects evidence, signs the evidence when the run ends, and lets an operator import and investigate the signed record in a web console.

This guide follows a customer-support agent through the system. The agent runs under a dedicated Linux account. It may call an approved HTTPS service, but it may not read `/srv/app/.env` or send labeled customer data to an unapproved receiver. A reviewer later opens the signed record and checks the policy and the kernel’s decision. The paths, IDs, and addresses below are examples.

## Reading map

| Start here | What you will learn |
| --- | --- |
| [System boundaries](#system-boundaries) | What runs on Linux, what runs on the Mac, and where data lives |
| [Policy and enrollment](#policy-and-enrollment) | How a saved policy becomes an active kernel rule |
| [Inside the Linux kernel](#inside-the-linux-kernel) | How eBPF reads fields, makes a decision, and publishes an event |
| [The eight layers](#the-eight-layers) | The purpose, APIs, state, examples, and limits of each layer |
| [From signed file to PostgreSQL and the browser](#from-signed-file-to-postgresql-and-the-browser) | Import, verification, storage, search, and review |
| [Operations and failure behavior](#operations-and-failure-behavior) | Limits, shutdown, rollout, and what still needs live testing |
| [Kernel and library call reference](#kernel-and-library-call-reference) | Exact hooks, library symbols, return values, and the kernel-to-Go handoff |

## System boundaries

**Kernel space** is where Linux manages files, processes, devices, and sockets. Guardrail loads small eBPF programs there. A **hook** is an existing place where Linux calls a program to check or observe an operation. **User space** is where the Go collector, API, database, browser, and agent run. The collector reads events and signs evidence. The API and browser help operators manage policy files and review evidence.

| Component | Location | Responsibility |
| --- | --- | --- |
| Agent, tool, or MCP service | Linux user space | Does work and optionally reports structured application evidence |
| eBPF programs and maps | Linux kernel | Select the workload policy, make covered decisions, and enqueue binary events |
| Go loader and worker | Linux user space | Load hooks, enroll workloads, install map entries, read events, and seal receipts |
| Receipt directory | Linux filesystem | Holds sealed JSON receipts and the collector signing keys |
| React and Go console API | Separate user-space services | Author and export policy revisions, verify imported receipts, and show evidence |
| PostgreSQL | Separate service | Holds saved policy revisions, indexed receipt summaries, and exact imported receipt bytes |

The console can run on macOS. The enforcement path runs on a supported Linux host or Linux guest. See the deployment commands and prerequisites for [Linux](README.md#build-and-run) and the [macOS console](README.md#run-directly-on-macos-without-docker).

```mermaid
flowchart LR
  Operator["Operator or reviewer"] --> UI["React console"]
  UI <-->|"HTTP API"| API["Go console API"]
  API <-->|"SQL"| DB[("PostgreSQL")]
  API -->|"Download policy files"| Operator
  Operator -->|"Deploy files"| Collector["Linux Go collector"]
  Workload["Enrolled Linux workload"] -->|"File, network, or device operation"| Hooks["eBPF hooks"]
  Collector -->|"Install rules"| Maps["Kernel maps"]
  Maps --> Hooks
  Hooks -->|"Binary event"| Ring["Kernel event ring"]
  Ring -->|"Go ring reader"| Collector
  Workload -->|"Optional Unix socket evidence"| Collector
  Collector -->|"Seal signed JSON"| Files["Local receipt directory"]
  Files -->|"Operator or API client uploads"| API
```

```mermaid
sequenceDiagram
  actor O as Operator and reviewer
  participant C as React and Go console
  participant D as PostgreSQL
  participant L as Linux Go collector
  participant W as Enrolled workload
  participant K as Linux eBPF hooks and maps
  participant F as Local signed receipt
  O->>C: Save an egress policy revision
  C->>D: Store the revision
  C-->>O: Export the deployment files
  O->>L: Deploy files and start the collector
  W->>L: Enroll before doing work
  L->>K: Install the workload policy
  L-->>W: Confirm enrollment
  W->>K: Attempt an unapproved connection
  K-->>W: Deny the connection
  K-->>L: Publish the denial through the ring
  L->>L: Record evidence and wait for completion
  L->>F: Sign and publish the receipt
  O->>C: Import the receipt file
  C->>C: Verify the signature and event chain
  C->>D: Store the summary and exact file bytes
  O->>C: Review the kernel denial and its evidence
  C->>D: Load the signed artifact
  C-->>O: Show the verified report and offer the original download
```

The Linux collector does not need a database connection to enforce a rule. A saved revision becomes active only after an operator deploys its files and the collector loads them. Completed receipts appear in PostgreSQL after import. This version has no built-in fleet policy push or automatic receipt streaming. [Collector startup](internal/daemon/run_linux.go) · [API routes](controlplane/main.go) · [Policy deployment](README.md#author-and-deploy-a-policy-profile)

## Policy and enrollment

### Keep the identifiers straight

| Identifier | Who supplies it | What it identifies |
| --- | --- | --- |
| Standalone Unix UID | Linux | The account making a registration request, such as the Unix user `support-agent` |
| Kubernetes profile UID | Guardrail administrator | The registration profile the collector uses for its enrolled Kubernetes containers |
| Session ID | Standalone client or collector | A reporting label. A standalone client can reuse it, and the collector supplies it for Kubernetes |
| Policy ID | Collector | The internal ID for one enrollment. Kernel allowlists and the recorder use it to keep enrollments separate |
| Host PID and cgroup ID | Linux | A process and a Linux process group. Managed hooks use the enrolled cgroup to pick a policy |
| Container ID | OCI runtime | A container identity validated against its host scope and recorded in the receipt |
| Receipt ID and profile revision | Collector and console API, respectively | One sealed run and one saved version of an authored policy |

For Kubernetes, an administrator can enter `2000` in both **Kubernetes profile UID** and **Registration principals → Unix UID**. The collector uses that row’s destinations and services. A Pod may run as UID `10001` inside the container while the collector still uses profile `2000`. The OCI container ID identifies the container for reporting, and its cgroup selects enforcement. This implementation uses one Kubernetes profile UID per collector. [Container registration](internal/registration/oci_linux.go) · [Policy types](internal/policy/runtime.go)

### Author, export, and deploy

The console stores named profiles as revisions. Each profile has required registration and runtime sections and may include file sensitivity and accelerator sections. The API validates portable rules before saving, and Linux resolves environment-dependent inputs such as paths, devices, runtime libraries, and cgroups. Explicit daemon arguments take precedence over corresponding runtime JSON settings where both are present.

| File | Example input | Who consumes it |
| --- | --- | --- |
| `registration.json` | UID `1000` may request `api.example.com` using `tcp:443` | The registration server |
| `runtime.json` | Managed cgroup root, Kubernetes profile UID, TLS and Layer 8 switches | The collector at startup |
| `sensitivity.json` | Deny a secret file and label a customer file | The Linux sensitivity loader |
| `gpu.json` | Manage a device and permit a chosen UID to open it | The Linux accelerator loader |
| `profile.json` | A bundle containing the saved sections | The operator for export and review |

```mermaid
sequenceDiagram
  actor O as Operator
  participant U as React
  participant A as Go API
  participant D as PostgreSQL
  participant L as Linux collector
  O->>U: Edit the approved destinations for a profile
  U->>A: PUT policy with base revision
  A->>A: Authorize operator and validate the bundle
  A->>D: Lock this profile name and check latest revision
  alt Revision is current
    A->>D: Save and commit the new revision
    A-->>U: Saved revision and SHA-256
    O->>U: Download the revision files
    U->>A: GET the selected revision artifacts
    A-->>U: Return the stored files
    O->>L: Deploy files through the host rollout
    L->>L: Load configuration at startup
  else Another edit already won
    A-->>U: Return HTTP 409
  end
```

To roll back, export the earlier revision’s files and deploy those files through the same process. The view in the UI shows which revision was saved or opened. It does not acknowledge a revision running on a collector. [Policy API](controlplane/policies.go) · [Host file loader](internal/policy/root_file_linux.go) · [Configuration entry points](internal/daemon/run_linux.go)

### Enroll the workload before it runs tools

Enrollment uses a local Unix domain socket at `/run/agent-guardrail/agent.sock` by default. The server reads the peer’s kernel credentials instead of relying on a UID supplied in JSON. A **pidfd** is a handle to a specific process instance. It lets the collector test liveness without treating a reused numeric PID as the original process. Managed enrollment requires verified process identity and cgroup v2. [Socket server](internal/registration/server_linux.go) · [Peer credentials](internal/registration/peer_linux.go) · [Managed cgroup checks](internal/registration/cgroup_linux.go)

| Entry path | Before the workload proceeds |
| --- | --- |
| Python SDK | The application calls the SDK before starting child tools. The daemon validates the submitted PID against the socket peer, authorizes the peer UID, resolves approved destinations, and installs the enrollment |
| Standalone launcher | `-enroll-exec` uses the workload’s Unix account, waits for protection, and replaces itself through `exec`. The application keeps the same PID and cgroup |
| Kubernetes OCI hook | A configured containerd RuntimeClass uses a host `createRuntime` hook while container init waits. The daemon requires a host root peer, checks the target process and container scope, and uses the administrator’s Kubernetes profile. Successful enrollment releases the startup gate |

The Kubernetes setup targets rootful containerd with runc and systemd-managed cgroup v2 scopes. A Pod can select the RuntimeClass directly. The optional Kyverno policy selects it for labeled Pods in administrator-approved namespaces. Existing Pods need recreation to take that path. [Python SDK](guardrail_sdk.py) · [SDK-free launch](internal/registration/launch_linux.go) · [RuntimeClass and admission files](deploy/kubernetes)

```mermaid
sequenceDiagram
  participant W as Workload launcher or OCI hook
  participant G as Go registration server
  participant DNS as Host DNS resolver
  participant R as Receipt recorder
  participant M as Kernel maps
  W->>G: Request enrollment over Unix socket
  G->>G: Verify peer identity and select approved profile
  G->>DNS: Resolve approved hostnames at enrollment
  DNS-->>G: Return IPv4 and IPv6 addresses
  G->>R: Allocate a recording for the internal policy ID
  G->>M: Start kernel recording and install address and service rules
  G->>M: Publish the tracked PID or managed cgroup
  alt Enrollment succeeds
    G-->>W: Protected
    W->>W: Start application work
  else Enrollment fails
    G->>G: Clean up partial enrollment
    G-->>W: Return error
  end
```

## Inside the Linux kernel

### From C code to a live hook

The Makefile uses `bpftool` to generate `vmlinux.h` from **BTF**, the kernel’s type metadata. Clang compiles the C sources to eBPF instructions. `bpf2go` generates Go bindings and embeds the object. The Go loader uses `cilium/ebpf` to load the programs and attach them to Linux or library functions. Linux verifies permitted memory accesses, program types, and bounded control flow before it allows the programs to run. CO-RE uses BTF to resolve field offsets for the target kernel. Hook and helper availability still depends on that kernel. [Build rules](Makefile) · [Go loader](internal/kernel/kernel_linux.go) · [Linux BTF documentation](https://docs.kernel.org/bpf/btf.html) · [Linux BPF LSM documentation](https://docs.kernel.org/bpf/prog_lsm.html)

| Hook type | In plain words | Guardrail example |
| --- | --- | --- |
| LSM hook | A Linux security checkpoint that can reject covered operations with an error | `lsm/file_open` and `lsm/socket_connect` |
| Typed tracepoint | A Linux event with known argument types | `tp_btf/sched_process_fork` receives parent and child task pointers |
| Function exit tracing | An observation when a kernel function returns | `fexit/vfs_read` can observe the number of bytes transferred |
| Uprobe and uretprobe | Observe entry into and return from a user-space library function | OpenSSL entry probes and accelerator entry and return probes |
| Kernel return probe | Observe a kernel function result | `kretprobe/dma_buf_export` observes a covered buffer export |

### How the program extracts data

1. The hook receives pointers or values from Linux. A file hook receives a `struct file`. A connection hook receives a socket and destination address. A library probe receives function arguments according to that platform’s calling convention.
2. The program calls `bpf_get_current_pid_tgid()` and uses the upper half as the process ID shared by its threads. `bpf_get_current_cgroup_id()` provides the current cgroup ID. The program looks for a managed cgroup first, then a tracked process entry.
3. `BPF_CORE_READ` and `BPF_CORE_READ_INTO` read selected fields from kernel objects. For a file, the program can read the dentry name, inode, filesystem device, and open flags. For a socket, it reads the address family, the appropriate IPv4 or IPv6 address, and port. For a user-space buffer such as an OpenSSL write, it copies a bounded sample with `bpf_probe_read_user`.
4. The hook uses `bpf_map_lookup_elem` to fetch the relevant rule. An enforcing hook preserves an earlier nonzero security verdict and can return `-EPERM` on a Guardrail denial. Audit hooks produce observations.
5. The program reserves a record with `bpf_ringbuf_reserve`, fills it, and publishes it with `bpf_ringbuf_submit`. Failed user-memory reads can discard a reservation. If the ring has no room, the recorder’s kernel loss counter can increase while the enforcement decision still applies. [Main hooks](bpf/guardrail.bpf.c) · [Event helpers](bpf/events.bpf.h) · [Linux ring buffer design](https://docs.kernel.org/bpf/ringbuf.html)

### What the kernel keeps in RAM

A map is a table shared by eBPF programs and authorized user-space code through a Linux file descriptor, which is an open handle to the map. These maps hold live policy and capture state. A ring buffer is an event queue shared by the programs producing events and the Go process reading them. Neither is durable storage.

| Kernel map | Key | Value or use | Capacity |
| --- | --- | --- | --- |
| `tracked_pids` | Host thread-group ID | Session label, internal policy ID, GPU profile, service and managed flags | 10,240 |
| `managed_cgroups` | Cgroup ID | Policy selection for a managed group | 1,024 |
| `allowed_egress` | Policy ID, address family, IP bytes | Presence of an allowed address | 4,096 address entries across policies |
| `allowed_services` | Policy ID | Fixed array of up to 16 encoded protocol and port pairs | 10,240 policy entries |
| `quarantined_sessions` | Policy ID | Quarantine marker for covered operations | 10,240 |
| `recordings` | Policy ID | Enrolled root PID, end time, event drops and process tracking failures | 10,240 |
| `tagged_files`, `tagged_directories`, `tagged_outputs` | Filesystem device and inode | Explicit rule, directory rule, or accumulated output label state | 4,096 each for explicit files and directories, 65,536 for outputs |
| `session_sensitivity` | Policy ID | Combined sensitivity labels and state | 10,240 |
| `trusted_destinations`, `trusted_destinations_v6`, `sensitive_sources` | Address prefix | Labels for IPv4 and IPv6 receivers, or IPv4 sensitive sources | 1,024 per map |
| `gpu_majors`, `gpu_devices`, `gpu_profiles`, `gpu_sessions` | Device major, profile and device, profile, or policy ID | Device gate and GPU telemetry configuration | 4,096, 4,096, 1,024, and 10,240 respectively |
| `accel_pending_calls` | Calling thread identity | Device-library call arguments and pairing state | 10,240 |
| `events` | Queue, with no lookup key | Fixed-size event records | 4 MiB ring |

The shared event is **608 bytes**. It contains an event type, monotonic timestamp, process and enrollment identifiers, short command name, enforcement rule, and type-specific fields. The 512-byte data area carries one type-specific value such as a path or a TLS sample. File events can carry inode, device, and I/O byte counts. Network events carry destination address and port. The collector reads scalars in the kernel’s native byte order and interprets IP bytes as network addresses. [Event wire layout](bpf/events.bpf.h) · [Go decoder](internal/audit/event.go) · [Sensitivity maps](bpf/sensitivity.bpf.h) · [Accelerator maps](bpf/gpu.bpf.h)

| Byte offsets | Groups of fields |
| --- | --- |
| `0–23` | Monotonic timestamp, inode, and I/O byte count |
| `24–47` | Process ID, session ID, policy ID, parent process ID, open flags, and device |
| `48–67` | Destination IP bytes, port, and payload length |
| `68–91` | Short command name, event type, resolved-path flag, address family, and sensitivity flags |
| `92–603` | The shared 512-byte path or payload area |
| `604–607` | Numeric kernel enforcement rule |

For example, the Go decoder reads the destination port from bytes 64–65 and interprets the meaning of the following fields using the event type. The C layout and Go decoder are kept in sync, including in tests that construct records at fixed offsets. [C event layout](bpf/events.bpf.h) · [Wire fixture](internal/audit/event_test.go)

### From a binary event to a Go observation

`ringbuf.Reader.ReadInto` reads the next binary record. The decoder checks its size, decodes the matching Go struct, and converts numeric event IDs into named actions and outcomes. For example, a socket denial becomes an `EGRESS_CONNECT` observation with `BLOCKED_BY_KERNEL`, a destination, and a rule such as `egress_service_allowlist`. The event reader clears its reusable raw sample after processing. The collector can write redacted audit messages and send the decoded observation to the in-memory recorder, GPU tracker, and Layer 8 rule engine as appropriate. [Ring reader](internal/daemon/run_linux.go) · [Event decoder](internal/audit/event.go)

```mermaid
sequenceDiagram
  participant W as Enrolled process
  participant H as Linux security hook
  participant M as Policy and recording maps
  participant B as Kernel ring
  participant G as Go event reader
  participant R as Go receipt memory
  W->>H: Open protected file
  H->>M: Find enrollment and file rule
  M-->>H: Return policy state
  alt Ring has space
    H->>B: Publish fixed-size event and rule ID
  else Ring is full
    H->>M: Increase recording loss counter if active
  end
  H-->>W: Return EPERM
  B-->>G: Deliver queued event when available
  G->>G: Decode the event and clear the reused buffer
  G->>R: Append the observation when capture is active
```

## The eight layers

### Layer 1. Process and workload containment

**What it does.** Keep the rule attached when an enrolled program starts a child, starts another thread, or replaces its executable. With managed enrollment, the cgroup is the group of processes sharing the policy.

**APIs and extracted fields.** `sched_process_fork` gives the kernel program parent and child task pointers. It reads their thread-group IDs. An unmanaged child process gets an inherited entry through `bpf_map_update_elem` with `BPF_NOEXIST`. A managed child is covered by its cgroup. Threads in the same process already share the process lookup. `sched_process_exec` reads the executable name from `linux_binprm`. `sched_process_exit` observes final process exit, removes the unmanaged process entry, and marks the recording end when the root exits.

**Memory and failure.** The PID and cgroup maps hold active scope. The Go server keeps active policies and pidfds in memory and reaps finished enrollments. If inheriting a standalone child’s policy fails, the hook attempts to mark the policy quarantined, increments the tracking-failure counter when available, and emits an observation when possible. The collector can also read counters and request containment. For managed groups the collector can write to the retained `cgroup.kill` handle. Standalone termination targets the verified root. Managed policy remains until the group empties during normal reaping.

**Example.** An agent enrolled in a dedicated service starts `cat`. The tracepoint records the child, and later file hooks apply the same workload policy when `cat` opens a file. A process elsewhere on the host does not inherit that enrollment simply because it has the same Unix UID. Receipt capture normally ends with the enrolled root even if cleanup or enforcement continues afterward. [Process hooks](bpf/guardrail.bpf.c) · [Registration lifecycle](internal/registration/server_linux.go) · [Cgroup containment](internal/registration/cgroup_linux.go)

### Layer 2. Filesystem data loss prevention

**What it does.** Deny covered access to filenames ending in the case-sensitive suffix `.env` and to explicitly protected files or directories.

**APIs and extracted fields.** `lsm/file_open` reads the resolved file’s dentry, the basename pointer, and its length. A bounded kernel read compares the final four bytes against `.env`. For an explicit rule, the code looks up the file’s inode and filesystem device and can inspect up to 32 ancestor directories. `bpf_d_path` attempts to produce an audit path when supported by the hook and recording context, with basename fallback. The displayed path can therefore be less detailed than the information used for the decision. `lsm/file_permission` and `lsm/mmap_file` recheck covered descriptor I/O and mappings. The built-in basename recheck on those paths applies to managed workloads. `fexit/vfs_read` and `fexit/vfs_write` record positive transfer lengths on covered calls.

**Memory and behavior.** The Go sensitivity loader resolves an operator path to a device and inode and pins the object with an open descriptor. It installs explicit files and directories into separate kernel maps. A file-identity rule follows the same object across hard links and renames. A replacement file at the same path has a new identity. Reload the policy for that replacement unless a protected directory or the basename rule already covers it.

**Example.** The enrolled agent opens `/srv/app/.env` and receives `EPERM`. The receipt can report `protected_basename`. An additional explicit rule protects the same inode even if it later has a different filename.

```json
{
  "paths": [
    { "path": "/srv/app/.env", "deny_access": true }
  ]
}
```

This is entered under **Policies → File & data protection → Sensitivity policy JSON**. The file must exist on the collector host when the policy loads. Already mapped bytes and data already copied into process memory remain outside the covered file operations. [File hooks](bpf/guardrail.bpf.c) · [File permission hooks](bpf/sensitivity.bpf.h) · [Identity loader](internal/sensitivity/policy_linux.go)

### Layer 3. Network egress

**What it does.** Limit which network destinations an enrolled workload may connect to. Operators can optionally narrow the allowed TCP and UDP ports. An address allowlist describes where the workload may connect. It does not express what operation the remote server should accept.

**APIs and extracted fields.** Go resolves approved hostnames at enrollment with `net.DefaultResolver.LookupNetIP`, or accepts valid IP literals. Resolution is bounded to 16 configured destinations and 64 unique resolved addresses per enrollment request. `lsm/socket_connect` reads the destination’s address family, IP, and port from the socket address. It reads the socket protocol where a service rule applies. `lsm/socket_sendmsg` can read the connected peer or the explicit destination supplied with a datagram and recheck applicable rules. Managed mode rechecks the base address allowlist on covered sends. Standalone send coverage depends on configured services or sensitivity policy. Base address checks treat IPv4 loopback and IPv6 `::1` as allowed. An explicit service rule can still reject a loopback port.

**Memory and decision.** Go writes the resolved addresses into `allowed_egress` under the enrollment’s policy ID. The hook uses an address key containing the family and IP bytes. A separate policy map contains the optional protocol and port list. The DNS snapshot remains the policy for that enrollment. If names change address, a later enrollment can resolve a new snapshot.

**Example.** A test profile permits TCP port `18080` on loopback. A connect to `127.0.0.1:18080` passes the configured checks. A connect to `127.0.0.1:18081` fails the service rule even though it uses the same address. The corresponding receipt event can report `egress_service_allowlist`. The hook checks IP address and port. Several domains or applications can share that endpoint. [DNS resolver](internal/policy/resolve.go) · [Map installation](internal/kernel/policy_linux.go) · [Network hooks](bpf/guardrail.bpf.c) · [Send hook](bpf/sensitivity.bpf.h)

### Layer 4. TLS audit and redaction

**What it does.** Observe a bounded portion of plaintext passed to supported OpenSSL write functions before encryption, then keep redacted audit metadata.

**APIs and extracted fields.** The Go loader locates the selected OpenSSL shared library and attaches an entry uprobe to `SSL_write` and/or `SSL_write_ex`. The eBPF program reads the user buffer pointer and function length, confirms the caller is enrolled, and copies at most 512 bytes through `bpf_probe_read_user`. Go runs the built-in and optional custom pattern checks and can recognize a complete HTTP/1.x request line. A pattern match takes priority over a method label.

**Memory and output.** The sample briefly exists in the kernel event ring and the Go reader’s transient buffer. The reader clears its reused sample. The audit path writes fixed secret-pattern names or HTTP methods where recognized, rather than copying the raw sample, URL, request body, or credential into that audit record. An explicitly submitted application evidence record is a separate data path and may contain data provided by the application.

**Example.** A workload passes an HTTP request to OpenSSL. The collector may record a method such as `GET` or a label such as `OPENAI_PROJECT_KEY`. This observation does not prove that a write succeeded or was delivered. Sampling can miss values split across writes and payloads sent through uncovered libraries. The probe does not block the TLS write. [OpenSSL attachment](internal/kernel/kernel_linux.go) · [Bounded probe](bpf/guardrail.bpf.c) · [Redaction](internal/audit/tls.go)

```mermaid
sequenceDiagram
  participant W as Enrolled workload
  participant S as OpenSSL
  participant P as eBPF uprobe
  participant B as Kernel ring
  participant G as Go audit decoder
  W->>S: Call SSL_write with a buffer
  S->>P: Entry probe sees buffer pointer and length
  P->>B: Queue up to 512 bytes when available
  S->>S: Continue with the library operation
  B-->>G: Deliver sampled bytes
  G->>G: Match fixed patterns or an HTTP method
  G->>G: Clear the reused buffer
  Note over G: Record categorical audit metadata
```

### Layer 5. Signed receipts and replay

**What it does.** Record what the collector observed during an enrollment and publish a signed JSON file. The record contains the policy ID, session information, available effective network settings, a timeline, and coverage information.

**APIs and data.** `Recorder.Start` opens a recording keyed by policy ID. `Recorder.Record` accepts decoded observations. The Unix socket accepts optional SDK evidence for a verified active root peer, such as a reported tool call and result or a structured Layer 8 signal. The daemon marks evidence as application-reported. A signed report reflects what the collector received. Its signature does not turn an application claim into a kernel observation.

**Memory and limits.** The recorder protects its sessions map and per-run timeline slices with a Go mutex. It allows up to 128 recordings, 4,096 entries per recording, and 32,768 buffered entries across recordings. Application evidence is limited to 2,048 bytes per payload and 256 KiB in aggregate per enrollment. New observations beyond the recorder’s capacity are counted as drops. The kernel ring’s drops are a separate measurement.

**Seal and verify.** As each timeline step is encoded, its sequence number and previous hash are included in a SHA-256 hash. The collector records the capture end and drains queued events. If necessary it trims out-of-window kernel events and rebuilds hashes for the retained order. The final signed body includes the chain head and is signed with the collector’s Ed25519 key. The writer stages the private file, syncs it, links it at the final path, and syncs the directory. The recorder releases its buffered state after successful publication. On verification, the caller supplies a trusted public key and the verifier recomputes the timeline chain and signature.

**Example.** A reviewer opens a receipt containing an application-reported tool request, a kernel-recorded blocked connection, and a Layer 8 finding. The timestamp, decision, and rule help explain the run. The receipt signature can show that entries were preserved. The loss counters and capture end describe how much was observed. The CLI can display a verified timeline, reproduce the demo’s recorded responses, or return a previously recorded MCP result when the stored call details and arguments match. It does not run that live tool again. [Recording and seal](internal/receipt/recorder.go) · [SDK evidence and MCP replay](internal/receipt/evidence.go) · [Sign and publish](internal/receipt/signer.go) · [Verification](internal/receipt/replay.go)

```mermaid
sequenceDiagram
  participant K as Kernel
  participant G as Go collector
  participant M as In-memory timeline
  participant F as Local filesystem
  K->>G: Report root exit or expose end state
  G->>K: Read ending timestamp and loss counters
  G->>M: Mark completion
  G->>K: Drain queued ring records through flush boundaries
  G->>M: Retain events within the capture window
  G->>G: Calculate chain and sign receipt with Ed25519
  G->>F: Write, sync, and publish signed JSON
  G->>M: Release buffered recording after publication
```

### Layer 6. Sensitivity labels and trusted receivers

**What it does.** Treat an enrollment as sensitive after it accesses labeled data. The kernel can then limit where that workload sends. The built-in label names are `finance`, `customer_info`, and `credentials`. A label is a bit in a small numeric mask so multiple labels can be combined.

**APIs and extracted fields.** The sensitivity loader reads configured file and directory rules and optional `user.sensitivity` extended attributes. It compiles allowed receiver ranges and sensitive source ranges. `file_open`, `file_permission`, and `mmap_file` can observe covered exposure to sensitive files. `socket_connect` can label an enrollment when it connects to a configured IPv4 sensitive source. `socket_connect` and `socket_sendmsg` then check whether the destination covers every label on that enrollment, along with applicable Layer 3 rules. The receiver check supports IPv4 and IPv6 prefixes.

**Memory and decision.** The kernel reads file labels by device and inode, adds applicable ancestor and output labels, and stores the result in `session_sensitivity` under the enrollment’s policy ID. Children share that policy state. A labeled enrollment’s covered writes can label a regular output file in `tagged_outputs`, so a later tracked reader can inherit its labels. If the kernel cannot preserve a required output label, it can deny the covered write. Trusted networks use **longest-prefix matching**, which chooses the most specific matching address range. These runtime labels live in kernel memory. They are not written back to disk as extended attributes by the runtime output map.

**Example.** An agent opens `/srv/app/customers.csv`, labeled `customer_info`, then sends a report to `192.0.2.25`, an approved receiver for that label. Sending to another destination can be denied, including on a socket opened before the data was read. This design follows enrollment-wide exposure. It does not trace which individual bytes flowed into the message. [Policy schema](internal/sensitivity/config.go) · [Linux rule installation](internal/kernel/sensitivity_linux.go) · [Labeling and send checks](bpf/sensitivity.bpf.h)

```mermaid
sequenceDiagram
  participant W as Enrolled workload
  participant F as File hook
  participant M as Sensitivity maps
  participant N as Send hook
  W->>F: Read a file labeled customer_info
  F->>M: Add customer_info to this policy ID
  W->>N: Send on a covered socket
  N->>M: Read current labels and receiver permissions
  alt Receiver permits every label and base egress permits it
    N-->>W: Continue the operation
  else Applicable policy denies
    N-->>W: Return EPERM and queue denial evidence
  end
```

### Layer 7. Accelerator access and runtime audit

**What it does.** Control covered access to configured accelerator devices and record selected allocation, release, submission, and zero-fill activity. This layer has a kernel device gate and a Go telemetry tracker.

**APIs and extracted fields.** The Linux loader resolves managed character devices to major and minor numbers. The major identifies the device driver group and the minor identifies a device entry within it. `file_open` applies the device gate. Covered ioctl, descriptor receipt, mapping, and I/O hooks provide additional checks. GPU library entry probes capture the call data needed for telemetry. A uretprobe pairs the return with the pending thread entry and emits the normalized operation for covered successful calls. A kernel return probe can observe `dma_buf_export` where configured and supported.

| Runtime adapter | Examples of covered operations | Additional observation |
| --- | --- | --- |
| NVIDIA CUDA | `cuMemAlloc_v2`, `cuMemFree_v2` | Selected D8 and D32 fills and `cuLaunchKernel` |
| AMD HIP | `hipMalloc`, `hipFree` | Selected fill and module launch calls |
| Intel Level Zero | `zeMemAllocDevice`, `zeMemFree` | Allocation and free accounting |
| AWS Neuron | Selected tensor allocation and free APIs | Allocation and free accounting |
| Habana Synapse | Selected device allocation and free APIs | Allocation and free accounting |

**Memory and response.** The kernel keeps device rules, profile switches, and pending calls in maps. A pending call is keyed by thread and cleared on return or thread exit. The Go ring reader owns one tracker. The tracker keeps live allocations indexed by enrollment, process, runtime, and opaque allocation handle. It totals observed bytes for the enrollment, counts launches in fixed one-second windows, and remembers observed covering fills. Duplicate handles or other accounting gaps can suppress automatic VRAM overage termination. An opted-in overage response records its outcome separately. Device handles help the tracker match operations and are kept out of the receipt’s normalized GPU findings.

**Example.** A managed GPU profile gives UID `1000` access to one device. Opening an unapproved managed device can yield a kernel denial. On an allowed device, a free might yield an alert for missing observed zero-fill, or show that the runtime has no supported fill observation. A VRAM threshold applies to observed calls. It is not a hardware-enforced quota, and a fill observation is not verification of physical memory erasure. [Device hooks and probes](bpf/gpu.bpf.h) · [Runtime discovery](internal/accel/registry.go) · [Tracker](internal/gpu/tracker.go) · [Audit and response](internal/audit/gpu.go)

```mermaid
sequenceDiagram
  participant W as Enrolled accelerator workload
  participant H as Linux device gate
  participant L as Accelerator library
  participant B as eBPF probes and ring
  participant T as Go tracker
  W->>H: Open a managed device
  H-->>W: Allow only if the profile permits it
  W->>L: Call an observed allocate or free API
  L->>B: Entry probe stores a pending call by thread
  L->>B: Return probe pairs the result and queues an observation
  B-->>T: Deliver normalized operation metadata
  T->>T: Update observed bytes, fills, or thresholds
  Note over T: Record a finding or optional configured response
```

### Layer 8. Runtime vulnerability indicators

**What it does.** Help a reviewer investigate selected security scenarios. Layer 8 is enabled by default. Use `-layer8=false` or `"layer8": false` in the runtime policy to disable it. The current detector uses deterministic Go rules and a bounded correlation window. It can use kernel events, derived audit findings, and application reports. A Layer 8 finding does not itself deny an operation.

**APIs and detectors.** The `mmap_file` hook observes covered anonymous writable and executable mapping requests. `task_fix_setuid` observes a proposed change from nonroot to effective UID zero. Other inputs reuse process, file, network, TLS-derived, and accelerator observations from earlier layers. The SDK can submit `security_signal` over the Unix socket. Adapters can report a fixed category and an opaque request ID, or a package ecosystem, name, and version. An OSV snapshot is loaded locally and indexed by exact package version. The detector uses this snapshot with a reported package load. The console can export an authored snapshot as a separate `osv.json` file alongside the runtime policy. [Kernel observers](bpf/layer8.bpf.h) · [Signal validation](internal/runtimefindings/signal.go) · [Advisory loader](internal/runtimefindings/advisory.go)

| Scenario | Input used by this implementation | How a reviewer should read it |
| --- | --- | --- |
| SSRF and metadata access | Connection to the recognized metadata destination, or private, link-local, or loopback egress after reported input | Records an attempt or a timing relationship. The nearby input alone does not identify the cause |
| Command injection or RCE | Selected helper executions, optionally following reported input | A helper execution can be legitimate |
| Deserialization and memory safety | Reported unsafe deserialization or native fault, an anonymous writable and executable mapping request, or a nearby helper execution | A mapping request may come from normal runtime behavior |
| Data exposure and exfiltration | Kernel sensitivity denial or a fixed TLS-derived pattern label | A denial and a sampled pattern are distinct evidence sources |
| SQL and NoSQL injection | App reports a sanitized database query error and recent external input with the same opaque request ID | The application supplies both context and result. The detector does not decode database packets |
| Path traversal or arbitrary reads | Kernel file denial, a recognized credential path access, or a reported application path-policy violation | A policy violation indicates what was observed and can be reviewed with the original event |
| Vulnerable runtime dependency | Reported package tuple matched to a local OSV entry with an explicit affected version | The app reports the load. The code path’s exploitability remains unknown |
| Weak cryptography or cleartext credentials | Structured application report | Trust depends on the adapter reporting the correct outcome |
| Privilege escalation | Observed proposed effective UID zero transition or reported privilege-policy violation | The request is recorded separately from its eventual outcome |
| Prompt injection or tool abuse | Reported tool-policy violation, or selected activity shortly after reported untrusted content | A timing association gives review context |
| GPU isolation or memory hygiene | Managed device denial or free without covering zero-fill observation on a covered runtime | Shows a specific denial or a telemetry gap |
| Broken object-level authorization | Application reports an object authorization mismatch | The application adapter supplies authorization context unavailable to kernel hooks |

**In-memory correlation.** The recorder owns one engine per enrollment. Go stores recent external input, untrusted content, and deserialization timestamps and evidence IDs. An opaque request-ID map holds up to 64 recent requests. Correlation expires after 10 seconds of collector receipt time. The deduplication set permits up to 96 distinct findings per enrollment and counts further omitted candidates. Stable evidence IDs link findings to observations. Renderers turn those IDs into final signed sequence numbers after trimming, and leave a link absent if its evidence was not retained.

**Evidence sources.** `kernel_observed` means a decoded kernel observation. `kernel_derived` means a derived result such as a redacted pattern or tracker finding. `application_reported` means the application supplied the signal. `correlated` means the rule matched recent context. The event’s kernel enforcement rule, when present, and the Layer 8 finding’s detector rule answer different questions. [Detector rules](internal/runtimefindings/engine.go) · [Signed report and links](internal/receipt/layer8.go)

**Example.** A lab workload reports external input with request ID `req-17`, then attempts an unavailable-by-policy service. The kernel records `BLOCKED_BY_KERNEL`. Layer 8 can reference the denial and the earlier input report as supporting context. An opaque ID can correlate two application reports. The kernel connection itself does not carry that application-level ID in this implementation.

Optional offline CLI triage can send a limited set of categorical fields and verified finding references to local Ollama at `POST http://127.0.0.1:11434/api/chat`. It accepts only rankings for existing references and returns them separately from the signed findings. The console import and investigation flow does not ask Ollama to analyze the receipt. [Optional ranking](internal/runtimefindings/triage.go) · [Console verification](internal/receipt/console.go)

```mermaid
sequenceDiagram
  participant A as Application adapter
  participant S as Local Unix socket
  participant K as Kernel observation
  participant R as Recorder and Layer 8 engine
  participant E as Signed timeline
  A->>S: Report external input with an opaque request ID
  S->>R: Validate and append application evidence
  K-->>R: Deliver a recorded connection denial
  R->>R: Check recent context and assign evidence links
  R->>E: Record both observations and the derived finding
  Note over E: Trigger is the denial and supporting context is the report
```

## From signed file to PostgreSQL and the browser

### What crosses each boundary

| From and to | Format | Example |
| --- | --- | --- |
| Kernel hook to ring | Fixed 608-byte record | Numeric event type, policy ID, destination bytes and port, kernel rule ID |
| Ring to Go decoder | Raw bytes read by the ring buffer library | `ReadInto` receives the record and the decoder rejects a mismatched size |
| Decoder to recorder | Typed Go structs and bounded runtime state | `EGRESS_CONNECT`, `BLOCKED_BY_KERNEL`, destination and rule name |
| Application to recorder | Validated JSON over the Unix socket | A permitted `security_signal` category and opaque request ID |
| Recorder to collector disk | Sealed JSON with SHA-256 timeline links and an Ed25519 signature | One completed receipt containing events, observations, and limits |
| Collector disk to console API | Authenticated HTTP request with the exact file body | An operator imports the receipt in the UI or uses `POST /api/receipts` |
| Console API to PostgreSQL | SQL transaction via `pgx` | Save indexed summary and original bytes together |
| Console API to browser | Authenticated HTTP JSON or original receipt download | Paginated summary, verified detail view, or downloadable receipt |

### Import and investigate

On startup, the API loads an allowlist of Ed25519 public keys into a Go map. A claimed signer in the receipt selects a candidate from that map. The signature and timeline still have to verify. The API verifies before importing and re-verifies original bytes when it serves a receipt detail or download. It derives the console timeline without exposing original application evidence bodies or file paths there. The authorized original download can contain those fields, so its access and storage need the same care as the original collector files. [Console verification](internal/receipt/console.go) · [HTTP import and verified reads](controlplane/main.go)

```mermaid
sequenceDiagram
  actor O as Operator
  participant F as Signed receipt file
  participant U as React UI
  participant A as Go API
  participant D as PostgreSQL
  O->>U: Import receipt
  F-->>U: Supply original JSON bytes
  U->>A: POST bytes with operator token
  A->>A: Verify trusted signer and recalculate the chain
  alt Valid new receipt
    A->>D: Begin transaction
    A->>D: Insert indexed summary and original bytes
    A->>D: Commit both
    A-->>U: Return HTTP 201 and summary
  else Invalid or untrusted receipt
    A-->>U: Return HTTP 422
  end
  O->>U: Open the receipt and select a finding
  U->>A: GET verified receipt detail
  A->>D: Load original bytes by receipt ID
  D-->>A: Return exact stored bytes
  A->>A: Verify again and resolve evidence IDs to sequence numbers
  A-->>U: Return summary, redacted timeline, and report
  U-->>O: Show kernel outcome, evidence sources, and coverage
```

An identical retry returns HTTP 200. Importing a signed file with the same receipt ID and different original bytes returns HTTP 409. A separate SHA-256 of the imported bytes detects this mismatch, including a differently formatted file with the same ID. The receipt signature authenticates the structured signed content and is a different check. [Receipt transaction](controlplane/store.go) · [Signature verification](internal/receipt/replay.go)

### PostgreSQL schema and working memory

| Table | Key and columns | Why it exists |
| --- | --- | --- |
| `console_receipts` | Receipt ID, completion time, JSONB summary | Search and paginate the evidence archive without reading full receipts |
| `console_receipt_bodies` | Receipt ID foreign key, original `bytea` payload, SHA-256 of original bytes | Preserve the signed artifact byte for byte |
| `console_policies` | Profile name and revision as the compound key, saved time, SHA-256, canonical bundle bytes | Keep revision history and export repeatable deployment files |

The API stores the completion time and receipt ID in a descending index. It reads 30 summaries per page using those fields as a cursor. Search covers receipt and enrollment metadata, including policy or session ID, container ID, operating mode, and signer. It does not search raw application payloads. The API holds parsed data in memory while handling a request and uses a PostgreSQL connection pool capped at 12 connections per process. The **React page** keeps the active token and page state in browser memory. The current UI sends its API requests through its same-origin reverse proxy. [Database and pagination](controlplane/store.go) · [React API client](ui/src/main.jsx) · [Console proxy](ui/nginx.conf)

### Collector socket API reference

The Linux collector uses one JSON request and response per Unix socket connection. The Python SDK and Go launchers use this protocol. Unrecognized fields are rejected by the decoder.

| Caller action | Request fields and identity | Response |
| --- | --- | --- |
| Enroll a standalone root | `pid`, positive `session_id`, and optional `allowed_domains` and `declared_intent`. The PID must match the authenticated peer | `protected` after map installation |
| Enroll a Kubernetes container | Host OCI hook supplies the waiting init `pid` and runtime `container_id`. The daemon requires a root Unix peer and supplies the profile and session label | `protected` after the cgroup and policy are verified and installed |
| Attach application evidence | Active enrolled root supplies `pid`, `session_id`, and `evidence` with a supported `kind` and data | `recorded` after accepted evidence is appended |
| Failed request | Missing authorization, malformed data, unavailable policy, or another enrollment error | `error` with an error description |

[Request and response structs](internal/registration/server_linux.go) · [SDK methods](guardrail_sdk.py) · [OCI request validation](internal/registration/oci_linux.go)

### Console HTTP API reference

The API requires a reader or operator bearer token for `/api/` routes. Readers view or download saved data. Operators can also import receipts and save policy revisions. These roles are shared tokens within one configured administrative trust domain. [Routes and authorization](controlplane/main.go)

| Method and path | Role | What it does |
| --- | --- | --- |
| `GET /healthz` | Health probe | Check that the API process responds |
| `GET /readyz` | Readiness probe | Check that the API can reach PostgreSQL |
| `GET /api/session` | Reader or operator | Verify the token and report whether edits and imports are allowed |
| `GET /api/receipts` | Reader or operator | List summaries. Supports search and cursor pagination |
| `POST /api/receipts` | Operator | Verify and import the original signed receipt |
| `GET /api/receipts/{id}` | Reader or operator | Re-verify and derive the summary, timeline, and Layer 8 report |
| `GET /api/receipts/{id}/download` | Reader or operator | Download the verified original file |
| `GET /api/policies` | Reader or operator | List latest saved policy revisions |
| `GET /api/policies/{name}` | Reader or operator | Open the latest revision or use `revision` to select an earlier one |
| `GET /api/policies/{name}/{artifact}` | Reader or operator | Download the chosen revision’s profile or component file |
| `PUT /api/policies/{name}?base={revision}` | Operator | Validate the bundle and save a new revision if the editor has the current base. Use base `0` to create a profile |

The collector socket has its own authentication and never accepts console bearer tokens. The API’s policy endpoints write the archive. On Linux, the local socket enrollment path is responsible for installing a specific live policy. [Socket interface](internal/registration/server_linux.go) · [Policy API](controlplane/policies.go)

### Walk through one run

| Step | What you should see |
| --- | --- |
| 1. An operator saves a profile allowing the test service on TCP `18080` | PostgreSQL stores a revision with its exported file hash |
| 2. The operator applies the profile files to a Linux collector | The service loads authorization and rule configuration at startup |
| 3. The workload enrolls and calls `127.0.0.1:18080` | Applicable kernel checks allow the approved test connection |
| 4. The workload reports an external-input event, then attempts TCP `18081` | The kernel denies the connection under the service allowlist. The recorder can link a Layer 8 finding to that denial and the earlier app report |
| 5. The workload exits | The collector drains events, records coverage, signs the receipt, and publishes it to its private receipt directory |
| 6. An operator imports the receipt into the console | The Go API validates the chain and signer, then stores the summary and original bytes in one transaction |
| 7. A reviewer opens the finding | The UI shows the applicable denial rule, policy information, trigger and support where present, and loss information |
| 8. The reviewer downloads the receipt | They can verify it independently using a trusted copy of the collector’s public key |

The network policy fingerprint in the report covers the enforcement mode, resolved addresses, and allowed TCP or UDP services. It does not represent the full console revision, all machine configuration, filesystem identities, or GPU rules. A project release signature verifies software provenance. A receipt signature verifies one evidence artifact. They use different keys and workflows. [Repeatable Linux incident](README.md#run-the-signed-network-incident-demo-on-linux) · [Coverage in the signed report](internal/receipt/layer8.go) · [Release verification](deploy/verify-release.sh)

## Operations and failure behavior

### Production deployment boundaries

| Control area | Current behavior |
| --- | --- |
| Privileged loading | The documented split-mode systemd deployment uses a root loader to retain BPF programs and links. It gives an unprivileged worker the registration listener and selected runtime map descriptors. A private control channel coordinates hook detach and graceful shutdown |
| Socket and startup | Unix group restrictions, kernel peer credentials, and bounded requests protect enrollment. The launcher and OCI hook wait for a successful registration reply before running the workload |
| Containment | Managed enrollment uses a dedicated cgroup. The worker can use the retained `cgroup.kill` handle for configured response paths. Host administrators and the Linux kernel remain in the trust boundary |
| Software supply chain | The version-tag workflow publishes signed Linux release artifacts and build provenance. The supplied Kyverno rule verifies the project image from the expected source when installed |
| Console service | The Compose deployment separates React, Go API, and PostgreSQL. A shared deployment needs HTTPS at its ingress, protected tokens, backups, and retention suited to its evidence |
| Policy lifecycle | Policy authoring, versioning, and export are implemented. Rollback redeploys earlier files. Collector restart and workload re-enrollment or Pod recreation belong to the deployment workflow |
| Optional features | TLS audit depends on OpenSSL probe visibility. Accelerator observations depend on real devices and supported library symbols. Several Layer 8 scenarios need application instrumentation |

[Systemd service](deploy/agent-guardrail.service) · [Loader and worker](internal/daemon/supervisor_linux.go) · [Restricted worker handles](internal/kernel/worker_linux.go) · [Compose deployment](compose.console.yaml) · [Enterprise hardening](DESIGN.md#4-self-protection--enterprise-hardening)

### Limits and what a failure means

| Condition | Expected consequence |
| --- | --- |
| PostgreSQL or the console is unavailable | Live kernel enforcement still uses the collector’s installed maps. Imports and policy authoring need the console services |
| Registration map install or required DNS lookup fails | Enrollment returns an error. The SDK-free launcher or OCI hook cannot start the application through that enrollment |
| The event ring fills | A covered decision still takes effect. The collector can report dropped kernel observations |
| A process cannot inherit a standalone policy entry | The kernel attempts quarantine and increments a tracking-failure counter when available. The worker can attempt containment |
| A receipt has more observations or findings than the recorder can buffer | Recorder drops or omitted findings are recorded separately from kernel drops |
| Graceful shutdown or root exit closes the recording | The daemon drains and seals the available timeline and can mark an incomplete drain. An abrupt stop can lose in-memory evidence |
| The collector or hooks stop unexpectedly | Existing managed workloads can require re-enrollment or Pod recreation after recovery. A previously running console does not establish active enforcement |
| A receipt fails verification | The API refuses to index or render it as verified |
| A reviewer sees a valid signature and no reported loss | The signature establishes integrity of the signed content. Coverage still depends on the hooks, workload, time window, and configured adapters |

The registration socket accepts up to 32 concurrent handlers, with a 16 KiB request bound and five-second socket deadline. The console caps receipt imports at 16 MiB and policy profiles at 4 MiB. It separately limits concurrent receipt imports and verified receipt detail or download work. Linux cgroup and BPF validation remain distinct from these application limits. [Registration limits](internal/registration/server_linux.go) · [API limits](controlplane/main.go) · [Policy size limit](controlplane/policies.go) · [Coverage counters](internal/kernel/coverage_linux.go)

### Which environment can verify which claim

- **Native macOS** can exercise the console, API, PostgreSQL, policy creation and export, signature rejection, and review of signed fixtures. It does not run the Linux kernel enforcement path.
- **A supported Linux host or VM** can exercise the real eBPF hooks, managed standalone launcher, approved and denied operations, receipt signing, deployment and rollback. Use the [Linux test steps](README.md#check-both-enrollment-paths-on-linux) and the [signed incident demo](README.md#run-the-signed-network-incident-demo-on-linux).
- **A supported Kubernetes cluster** can exercise RuntimeClass selection, admission, OCI hook enrollment, Pod recreation, and how rollout behaves across nodes.
- **A Linux system with supported accelerator hardware** can validate physical device access and observed driver-library coverage. Test actual hardware behavior separately from fixtures and from observations of library calls.

For performance evidence, measure the same operation with and without Guardrail on the same test environment, report latency percentiles, and include available event-loss and tracking counters. The simulated Mac receipts verify the console’s evidence workflow. They do not measure Linux enforcement overhead or establish driver and cluster compatibility.

## Kernel and library call reference

Read this section alongside [the eight layers](#the-eight-layers). The tables distinguish the return from a Linux or library call, the return from the eBPF program attached to it, and the return from a Go function that processes the evidence. These are three different results. The code links identify the Guardrail functions implementing each step.

### How to read a return value

| Return or result | Who receives it | Meaning in Guardrail |
| --- | --- | --- |
| An LSM BPF hook returns `0` | Linux security path | This check did not deny the operation. Other checks or the operation itself can still fail |
| An LSM BPF hook returns `-EPERM` | Linux security path | Guardrail denied a covered operation. A conventional libc system-call wrapper surfaces it as `-1` with `errno=EPERM` |
| An LSM BPF hook returns the existing nonzero `ret` | Linux security path | The hook preserves an earlier BPF decision |
| A tracepoint, fexit, or probe program returns `0` | BPF attachment machinery | The observer finished. The original file I/O, OpenSSL, or accelerator function has its own return value |
| A ring reservation returns `NULL` | The BPF producer | There is no event slot available. The program can increment a recording loss counter and still return the same security verdict |
| A Go function returns `nil` or an error | Its Go caller | A step such as reading, decoding, recording, importing or saving succeeded or failed. This result arrives after any synchronous kernel decision |

[Linux BPF LSM behavior](https://docs.kernel.org/bpf/prog_lsm.html) · [Guardrail denial helper](bpf/guardrail.bpf.c#L92) · [Go event decoder](internal/audit/event.go#L73)

### Which APIs move policy and event data across the boundary

On the Go side, `cilium/ebpf` wraps Linux’s `bpf(2)` interface. For example, `BPF_MAP_CREATE` and `BPF_PROG_LOAD` create map and program handles, and `BPF_MAP_UPDATE_ELEM` writes map entries from user space. Inside a running hook, the C program calls BPF helpers instead. This is why the Go map method and `bpf_map_update_elem` appear in different parts of the same flow. [Linux BPF loading interface](https://docs.kernel.org/bpf/prog_lsm.html#loading) · [Guardrail policy map writes](internal/kernel/policy_linux.go#L16)

| API or helper | Inputs | Return and how Guardrail uses it |
| --- | --- | --- |
| `LoadAndAssign`, `link.AttachLSM`, `link.AttachTracing`, `Uprobe`, `Uretprobe`, `Kretprobe` | Embedded eBPF object, a kernel hook, or a library file and symbol | Go loads named programs and maps and gets a link and error for each attachment. The collector holds the links open while the hooks run. Required attach errors fail startup |
| Go map `Put` and `Update` | A map handle and typed key and value | Go gets an error if the map write fails. The collector writes dependencies such as permitted destinations before publishing the PID or cgroup entry. On failure it cleans up partially installed policy |
| `bpf_get_current_pid_tgid()`, `bpf_get_current_cgroup_id()` | Current task context | Return the packed thread-group and thread IDs, or the cgroup ID. The upper 32 bits of the first result identify the process in the host. Accelerator call pairing uses both halves to distinguish threads |
| `bpf_map_lookup_elem` | Kernel map and key | Returns a pointer to the value or `NULL` if absent. The hook consumes that pointer immediately. Go receives bytes only through an explicit map read or ring event |
| `bpf_map_update_elem`, `bpf_map_delete_elem` | Kernel map, key, and optionally value and flags | Return zero on success and a negative error on failure. A child insertion uses `BPF_NOEXIST`. An insertion failure can trigger quarantine and increment tracking failures |
| `BPF_CORE_READ`, `BPF_CORE_READ_INTO`, `BPF_CORE_READ_BITFIELD_PROBED` | A kernel-object pointer and field access | The value forms read a field such as `file->f_flags` or `sk_protocol`. The INTO form writes to the supplied destination and returns a read status. CO-RE adjusts field access to the target kernel’s BTF layout |
| `bpf_probe_read_kernel`, `bpf_probe_read_kernel_str` | Bounded destination, size, and kernel pointer | The fixed-size read returns zero or a negative error. The string read returns a positive copied length including the terminator, or a negative error. Examples include reading four basename bytes and copying a process name’s path |
| `bpf_probe_read_user` | Destination, size, user-space pointer | Returns zero on a successful copy and a negative error on failure. TLS and accelerator probes use it to copy only the bytes they need from the traced caller |
| `bpf_d_path` | Linux path object and bounded destination | A positive result provides a resolved path. When unavailable or unsuccessful, the file-open recorder falls back to a basename where available |
| `bpf_ktime_get_ns()`, `bpf_get_current_comm()` | Current kernel execution context, and a destination for the command name | Supply a monotonic timestamp and short command name. A monotonic timestamp orders events against the recording end on that host. It is not a wall-clock date |
| `bpf_ringbuf_reserve`, `bpf_ringbuf_submit`, `bpf_ringbuf_discard` | The ring, fixed record size, and a reserved slot | A reserve returns a writable slot or `NULL`. Submit publishes the filled slot. Discard abandons it, for example if the TLS buffer could not be read |
| Go `ringbuf.NewReader`, `ReadInto`, `Flush` | The ring map’s file descriptor, a reusable record, and a flush request from the collector | The library maps ring pages into user space and can wait for readiness via epoll. A successful read supplies `record.RawSample`. `ErrFlushed` marks a drain boundary for sealing completed recordings. The decoder checks the 608-byte size before interpreting fields |

A **file descriptor** is a handle that the OS gives a process. The collector can write maps and map the event ring because it holds the corresponding descriptors. The split loader passes selected runtime descriptors to the worker. The browser and PostgreSQL never receive those handles. The Go reader calls `audit.HandleRecord` and clears its reusable raw sample after the call. A full ring or a Go-side failure can reduce the evidence available for review. It cannot reverse a denial already returned to Linux. [Loader code](internal/kernel/kernel_linux.go) · [Worker handles](internal/kernel/worker_linux.go) · [Event producer](bpf/events.bpf.h) · [Go drain loop](internal/daemon/run_linux.go#L417) · [Linux ring buffer](https://docs.kernel.org/bpf/ringbuf.html) · [cilium/ebpf v0.16.0 ring reader](https://github.com/cilium/ebpf/blob/v0.16.0/ringbuf/reader.go)

```mermaid
sequenceDiagram
  participant A as Application
  participant K as Linux
  participant H as Guardrail BPF LSM hook
  participant R as Mapped BPF ring
  participant G as Go collector
  A->>K: Call openat on the protected file
  K->>H: Pass the resolved file and prior result
  H->>H: Check the workload identity and the file rule
  H->>R: Reserve and submit a denial record if space exists
  par Synchronous verdict
    H-->>K: Return negative EPERM
    K-->>A: Return the failure to the caller
  and Asynchronous evidence
    G->>R: Read the next available record
    R-->>G: Supply the binary record in RawSample
    G->>G: Decode the event and add it to the bounded receipt timeline
  end
```

### Layer 1 calls. Workload identity and process lifetime

| Call or hook | Arguments and return | How Guardrail handles it |
| --- | --- | --- |
| `getsockopt(SO_PEERCRED)` through `unix.GetsockoptUcred` | Takes the accepted Unix socket and returns kernel-supplied peer credentials or an error | Use the PID and UID for authorization. The standalone request’s JSON PID must match the kernel-provided peer PID |
| `getsockopt(SO_PEERPIDFD)` through `unix.GetsockoptInt`, or `pidfd_open` | Returns a process file descriptor or an error. The socket option binds it to the peer. The OCI path calls `pidfd_open` for the validated target PID | A normal socket enrollment may fall back when the socket option is unavailable. Managed SDK enrollment needs the verified peer handle |
| `poll(pidfd, ..., 0)` through `unix.Poll` | Returns a ready-descriptor count or error. Zero timeout means do not wait | A ready pidfd is used as process-exit evidence. The collector retries interrupted polls |
| `openat2`, `fstat`, `openat` | Resolve the workload cgroup, obtain the filesystem identity, and open its control files. Calls return handles or metadata with an error result | Verify the target scope, obtain the cgroup ID, and retain handles to `cgroup.kill` and `cgroup.events` |
| `tp_btf/sched_process_fork(parent, child)` | Supplies parent and child tasks. The BPF callback returns zero as an observation result | Read both task IDs. Copy a PID rule for an unmanaged child or rely on managed cgroup membership. Record `PROCESS_FORK` or a tracking failure |
| `tp_btf/sched_process_exec(task, old_pid, bprm)` | Supplies executable metadata. The callback returns zero | Read the executable name from `bprm->filename` and record `PROCESS_EXEC`. Policy still follows the process or group |
| `tp_btf/sched_process_exit(task)` | Supplies the exiting task. The callback returns zero | Remove its pending accelerator-thread state. At final process exit, record `PROCESS_EXIT`, evict the unmanaged PID entry, and close the capture window if the process is the registered root |
| `pidfd_send_signal` or write `1` to `cgroup.kill` | Requests termination via a verified process handle or the managed group’s control file. Go checks the error result | A response event records whether the request was made or failed. The worker uses `cgroup.events` to check whether the managed group is empty before retiring it |

[Socket credentials](internal/registration/peer_linux.go) · [Managed cgroups](internal/registration/cgroup_linux.go) · [Process hooks](bpf/guardrail.bpf.c#L184) · [Collector response](internal/registration/server_linux.go#L560)

### Layer 2 calls. File open, descriptor use, and I/O results

| Call or hook | What the BPF program receives or reads | Return and evidence |
| --- | --- | --- |
| Application `open` or `openat` → `lsm/file_open(file, ret)` | A resolved `struct file`. Read the dentry and basename, then inspect flags and file identity for capture | Return `-EPERM` for a covered denial. The C application receives a descriptor if its open succeeds, or `-1` and an error otherwise. Go maps the hook record to `FILE_OPEN` and `ALLOWED` or `BLOCKED_BY_KERNEL` |
| `lsm/file_permission(file, mask, ret)` | The existing file and requested read or write permissions | Recheck applicable rules. A denial becomes `FILE_ACCESS` with the rule identifier. An inherited descriptor can reach this hook without a new open |
| `lsm/mmap_file(file, reqprot, prot, flags, ret)` | File or null for an anonymous request, requested and effective protections, and map flags | Deny covered access to protected files. The same hook also feeds sensitivity rules and the Layer 8 anonymous-mapping observer |
| `fexit/vfs_read(file, buf, count, pos, result)` and `fexit/vfs_write(..., result)` | Observe the kernel function result after return. Extract the file identity and use `result` as transferred bytes when positive | A positive result becomes `FILE_READ` or `FILE_WRITE` with a byte count. Zero and negative results are skipped. The callback returns zero without changing the original I/O result and does not copy the file-data buffer |
| Linux `open(O_PATH)`, `fstat`, and optional `getxattr` in the loader | Go obtains a descriptor to pin a configured file, its metadata, and optional label bytes | The loader compiles a device-and-inode rule or aborts startup on invalid configuration. The runtime file hooks compare that identity in kernel maps |

A hook’s `ALLOWED` event means this hook found no denial. A positive VFS result is separate evidence that the covered I/O function returned a byte count. [File hooks and VFS observers](bpf/guardrail.bpf.c#L288) · [Descriptor and mapping checks](bpf/sensitivity.bpf.h#L329) · [File policy loader](internal/sensitivity/policy_linux.go) · [File event decoding](internal/audit/event.go#L91)

### Layer 3 calls. Socket destination and DNS

| Call or hook | Input and return | Handling |
| --- | --- | --- |
| `net.DefaultResolver.LookupNetIP(ctx, "ip", host)` | Returns resolved addresses or an error before enrollment | Bound and deduplicate the addresses, then install exact-address map keys. A failed lookup fails registration |
| Application `connect` → `lsm/socket_connect(sock, address, addrlen, ret)` | Linux supplies socket, address pointer and length, and earlier result. Guardrail reads `sa_family`, IP and port, and when needed the socket protocol | An address or service denial returns `-EPERM`. The allowed branch returns zero to Linux. The app’s actual `connect` result depends on the rest of the network stack |
| Application send → `lsm/socket_sendmsg(sock, msg, size, ret)` | Read `sock->sk` for the normal peer and `msg_name` for an explicit datagram destination, when present | Check applicable address, service, and sensitivity rules. A blocked send returns `-EPERM`. The Go reader decodes a base denial as `EGRESS_SEND` or a label-based denial as `SENSITIVE_EGRESS_SEND` |
| `bpf_ntohs` and Go `netip.AddrPortFrom` | The former converts the destination port from network byte order. The latter combines the decoded address and port | The ring carries IPv4 or IPv6 address bytes and a port. Go produces a readable endpoint such as `127.0.0.1:18081` |

Guardrail stores network decisions and destination metadata. The send hook does not copy socket payload bytes. [Address resolution](internal/policy/resolve.go) · [Connect hook](bpf/guardrail.bpf.c#L335) · [Send hook](bpf/sensitivity.bpf.h#L390) · [Network decoding](internal/audit/event.go#L114)

### Layer 4 calls. OpenSSL entry sampling and Go matching

These are public **OpenSSL C library functions** called in user space. Guardrail puts an eBPF **uprobe** at the function entry. The program can read the arguments because Linux captured them at that point. OpenSSL still executes its own write and returns to the application.

| OpenSSL function | Library result | Arguments Guardrail uses |
| --- | --- | --- |
| `int SSL_write(SSL *ssl, const void *buf, int num)` | A positive value is the number of bytes written to the TLS connection. A nonpositive value needs interpretation through `SSL_get_error` | Read `buf` and the signed requested length `num`. Skip a nonpositive requested length |
| `int SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t *written)` | Returns `1` on success or `0` on failure. OpenSSL supplies the completed byte count through `written` on success | Read `buf` and the unsigned requested length `num`. The probe does not read `written` or the library return |

The probe validates enrollment, caps the sample at 512 bytes, calls `bpf_probe_read_user`, and fills `payload_len`. If the memory read fails after reservation, it discards the slot and can increment the recording’s loss counter. Go checks the length, classifies the sample, clears the decoded data, and returns a receipt observation. The outer reader also clears its reused raw bytes. The built-in patterns run first, followed by custom literal or Go-regex rules from the runtime policy. The first match becomes `DLP_FINDING` / `ALERT` with a safe label. If no pattern matches, the HTTP/1.x path may emit only a recognized method with `TLS_WRITE` / `OBSERVED`. This audit path neither reads the later OpenSSL result nor blocks the write. [OpenSSL return values](https://docs.openssl.org/3.0/man3/SSL_write/#return-values) · [Probe setup](internal/kernel/kernel_linux.go#L185) · [Probe and copy](bpf/guardrail.bpf.c#L459) · [Go classifier](internal/audit/tls.go) · [Built-in and custom patterns](internal/policy/tls.go)

```mermaid
sequenceDiagram
  participant A as Enrolled application
  participant L as OpenSSL library
  participant K as eBPF entry probe
  participant R as Kernel ring
  participant G as Go TLS classifier
  A->>L: SSL_write_ex with buffer, length, and written pointer
  L->>K: Entry probe reads buffer pointer and requested length
  K->>R: Copy up to 512 bytes into the event
  par Library result
    L-->>A: Return OpenSSL status and completed bytes when successful
  and Audit result
    R-->>G: Deliver sample and metadata
    G->>G: Match text and clear buffer
    G->>G: Record the label without the matching bytes
  end
```

### Layer 5 calls. From the ring to the signed file

Layer 5 reuses the shared kernel capture mechanism. Its signing and persistence calls run in Go user space.

| API | Input and return | How Guardrail handles it |
| --- | --- | --- |
| Go map lookup for `recordings` and `StopRecording` | Reads the policy’s end time, dropped events, tracking failures, and any error | The collector records whether kernel counters were readable. Root exit or graceful service shutdown sets the end state |
| `ReadInto` and `Flush` | Read a ring record or return an error or drain marker | The daemon marks recordings ready for a drain and seals them at the next applicable boundary. It tracks incomplete drains separately |
| `Recorder.Record` and `RecordEvidence` | Accept decoded kernel metadata or validated evidence from the enrolled application | The recorder uses a mutex and bounded per-policy memory. Open recordings accumulate timeline entries. Application evidence remains marked with its source |
| `json.Marshal` and `sha256.Sum256` | Produce a compact JSON encoding and a 32-byte digest | Chain each entry through its sequence and previous hash. Use matching encoding during verification |
| `ed25519.Sign` and `ed25519.Verify` | Sign the body hash or verify its signature with a public key | Sign returns signature bytes. Verify returns true or false. Successful verification additionally requires a trusted signer and a valid timeline chain |
| `os.CreateTemp`, `Write`, `Sync`, and `os.Link` | Create a staged file, write and persist bytes, then publish the final filename | Check each Go error and sync the directory. Publishing a file with an existing name does not replace its contents. Keep buffered data for retry when sealing fails |

The signed artifact can be imported later through `POST /api/receipts`. The API verifies it and uses PostgreSQL `Begin`, `Exec`, and `Commit` to save the index and original bytes together. The HTTP response is an import result, separate from the original kernel verdict. See [the import and database flow](#from-signed-file-to-postgresql-and-the-browser). [Kernel counters](internal/kernel/policy_linux.go#L173) · [Drain boundary](internal/daemon/run_linux.go#L417) · [Recorder](internal/receipt/recorder.go) · [Signer and publication](internal/receipt/signer.go) · [Verifier](internal/receipt/replay.go) · [Database transaction](controlplane/store.go#L73)

### Layer 6 calls. Applying labels and authorizing a receiver

| Call or helper | Input and return | Handling |
| --- | --- | --- |
| `label_sensitive_read` on covered open, permission, and file-backed mapping paths | Takes a file and enrollment. Reads device and inode, direct tags, output tags, and eligible ancestor rules | No syscall return of its own. Its tag helper returns newly added bits and uses an atomic OR to combine tags in the per-policy map. Record `SENSITIVE_FILE_EXPOSURE` when new exposure is reported |
| `label_sensitive_output` on covered writes or shared mappings | Takes a regular-file output and current enrollment labels. Returns zero or `-EPERM` | Use the map to carry labels forward to other covered readers. An insertion or lookup failure that prevents required label preservation can deny the covered write |
| `label_sensitive_source` on a connect accepted by the applicable checks | Looks up the destination IPv4 address in the source-prefix map and adds its labels if a matching range exists | The helper observes the covered connection attempt and records added labels as `SENSITIVE_SOURCE_CONNECT`. It does not inspect the remote response |
| `sensitivity_egress` on connect and send | Takes a destination and the current policy’s tags. Uses the relevant IPv4 or IPv6 receiver prefix map. Returns zero or `-EPERM` | A receiver must cover every active label. Go decodes the event’s bitmask to names such as `customer_info` and records a denial with `sensitivity_receiver_allowlist` when available |

For example, `file_permission` can label an enrollment reading customer data. A later `socket_sendmsg` checks that enrollment’s latest labels even if the socket was opened earlier. The record carries the labels and destination, without tracing which data bytes were sent. [Sensitivity implementation](bpf/sensitivity.bpf.h) · [Label decoding and receipt actions](internal/audit/event.go#L127)

### Layer 7 calls. Device access, allocation, and zero-fill evidence

The kernel device gate and the GPU library observer are independent parts of this layer. Kernel checks can deny covered access to a managed device. Library probes observe the results of selected vendor calls.

| Kernel hook | What it sees | Return and recorded result |
| --- | --- | --- |
| `file_open`, `file_permission`, `mmap_file` | File or descriptor backing a character device | Read `file->f_inode->i_rdev`, extract the Linux device identity, and check profile membership. Each enforcing hook can return `-EPERM` |
| `file_ioctl`, optional `file_ioctl_compat` | Device file plus the numeric command | Apply the device gate and optionally record the command number. Guardrail does not parse the ioctl argument buffer |
| `file_receive` | File backing a received descriptor | Apply the gate before covered descriptor receipt. Go marks a denied device event as `GPU_DEVICE_ACCESS` with the operation |
| `kretprobe/dma_buf_export` | The result pointer from the kernel function | Ignore null and encoded error pointers. Capture size if the target’s BTF exposes it. The observation is an export event and does not by itself describe who subsequently accessed the buffer |

| User-space symbol | Inputs Guardrail saves | Return used by the probe |
| --- | --- | --- |
| CUDA `cuMemAlloc_v2`, optional `cuMemAllocManaged`, and HIP `hipMalloc` | Requested size and pointer to the caller’s output variable | On status zero, read the new allocation handle from the output variable using `bpf_probe_read_user` |
| CUDA `cuMemFree_v2` and HIP `hipFree` | Allocation handle | Status zero lets the tracker account for the free of that handle |
| CUDA `cuMemsetD8_v2`, optional `cuMemsetD32_v2`, and HIP `hipMemsetD8` | Handle, fill value, and count. The D32 adapter converts 32-bit elements to bytes and checks overflow | Status zero allows the observer to pass the fill metadata. A nonzero fill pattern does not establish a covering zero-fill |
| CUDA `cuLaunchKernel` and HIP `hipModuleLaunchKernel` | Operation and runtime identifier | Status zero counts an accepted submission for metrics. It does not establish that the GPU finished the work |
| Intel `zeMemAllocDevice` and `zeMemFree` | Allocation size and result slot, or the handle supplied to free | Uses zero status for successful allocation or free |
| AWS Neuron `nrt_tensor_allocate` and `nrt_tensor_free` | Tracks supported device allocation and captures the tensor handle from its slot before free | Allocation uses status zero. The observed free returns void, so the probe checks that the slot is cleared on return |
| Synapse `synDeviceMalloc` and `synDeviceFree` | Allocation size and output slot, or the device allocation address | Uses zero status for successful allocation or free |

The entry probe saves pending information in a map keyed by the full thread identity. The return probe pairs the call, checks the enrollment and result, and emits a GPU event using a few shared record fields for runtime, operation, profile, handle, and byte count. Go interprets those meanings only for GPU events. The tracker retains the handle for matching and emits observations such as `GPU_FREE_WITHOUT_OBSERVED_ZERO_FILL` or `GPU_ZERO_FILL_COVERAGE_UNAVAILABLE`. A successful fill call is evidence of a covered API operation. The observation does not establish physical erasure or isolation between future tenants. [Accelerator hooks and return probes](bpf/gpu.bpf.h) · [Symbol attachment](internal/kernel/gpu_linux.go) · [Go event normalization](internal/audit/gpu.go) · [Tracker](internal/gpu/tracker.go)

### Layer 8 calls. Requests, rule results, and evidence links

| Call or interface | Input and return | How the result reaches the reviewer |
| --- | --- | --- |
| `lsm/mmap_file(file, reqprot, prot, flags, ret)` for an anonymous mapping | A null file pointer and protection bits that include both write and execute are the observation trigger when Layer 8 is enabled. The callback preserves an existing denial. Otherwise it returns zero on this observation path | Go records `RWX_MAPPING_REQUEST` as `REQUESTED`. The detector can produce a memory-safety indicator. The hook did not observe an address returned by the user’s `mmap` call |
| `lsm/task_fix_setuid(next, previous, flags, ret)` | Read the old and proposed effective UID from kernel credential objects. Observe a change from nonzero to zero when prior checks permit the probe to run | The hook returns the prior `ret`. Go records a `PRIVILEGE_CHANGE_REQUEST`, so reviewers see the proposed transition without inferring that a privilege change occurred |
| Earlier layer hooks and Go decoders | Supply decoded connection, process, file, sensitivity, TLS-derived, and accelerator observations | Reuse the original action and its decision. A detector rule such as `SSRF_INDICATOR` stays separate from the kernel rule that denied the operation |
| SDK `record_security_signal(...)` → Unix socket JSON evidence | The collector validates a permitted signal category and any required opaque request ID or dependency tuple. The response is `recorded` or `error` | The timeline marks the report as application-supplied. A SQL adapter can report a query error with an opaque ID and the engine checks whether an earlier input report carries the same ID |
| `LoadAdvisories` → `ParseAdvisories` → Go map lookup | Load a local OSV JSON array and index explicit affected versions. Lookup uses exact ecosystem, package and version | The engine can produce `RUNTIME_DEPENDENCY_ADVISORY_MATCH` when an adapter reports a matching dependency. A Maven JAR filename alone supplies no transitive dependency evidence |
| Go `Engine.Observe` | A normalized observation and an observation time. Returns zero or more findings plus a count of omitted findings | Assign evidence IDs, retain a recent supporting event where available, and append findings to the signed timeline. The report resolves those IDs to final sequence numbers |
| Optional offline Ollama `POST /api/chat` | Sends selected categorical fields for already verified findings. Returns accepted rankings or an error | Triage recommendations are shown separately from signed evidence. They do not install policy or send a response to the workload |

SQL/NoSQL, application authorization, and reported dependency loads use structured application evidence. This implementation does not automatically hook a JDBC driver, decode database wire traffic, or inspect JVM class loading. Kernel observations can support a finding, and the application supplies the context it alone can evaluate. [Layer 8 BPF observers](bpf/layer8.bpf.h) · [Application signals](internal/runtimefindings/signal.go) · [Advisory matching](internal/runtimefindings/advisory.go) · [Go detector](internal/runtimefindings/engine.go) · [Report generation](internal/receipt/layer8.go) · [Offline ranking](internal/runtimefindings/triage.go)

### Worked example. Follow one denied connection through all result types

1. A workload calls `connect` to `127.0.0.1:18081`. Linux puts the requested address and port in the context of `lsm/socket_connect`.
2. The eBPF program finds the enrolled cgroup or PID. It looks up the policy’s permitted services and sees that the example only allows TCP `18080`. It tries to submit a ring record with the address, port, policy ID, process ID, and service-denial rule.
3. The hook returns `-EPERM` to Linux. At the application boundary, a conventional C caller gets a failed `connect` with `errno=EPERM`. That happens without waiting for Go or PostgreSQL.
4. Go later reads the binary record through `ReadInto`. It decodes `EGRESS_CONNECT`, `BLOCKED_BY_KERNEL`, and `egress_service_allowlist`. If a recent external-input event was reported, Layer 8 may add a finding with a link to the denial and a link to that supporting context.
5. At the end of the capture window, the Go daemon drains available events and seals the JSON. Later, an operator imports it. The console API verifies the chain and signer before storing the summary and original file in PostgreSQL. The reviewer can download the signed original independently of the redacted view.

A returned `EPERM` establishes the application saw a denial from the OS. A matching signed event supplies the observed reason and policy context. If the event was dropped, the application can still receive `EPERM`, but the reviewer may have only the loss counter or separate application evidence. [Lab walkthrough](README.md#run-the-signed-network-incident-demo-on-linux) · [Kernel event construction](bpf/guardrail.bpf.c#L335) · [Go event mapping](internal/audit/event.go#L114)

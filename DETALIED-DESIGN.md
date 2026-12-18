# Guardrail detailed design

Guardrail discovers and enrolls workloads on Linux hosts and Kubernetes nodes, then applies the active profile to covered executable, file, network, privilege, process memory, and device operations from the workload and its descendants. The collector reports live outcomes, signs periodic checkpoints during eligible recordings, and seals a final receipt when recording ends. The console verifies this evidence and links it to incidents and workload context.

This guide follows a customer-support agent through the system. The agent runs under a dedicated Linux account. It may call an approved HTTPS service. An explicit file rule protects `/srv/app/.env`, and the egress policy restricts where the agent can send labeled customer data. A reviewer later opens the signed record and checks the policy and the kernel’s decision. The paths, IDs, and addresses below are examples.

## Reading map

| Start here | What you will learn |
| --- | --- |
| [System boundaries](#system-boundaries) | What runs on Linux, what runs on the Mac, and where data lives |
| [UI, registration, collector, and launcher](#ui-registration-collector-and-launcher) | What each piece does and what to start on a fresh Linux host |
| [Policy and enrollment](#policy-and-enrollment) | How a saved policy becomes an active kernel rule |
| [Live policy rollout](#live-policy-rollout) | How assigned collectors poll for revisions, apply switches, and report status |
| [Inside the Linux kernel](#inside-the-linux-kernel) | How eBPF reads fields, makes a decision, and publishes an event |
| [Audit ring intake and sealing](#audit-ring-intake-and-sealing) | How the kernel ring, Go queue, and recorder handle pressure |
| [Agent evidence and operations APIs](#agent-evidence-and-operations-apis) | How run history, decisions, replay, and incident verification use the archive |
| [Security features](#security-features) | The purpose, APIs, state, examples, and limits of each feature |
| [From signed file to PostgreSQL and the browser](#from-signed-file-to-postgresql-and-the-browser) | Import, verification, storage, search, and review |
| [Assignments, promotion, and emergency controls](#assignments-promotion-and-emergency-controls) | How distinct workload profiles, staged rollout, exceptions, and quarantine work |
| [Live evidence and integrations](#live-evidence-and-integrations) | How checkpoints, live signals, process attribution, trace correlation, and exports fit together |
| [Fleet administration and delivery health](#fleet-administration-and-delivery-health) | How access, audit, pagination, and collector health work |
| [Operations and failure behavior](#operations-and-failure-behavior) | Limits, shutdown, rollout, and what still needs live testing |
| [Kernel and library call reference](#kernel-and-library-call-reference) | Exact hooks, library symbols, return values, and the kernel-to-Go handoff |

## System boundaries

**Kernel space** is where Linux manages files, processes, devices, and sockets. Guardrail loads small eBPF programs there. A **hook** is an existing place where Linux calls a program to check or observe an operation. **User space** is where the Go collector, API, database, browser, and agent run. The collector reads events and signs evidence. The API and browser help operators manage policy files and review evidence.

| Component | Location | Responsibility |
| --- | --- | --- |
| Agent, tool, or MCP service | Linux user space | Does work and optionally reports structured application evidence |
| eBPF programs and maps | Linux kernel | Select the workload policy, make covered decisions, and enqueue binary events |
| Go loader and worker | Linux user space | Load hooks, enroll workloads, install map entries, read events, and seal receipts |
| Receipt directory and outbox | Linux filesystem | Hold signed checkpoints, final receipts, signing material, and private retry files |
| React and Go control-plane API | Separate user-space services | Author policy, serve assigned revisions, show collector status, and verify imported receipts |
| PostgreSQL | Separate service | Holds policy and fleet state, collector reports, signed evidence, incident groups, and integration delivery state |
| HTTPS and AI / MCP gateway | Linux user space | Verifies configured hostnames and authorizes supported provider, model, server, tool, and SaaS requests |
| Observability services | Bundled or external | Collect metrics, receive and forward telemetry, and open investigation dashboards |

The console can run on macOS. The enforcement path runs on a supported Linux host or Linux guest. See the deployment commands and prerequisites for [Linux](README.md#build-and-run) and the [macOS console](README.md#run-directly-on-macos-without-docker).

```mermaid
flowchart LR
  Operator["Operator or reviewer"] --> UI["React console"]
  UI <-->|"HTTP API"| API["Go console API"]
  API <-->|"SQL"| DB[("PostgreSQL")]
  API -->|"Download policy files for manual deployment"| Operator
  Operator -->|"Install exported files when using local policy"| Collector["Linux collector on Host A"]
  Collector <-->|"Poll profile and report applied revision"| API
  Other["Linux collector on Host B"] <-->|"Poll its assigned profile and report status"| API
  Workload["Enrolled Linux workload"] -->|"File, network, or device operation"| Hooks["eBPF hooks"]
  Collector -->|"Install rules"| Maps["Kernel maps"]
  Maps --> Hooks
  Hooks -->|"Binary event"| Ring["Kernel event ring"]
  Ring -->|"Go ring reader"| Collector
  Workload -->|"Explicit enrollment or optional application evidence"| Collector
  Collector -->|"Seal signed JSON"| Files["Local receipt directory"]
  Files -->|"Managed retry outbox or manual import"| API
  Collector -->|"Redacted live denials and Monitor counts"| API
  API -->|"Metrics and incident exports"| Integrations["Bundled or external observability"]
  Other -->|"Seal and deliver its own evidence"| API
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
  O->>C: Save egress rules and enroll a UID on this collector
  C->>D: Store the revision and collector assignment
  L->>C: Fetch the assigned revision with collector credentials
  C-->>L: Return the profile and revision digest
  L->>K: Publish automatic UID scope and egress rules
  L->>C: Report the active revision
  W->>K: Attempt an unapproved connection
  K->>K: Match the caller's host UID
  K-->>W: Deny the connection
  K-->>L: Publish the denial through the ring
  opt Signed checkpoint during a running session
    L->>F: Sign cumulative checkpoint with predecessor digest
    L->>C: Deliver checkpoint if automatic delivery is enabled
  end
  L->>F: Sign the final receipt when recording ends
  alt Automatic delivery enabled
    L->>C: Upload from the private outbox
  else Manual import
    O->>C: Import the signed receipt
  end
  C->>C: Verify the signature and event chain
  C->>D: Store the summary and exact file bytes
  O->>C: Review the kernel denial and its evidence
  C->>D: Load the signed artifact
  C-->>O: Show the verified report and offer the original download
```

Linux enforcement uses local kernel state. A connected collector talks to the API for assigned profiles and status. A collector started with local policy files enforces those files. Both modes write receipts to local storage. A signed artifact enters PostgreSQL after verification of a manual import or an authenticated collector upload. [Collector startup](internal/daemon/run_linux.go) · [API routes](controlplane/internal/server/routes.go) · [Policy deployment](README.md#author-and-deploy-a-policy-profile)

## UI, registration, collector, and launcher

| Piece | What it does | How it connects |
| --- | --- | --- |
| **UI** | The browser console where operators edit policies, check collector status, and review imported receipts | The UI sends requests to the Go control-plane API. Saving a revision makes it available to collectors assigned to that profile |
| **Registration** | The step that establishes an identity or permission. The console registers a collector, while the Linux collector authorizes explicit workload enrollment | **Register collector** creates a credential for one collector and assigns it a default profile. Published workload assignments can select other profiles on the same collector. The profile's `registration.json` supplies UID principals and egress permissions. An explicitly enrolled workload is authenticated through the collector's local Unix socket |
| **Collector** | The long-running `agent-guardrail` process on a Linux host. It loads eBPF, applies policy, and records live observations | It fetches the assigned profile or reads root-owned local files, applies rules to the host kernel, and writes signed receipts locally. A connected collector reports its hostname and active revision. The control plane assigns a stable per-hostname number to each registration, displayed as `hostname-1`, `hostname-2`, and so on. The operator can set a separate display name. The collector ID identifies the credential and policy assignment |
| **Launcher** | The optional `agent-guardrail -enroll-exec` command run as the workload's Linux account | It connects to the local collector socket, waits for the collector to enroll its PID, then replaces itself with the workload in the same PID. This covers the workload and its children |

```mermaid
flowchart LR
  UI["Guardrail UI"] -->|"Save profile or register a collector"| API["Control-plane API"]
  API -->|"Return credential once"| Operator["Operator"]
  Operator -->|"Install credential on the Linux host"| Collector["Linux collector"]
  Collector <-->|"Fetch assigned profile and report active revision"| API
  Files["Local runtime.json and registration.json"] -->|"Alternative policy source"| Collector
  Collector -->|"Publish selected UID, PID, or cgroup policy"| Kernel["Linux eBPF hooks"]
  Launcher["Optional launcher"] -->|"Explicit enrollment over local Unix socket"| Collector
  Launcher -->|"Exec workload in the enrolled PID"| Workload["Workload"]
  Workload -->|"Covered file and network operations"| Kernel
```

For **every process under UID `501`**, select the host’s collector under **Workloads → Enroll workload**, add `501` in **Enroll by UID**, and save the UID list. In local-file mode, set `monitor_uids` in `runtime.json`. Once the collector applies the selection, the kernel identifies those processes on their next covered operation. The workload starts normally. Automatic monitoring uses the UID selection even when there is no matching Egress principal. While Egress enforcement is on, an empty grant blocks covered non-loopback traffic.

For **one workload and its children**, leave its UID out of automatic monitoring if you want to avoid covering unrelated processes under that account. Authorize the UID in **Network egress** or in local `registration.json`. Start the collector and then start the workload through the launcher. The collector checks the launcher's actual Linux PID and UID and installs the policy before returning a successful enrollment response.

On a **fresh Linux host**, the collector must be started once in either mode. For live UI management, register the collector, use its credential to start it, and wait for **Active revision** to match **Latest revision**. For local-file operation, start the collector with the local policies. Use the signed Linux package and `guardrail enroll` for packaged startup, or use the manual command for an unpackaged deployment. The UI can review signed artifacts imported from local-file collectors. [Fresh-host setup](README.md#build-and-run) · [Collector registration](README.md#connect-a-linux-collector-to-the-console) · [Launcher implementation](internal/registration/launch_linux.go)

## Policy and enrollment

### Keep the identifiers straight

| Identifier | Who supplies it | What it identifies |
| --- | --- | --- |
| Host Unix UID | Linux | A local account selected for automatic monitoring or authenticated during explicit registration |
| Kubernetes profile UID | Guardrail administrator | The registration profile the collector uses for its enrolled Kubernetes containers |
| Session ID | Standalone client or collector | A reporting label. A standalone client can reuse it, and the collector supplies it for Kubernetes |
| Policy ID | Collector | The internal ID for one enrollment. Kernel allowlists and the recorder use it to keep enrollments separate |
| Host PID and cgroup ID | Linux | A process and a Linux process group. Managed hooks use the enrolled cgroup to pick a policy |
| Container ID | OCI runtime | A container identity validated against its host scope and recorded in the receipt |
| Receipt ID and profile revision | Collector and console API, respectively | One sealed run and one saved version of an authored policy |
| Collector ID | Console API | One collector credential and its assigned profile and reported status |

For Kubernetes, an administrator can enter `2000` in both **Kubernetes profile UID** and **Registration principals → Unix UID**. The collector uses that row’s destinations and services. A Pod may run as UID `10001` inside the container while the collector still uses profile `2000`. The OCI container ID identifies the container for reporting, and its cgroup selects enforcement. This implementation uses one Kubernetes profile UID per collector. [Container registration](internal/registration/oci_linux.go) · [Policy types](internal/policy/runtime.go)

### Author, export, and deploy

The console stores named profiles as immutable revisions. **Workloads → Enrollment settings** configures profile-wide monitoring, cgroup roots, and AI discovery. **Workloads → Enroll workload** manages collector-specific UID and PID enrollment. **Workloads → Discovered agents** shows each reported root, collector, and applied profile revision. **Collectors** manages registrations and rollout status. **Network egress** assigns destinations and services to UID principals in the profile. **Save revision** publishes the complete profile draft, with each layer switch stored in `runtime.json`. **Save UID list** changes only the selected collector’s UID revision. The API validates both inputs. The collector resolves the host's own paths, interfaces to runtime libraries, cgroups, and devices. For manual file deployment, explicit daemon flags take precedence over matching JSON fields.

| File | Example input | Who consumes it |
| --- | --- | --- |
| `registration.json` | UID `1000` may request `api.example.com` using `tcp:443` | The registration server |
| `runtime.json` | Cgroup roots, Kubernetes UID, `disabled_layers`, TLS patterns, and receipt directory. Local-file collectors can also use `monitor_uids` | Collector startup and live rollout |
| `sensitivity.json` | Deny a secret file and label a customer file | The Linux sensitivity loader |
| `gpu.json` | Manage a device and permit a chosen UID to open it | The Linux accelerator loader |
| `osv.json` | Exported snapshot of exact affected package versions | Runtime findings, loaded from the bundle or a local file |
| `profile.json` | A bundle containing the saved sections | The operator for export and review |

The API accepts the saved base revision as an optimistic lock. A stale edit returns HTTP 409. For a console-managed rollback, submit the desired earlier policy contents as a new revision. For a local-file rollback, deploy an earlier export and restart the collector through its host deployment process. [Policy API](controlplane/internal/server/policies.go) · [Host file loader](internal/policy/root_file_linux.go)

### Policy as code submission and review

CI sends an exact Git commit, the previous staged commit, the current policy base revision, and a JSON document. The authorized repository identity comes from control-plane configuration. The API validates the document and stages it in PostgreSQL. Collectors continue polling the published profile through the normal delivery API.

```mermaid
sequenceDiagram
  participant G as Git and CI
  participant A as Guardrail API
  participant F as Configured HTTPS list
  participant D as PostgreSQL
  actor O as Operator
  participant L as Linux collector
  A->>F: Fetch and validate the list periodically
  A->>D: Save valid snapshot and digest
  G->>A: Read published base and staged commit
  G->>A: Submit committed source for staging
  A->>D: Check base and previous commit under the profile lock
  O->>A: Open Git candidate review
  A->>D: Read staged source and valid list snapshots
  A-->>O: Compiled profile, diff inputs, and provenance
  O->>A: Publish the reviewed fingerprint to selected canaries
  A->>D: Recompile and verify fingerprint, then write revision
  L->>A: Poll desired revision and report applied status
  O->>A: Promote acknowledged revision or roll back
```

Each profile’s immutable revision keeps the repository, commit, feed digests, and explicit deny sources. If CI replaces the source or a feed changes between preview and publish, the candidate fingerprint changes and the publication returns HTTP 409. External list failures preserve the last valid snapshot. A weak or missing list cannot silently replace a validated list with an empty one.

The collector compiles explicit denies into its profile-specific BPF prefix map. Network connect and send hooks evaluate the destination against that map before granting an allowlist match or a network exception. They report the explicit-deny rule on matching operations. The console can resolve the matching prefix and source from the relevant policy revision. [Git policy API](controlplane/internal/server/policy_code.go) · [Git policy compiler](controlplane/internal/policyconfig/compile.go) · [External list refresh](controlplane/internal/server/policy_code_feeds.go)

### Live policy rollout

The operator registers a collector against its default profile. PostgreSQL stores its generated ID, token digest, assignments, and latest status. The plaintext token is shown when it is created. The Linux host stores it with the endpoint and ID in a root-owned JSON file with mode `0600` and starts in root mode using `-collector-config`. Each collector uses its own credential even when several collectors share a profile. Use reachable HTTPS between separate hosts. An HTTP loopback endpoint is available for local development. [Credential handling](controlplane/internal/server/collectors.go) · [Collector config and polling](internal/deployment/poll.go)

```mermaid
sequenceDiagram
  actor O as Operator
  participant U as React
  participant A as Go API
  participant D as PostgreSQL
  participant L as Linux collector
  participant K as Linux hooks and maps
  O->>U: Edit the approved destinations for a profile
  U->>A: PUT policy with base revision
  A->>A: Authorize operator and validate the bundle
  A->>D: Lock this profile name and check latest revision
  alt Revision is current
    A->>D: Save and commit the new revision
    A-->>U: Saved revision and SHA-256
    L->>A: Poll assigned policy with collector bearer and If-None-Match
    A->>D: Read the latest revision for the assignment
    A-->>L: Return the revision, digest, and bundle bytes
    L->>L: Verify digest and stage host-specific changes
    alt Revision applies
      L->>K: Publish policy snapshots and hook controls
      L->>A: Report new active revision
    else Revision fails
      L->>A: Report prior active revision and apply error
    end
    U->>A: Read desired revision and reported collector status
    A-->>U: Active revision, latest revision, status, and error
  else Another edit already won
    A-->>U: Return HTTP 409
  end
```

The initial fetch loads the policy before attaching hooks. The poller uses a staggered initial check-in and approximately 30-second jittered polls. The ETag identifies the profile revision and the collector’s UID revision. A 304 leaves both selections in effect, and the collector still reports both active revisions. A rejected update leaves the last applied policy in effect and can be retried at a later poll. The UI considers a collector online when it has reported status in the last two minutes. The active revisions and apply error show the deployment result. A record with active profile revision 0 has yet to report an applied profile. [Collector status API](controlplane/internal/server/collectors.go) · [Revision apply](internal/daemon/deployment_linux.go)

The deployment path uses map-in-map snapshots for automatic UID membership, explicit egress grants, file and sensitivity rules, and accelerator policy. File and egress enforcement flags travel with the sensitivity snapshot. TLS audit updates stage probe links before switching the active slot. Accelerator probes are scoped to a generation so stale observations cannot trigger a response under a newer policy. Signed receipt capture and Runtime findings processing use live recorder settings. Paused rules stay in the profile, and enabling the layer republishes its configured behavior. [Layer effects](DESIGN.md#live-rollout-and-feature-switches) · [UID maps](internal/kernel/policy_linux.go) · [Audit slots](internal/kernel/audit_linux.go) · [Accelerator staging](internal/kernel/gpu_update_linux.go)

#### Per-workload profiles

A collector stores one slot per active named profile revision. Workloads sharing that revision share its rules and applicable probe links. A rollout stages replacement slots, verifies enrollment identities again, and publishes the routing map in one step. Slot epochs keep in-flight lookups from reading replacement rules after a numeric slot is reused. Kernel policy selection falls back to the collector default when a workload has no assignment. [Workload rollout](internal/daemon/workload_rollout_linux.go) · [Slot publication](internal/kernel/sensitivity_linux.go)

```mermaid
sequenceDiagram
  actor O as Operator
  participant A as Control plane
  participant C as Linux collector
  participant K as Linux maps
  participant W as Launcher or OCI hook
  O->>A: Publish an assignment revision
  C->>A: Fetch desired selectors and named profile digests
  C->>A: Fetch and verify changed profile bytes
  C->>K: Stage rules in unused slots
  C->>K: Replace routes for verified running workloads
  W->>C: Enroll before workload execution
  C->>C: Verify cgroup and select the staged profile
  C->>K: Install the workload route and enrollment
  C-->>W: Acknowledge protection
  C->>A: Report applied profile and revision
```

Assignment publication and collector acknowledgement use separate revisions. The console shows pending assignments alongside the last reported profile. Signed receipts include the scoped revision at enrollment and record subsequent profile changes. [Assignment API](controlplane/internal/server/workload_profile_candidates.go) · [Admission](internal/registration/workload_policy_linux.go) · [Signed profile metadata](internal/receipt/workload_capture.go)

### Enroll the workload before it runs tools

Automatic UID monitoring installs a membership for each selected host UID. When a process triggers a hook, the hook reads the caller's UID from Linux and uses that membership. Existing and new processes participate without contacting the socket. For explicit enrollment, the socket defaults to `/run/agent-guardrail/agent.sock`. The server verifies the peer's credentials and uses a **pidfd** to tie liveness checks to one process instance. Cgroup enrollment requires verified process identity and cgroup v2. [Socket server](internal/registration/server_linux.go) · [Peer credentials](internal/registration/peer_linux.go) · [Managed cgroup checks](internal/registration/cgroup_linux.go)

| Entry path | Before the workload proceeds |
| --- | --- |
| Automatic host UID | The collector publishes selected UIDs. Hooks pick up existing and new processes on covered operations. Fork tracking preserves inherited membership while the selection is active |
| Python SDK | The application calls the SDK before starting child tools. The daemon validates the submitted PID against the socket peer, authorizes the peer UID, resolves approved destinations, and installs the enrollment |
| Standalone launcher | `-enroll-exec` uses the workload’s Unix account, waits for protection, and replaces itself through `exec`. The application keeps the same PID and cgroup |
| Kubernetes OCI hook | A configured containerd RuntimeClass uses a host `createRuntime` hook while container init waits. The daemon requires a host root peer, checks the target process and container scope, and uses the administrator’s Kubernetes profile. Successful enrollment releases the startup gate |

The Kubernetes setup targets rootful containerd with runc and systemd-managed cgroup v2 scopes. A Pod can select the RuntimeClass directly. The optional Kyverno policy selects it for labeled Pods in administrator-approved namespaces. An optional NRI plugin installs the same hook for labeled Pods in its configured namespaces on dedicated nodes. Both startup paths enroll new container starts. The optional in-place reconciler verifies the API Pod UID, runc container ID and init start time, and opens the existing cgroup before publishing policy. The read-only coverage report joins Kubernetes Pod and container identities with live collector state and publishes separately from policy acknowledgements. [Python SDK](guardrail_sdk.py) · [SDK-free launch](internal/registration/launch_linux.go) · [RuntimeClass and admission files](deploy/kubernetes)

```mermaid
sequenceDiagram
  participant C as Linux collector
  participant M as UID and egress maps
  participant W as Existing or new process under UID 501
  participant K as Linux eBPF hook
  C->>M: Publish UID 501 membership and applicable grants
  W->>K: Perform a covered file or network operation
  K->>K: Read caller UID from the kernel
  K->>M: Look up UID membership and policy
  M-->>K: Return active rules
  K-->>W: Allow normal kernel checks or deny the operation
  W->>K: Fork a child
  K->>M: Track inherited UID membership for the child
```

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
| `tracked_pids` | Host thread-group ID | Session label, internal policy ID, GPU profile, service and managed flags | Initially 10,240 with bounded live growth |
| `monitored_uids` | Active snapshot slot, then host UID | Automatic enrollment membership and active policy ID | 1,024 UIDs |
| `inherited_uid_pids` | Child thread-group ID | Original monitored UID and membership identity | Initially 10,240 with bounded live growth |
| `managed_cgroups` | Cgroup ID | Policy selection for a managed group | Initially 1,024, with bounded live growth |
| `allowed_egress` | Prefix length, address-set ID, address family, IP bytes | Longest-prefix match for an allowed IP address or CIDR | Initially 4,096, with bounded live growth |
| `egress_set_refs` | Policy ID | Active reference to an immutable normalized address set | 10,240–65,536, selected at startup |
| `allowed_services` | Policy ID | Fixed array of up to 16 encoded protocol and port pairs | 10,240 policy entries |
| `explicit_egress` | Active snapshot slot, then policy ID and rule key | Revised grants and revocation for live explicit enrollments | 10,369 entries per snapshot |
| `quarantined_sessions` | Policy ID | Quarantine marker for covered operations | 10,240 |
| `recordings` | Policy ID | Enrolled root PID, end time, event drops and process tracking failures | 10,240 |
| `sensitivity_rules` | Active snapshot slot, then typed prefix | Feature switches, file and directory identities, IPv4 and IPv6 receivers, and IPv4 sources | 6,145 rules and settings entries per snapshot |
| `tagged_outputs` | Filesystem device and inode | Accumulated output labels | 65,536 |
| `session_sensitivity` | Enrollment state ID | Combined sensitivity labels and state | 10,240 |
| `gpu_policy` | Active snapshot slot, then rule kind, UID, and device | Live device gates, profile flags, and probe generation | 9,217 entries per snapshot |
| `gpu_majors`, `gpu_devices`, `gpu_profiles`, `gpu_sessions` | Device major, profile and device, profile, or enrollment state ID | Static device rules and enrollment device state | 4,096, 4,096, 1,024, and 10,240 respectively |
| `audit_controls` | Slot zero | Live TLS and Runtime findings flags and the selected TLS probe slot | 1 |
| `accel_pending_calls` | Calling thread identity | Device-library call arguments and pairing state | 10,240 |
| `events` | Queue, with no lookup key | Fixed-size event records | 4–32 MiB, sized at startup from host and cgroup headroom |

The shared event is **616 bytes**. It contains an event type, monotonic timestamp, process and enrollment identifiers, parent PID for fork events, short command name, enforcement rule, monitor version, and type-specific fields. The 512-byte data area carries one type-specific value such as a path or a TLS sample. File events can carry inode, device, and I/O byte counts. Network events carry destination address and port. The collector reads scalars in the kernel’s native byte order and interprets IP bytes as network addresses. [Event wire layout](bpf/events.bpf.h) · [Go decoder](internal/audit/event.go) · [Sensitivity maps](bpf/sensitivity.bpf.h) · [Accelerator maps](bpf/gpu.bpf.h)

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

`ringbuf.Reader.ReadInto` reads the next binary record. The decoder checks its size, decodes the matching Go struct, and converts numeric event IDs into named actions and outcomes. For example, a socket denial becomes an `EGRESS_CONNECT` observation with `BLOCKED_BY_KERNEL`, a destination, and a rule such as `egress_service_allowlist`. The event reader clears its reusable raw sample after processing. The collector can write redacted audit messages and send the decoded observation to the in-memory recorder, GPU tracker, and Runtime findings rule engine as appropriate. [Ring reader](internal/daemon/run_linux.go) · [Event decoder](internal/audit/event.go)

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

<a name="the-eight-layers"></a>

## Security features

The console uses the names below. Runtime configuration and evidence metadata use the [numeric feature IDs](DESIGN.md#what-the-features-address).

<a name="layer-1-process-and-workload-containment"></a>

### Workload enrollment

**What it does.** Keep the rule attached when an enrolled program starts a child, starts another thread, or replaces its executable. With managed enrollment, the cgroup is the group of processes sharing the policy.

**APIs and extracted fields.** `sched_process_fork` gives the kernel program parent and child task pointers. It reads their thread-group IDs. An unmanaged child process gets an inherited entry through `bpf_map_update_elem` with `BPF_NOEXIST`. A managed child is covered by its cgroup. Threads in the same process already share the process lookup. `sched_process_exec` reads the executable name from `linux_binprm`. `sched_process_exit` observes final process exit, removes the unmanaged process entry, and marks the recording end when the root exits.

**Memory and failure.** The PID and cgroup maps hold active scope. The Go server keeps active policies and pidfds in memory and reaps finished enrollments. If inheriting a standalone child’s policy fails, the hook attempts to mark the policy quarantined, increments the tracking-failure counter when available, and emits an observation when possible. The collector can also read counters and request containment. For managed groups the collector can write to the retained `cgroup.kill` handle. Standalone termination targets the verified root. Managed policy remains until the group empties during normal reaping.

**Example.** An explicitly enrolled agent starts `cat`. The child uses the same workload policy when it opens a file. Explicit enrollment scopes coverage to that process tree or cgroup. With automatic UID monitoring, an unrelated process under the selected UID is covered too. Explicit recording normally ends with the enrolled root. An automatic UID recording can end when a policy revision replaces its grants or removes its membership, or when the collector shuts down. [Process hooks](bpf/guardrail.bpf.c) · [Registration lifecycle](internal/registration/server_linux.go) · [Cgroup containment](internal/registration/cgroup_linux.go)

<a name="layer-2-filesystem-data-loss-prevention"></a>

### File protection

**What it does.** Deny covered access to standard OpenSSH host private keys, the Debian/Ubuntu snakeoil TLS private key, the collector’s signing key, and explicitly protected files or directories. Protect individual `.env` files by adding an explicit deny rule.

**APIs and extracted fields.** `lsm/file_open` checks the resolved file’s inode and filesystem device against default and explicit rules and can inspect up to 32 ancestor directories. `bpf_d_path` attempts to produce an audit path when supported by the hook and recording context, with basename fallback. The displayed path can therefore be less detailed than the information used for the decision. `lsm/file_permission` and `lsm/mmap_file` recheck covered descriptor I/O and mappings. `fexit/vfs_read` and `fexit/vfs_write` record positive transfer lengths on covered calls.

**Operation rules.** Use `deny_operations` to select read, write, create, delete, rename, or link. The file hooks recheck reads, writes, truncation, and shared writable mappings where applicable. Creation and deletion use inode hooks. Rename checks source and destination, and replacing a destination also checks Delete. Hard-link creation checks source and destination. Symlink creation checks the new link path. Directory rules follow the ancestor walk within a mount, with conservative denial for operation rules beyond that walk. [Operation rules and examples](README.md#make-a-workload-directory-read-only)

**Memory and behavior.** The Go sensitivity loader resolves an operator path to a device and inode, pins the object with an open descriptor, and installs typed rules into the active sensitivity snapshot. A file-identity rule follows the same object across hard links and renames. A replacement file at the same path has a new identity. Change and reload the relevant sensitivity policy for that replacement unless a protected directory already covers it. Reload the policy or restart the collector after rotating a default key. Turning off File protection pauses the file gate and file observations while leaving Sensitive data egress independent.

**Example.** The following explicit rule denies the enrolled agent’s open of `/srv/app/.env` with `EPERM`. The receipt can report `protected_file`. The rule follows the same inode across renames.

```json
{
  "paths": [
    { "path": "/srv/app/.env", "deny_access": true }
  ]
}
```

Enter this under **Policies → File protection → File protection JSON**. Use **Sensitive data egress** to set path labels and network rules. Each tab has its own switch and clear action. If the same path has a denial and labels, the editor combines them in `sensitivity.json` when saving. The file must exist on the collector host when the policy loads. Already mapped bytes and data already copied into process memory remain outside the covered file operations. [File hooks](bpf/guardrail.bpf.c) · [File permission hooks](bpf/sensitivity.bpf.h) · [Identity loader](internal/sensitivity/policy_linux.go)

<a name="layer-3-network-egress"></a>

### Network egress

**What it does.** Limit which network destinations an enrolled workload may connect to. Operators can optionally narrow the allowed TCP and UDP ports. An address allowlist describes where the workload may connect. It does not express what operation the remote server should accept.

**APIs and extracted fields.** Go resolves approved hostnames at enrollment or when staging changed automatic UID grants. It accepts valid IP literals and bounds the number of configured and resolved addresses. `lsm/socket_connect` reads the address family, IP, port, and protocol when service rules apply. `lsm/socket_sendmsg` reads the connected peer or explicit datagram destination. Base address checks on covered sends apply to automatic UID, cgroup, and console-managed explicit enrollments. With local-file explicit enrollment, send coverage depends on the configured services or sensitivity policy. Loopback passes the base address check. Service rules can still reject a loopback port.

**Memory and decision.** Go writes the resolved addresses into `allowed_egress` under a shared set ID and publishes the policy-to-set reference before enrollment. The optional protocol and port list retains its policy ID. An automatic UID with no principal has an empty non-loopback allowlist. For live explicit enrollments, the hook also consults a revision snapshot that intersects current operator grants with the enrollment's original requested addresses and DNS snapshot. A changed automatic UID grant stages a new recording and policy ID while the UID membership can remain active. The egress switch pauses these decisions on covered connections and sends. Sensitive data egress still consults receiver labels independently.

**Destination rules and DNS.** Profiles can add explicit IPv4 or IPv6 address and CIDR denies, and per-destination TCP or UDP rules with a single port or inclusive range. A matching deny wins. Kubernetes Service destinations use the observed ClusterIP or ready, non-terminating headless endpoints. Managed collectors watch Services and EndpointSlices and reconcile changes, with periodic refresh as a fallback. Optional DNS visibility records supported libc resolver calls and bounded UDP DNS questions and answers. A correlated name in a connection event describes earlier resolver activity. Verified HTTPS hostname authorization uses the gateway. [Network configuration and coverage](README.md#configure-ip-ranges-destination-denies-and-dns-visibility)

**Example.** A test profile permits TCP port `18080` on loopback. A connect to `127.0.0.1:18080` passes the configured checks. A connect to `127.0.0.1:18081` fails the service rule even though it uses the same address. The corresponding receipt event can report `egress_service_allowlist`. The hook checks IP address and port. Several domains or applications can share that endpoint. [DNS resolver](internal/policy/resolve.go) · [Map installation](internal/kernel/policy_linux.go) · [Network hooks](bpf/guardrail.bpf.c) · [Send hook](bpf/sensitivity.bpf.h)

### Executable allowlists

The `bprm_check_security` BPF LSM hook checks the executable identity selected by Linux against the enrollment’s active profile. At load time the collector resolves operator-approved paths and verifies the host file before installing identity in the policy maps. Optional digest-pinned rules retain content verification. Explicit block rules take precedence over allow rules. With both lists empty, **Allow unless blocked** permits covered execs and **Block unless allowed** denies them in Enforce mode. Monitor records would-deny decisions. Attached interpreter-based workloads are still subject to checks on subsequent execs, while the exec hook covers the interpreter executable and does not validate code loaded in an existing interpreter. [Kernel exec hook](bpf/executable.bpf.h) · [Configuration](README.md#executable-allowlists)

### Privilege and process protection

Runtime policy accepts `privilege_changes` and `process_memory_access` with independent `off`, `monitor`, or `enforce` values. The collector stages both modes with the rest of the profile in the existing snapshot. Scoped workloads use their assigned snapshot. The Linux collector attaches `task_fix_setuid`, `bprm_creds_from_file`, and `ptrace_access_check` as enforcement links.

The credential hooks compare host kernel effective UIDs before and after a proposed change. The memory hook checks attach-mode requests and compares caller and target enrollment policy IDs, using the target task's kernel TGID, cgroup and real UID. A same-enrollment match leaves the existing Linux authorization outcome in place. The hook preserves earlier LSM denials. The decision event reuses the ring record's numeric parent field for the memory target TGID and its revision tag for the applied policy. The decoder signs these as separate target and policy fields. [Kernel hooks](bpf/process_protection.bpf.h) · [Event decoder](internal/audit/event.go)

### HTTPS egress and AI/MCP gateways

An ordinary hostname egress grant resolves to IP addresses. The HTTPS egress gateway can verify the upstream hostname against TLS while connecting to a configured origin. Configure enforcing egress so the workload reaches the gateway and direct upstream paths are denied.

The AI and MCP gateway adds authorization at the application request boundary. The enrolled root requests a short-lived proof through the collector socket. The gateway checks the client certificate URI SAN, and the collector validates the local gateway peer, the proof, and the active enrollment before applying that workload’s profile. The gateway compares exact provider and model IDs, MCP server and tool names, or supported Jira and Confluence actions. The gateway holds its configured upstream credential and sends approved requests under that upstream identity.

Gateway decisions carry the workload identity, applied revision, target, operation, and outcome in signed evidence. Body recording requires both listener and profile opt-in. The gateway requires active receipt capture. Monitor permits supported unmatched calls and records would-deny decisions. Off closes access for the profile. [Gateway setup](README.md#manage-ai-and-mcp-gateway-access) · [Gateway implementation](cmd/guardrail-egress-gateway)

<a name="layer-4-tls-audit-and-redaction"></a>

### TLS audit

**What it does.** Observe a bounded portion of plaintext passed to supported OpenSSL write functions before encryption, then keep redacted audit metadata.

**APIs and extracted fields.** The Go loader locates the selected OpenSSL shared library and attaches an entry uprobe to `SSL_write` and/or `SSL_write_ex`. The eBPF program reads the user buffer pointer and function length, confirms the caller is enrolled, and copies at most 512 bytes through `bpf_probe_read_user`. Go runs the built-in and optional custom pattern checks and can recognize a complete HTTP/1.x request line. A pattern match takes priority over a method label.

**Memory and output.** The sample briefly exists in the kernel event ring and the Go reader's transient buffer. The reader clears its reused sample. The audit record stores a recognized pattern label or HTTP method. Application evidence uses a separate socket path and may contain data provided by the application. A live revision can replace the matching rules, pause sampling, or stage a new OpenSSL library before switching probes. [Live TLS controls](internal/kernel/audit_linux.go)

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
  G->>G: Match built-in and configured patterns or an HTTP method
  G->>G: Clear the reused buffer
  Note over G: Record categorical audit metadata
```

<a name="layer-5-signed-receipts-and-replay"></a>

### Signed receipts

**What it does.** Record what the collector observed during an enrollment and publish a signed JSON file. The record contains the policy ID, session information, available effective network settings, a timeline, and coverage information.

**APIs and data.** `Recorder.Start` opens a recording keyed by policy ID. `Recorder.Record` accepts decoded observations. The Unix socket accepts optional SDK evidence for a verified active root peer, such as a reported tool call and result or a structured Runtime findings signal. The daemon marks evidence as application-reported. A signed report reflects what the collector received. Its signature does not turn an application claim into a kernel observation.

**Memory and limits.** The recorder protects its sessions map and per-run timeline slices with a Go mutex. The daemon derives an active recording admission limit of 128–2,048 from available memory at startup. The recorder buffers up to 4,096 entries per recording and 32,768 entries across recordings. Application evidence is limited to 2,048 bytes per payload and 256 KiB in aggregate per enrollment. New observations beyond the recorder’s capacity are counted as drops. The kernel ring’s drops are a separate measurement.

**Seal and verify.** As each timeline step is encoded, its sequence number and previous hash are included in a SHA-256 hash. The collector records the capture end and drains queued events. If necessary it trims out-of-window kernel events and rebuilds hashes for the retained order. The final signed body includes the chain head and is signed with the collector’s Ed25519 key. The writer stages the private file, syncs it, links it at the final path, and syncs the directory. The recorder releases its buffered state after successful publication. On verification, the caller supplies a trusted public key and the verifier recomputes the timeline chain and signature.

A connected collector can change where it seals receipts without changing its signing identity. While signed receipt capture is paused, the recorder skips receipt observations and suppresses signed files for sessions that complete in the pause. The runtime findings detector can still emit alerts. The recorder resets correlation across the pause boundary so later evidence links refer to retained observations. [Recorder controls](internal/receipt/recorder.go)

**Example.** A reviewer opens a receipt containing an application-reported tool request, a kernel-recorded blocked connection, and a runtime finding. The timestamp, decision, and rule help explain the run. The receipt signature can show that entries were preserved. The loss counters and capture end describe how much was observed. The CLI can display a verified timeline, reproduce the demo’s recorded responses, or return a previously recorded MCP result when the stored call details and arguments match. It does not run that live tool again. [Recording and seal](internal/receipt/recorder.go) · [SDK evidence and MCP replay](internal/receipt/evidence.go) · [Sign and publish](internal/receipt/signer.go) · [Verification](internal/receipt/replay.go)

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

<a name="layer-6-sensitivity-labels-and-trusted-receivers"></a>

### Sensitive data egress

**What it does.** Treat an enrollment as sensitive after it accesses labeled data. The kernel can then limit where that workload sends. The built-in label names are `finance`, `customer_info`, and `credentials`. A label is a bit in a small numeric mask so multiple labels can be combined.

**APIs and extracted fields.** The sensitivity loader reads configured file and directory rules and optional `user.sensitivity` extended attributes. It compiles allowed receiver ranges and sensitive source ranges. `file_open`, `file_permission`, and `mmap_file` can observe covered exposure to sensitive files. `socket_connect` can label an enrollment when it connects to a configured IPv4 sensitive source. `socket_connect` and `socket_sendmsg` then check whether the destination covers every label on that enrollment, along with applicable Network egress rules. The receiver check supports IPv4 and IPv6 prefixes.

**Memory and decision.** The kernel reads file labels by device and inode, adds applicable ancestor and output labels, and stores the result in `session_sensitivity` under the enrollment state ID. Automatic UID enrollment retains that state across egress revisions while the membership remains selected. Children share it. Covered writes can add labels to a regular output file so a later tracked reader can inherit those labels. The kernel can deny a covered write if it cannot preserve a required output label. Receiver rules use a longest-prefix lookup, with overlapping grants combined during staging. Runtime output labels live in kernel memory.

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

<a name="layer-7-accelerator-access-and-runtime-audit"></a>

### Accelerator access

**What it does.** Control covered access to configured accelerator devices and record selected allocation, release, submission, and zero-fill activity. This feature has a kernel device gate and a Go telemetry tracker.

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

<a name="layer-8-runtime-vulnerability-indicators"></a>

### Runtime findings

**What it does.** Help a reviewer investigate selected security scenarios. Runtime findings are enabled by default. Use the feature switch to pause findings without clearing advisory settings. For local configuration, `disabled_layers` can include `8`, or use the existing `-layer8=false` or `"layer8": false` opts with no configured snapshot. The detector uses deterministic Go rules and a bounded correlation window. It can use kernel events, derived audit findings, and application reports. Findings provide audit evidence.

**APIs and detectors.** `fentry/security_mmap_file` observes covered anonymous writable and executable mapping requests. `task_fix_setuid` observes a proposed change from nonroot to effective UID zero. Other inputs reuse process, file, network, TLS-derived, and accelerator observations. The SDK can submit `security_signal` over the Unix socket. Adapters can report a fixed category and an opaque request ID, or a package ecosystem, name, and version. The collector indexes the OSV snapshot by exact package version and checks reported package loads against it. A connected collector can replace the advisory index from a new bundled snapshot or a configured local path. The console also exports `osv.json` for manual deployment. [Kernel observers](bpf/layer8.bpf.h) · [Signal validation](internal/runtimefindings/signal.go) · [Advisory loader](internal/runtimefindings/advisory.go)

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

**Evidence sources.** `kernel_observed` means a decoded kernel observation. `kernel_derived` means a derived result such as a redacted pattern or tracker finding. `application_reported` means the application supplied the signal. `correlated` means the rule matched recent context. The event’s kernel enforcement rule, when present, and the runtime finding’s detector rule answer different questions. [Detector rules](internal/runtimefindings/engine.go) · [Signed report and links](internal/receipt/layer8.go)

**Example.** A lab workload reports external input with request ID `req-17`, then attempts an unavailable-by-policy service. The kernel records `BLOCKED_BY_KERNEL`. The runtime findings detector can reference the denial and the earlier input report as supporting context. An opaque ID can correlate two application reports. The kernel connection itself does not carry that application-level ID in this implementation.

Optional offline CLI triage can send a limited set of categorical fields and verified finding references to local Ollama at `POST http://127.0.0.1:11434/api/chat`. It accepts only rankings for existing references and returns them separately from the signed findings. The console import and investigation flow does not ask Ollama to analyze the receipt. [Optional ranking](internal/runtimefindings/triage.go) · [Console verification](internal/receipt/console.go)

```mermaid
sequenceDiagram
  participant A as Application adapter
  participant S as Local Unix socket
  participant K as Kernel observation
  participant R as Recorder and runtime findings engine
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
| Kernel hook to ring | Fixed 616-byte record | Numeric event type, policy ID, destination bytes and port, kernel rule ID |
| Ring to Go decoder | Owned fixed-size frame in a bounded Go queue | The reader checks the record header, applies queue admission, and copies admitted bytes for decoding |
| Decoder to recorder | Typed Go structs and bounded runtime state | `EGRESS_CONNECT`, `BLOCKED_BY_KERNEL`, destination and rule name |
| Application to recorder | Validated JSON over the Unix socket | A permitted `security_signal` category and opaque request ID |
| Recorder to collector disk | Sealed JSON with SHA-256 timeline links and an Ed25519 signature | One completed receipt containing events, observations, and limits |
| Collector disk to console API | Authenticated HTTP request with the exact file body | An operator imports the receipt in the UI or uses `POST /api/receipts` |
| Console API to PostgreSQL | SQL transaction via `pgx` | Save indexed summary and original bytes together |
| Console API to browser | Authenticated HTTP JSON or original receipt download | Paginated summary, verified detail view, or downloadable receipt |

### Audit ring intake and sealing

The collector selects a shared BPF ring capacity between 4 and 32 MiB at startup using its available memory budget. The kernel publishes records in reservation order. A successful read advances the consumer position and makes the consumed space available for future reservations. The dedicated reader checks the header and copies admitted records into one ordered Go queue. The queue payload budget is the smaller of one-quarter of the ring capacity and 4 MiB, converted to fixed-size frames with a minimum of two slots. The last quarter of the slots is reserved for critical events. If the queue reaches the applicable limit, the reader counts the drop and continues draining.

Kernel pressure shedding, failed kernel reservations, Go intake drops, and recorder drops describe different points in the pipeline. The recorder applies its own per-recording and collector-wide limits. Loss can still occur when critical traffic itself fills available capacity. Covered kernel enforcement proceeds independently of evidence capture, and a valid receipt signs the evidence retained by the recorder.

The reader marks a successful ring flush with a generation and the count of admitted frames at that boundary. The processor drains those frames before finalizing a receipt for the requested boundary. This preserves causal ordering for event correlation and avoids treating movement from the ring into Go as completed recording. An interrupted drain can leave incomplete evidence. [Kernel capture](bpf/events.bpf.h) · [Reader and queue](internal/daemon/audit_stream_linux.go) · [Recorder](internal/receipt/recorder.go)

### Evidence and activity retention

PostgreSQL stamps managed receipt metadata with its first acceptance time. The hourly worker deletes seven-day-old original bytes in batches and records the SHA-256 fingerprint in the same transaction. Receipt summaries and checkpoint verification anchors remain indexed. Expired original evidence returns HTTP 410 after fleet authorization. On upgrade, existing receipt bodies start a seven-day window from the schema migration.

Managed incident contributions age out by the last activity they summarize. Cleanup shares recording and group locks with ingestion, subtracts expired contributions, and updates the remaining first and last seen timestamps. Empty groups and their export queue entries age out unless a case references the group. A case retains its history and the latest receipt summary reference for identity matching even when its retained incident count reaches zero. Old managed incidents that arrive after the window are excluded from incident indexing. Cumulative snapshots can carry historical evidence in signed receipt bodies until those bodies expire.

Case proof verification locks the body through its audited write. The worker checks case-history proof references after locking its batch, protecting current and historical verification evidence. Unattributed manual imports, collector-local receipts, policy revisions, deployment or enrollment configuration, users and roles, review state, and administrative audit records are outside this worker's deletion rules.

The same worker bounds the existing seven-day trace and package event cleanup, removes expired live and Monitor snapshots and dashboard sessions, and expires completed or failed PID enrollment history after seven days. Active enrollments and pending requests remain governed by their own lifecycle. [Receipt cleanup](controlplane/internal/server/receipt_retention.go) · [Incident cleanup](controlplane/internal/server/incident_retention.go) · [Worker schedules](controlplane/internal/server/evidence_retention.go)

### Import and investigate

On startup, the API loads an allowlist of Ed25519 public keys into a Go map. A claimed signer in the receipt selects a candidate from that map. The signature and timeline still have to verify. The API verifies before importing and re-verifies original bytes when it serves a receipt detail or download. It derives the console timeline without exposing original application evidence bodies or file paths there. The authorized original download can contain those fields, so its access and storage need the same care as the original collector files. [Console verification](internal/receipt/console.go) · [HTTP import and verified reads](controlplane/internal/server/receipts.go)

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

An identical retry returns HTTP 200. Importing a signed file with the same receipt ID and different original bytes returns HTTP 409. A separate SHA-256 of the imported bytes detects this mismatch, including a differently formatted file with the same ID. The receipt signature authenticates the structured signed content and is a different check. [Receipt transaction](controlplane/internal/server/store.go) · [Signature verification](internal/receipt/replay.go)

### PostgreSQL schema and working memory

| Table | Key and columns | Why it exists |
| --- | --- | --- |
| `console_receipts` | Receipt ID, completion time, JSONB summary | Search and paginate the evidence archive without reading full receipts |
| `console_receipt_bodies` | Receipt ID foreign key, original `bytea` payload, SHA-256 of original bytes | Preserve the signed artifact byte for byte |
| `console_policies` | Profile name and revision as the compound key, saved time, SHA-256, canonical bundle bytes | Keep revision history and export repeatable deployment files |
| `console_collectors` | Collector identity, credential digest, host group, default profile, acknowledged revisions, host report, and delivery health | Authenticate polling and track applied state and fleet health |
| `console_host_groups`, `console_users`, `console_fleet_roles`, `console_audit` | Group membership, named user credential digests, per-group roles, and attributed changes | Scope operator access and audit mutations |
| `console_checkpoint_links`, `console_checkpoint_heads` | Recording identity, signed predecessor links, and verified head | Track cumulative evidence and gaps in delivery |
| `console_incident_groups`, `console_incident_contributions` | Group identity and per-recording contribution | Aggregate verified policy decisions and findings without double-counting snapshots |
| `console_monitor_batches`, `console_live_denials`, `console_trace_spans` | Recent preview counts, redacted denials, and correlated application spans | Investigate activity during a recording |
| `console_scoped_exceptions`, `console_quarantines` | Target identity, request and approval or release reasons, and reported state | Record emergency controls and reconcile them with the collector |
| `console_incident_exports`, `console_integration_links` | Export progress and configured dashboard URL templates | Retry delivery and link investigators to connected tools |

The API stores the completion time and receipt ID in a descending index. It reads 30 summaries per page using those fields as a cursor. Search covers receipt and enrollment metadata, including policy or session ID, container ID, operating mode, and signer. It does not search raw application payloads. The API holds parsed data in memory while handling a request and uses a PostgreSQL connection pool capped at 12 connections per process. The **React page** keeps the active token and page state in browser memory. The current UI sends its API requests through its same-origin reverse proxy. [Database and pagination](controlplane/internal/server/store.go) · [React API client](ui/src/shared/api.js) · [Console proxy](ui/nginx.conf)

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

Console requests accept bootstrap tokens or named user bearer credentials. The API resolves the user’s role for the collector’s host group and checks every affected group for shared profile mutations. Fleet administration is available to the configured global operator. Collector policy and status endpoints use a bearer token scoped to the collector ID. These credentials operate within one configured administrative trust domain. [Routes and authorization](controlplane/internal/server/authorization.go)

The console command delegates startup to the [server package](controlplane/internal/server/main.go). HTTP routing, authentication, fleet authorization, and PostgreSQL transaction handling live there. [Policy compilation](controlplane/internal/policyconfig/compile.go), [OTLP decoding and normalization](controlplane/internal/telemetry/otlp.go), [incident evidence grouping](controlplane/internal/incidentevidence/projection.go), [coverage projection](controlplane/internal/coverage/protection.go), and [package decision intake and queries](controlplane/internal/packageevents/decisions.go) live in separate packages. The console API and package proxy share [HTTP JSON handling](internal/httpjson/httpjson.go).

Console source files live in feature folders for fleet, workloads, policies, incidents, tooling, and CI. The [shared API client](ui/src/shared/api.js) handles authenticated requests, and the [shared activity hook](ui/src/shared/use-activity.js) handles polling and cancellation.

| Method and path | Role | What it does |
| --- | --- | --- |
| `GET /healthz` | Health probe | Check that the API process responds |
| `GET /readyz` | Readiness probe | Check that the API can reach PostgreSQL |
| `GET /api/session` | Reader or operator | Verify the token and report whether edits and imports are allowed |
| `GET /api/receipts` | Reader or operator | List summaries. Supports search and cursor pagination |
| `POST /api/receipts` | Operator | Verify and import the original signed receipt |
| `GET /api/receipts/{id}` | Reader or operator | Re-verify and derive the summary, timeline, and runtime findings report |
| `GET /api/receipts/{id}/download` | Reader or operator | Download the verified original file |
| `GET /api/policies` | Reader or operator | List latest saved policy revisions |
| `GET /api/policies/{name}` | Reader or operator | Open the latest revision or use `revision` to select an earlier one |
| `GET /api/policies/{name}/{artifact}` | Reader or operator | Download the chosen revision’s profile or component file |
| `PUT /api/policies/{name}?base={revision}` | Operator | Validate the bundle and save a new revision if the editor has the current base. Use base `0` to create a profile |
| `GET /api/collectors` | Scoped viewer | Search and page through collectors within the caller’s scope and inspect rollout and delivery health |
| `POST /api/collectors` | Global operator | Register a collector against a default profile and return its one-time credential |
| `DELETE /api/collectors/{id}` | Global operator | Revoke the credential for subsequent requests |
| `PUT /api/collectors/{id}/monitor-uids` | Operator | Replace or clear one collector’s UID list using its base UID revision |
| `GET /api/collector/{id}/policy` | Assigned collector | Fetch the assigned profile and the collector’s UID list, or receive HTTP 304 for an unchanged ETag |
| `POST /api/collector/{id}/status` | Assigned collector | Report applied state, host coverage, delivery health, and errors |
| `GET /api/collector/{id}/workload-profiles` | Assigned collector | Fetch the published assignments and desired profile revisions and digests |
| `POST /api/collector/{id}/receipts` | Assigned collector | Upload an original signed artifact for key and chain verification |
| `POST /api/collector/{id}/monitor`, `PUT /api/collector/{id}/live-denials` | Assigned collector | Upload current would-deny counts and a separate redacted denial feed |
| `GET /api/monitor`, `GET /api/live-denials` | Scoped viewer | Read recent Monitor impact and confirmed live denials |
| `GET /api/policies/{name}/rollout` | Scoped viewer | Inspect rollout progress and page through affected collectors |
| `POST /api/policies/{name}/rollout/{action}` | Scoped operator | Promote or roll back a revision |
| `GET /api/incidents` | Scoped viewer | Search incident groups by workload, rule, or incident ID. Supports outcome, collector, rollout, and cursor filters |
| `GET /api/incidents/{id}` | Scoped viewer | Read the group and its verified decision samples, process attribution, recorded revisions, and nearby gateway evidence |
| `GET /api/incidents/{id}/traces` | Scoped viewer | Read application spans for the incident workload. Accepts up to four `trace_id` parameters and prioritizes matching spans within the retained evidence window |
| `GET /api/fleet`, `GET /api/audit` | Authorized console user | Read permitted fleet membership and audit entries |
| `GET /api/integrations` | Global console access | View configured integration and delivery state |

The local socket authenticates Linux peers. The policy API stores the requested revision, and the Linux collector installs the active kernel state. The collector reports status separately from signed artifact delivery and live telemetry. The original signed bytes are available through the verified receipt download API. [Socket interface](internal/registration/server_linux.go) · [Policy API](controlplane/internal/server/policies.go) · [Collector API](controlplane/internal/server/collectors.go)

### Walk through one run

| Step | What you should see |
| --- | --- |
| 1. An operator saves a profile allowing the test service on TCP `18080` | PostgreSQL stores a revision with its exported file hash |
| 2. The assigned collector fetches the revision | It validates and applies the profile and reports an active revision matching the latest revision |
| 3. The workload enrolls and calls `127.0.0.1:18080` | Applicable kernel checks allow the approved test connection |
| 4. The workload reports an external-input event, then attempts TCP `18081` | The kernel denies the connection under the service allowlist. The recorder can link a runtime finding to that denial and the earlier app report |
| 5. The workload exits | The collector drains events, records coverage, signs the receipt, and publishes it to its private receipt directory |
| 6. An operator imports the receipt into the console | The Go API validates the chain and signer, then stores the summary and original bytes in one transaction |
| 7. A reviewer opens the finding | The UI shows the applicable denial rule, policy information, trigger and support where present, and loss information |
| 8. The reviewer downloads the receipt | They can verify it independently using a trusted copy of the collector’s public key |

The network policy fingerprint in the report covers the enforcement mode, resolved addresses, and allowed TCP or UDP services. It does not represent the full console revision, all machine configuration, filesystem identities, or GPU rules. A project release signature verifies software provenance. A receipt signature verifies one evidence artifact. They use different keys and workflows. [Repeatable Linux incident](README.md#run-the-signed-network-incident-demo-on-linux) · [Coverage in the signed report](internal/receipt/layer8.go) · [Release verification](deploy/verify-release.sh)

## Assignments, promotion, and emergency controls

**Workload identity.** The Linux collector can detect an agent using executable and launcher identity, supported model file opens, AI-provider DNS lookups through glibc, and accepted SDK or authenticated MCP evidence. Inventory shows the root PID, detection reasons, and coverage. Recognized executable signatures can trigger automatic enrollment. A workload detected through model or DNS activity alone may need explicit enrollment. PID and UID enrollment are scoped to a collector. [Discovery](internal/registration/discovery_linux.go) · [Signature catalog](internal/registration/agent_signatures_linux.go)

**Profile selection.** A collector has one default profile and can stage separate profiles for verified discovery enrollments, persistent executable identities, systemd units, and Kubernetes workload selectors. Process-tree assignments use an enrollment ID, which prevents reassignment to a recycled PID. A persistent native executable match uses its verified path and binary fingerprint, with an explicit option for root-controlled replacements at that path. Kubernetes tries an exact Pod assignment first, then a verified Deployment, StatefulSet, DaemonSet, Job, or CronJob identity, then label selectors. In-place Pod assignments include the Pod UID. A Deployment is verified through its ReplicaSet, and a scheduled Job through its CronJob. Namespace and Pod labels are ANDed when both appear. Among matching label selectors, the most specific wins, followed by canonical selector text order for ties. The Helm deployment provides the collector and Kubernetes configuration for supported runtimes. The OCI hook can hold container startup until enrollment succeeds. [Workload profiles](DESIGN.md#full-workload-profile-assignment) · [Kubernetes controller assignments](README.md#assign-a-profile-to-a-kubernetes-controller) · [Kubernetes label selectors](README.md#target-a-profile-by-namespace-and-pod-labels)

**Shared Kubernetes assignments.** The draft captures the verified cluster UID and the control plane binds it to the source host group. Publication compares the draft and published revisions under the default-profile group lock. It projects the shared assignments onto collectors whose verified cluster UID, host group, default profile, and enabled workload namespace match. Peer-local assignments remain in their own lists. A selector conflict or assignment limit aborts publication. An inventory update can synchronize a newly prepared collector and increment its assignment revision. The preview uses stored node inventories and assignments to report current policy, Pod overrides, and applied coverage. An acknowledgement can arrive before the in-place reconciler attaches policy to every matching Pod. [Group publication](controlplane/internal/server/kubernetes_profile_groups.go) · [Preview API](controlplane/internal/server/kubernetes_inventory.go)

**Assignment Monitor mode.** The collector fetches and verifies the same immutable policy bundle for Monitor and configured enforcement assignments. It compiles the modes into distinct workload profile slots as needed. The Monitor variant retains disabled controls and changes enabled enforcement rules to would-deny reporting where supported. The control plane validates the reported mode against the assignment. The signed receipt carries the saved profile digest and the Monitor flag. Promotion uses the staged-slot update path. [Collector staging](internal/daemon/workload_rollout_linux.go) · [Status validation](controlplane/internal/server/collectors.go)

**Policy review.** Monitor evaluates the active rules and records would-deny events. Suggestions use verified receipt evidence to draft changes for review. They do not publish changes. TLS audit and runtime findings remain observational. From Git, CI validates and stages a candidate, and the control plane records Git provenance, reusable rules, and external list digests. Operators review and release the revision through the same rollout path used for console edits. Collectors do not need repository access. [Monitor mode](README.md#preview-policy-impact-with-monitor-mode) · [Suggestions](README.md#draft-allowlists-from-a-signed-receipt) · [Policy as code](README.md#policy-as-code)

```mermaid
sequenceDiagram
  actor O as Operator
  participant A as Control plane
  participant C as Selected canary collectors
  participant F as Rest of assigned fleet
  O->>A: Review candidate and affected workloads
  O->>A: Deploy canary
  C->>A: Poll and receive candidate revision
  C->>C: Validate and apply policy
  C->>A: Report applied revision or error
  O->>A: Review acknowledgements and evidence
  alt All canary collectors acknowledged and operator promotes
    O->>A: Promote the revision
    F->>A: Poll and receive released revision
  else Operator rolls back the canary
    O->>A: Publish previous bytes as a new revision
    C->>A: Poll and receive rollback revision
  end
```

**Exceptions and quarantine.** The exception manifest carries an approved workload and exact target, with an expiry checked in the kernel. A grant can cover file I/O for one existing inode, a specific IP/protocol/port, or that tuple with approved sensitivity labels. Approval and installation are separately tracked. Quarantine freezes an eligible managed systemd cgroup. Release requires verification of the cgroup identity and the installed enforcement state. Optional enforcement continuity uses pinned links and maps, plus private recovery state keyed to the collector. It requires a dedicated cgroup v2 configuration and preserves enforcement for eligible services during an in-place restart or upgrade. Audit capture or upload can pause during a handoff. [Exceptions](README.md#temporary-scoped-exceptions) · [Quarantine](README.md#quarantine-a-managed-systemd-workload) · [Continuity](README.md#keep-systemd-workload-enforcement-active-during-collector-replacement)

## Live evidence and integrations

1. **Live signals.** Managed collectors deliver redacted kernel denials and Monitor would-deny counts while a recording is open. These views have a rolling 15-minute window and can update before a signed artifact is available.
2. **Signed checkpoints.** The first eligible checkpoint can seal after a minute. Later checkpoints require new evidence or changed coverage counters. Each checkpoint records the predecessor digest and the still-open recording identity. Verification advances the stored head only through a continuous chain. The final receipt seals separately.
3. **Delivery and grouping.** The collector retries from a private local outbox. For managed upload, the API authenticates the collector and verifies its bound public key. Incident groups use workload, rule, and outcome. Each recording contributes its newest verified evidence, so cumulative snapshots and retries do not inflate counts. Groups expose first seen, last seen, count, and signed samples.
4. **Decision sample and process attribution.** The incident detail API reverifies each sampled receipt and keys its decision by receipt ID and event sequence. It replays the signed timeline in order, starting at the recorded enrollment PID. A fork creates a new process instance with a parent reference, subsequent observations such as exec update its name, and exit removes the PID from the live map so reuse cannot inherit a stale parent. A path is returned only if it reaches the recorded root within 32 process instances. Process references expose PIDs and names that pass the display filter. The response distinguishes root actions, descendants, unavailable ancestry, and gateway decisions for which the caller PID is unreported. It also flags reported evidence gaps.
5. **Gateway and application trace context.** The gateway accepts one valid version 00 W3C `traceparent` header and records its trace ID with the signed gateway decision. Private OTLP intake associates spans with an explicit Guardrail workload ID or with host and process or Kubernetes metadata when the match is unambiguous. For a decision with a recorded observation time, the API may return up to three gateway calls from the same verified receipt within five minutes of that decision. The trace lookup stays within the incident workload and prioritizes shared trace IDs. The UI labels those matches separately from workload and time context, which provides surrounding observations without establishing causation.
6. **External tools.** The bundled Prometheus, Grafana, OpenTelemetry Collector, and Loki can run with Guardrail. Customer URLs open investigations, and separately configured endpoints handle Prometheus scraping, OTLP logs, signed OCSF, or Kubernetes OpenReports. OpenReports targets the signed Pod UID and can optionally create Kubernetes Events.

[Checkpoint verification](README.md#investigate-a-running-workload) · [Integration setup and verification](README.md#incident-groups-and-integrations) · [Incident API](controlplane/internal/server/incidents.go) · [Process history](internal/receipt/process_history.go) · [Trace lookup](controlplane/internal/server/traces.go)

## Agent evidence and operations APIs

| Workflow | Source and boundary |
| --- | --- |
| Agent Runs and Decision Inspector | The browser lists receipts for the selected workload and builds the timeline from verified detail and available trace context. `GET /api/receipts/{id}/decisions/{sequence}` identifies an individual signed event. Process, rule, and target fields depend on the event and its retained context. |
| Behavior drift | `GET /api/receipts/{id}/behavior-drift` compares observable activity with up to five earlier verified final receipts from the preceding 30 days, scoped by collector, signer, and workload identity. |
| Policy impact | `POST /api/policies/{name}/impact-preview` checks the saved base revision and operator scope. It replays supported controls on up to 12 verified completed runs selected from the preceding 30 days. Decisions that require unavailable inputs, such as current DNS or live run state, remain unknown. Publishing and promotion use the rollout endpoints. |
| Tooling and action approvals | `GET /api/tooling` and `GET /api/tooling/mcp-changes` serve inventory and review items. `GET /api/action-approvals` serves requests. The gateway exchanges action approval state through the collector endpoint and applies its request-time controls before forwarding supported calls. |
| Incident cases and risk reports | `PUT /api/incidents/{id}/case` saves operator-entered case data. The verification endpoint checks an eligible completed signed receipt against the saved plan and workload identity. `GET /api/risk-report` returns a scoped inventory and risk snapshot with evidence links and result-limit indicators. |

The API keeps state that can change, such as approvals, case status, and rollout acknowledgments, separate from immutable signed receipt bytes. A live feed can show a decision before its receipt is available. The browser labels reported telemetry, signed evidence, and verification where the source permits it. [HTTP routes](controlplane/internal/server/routes.go) · [Decision detail](controlplane/internal/server/receipt_decision.go) · [Policy replay](controlplane/internal/server/policy_impact.go) · [Case verification](controlplane/internal/server/incident_verification.go)

## Fleet administration and delivery health

Each collector belongs to one host group. Named users sign in with a one-time-issued credential whose digest is stored in PostgreSQL. The API enforces Viewer, Operator, and Approver access by group. Profile writes require the Operator role across affected groups. Policy, rollout, emergency, and fleet mutations store actor and scope in the audit trail as part of the mutation. Approvers must be distinct from requesters. SSO and credential rotation are deferred.

Fleet inventory, collector membership, and rollout views use server-side search and pagination. Rollout promotion checks the entire canary cohort. Collector status carries outbox depth, oldest pending time, sampled audit ring backlog and peak, bounded Go queue use, and kernel shedding, reservation failures, and Go queue drops by event type. The console keeps unavailable samples distinct from zero and displays check-in or report time so operators can assess freshness. Reconnect jitter and retry backoff spread receipt delivery. [Benchmark methodology and results](docs/fleet-scale.md) · [Fleet implementation](controlplane/internal/server/fleet.go) · [Collector delivery health](internal/deployment/delivery_health.go)

## Operations and failure behavior

### Production deployment boundaries

| Control area | Current behavior |
| --- | --- |
| Privileged loading | Console-managed rollout uses the root collector. The separate split-mode systemd deployment uses a root loader and an unprivileged worker with the registration listener and selected runtime map descriptors |
| Socket and startup | Unix group restrictions, kernel peer credentials, and bounded requests protect enrollment. The launcher and OCI hook wait for a successful registration reply before running the workload |
| Containment | Managed enrollment uses a dedicated cgroup. The worker can use the retained `cgroup.kill` handle for configured response paths. Host administrators and the Linux kernel remain in the trust boundary |
| Software supply chain | The manually dispatched release workflow publishes signed Linux artifacts and build provenance from the selected version tag. The supplied Kyverno rule verifies the project image from the expected source when installed |
| Console service | The Compose deployment separates React, Go API, and PostgreSQL. A shared deployment needs HTTPS at its ingress, protected tokens, backups, and retention suited to its evidence |
| Policy lifecycle | A connected collector fetches revisions and reports applied status. Canary promotion and rollback update the targeted rollout. Rollback publishes the previous policy as a new revision. Local-file deployment uses export, installation, and restart |
| Installation and diagnostics | Verify signed Linux packages and release artifacts, enroll with `guardrail enroll`, and inspect host capabilities with `guardrail doctor` or the collector’s coverage report. See the [support matrix](deploy/packages/SUPPORT.md) for tested platforms and upgrades |
| Optional features | TLS audit depends on OpenSSL probe visibility. Accelerator observations depend on real devices and supported library symbols. Several runtime findings scenarios need application instrumentation |

[Systemd service](deploy/agent-guardrail.service) · [Loader and worker](internal/daemon/supervisor_linux.go) · [Restricted worker handles](internal/kernel/worker_linux.go) · [Compose deployment](compose.console.yaml) · [Enterprise hardening](DESIGN.md#4-self-protection--enterprise-hardening)

### Limits and what a failure means

| Condition | Expected consequence |
| --- | --- |
| PostgreSQL or the control plane is unavailable | The running collector still evaluates covered operations under the last applied revision. Publication, early revocation and status acknowledgment wait for connectivity. A console-managed process requires a successful startup fetch before attaching new hooks. An eligible workload may still be covered by previously pinned continuity objects during a collector restart. [Startup](internal/daemon/deployment_linux.go) · [Poll loop](internal/deployment/poll.go) |
| A new revision fails host validation | The collector keeps its last applied revision and reports the error. Correct the policy and save another revision |
| A newly registered collector is offline at revision 0 | The API created the credential, but the Linux process has yet to report an applied revision |
| A collector credential is revoked | The API refuses subsequent polling and status requests. An already-running collector retains its locally applied enforcement until stopped or reconfigured |
| A required entry cannot be added to `allowed_egress`, `tracked_pids`, or `managed_cgroups` during explicit enrollment | Growth can fail because of memory headroom or a kernel error. If the active map lacks room for a required entry, enrollment aborts. Address writes run before identity publication. The collector attempts to retire partial address entries or the prepared policy after a failed identity insertion and returns any cleanup error. Launchers and OCI hooks stop startup on failed enrollment. An existing process may continue without coverage from that attempt. [Installation and cleanup](internal/kernel/policy_linux.go) · [Launch and acknowledgment](internal/registration/launch_linux.go) |
| A required hostname lookup fails | The resolver returns an error to enrollment before the destination set is installed. Explicit enrollments retain their original DNS address snapshot as a ceiling for live updates. The kernel does not invalidate installed keys based on DNS record TTLs. [Resolver](internal/policy/resolve.go) · [Explicit workload policy](internal/registration/workload_policy_linux.go) |
| The base policy ages or a temporary exception expires | There is no time-based expiry for an applied base revision. An installed scoped exception matches only while the Linux boot-time clock is earlier than its deadline. At expiry, the underlying policy decides even during a control-plane partition. [Polling](internal/deployment/poll.go) · [Exception lookup](bpf/exceptions.bpf.h) |
| An unprivileged worker hangs in split mode | The loader keeps attached hooks and existing controls continue running in the kernel. New launcher or OCI requests give up after the Unix-socket dial timeout (five seconds) or the I/O deadline (eight seconds after connection). No successful acknowledgment means no workload startup through those launch paths. The supervisor waits for the worker's detach message or control-socket EOF. Receipt handling and containment that require userspace can stall. [Split supervisor](internal/daemon/supervisor_linux.go) · [Registration deadlines](internal/registration/launch_linux.go) |
| Audit pressure reaches the routine budget or exhausts ring space | The collector sheds routine observations first and reports shedding separately from reservation failures. A covered kernel decision still takes effect when observation delivery fails. |
| A process cannot inherit a standalone policy entry | The fork callback cannot deny the fork. It attempts to quarantine the enrollment and records a tracking failure when a recording is available. The worker can attempt containment. If the child has no matching cgroup, PID, or UID policy, Guardrail can miss operations in that child. Managed cgroup membership does not require a child PID insertion. [Fork callback and identity lookup](bpf/guardrail.bpf.c) |
| A receipt has more observations or findings than the recorder can buffer | Recorder drops or omitted findings are recorded separately from kernel drops |
| Graceful shutdown or root exit closes the recording | The daemon drains and seals the available timeline and can mark an incomplete drain. An abrupt stop can lose in-memory evidence |
| The collector or hooks stop unexpectedly | Optional pinned continuity can preserve eligible systemd and Kubernetes enforcement across restart or replacement. On reboot, the managed startup paths establish new coverage. Depending on configuration, a running workload can require re-enrollment or a new pre-start hook execution. The UI reports the last known state separately from a new verification |
| Upload is unavailable or acknowledgement is lost | The local private outbox retries delivery. The API deduplicates signed artifacts and reports missing checkpoint predecessors until the chain is complete |
| A receipt fails verification | The API refuses to index or render it as verified |
| A reviewer sees a valid signature and no reported loss | The signature establishes integrity of the signed content. Coverage still depends on the hooks, workload, time window, and configured adapters |

The registration socket accepts up to 32 concurrent handlers, with a 16 KiB request bound and five-second socket deadline. The console caps receipt imports at 16 MiB and policy profiles at 4 MiB. It separately limits concurrent receipt imports and verified receipt detail or download work. Linux cgroup and BPF validation remain distinct from these application limits. [Registration limits](internal/registration/server_linux.go) · [API limits](controlplane/internal/server/main.go) · [Policy size limit](controlplane/internal/server/policies.go) · [Coverage counters](internal/kernel/coverage_linux.go)

### Which environment can verify which claim

- **Native macOS** can exercise the console, API, PostgreSQL, policy creation and export, signature rejection, and review of signed fixtures. It does not run the Linux kernel enforcement path.
- **A supported Linux host or VM** can exercise the real eBPF hooks, managed standalone launcher, approved and denied operations, receipt signing, deployment and rollback. Use the [Linux test steps](README.md#check-both-enrollment-paths-on-linux) and the [signed incident demo](README.md#run-the-signed-network-incident-demo-on-linux).
- **A supported Kubernetes cluster** can exercise namespaced discovery, in-place enrollment, workload-controller assignment, RuntimeClass and NRI pre-start enrollment, and canary and recovery behavior across nodes. Record Pod and container identity, applied revision, and the coverage report to distinguish live recovery from replacement.
- **A Linux system with supported accelerator hardware** can validate physical device access and observed driver-library coverage. Test actual hardware behavior separately from fixtures and from observations of library calls.

### Measure runtime overhead

On December 18, 2026, a synthetic A/B benchmark saturated three vCPUs on an ARM64 Linux Lima VM. Each cell shows the median worker p50, p95, and p99 in nanoseconds.

| Operation | Detached p50 / p95 / p99 (ns) | Attached, unenrolled p50 / p95 / p99 (ns) | Attached, enrolled p50 / p95 / p99 (ns) | p99 change from detached, unenrolled / enrolled |
| --- | ---: | ---: | ---: | ---: |
| Cached file open | 584 / 667 / 791 | 708 / 791 / 875 | 1,250 / 5,584 / 6,332 | +11% / +701% |
| Cached file read | 292 / 333 / 458 | 458 / 500 / 625 | 917 / 5,167 / 5,917 | +36% / +1,192% |
| 512-byte OpenSSL-backed TLS write | 500 / 500 / 542 | 1,958 / 2,167 / 3,459 | 2,416 / 6,916 / 9,999 | +538% / +1,745% |

For the same fixed batch, median guest CPU time was **1.91 s detached**, **3.47 s attached and unenrolled (+82%)**, and **7.45 s attached and enrolled (+290%)**. The enrolled trials reported audit losses under load. Production inference latency and CPU overhead remain unmeasured. [Full results and qualification procedure](docs/runtime-overhead.md#december-18-2026-linux-ab-results)

### December 18, 2026 scale validation

| Lab exercise | Recorded result |
| --- | --- |
| Live BPF map growth on Linux and in Kubernetes | The probes passed roughly 1,300 managed cgroups, 30,000 PID entries, and 5,000 egress prefixes per collector. The split Linux worker also grew all three tables. The Kubernetes probe kept the same Pod and container identities with zero restarts. |
| Audit pressure on a Linux VM and in a Kubernetes Pod | Each environment retained 24 signed denials with the reader paused and 72 with the reader active. Routine evidence was dropped under pressure during the tests. The Kubernetes Pod and container identities stayed unchanged with zero restarts. |
| Simulated 10,000-collector control plane | The HTTP and PostgreSQL test exercised inventory pagination, canary acknowledgments and promotion, plus a reconnect burst from 100 simulated collectors delivering 300 signed receipts. |

These results cover the specific lab workloads and simulated fleet workload. Production capacity depends on event mix, per-collector headroom, and receipt delivery load. [Live map tests](internal/kernel/capacity_linux_test.go) · [Audit pressure tests](internal/daemon/audit_stream_linux_test.go) · [Fleet benchmark](docs/fleet-scale.md)

## Kernel and library call reference

Read this section alongside [the security features](#security-features). The tables distinguish the return from a Linux or library call, the return from the eBPF program attached to it, and the return from a Go function that processes the evidence. These are three different results. The code links identify the Guardrail functions implementing each step.

### How to read a return value

| Return or result | Who receives it | Meaning in Guardrail |
| --- | --- | --- |
| An LSM BPF hook returns `0` | Linux security path | This check did not deny the operation. Other checks or the operation itself can still fail |
| An LSM BPF hook returns `-EPERM` | Linux security path | Guardrail denied a covered operation. A conventional libc system-call wrapper surfaces it as `-1` with `errno=EPERM` |
| An LSM BPF hook returns the existing nonzero `ret` | Linux security path | The hook preserves an earlier BPF decision |
| A tracepoint, fexit, or probe program returns `0` | BPF attachment machinery | The observer finished. The original file I/O, OpenSSL, or accelerator function has its own return value |
| A ring reservation returns `NULL` | The BPF producer | There is no event slot available. The program can increment a recording loss counter and still return the same security verdict |
| A Go function returns `nil` or an error | Its Go caller | A step such as reading, decoding, recording, importing or saving succeeded or failed. This result arrives after any synchronous kernel decision |

[Linux BPF LSM behavior](https://docs.kernel.org/bpf/prog_lsm.html) · [Guardrail connect hook](bpf/guardrail.bpf.c#L556) · [Go event decoder](internal/audit/event.go#L88)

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
| Go `ringbuf.NewReader`, `ReadInto`, `Flush` | The ring map’s file descriptor, a reusable record, and a flush request from the collector | The library maps ring pages into user space and can wait for readiness via epoll. A successful read supplies `record.RawSample`. `ErrFlushed` marks a drain boundary for sealing completed recordings. The decoder checks the 616-byte size before interpreting fields |

A **file descriptor** is a handle that the OS gives a process. The collector can write maps and map the event ring because it holds the corresponding descriptors. The split loader passes selected runtime descriptors to the worker. The browser and PostgreSQL never receive those handles. The Go reader calls `audit.HandleRecord` and clears its reusable raw sample after the call. A full ring or a Go-side failure can reduce the evidence available for review. It cannot reverse a denial already returned to Linux. [Loader code](internal/kernel/kernel_linux.go) · [Worker handles](internal/kernel/worker_linux.go) · [Event producer](bpf/events.bpf.h) · [Go drain loop](internal/daemon/run_linux.go#L784) · [Linux ring buffer](https://docs.kernel.org/bpf/ringbuf.html) · [cilium/ebpf v0.16.0 ring reader](https://github.com/cilium/ebpf/blob/v0.16.0/ringbuf/reader.go)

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

<a name="layer-1-calls-workload-identity-and-process-lifetime"></a>

### Workload enrollment calls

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

[Socket credentials](internal/registration/peer_linux.go) · [Managed cgroups](internal/registration/cgroup_linux.go) · [Process hooks](bpf/guardrail.bpf.c#L377-L495) · [Collector response](internal/registration/server_linux.go)

<a name="layer-2-calls-file-open-descriptor-use-and-io-results"></a>

### File protection calls

| Call or hook | What the BPF program receives or reads | Return and evidence |
| --- | --- | --- |
| Application `open` or `openat` → `lsm/file_open(file, ret)` | A resolved `struct file`. Read the dentry and basename, then inspect flags and file identity for capture | Return `-EPERM` for a covered denial. The C application receives a descriptor if its open succeeds, or `-1` and an error otherwise. Go maps the hook record to `FILE_OPEN` and `ALLOWED` or `BLOCKED_BY_KERNEL` |
| `lsm/file_permission(file, mask, ret)` | The existing file and requested read or write permissions | Recheck applicable rules. A denial becomes `FILE_ACCESS` with the rule identifier. An inherited descriptor can reach this hook without a new open |
| `lsm/mmap_file(file, reqprot, prot, flags, ret)` | File, requested and effective protections, and map flags | Deny covered access to protected files and feed sensitivity rules |
| `fexit/vfs_read(file, buf, count, pos, result)` and `fexit/vfs_write(..., result)` | Observe the kernel function result after return. Extract the file identity and use `result` as transferred bytes when positive | A positive result becomes `FILE_READ` or `FILE_WRITE` with a byte count. Zero and negative results are skipped. The callback returns zero without changing the original I/O result and does not copy the file-data buffer |
| Linux `open(O_PATH)`, `fstat`, and optional `getxattr` in the loader | Go obtains a descriptor to pin a configured file, its metadata, and optional label bytes | The loader compiles a device-and-inode rule or aborts startup on invalid configuration. The runtime file hooks compare that identity in kernel maps |

A hook’s `ALLOWED` event means this hook found no denial. A positive VFS result is separate evidence that the covered I/O function returned a byte count. [File hooks and VFS observers](bpf/guardrail.bpf.c#L498-L710) · [Descriptor and mapping checks](bpf/sensitivity.bpf.h#L605-L677) · [File policy loader](internal/sensitivity/policy_linux.go) · [File event decoding](internal/audit/event.go#L91)

<a name="layer-3-calls-socket-destination-and-dns"></a>

### Network egress calls

| Call or hook | Input and return | Handling |
| --- | --- | --- |
| `net.DefaultResolver.LookupNetIP(ctx, "ip", host)` | Returns resolved addresses or an error before enrollment | Bound and deduplicate the addresses, then install exact-address map keys. A failed lookup fails registration |
| Application `connect` → `lsm/socket_connect(sock, address, addrlen, ret)` | Linux supplies socket, address pointer and length, and earlier result. Guardrail reads `sa_family`, IP and port, and when needed the socket protocol | An address or service denial returns `-EPERM`. The allowed branch returns zero to Linux. The app’s actual `connect` result depends on the rest of the network stack |
| Application send → `lsm/socket_sendmsg(sock, msg, size, ret)` | Read `sock->sk` for the normal peer and `msg_name` for an explicit datagram destination, when present | Check applicable address, service, and sensitivity rules. A blocked send returns `-EPERM`. The Go reader decodes a base denial as `EGRESS_SEND` or a label-based denial as `SENSITIVE_EGRESS_SEND` |
| `bpf_ntohs` and Go `netip.AddrPortFrom` | The former converts the destination port from network byte order. The latter combines the decoded address and port | The ring carries IPv4 or IPv6 address bytes and a port. Go produces a readable endpoint such as `127.0.0.1:18081` |

Guardrail stores network decisions and destination metadata. The send hook does not copy socket payload bytes. [Address resolution](internal/policy/resolve.go) · [Connect hook](bpf/guardrail.bpf.c#L556) · [Send hook](bpf/sensitivity.bpf.h#L682) · [Network decoding](internal/audit/event.go#L114)

<a name="layer-4-calls-openssl-entry-sampling-and-go-matching"></a>

### TLS audit calls

These are public **OpenSSL C library functions** called in user space. Guardrail puts an eBPF **uprobe** at the function entry. The program can read the arguments because Linux captured them at that point. OpenSSL still executes its own write and returns to the application.

| OpenSSL function | Library result | Arguments Guardrail uses |
| --- | --- | --- |
| `int SSL_write(SSL *ssl, const void *buf, int num)` | A positive value is the number of bytes written to the TLS connection. A nonpositive value needs interpretation through `SSL_get_error` | Read `buf` and the signed requested length `num`. Skip a nonpositive requested length |
| `int SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t *written)` | Returns `1` on success or `0` on failure. OpenSSL supplies the completed byte count through `written` on success | Read `buf` and the unsigned requested length `num`. The probe does not read `written` or the library return |

The probe validates enrollment, caps the sample at 512 bytes, calls `bpf_probe_read_user`, and fills `payload_len`. If the memory read fails after reservation, it discards the slot and can increment the recording’s loss counter. Go checks the length, classifies the sample, clears the decoded data, and returns a receipt observation. The outer reader also clears its reused raw bytes. The built-in patterns run first, followed by custom literal or Go-regex rules from the runtime policy. The first match becomes `DLP_FINDING` / `ALERT` with a safe label. If no pattern matches, the HTTP/1.x path may emit only a recognized method with `TLS_WRITE` / `OBSERVED`. This audit path neither reads the later OpenSSL result nor blocks the write. [OpenSSL return values](https://docs.openssl.org/3.0/man3/SSL_write/#return-values) · [Probe setup](internal/kernel/kernel_linux.go#L317-L331) · [Probe and copy](bpf/guardrail.bpf.c#L712-L769) · [Go classifier](internal/audit/tls.go) · [Built-in and custom patterns](internal/policy/tls.go)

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

<a name="layer-5-calls-from-the-ring-to-the-signed-file"></a>

### Signed receipts calls

Signed receipts use the shared kernel capture mechanism. The Go daemon signs and stores them in user space.

| API | Input and return | How Guardrail handles it |
| --- | --- | --- |
| Go map lookup for `recordings` and `StopRecording` | Reads the policy’s end time, dropped events, tracking failures, and any error | The collector records whether kernel counters were readable. Root exit or graceful service shutdown sets the end state |
| `ReadInto` and `Flush` | Read a ring record or return an error or drain marker | The daemon marks recordings ready for a drain and seals them at the next applicable boundary. It tracks incomplete drains separately |
| `Recorder.Record` and `RecordEvidence` | Accept decoded kernel metadata or validated evidence from the enrolled application | The recorder uses a mutex and bounded per-policy memory. Open recordings accumulate timeline entries. Application evidence remains marked with its source |
| `json.Marshal` and `sha256.Sum256` | Produce a compact JSON encoding and a 32-byte digest | Chain each entry through its sequence and previous hash. Use matching encoding during verification |
| `ed25519.Sign` and `ed25519.Verify` | Sign the body hash or verify its signature with a public key | Sign returns signature bytes. Verify returns true or false. Successful verification additionally requires a trusted signer and a valid timeline chain |
| `os.CreateTemp`, `Write`, `Sync`, and `os.Link` | Create a staged file, write and persist bytes, then publish the final filename | Check each Go error and sync the directory. Publishing a file with an existing name does not replace its contents. Keep buffered data for retry when sealing fails |

The signed artifact can be imported later through `POST /api/receipts`. The API verifies it and uses PostgreSQL `Begin`, `Exec`, and `Commit` to save the index and original bytes together. The HTTP response is an import result, separate from the original kernel verdict. See [the import and database flow](#from-signed-file-to-postgresql-and-the-browser). [Kernel counters](bpf/events.bpf.h) · [Drain boundary](internal/daemon/run_linux.go#L784) · [Recorder](internal/receipt/recorder.go) · [Signer and publication](internal/receipt/signer.go) · [Verifier](internal/receipt/replay.go) · [Database transaction](controlplane/internal/server/store.go#L263)

<a name="layer-6-calls-applying-labels-and-authorizing-a-receiver"></a>

### Sensitive data egress calls

| Call or helper | Input and return | Handling |
| --- | --- | --- |
| `label_sensitive_read` on covered open, permission, and file-backed mapping paths | Takes a file and enrollment. Reads device and inode, direct tags, output tags, and eligible ancestor rules | No syscall return of its own. Its tag helper returns newly added bits and uses an atomic OR to combine tags in the per-policy map. Record `SENSITIVE_FILE_EXPOSURE` when new exposure is reported |
| `label_sensitive_output` on covered writes or shared mappings | Takes a regular-file output and current enrollment labels. Returns zero or `-EPERM` | Use the map to carry labels forward to other covered readers. An insertion or lookup failure that prevents required label preservation can deny the covered write |
| `label_sensitive_source` on a connect accepted by the applicable checks | Looks up the destination IPv4 address in the source-prefix map and adds its labels if a matching range exists | The helper observes the covered connection attempt and records added labels as `SENSITIVE_SOURCE_CONNECT`. It does not inspect the remote response |
| `sensitivity_egress` on connect and send | Takes a destination and the current policy’s tags. Uses the relevant IPv4 or IPv6 receiver prefix map. Returns zero or `-EPERM` | A receiver must cover every active label. Go decodes the event’s bitmask to names such as `customer_info` and records a denial with `sensitivity_receiver_allowlist` when available |

For example, `file_permission` can label an enrollment reading customer data. A later `socket_sendmsg` checks that enrollment’s latest labels even if the socket was opened earlier. The record carries the labels and destination, without tracing which data bytes were sent. [Sensitivity implementation](bpf/sensitivity.bpf.h) · [Label decoding and receipt actions](internal/audit/event.go#L127)

<a name="layer-7-calls-device-access-allocation-and-zero-fill-evidence"></a>

### Accelerator access calls

The kernel device gate and the GPU library observer are independent parts of accelerator access. Kernel checks can deny covered access to a managed device. Library probes observe the results of selected vendor calls.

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

<a name="layer-8-calls-requests-rule-results-and-evidence-links"></a>

### Runtime findings calls

| Call or interface | Input and return | How the result reaches the reviewer |
| --- | --- | --- |
| `fentry/security_mmap_file(file, prot, flags)` | A null file pointer and requested write and execute permissions trigger an observation when Runtime findings are enabled. The observer runs before the kernel's security checks | Go records `RWX_MAPPING_REQUEST` as `REQUESTED`. The detector can produce a memory-safety indicator. The event records the request before an address or error is returned |
| `lsm/task_fix_setuid(next, previous, flags, ret)` | Read the old and proposed effective UID from kernel credential objects. Observe a change from nonzero to zero when prior checks permit the probe to run | The hook returns the prior `ret`. Go records a `PRIVILEGE_CHANGE_REQUEST`, so reviewers see the proposed transition without inferring that a privilege change occurred |
| Kernel hooks and Go decoders | Supply decoded connection, process, file, sensitivity, TLS-derived, and accelerator observations | Reuse the original action and its decision. A detector rule such as `SSRF_INDICATOR` stays separate from the kernel rule that denied the operation |
| SDK `record_security_signal(...)` → Unix socket JSON evidence | The collector validates a permitted signal category and any required opaque request ID or dependency tuple. The response is `recorded` or `error` | The timeline marks the report as application-supplied. A SQL adapter can report a query error with an opaque ID and the engine checks whether an earlier input report carries the same ID |
| `LoadAdvisories` → `ParseAdvisories` → Go map lookup | Load a local OSV JSON array and index explicit affected versions. Lookup uses exact ecosystem, package and version | The engine can produce `RUNTIME_DEPENDENCY_ADVISORY_MATCH` when an adapter reports a matching dependency. A Maven JAR filename alone supplies no transitive dependency evidence |
| Go `Engine.Observe` | A normalized observation and an observation time. Returns zero or more findings plus a count of omitted findings | Assign evidence IDs, retain a recent supporting event where available, and append findings to the signed timeline. The report resolves those IDs to final sequence numbers |
| Optional offline Ollama `POST /api/chat` | Sends selected categorical fields for already verified findings. Returns accepted rankings or an error | Triage recommendations are shown separately from signed evidence. They do not install policy or send a response to the workload |

SQL/NoSQL, application authorization, and reported dependency loads use structured application evidence. This implementation does not automatically hook a JDBC driver, decode database wire traffic, or inspect JVM class loading. Kernel observations can support a finding, and the application supplies the context it alone can evaluate. [Runtime findings BPF observers](bpf/layer8.bpf.h) · [Application signals](internal/runtimefindings/signal.go) · [Advisory matching](internal/runtimefindings/advisory.go) · [Go detector](internal/runtimefindings/engine.go) · [Report generation](internal/receipt/layer8.go) · [Offline ranking](internal/runtimefindings/triage.go)

### Worked example. Follow one denied connection through all result types

1. A workload calls `connect` to `127.0.0.1:18081`. Linux puts the requested address and port in the context of `lsm/socket_connect`.
2. The eBPF program finds the enrolled cgroup or PID. It looks up the policy’s permitted services and sees that the example only allows TCP `18080`. It tries to submit a ring record with the address, port, policy ID, process ID, and service-denial rule.
3. The hook returns `-EPERM` to Linux. At the application boundary, a conventional C caller gets a failed `connect` with `errno=EPERM`. That happens without waiting for Go or PostgreSQL.
4. Go later reads the binary record through `ReadInto`. It decodes `EGRESS_CONNECT`, `BLOCKED_BY_KERNEL`, and `egress_service_allowlist`. If a recent external-input event was reported, the runtime findings detector may add a finding with a link to the denial and a link to that supporting context.
5. At the end of the capture window, the Go daemon drains available events and seals the JSON. Later, an operator imports it. The console API verifies the chain and signer before storing the summary and original file in PostgreSQL. The reviewer can download the signed original independently of the redacted view.

A returned `EPERM` establishes the application saw a denial from the OS. A matching signed event supplies the observed reason and policy context. If the event was dropped, the application can still receive `EPERM`, but the reviewer may have only the loss counter or separate application evidence. [Lab walkthrough](README.md#run-the-signed-network-incident-demo-on-linux) · [Kernel event construction](bpf/guardrail.bpf.c#L556) · [Go event mapping](internal/audit/event.go#L114)

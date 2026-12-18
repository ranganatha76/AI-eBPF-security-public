# AI eBPF Runtime Guardrail

Guardrail discovers, monitors, and enforces policy for AI workloads on Linux hosts and Kubernetes nodes. A Linux collector loads eBPF hooks, applies policy to enrolled workloads and their descendants, and signs execution evidence. The React console and Go API manage policy, deployments, fleet access, and investigations. A collector can use local policy files or receive live revisions from the control plane.

## Implemented features

| Area | What operators can do |
| --- | --- |
| Workload discovery and enrollment | See why AI agents were detected and whether they are covered. Enroll a host UID, a running PID and its descendants, a systemd service, or a Kubernetes workload. Pick the optional launcher or OCI hook when policy must be active before the workload starts. [Discovery](#automatically-discover-ai-agent-process-trees) · [Linux enrollment](#enroll-a-running-process-by-pid) · [Kubernetes](#enroll-kubernetes-pods-without-an-application-sdk) |
| Workload profiles and rollout | Assign profiles to verified executables, systemd units, or Kubernetes workloads. Kubernetes controller assignments can roll out across prepared nodes in the same cluster, host group, and default policy. Edit or clear policy sections, preview would-deny activity, draft rules from evidence, stage Git-managed changes, deploy a canary, promote, or roll back. [Assignments](#assign-a-full-policy-profile-to-a-workload) · [Monitor](#preview-policy-impact-with-monitor-mode) · [Suggestions](#draft-allowlists-from-a-signed-receipt) · [Rollout](#safer-policy-rollout) · [Policy as code](#policy-as-code) |
| Enforcement | Control executable launches, individual file operations, [host root transitions and cross-workload memory access](#control-privilege-changes-and-process-memory-access). Restrict egress by IPv4 or IPv6 range, protocol, port, or Kubernetes Service. Review resolver activity and use the HTTPS gateway when authorization must distinguish hostnames on a shared IP. Sensitivity labels restrict where covered workloads can send data. [Executables](#executable-allowlists) · [File operations](#make-a-workload-directory-read-only) · [Network rules](#configure-ip-ranges-destination-denies-and-dns-visibility) · [HTTPS gateway](#verify-https-hostnames-with-the-egress-gateway) · [Sensitive data](#sensitive-data-egress) · [Accelerator access](#accelerator-access) |
| AI APIs and emergency controls | Govern model providers and models, HTTP MCP servers and tools, and supported Jira and Confluence actions. Restrict MCP arguments, require approval for an exact call, limit run activity, and monitor, block, or redact supported gateway content. Request narrowly scoped, time-limited exceptions with approval. Quarantine an eligible systemd workload and verify collector recovery. [AI and MCP gateway](#manage-ai-and-mcp-gateway-access) · [Exceptions](#temporary-scoped-exceptions) · [Quarantine](#quarantine-a-managed-systemd-workload) · [Continuity](#keep-systemd-workload-enforcement-active-during-collector-replacement) |
| Evidence and integrations | Investigate live denials and would-deny activity, signed checkpoints and final receipts, TLS audit, and runtime findings. Group repeated decisions, correlate workload traces, and use bundled observability or customer-managed destinations. [Running workloads](#investigate-a-running-workload) · [Incidents and integrations](#incident-groups-and-integrations) · [TLS audit](#add-custom-tls-audit-patterns) · [Runtime findings](#runtime-findings) |
| Agent investigations and response | Review Agent Runs, inspect individual decisions and compare behavior with earlier runs. Track delegated identities, sensitive data movement, and reported database and retrieval activity. Open incident cases on demand and verify deployment from a completed signed receipt. [Agent Runs](#investigate-an-agent-run) · [Incident cases](#investigate-an-incident-and-verify-deployment) · [Coverage reports](#export-coverage-and-open-risks) |
| Supply chain | Review MCP servers, plugins, skills, hooks, and observed MCP tool changes. Correlate protected self-hosted CI jobs with signed execution evidence and enforce npm package rules through the configured proxy. [Tooling inventory](#track-agent-tooling) · [CI Runs](#protect-agent-steps-on-self-hosted-linux-ci) · [Package Guard](#guard-npm-package-installs) |
| Installation and fleet operations | Verify signed packages, enroll collectors, run `guardrail doctor`, and inspect host coverage. Manage host groups, named users, fleet roles, and the audit trail. Search the fleet and review queued receipts and reported event loss. [Linux packages](#install-and-enroll-a-linux-collector) · [Fleet administration](#fleet-and-team-administration) · [Fleet scale](#fleet-scale-and-delivery-health) |

The [architecture](DESIGN.md) explains how these features fit together. The [detailed design](DETALIED-DESIGN.md) describes the interfaces and failure behavior. The [support matrix](deploy/packages/SUPPORT.md) lists verified host and runtime configurations.

## Layout

| Path | Responsibility |
| --- | --- |
| `main.go` | Calls `daemon.Main()` |
| `ui/src` | React console organized by investigation, workload, policy, tooling, and fleet workflows |
| `controlplane/internal` | Go HTTP handlers, PostgreSQL storage, and supporting policy, coverage, evidence, telemetry, and package modules |
| `internal/daemon` | Starts the services, reads events, and handles shutdown |
| `internal/kernel` | Loads and attaches eBPF, manages the allowlist and PID map |
| `internal/registration` | Authenticates socket peers, installs policy, and reaps expired registrations |
| `internal/policy` | Validates destinations and resolves hostnames to IPv4 and IPv6 addresses |
| `internal/audit` | Decodes events, detects secret patterns, and logs redacted alerts |
| `internal/receipt` | Records, signs, verifies, and replays per-enrollment timelines |
| `internal/sensitivity` | Compiles administrator-defined sensitivity labels and trusted IPv4 ranges |
| `internal/gpu` | Loads accelerator access profiles and accounts for observed runtime calls |
| `internal/accel` | Identifies supported runtime adapters and locates their libraries |
| `bpf/guardrail.bpf.c` | Implements process lineage, LSM enforcement, and OpenSSL probes |
| `bpf/events.bpf.h` | Defines the shared event layout and capture helpers |
| `bpf/sensitivity.bpf.h` | Tracks sensitivity and enforces the tagged-data egress policy |
| `bpf/gpu.bpf.h` | Enforces managed device access and observes selected accelerator APIs |
| `guardrail_sdk.py` | Enrolls Python agents and submits application evidence |
| `agent_demo.py` | Provides the Python wrapper and runs the local demo |

## Build and run

For a fresh deployment, [install the control plane](#installing-the-control-plane) once, then [install the data plane](#installing-the-data-plane) on each host or Kubernetes node you want to protect. For a host that will enforce local policy files, follow [Automatically monitor a Linux UID](#automatically-monitor-a-linux-uid). Managed and standalone collectors enforce in the Linux kernel and can produce signed receipts for the same [security console](#standalone-security-console).

```mermaid
flowchart LR
    Console["Shared Guardrail console"] <-->|"Policy revisions and collector status"| A["Host A · connected collector"]
    Console <-->|"Policy revisions and collector status"| B["Host B · connected collector"]
    Config["Root-owned local policy files"] --> C["Host C · standalone collector"]
    A --> Files["Signed receipts on each host"]
    B --> Files
    C --> Files
    Files -->|"Operator or API import"| Console
```

The [system design](DESIGN.md) describes the boundaries of the security features. The [detailed design](DETALIED-DESIGN.md) covers the kernel lookup and rollout sequences.

Use Linux on amd64 or arm64 with BTF, BPF LSM, and uprobes enabled. Install Go 1.22 or later, Clang with the BPF backend, LLVM, bpftool, libbpf headers, and make. The demo also uses Python 3.9+ and the OpenSSL CLI. Check that the kernel exposes its BTF and has `bpf` active in its LSM list. [Linux BPF LSM documentation](https://docs.kernel.org/bpf/prog_lsm.html)

```sh
test -r /sys/kernel/btf/vmlinux
sudo cat /sys/kernel/security/lsm
make build
sudo install -d -o root -g root -m 0750 /etc/agent-guardrail
if ! sudo test -e /etc/agent-guardrail/registration.json; then
  sudo install -o root -g root -m 0640 \
    deploy/registration-policy.example.json /etc/agent-guardrail/registration.json
fi
```

Edit `/etc/agent-guardrail/registration.json` before starting. Run `id -u` from the workload account and use that UID in the registration principal. List the exact hostnames or IP literals the workload may request. An optional `allowed_services` array such as `[{"protocol":"tcp","port":443},{"protocol":"udp","port":53}]` also limits covered connections and sends by port, including loopback. The address rules still apply. You can also [export these rules from the console](#author-and-deploy-a-policy-profile).

### Automatically monitor a Linux UID

Use this mode to monitor every existing and new process for a Linux account. Check the account with `id -u your-workload-user` on the host. In this example the UID is `501`. From the repository checkout on a fresh host, after the build:

```sh
sudo install -d -m 0750 /etc/agent-guardrail
sudo sh -c 'umask 027; cat > /etc/agent-guardrail/runtime.json' <<'JSON'
{"monitor_uids": [501]}
JSON
sudo sh -c 'umask 027; cat > /etc/agent-guardrail/registration.json' <<'JSON'
{"principals": []}
JSON

sudo ./agent-guardrail \
  -runtime-policy /etc/agent-guardrail/runtime.json \
  -registration-policy /etc/agent-guardrail/registration.json
```

Leave the collector running. Start the workload normally as that account. Processes already running under the UID pick up the policy on their next covered operation. The kernel hooks look up the host UID directly and track forks. This path needs no workload socket request or launcher. The empty principal list blocks covered non-loopback egress while network egress enforcement is enabled. Add a principal for UID `501` with the actual destinations the workloads need before selecting a UID that requires network access.

For live UI updates, open **Enroll & Assign**, select the Linux host, and choose **Enroll a workload → Manual workload → By UID**. In **Enroll by UID**, enter `{"monitor_uids": [501]}` and click **Save UID list**. The collector applies the list at check-in. Configure destinations in the profile’s **Network egress** tab and save that separately as a profile revision. **Clear UID list** empties the draft. Save it to remove UID monitoring on the selected collector.

### Enroll a running process by PID

Open **Enroll & Assign**, select the Linux host, and choose **Enroll a workload → Manual workload → By PID**. Guardrail selects the host automatically when you can operate only one. Enter one host PID or a list such as `1234, 5678`, then choose **Monitor processes**. The field also accepts spaces, newlines, or a JSON object such as `{"pids":[1234,5678]}`. Requests can contain up to 16 distinct PIDs for processes owned by non-root users.

**Active and pending** shows root PIDs being enrolled or monitored. Expand **Recent history** to review finished or failed enrollments. Failures from the latest request also appear beside the form.

The collector validates each process during its next check-in and reports its name, owner UID, start time, and enrollment status. Choose **Preview** when you want to review the identity and confirm each PID before monitoring starts.

The collector applies the assigned profile to the selected root and its existing and new descendants. Each enrollment row identifies the root PID. The signed decision summary can identify the descendant that attempted a blocked operation when the receipt records its ancestry. The enrollment ends when the root exits, and a reused PID or restarted collector requires a new enrollment request. This is a temporary collector action and does not create a saved policy revision. The process owner's UID selects the egress principal. When enabled, network egress enforcement blocks covered non-loopback egress if the profile supplies no matching grant.

### Make a workload directory read-only

Open **Policies → File protection → Add rule**, enter an existing absolute Linux path, and select the operations to block. New rules block **Write**, **Create**, **Delete**, **Rename**, and **Link** by default. **Read** stays allowed wherever Linux permissions and other rules allow it. Use **Monitor** to review would-deny operations, then publish **Enforce** and check the collector’s applied revision.

```json
{
  "paths": [{
    "path": "/srv/app/reference-data",
    "deny_operations": ["write", "create", "delete", "rename", "link"]
  }]
}
```

- **Read** covers readable opens, descriptor reads, and file-backed mappings. **Write** covers writable opens, descriptor writes, truncation, attribute changes, and writable shared mappings.
- **Create** covers files, directories, and special nodes. **Delete** covers unlink and directory removal. **Rename** checks both sides of a move, and replacement of an existing destination also checks Delete. **Link** checks the source and destination of a hard link and the destination of a symbolic link.
- Exact file rules follow the pinned inode across aliases. Directory rules follow the dentry ancestor chain within a mount. A separate mount or a hard-link alias outside the protected tree needs its own rule or an exact file rule. With operation rules on a directory, paths deeper than the 32-entry ancestor walk are conservatively denied. Existing memory mappings may retain permissions granted before the policy took effect.
- Existing `deny_access: true` rules keep their original behavior. Use one rule format per path entry. Sensitive data labels may share the same entry. Keep the Linux workload enrolled and upgrade collectors before publishing operation-specific rules.

### Configure IP ranges, destination denies, and DNS visibility

In **Policies → Network egress**, add a rule under **Workload egress bindings** or **UID egress rules**. Enter a destination per line, such as `192.0.2.0/24`, `2001:db8:42::/48`, or `svc:apps/api`. To allow the Kubernetes Service `api` in namespace `apps` on TCP 443, add `svc:apps/api` and choose **Restrict to a port → TCP → 443**. Port selections apply to every destination in that rule.

**Destination rules** give each IP or CIDR its own Allow or Deny action, TCP or UDP protocol, and single port or inclusive port range. For example, add an Allow for TCP 443 and a Deny for TCP 22 on the same subnet. A matching deny wins. A matching allow adds a grant for operator-enrolled workloads under the applied profile. Socket clients retain their originally authorized destination scope. Existing UID, workload and process rules handle destinations that do not match a destination rule. Signed receipts show the matching destination rule ID.

Under **Explicit destination denies**, add an IP or range such as `192.0.2.128/25`. A matching deny wins over the allowlist. **Monitor** records the decision as would-deny. **Enforce** blocks it. Use **Review changes → Publish revision** to deploy.

Service destinations require a collector configured with Kubernetes API access. Grant the collector permission to get, list and watch Services and to list and watch EndpointSlices in the destination namespaces. For a regular Service, Guardrail matches the ClusterIP seen by the kernel hook. For a headless Service, it matches ready, non-terminating addresses from EndpointSlices owned by that Service. ExternalName, NodePort addresses, and datapaths that replace the ClusterIP before Guardrail’s hook are outside that matching scope. Managed collectors watch configured Services and EndpointSlices and reconcile on changes, with a periodic refresh as a fallback. Open **Hosts** and expand **Kubernetes Service destinations** to see the last applied addresses and change time. Standalone collectors resolve them at enrollment. A successful refresh withdraws the grant when the Service is missing or its addresses cannot be verified.

Enable **Record DNS questions and answers** in Network egress to see evidence in **Incidents → Evidence timeline → DNS lookups**. The collector observes host libc resolver calls and bounded UDP DNS messages on port 53, including A and AAAA replies matched to an observed question. A later connection to a returned IP in the same enrollment can show the earlier DNS names. This is an observation link with a time limit, and the connection can have another reason for using that IP. Libc calls can include cached or local names. Packet visibility covers complete IPv4 and IPv6 UDP packets up to a 512-byte DNS message. TCP DNS, fragments, IPv6 extension headers and encrypted DNS are outside packet coverage. Enable this where recording private hostnames and answer addresses is appropriate.

### Verify HTTPS hostnames with the egress gateway

Network egress resolves hostname entries to IP addresses. To authorize one HTTPS hostname when several share the same IP and port, send the workload’s API requests through a dedicated Guardrail egress gateway. The gateway accepts HTTPS requests from the configured workload certificate identity and forwards them to one HTTPS origin, verifying that origin’s certificate.

1. Build the gateway with `go build -o guardrail-egress-gateway ./cmd/guardrail-egress-gateway`.
2. On a private address distinct from the workload host’s loopback, start a gateway for the HTTPS API. Use a server certificate for the gateway DNS name and a trusted workload client certificate containing the configured URI SAN.

   ```sh
   ./guardrail-egress-gateway \
     -listen 192.0.2.10:8443 \
     -hostname codex-gateway.example.com \
     -upstream https://api.example.com \
     -cert /etc/guardrail/gateway.crt \
     -key /etc/guardrail/gateway.key \
     -client-ca /etc/guardrail/workload-ca.crt \
     -client-identity spiffe://example.com/codex
   ```

3. Configure the workload’s HTTPS API base URL as `https://codex-gateway.example.com:8443`. Configure its HTTPS client to present its client certificate and trust the gateway certificate. For a smoke test, use `curl --cert workload.crt --key workload.key --cacert gateway-ca.crt https://codex-gateway.example.com:8443/`.
4. In the workload’s **Network egress** rules, allow the gateway IP on **TCP 8443**. Set the policy to **Enforce** and confirm the collector applied it. Remove direct grants and exceptions for the upstream or other relays. If the workload needs DNS, grant its resolver only or supply a managed host entry for the gateway. A colocated workload can still reach loopback services, so isolate any that can relay traffic.

The gateway is a separate HTTPS API endpoint for clients that support a custom base URL and mutual TLS. Deploy one gateway listener per workload identity and upstream origin. Gateway settings are startup flags. The console publishes the workload’s IP and port rules. The gateway uses the system CA store for the upstream unless `-upstream-ca` supplies a private CA bundle. It rejects generic proxy tunnels, upgrades, and upstream redirects.

### Manage AI and MCP gateway access

Open **Policies → AI & MCP Gateway** in the workload’s profile. Add the target names used by your gateway listeners and select what each target allows.

| Target | Available controls |
| --- | --- |
| OpenAI-compatible model API | Exact provider target and model ID for Chat Completions or Responses |
| HTTP MCP server | Exact server target and tool name in `tools/call` |
| Jira Cloud | Search or read issues and create issues |
| Confluence Cloud | Search, read, create, or edit pages |

**Enforce** forwards only matching calls. **Monitor** forwards supported calls and records would-deny decisions for unmatched rules. **Off** closes gateway access for that profile and keeps the saved rules. Jira and Confluence connectors use the configured tenant origin and account. Use the account’s Atlassian permissions to limit accessible projects and spaces.

1. Deploy the gateway on the Linux collector host. Give it a dedicated non-root UID and membership in the collector socket group. Start the collector with `GUARDRAIL_GATEWAY_TRUST=/etc/agent-guardrail/gateway-trust.json` and a root-owned file such as:

   ```json
   {
     "spiffe://example.com/workloads/codex": {"gateway_uid": 17001, "workload_uid": 17002}
   }
   ```

2. Use the HTTPS listener command above with the actual Jira or Confluence HTTPS origin. Add `-integration jira -target jira-cloud`, `-integration confluence -target confluence-cloud`, `-integration mcp -target internal-mcp`, or `-integration openai -target openai`. Set `-collector-socket` if using a custom socket path. Supply the upstream account through `-upstream-authorization-file`, a private file containing the full Authorization header value. The gateway supplies this credential itself. Give the workload a client certificate with the matching URI SAN and keep its key accessible only to that workload account.
3. Configure the workload’s API client for the gateway HTTPS URL, client certificate and gateway CA. From the enrolled root, use `sdk.gateway_headers("spiffe://example.com/workloads/codex")` and add the returned header to the request. For an already enrolled process, construct `GuardrailSDK(0, [])` and call that helper directly. Keep the header out of logs and refresh it during long runs. Its lifetime is two minutes and it expires immediately when the enrollment ends. For an OCI-enrolled Kubernetes container, give only the enrolled container access to the collector socket and run the SDK from its enrolled root process. Set `workload_uid` to the Unix UID the collector sees for that process. The Kubernetes profile UID can differ.
4. In **Network egress**, allow the gateway IP and port. Remove direct upstream grants and alternate proxy access, and confirm the collector applied the enforcing revision. Each gateway listener forwards to its configured HTTPS origin. MCP supports JSON requests sent by POST to the configured `-mcp-path` (default `/mcp`), with single requests for setup, tool listing and tool calls. Hosted tools on model APIs and local stdio MCP are outside this integration.
5. After the collector seals and delivers the receipt, open **Incidents → Signed receipts**, select the receipt, and choose **Evidence timeline → AI & MCP Gateway**. Each supported decision records the enrollment PID, provider or server, model or tool or action, and applied profile revision. The console keeps request bodies out of the timeline. To include short JSON request bodies in the downloadable signed artifact, enable **Include request bodies in signed receipts** and start the listener with `-capture-payloads`. Calls require active signed receipt capture. The gateway stops forwarding if capture is paused or the session reaches its receipt event limit. Configure collector receipt delivery and bind its signing public key to show gateway evidence automatically in the console. Use TLS audit settings separately to control kernel-side sampling.


### Restrict MCP tool arguments

In **Policies → AI & MCP Gateway**, allow the server and tool under **MCP servers**, then add one or more **MCP argument scopes** for that pair. Enter the exact top-level argument name used by the tool, choose Project, Repository, Path, or Resource, and list the approved string values. For example, a repository-reading tool can require both `repository` equal to `platform/release` and `path` equal to `docs/runbook.md`.

Each scope requires every configured argument and accepts only those arguments. Paths use exact canonical POSIX syntax and can be absolute or repository-relative. The MCP server resolves symlinks and enforces filesystem containment. Requests outside the scope are blocked in **Enforce** and recorded as would-deny in **Monitor**. Decision Inspector shows the scope result. Existing request-body capture settings govern access to argument values in signed receipts.

Upgrade the control plane and collectors before updating the gateway. Scoped calls require a gateway that relays the same argument object it forwards upstream.

### Require one-time approval for an MCP action

In **Policies → AI & MCP Gateway → MCP argument scopes**, list the eligible values under **Approved values** and copy the high-risk subset into **Values that require approval**. For example, allow `dev/config` and `prod/config` on an `edit_config` tool, then require approval for `prod/config`. For a field such as replacement text, choose **Text requiring approval** and leave both value lists empty. Every call with that field requires review of the proposed text. Keep an exact scope on the resource identifier. Use **Enforce** to hold the call. **Monitor** records that an action would require approval and forwards it.

A held call returns HTTP 409 with a `Guardrail-Approval` response header. A fleet approver for the collector opens **Action Approvals**, reviews the exact request arguments, then approves once or rejects it. After approval reaches the collector, the client retries the same MCP request with the original JSON-RPC ID, MCP session headers, and the returned `Guardrail-Approval` request header. The client may refresh its enrollment token for the same running workload. The approval expires five minutes after the initial request and is consumed before forwarding. A request with changed arguments, a changed policy revision, or a different workload requires its own approval. An upstream failure after forwarding also requires a fresh approval for another attempt.

This workflow requires a managed collector. Upgrade the control plane and collector before the gateway, then publish approval rules to upgraded collectors. In **Action Approvals**, expand a pending request to see its exact arguments, even when receipt body capture is off. Use tools whose approval arguments can be shared with authorized reviewers. Arguments are removed after review or expiration. **History** shows recent requests and their decisions for seven days after expiry, including the reviewer and when the collector reported using the approval. The console audits the review and the signed gateway receipt records the approval ID and enforcement outcome. Gateway or collector restarts require a fresh request.

### Set gateway run limits

Open **Policies → AI & MCP Gateway → Run limits and loop detection**. Set a maximum for tool calls, model calls, upstream failures, duration, or reserved model output tokens. Limits follow the signed workload enrollment across gateway listeners. A duration limit uses the enrollment start time. Call and failure counters start when limits are enabled for the enrollment and are held in the collector for that run. Use **Enforce** to stop forwarding calls that exceed a limit and **Monitor** to record would-deny decisions.

Tool counts include MCP tool calls, Jira actions, and Confluence actions. MCP session setup, tool listing, and other protocol housekeeping are outside those counts. The failure limit counts failed HTTP requests, transport failures, and error results recognized in bounded JSON or server-sent events. In-flight calls reserve failure allowance until the gateway reports their outcome. If an outcome never reaches the collector, it counts as a failure after two minutes. The failure limit applies across tools and models within the enrollment.

The model output budget requires an explicit positive request cap. Responses uses `max_output_tokens`. Chat Completions uses `max_completion_tokens` or the legacy `max_tokens`, multiplied by `n` when multiple choices are requested. Guardrail reserves the declared maximum before forwarding and does not refund unused reservations. This bounds requested model output where the upstream honors those fields. Input tokens, provider charges, and usage through direct connections are outside this budget.

Enforce mode cancels in-flight gateway requests at the run deadline, and tracked requests have a 90-second gateway timeout when the failure limit is active. Cancellation closes the gateway request. An upstream server may continue work it already accepted. OpenAI background requests are blocked when duration, failure, or output budget limits require synchronous execution. Local commands and process lifetime are controlled separately. Decision Inspector identifies the limit that blocked a call. Upgrade the control plane and collectors before their gateways, then publish run limits to upgraded workloads.

### Protect model prompts and MCP tool outputs

Open **Policies → AI & MCP Gateway → Prompt and tool-output protection**. Choose Monitor, Block, or Redact independently for model prompts and MCP tool outputs. Select credentials, email addresses, or checksum-valid payment card numbers. Credential detection looks for recognizable tokens, bearer values, private keys, and known credential field names. Monitor records categories and forwards the original. Block prevents forwarding. Redact replaces matched text with `[REDACTED]` while preserving the JSON structure. Put the gateway in **Enforce** to apply blocking and redaction.

Inspection covers plaintext JSON prompt requests to Chat Completions and Responses, including requests that ask the model to stream its response. Tool-output inspection covers single JSON-RPC responses to MCP tool calls. It does not inspect streaming MCP responses, model responses, tool arguments, headers, or direct connections. Each inspected body is limited to 256 KiB. In Block and Redact modes, uninspectable payloads such as encoded attachments, unsupported response formats, oversized bodies, or invalid JSON are blocked. Redact also blocks matches in fields it cannot safely rewrite, such as JSON keys and protocol identifiers. The detectors match known patterns inside individual values and do not decode arbitrary encodings or join split values.

Decision Inspector shows the action and detected categories. The gateway does not record matched values or tool response bodies. Configuring prompt protection also suppresses prompt body capture in signed receipts. Upgrade the control plane and collectors before their gateways, then publish the policy to upgraded workloads.

### Trace delegated identities

Open **Workloads → Agent Runs** and choose a run. **Delegated identity** shows the application-reported user, agent, and sub-agents alongside the verified Linux or Kubernetes workload enrollment and its gateway mTLS identity fingerprint. The signed decision identifies the target, operation, and applied policy revision. A scope expansion flags a label added at an adjacent reported handoff or at the downstream credential boundary.

An application can report identity context when it asks the enrolled process for gateway headers. Supply a stable opaque user reference after authenticating the user in the application. The collector converts it to a keyed fingerprint before issuing the short-lived context. The reference itself is not written to receipts, and the fingerprint can change after a collector restart.

```python
headers = sdk.gateway_headers(
    "spiffe://example.com/release-agent",
    delegation={
        "user": {"ref": "user-7df4", "scopes": ["repository:read"]},
        "agent": {"ref": "release-agent", "scopes": ["repository:read"]},
        "sub_agents": [
            {"ref": "review-agent", "scopes": ["repository:read"]},
        ],
    },
)
```

For a gateway listener using `-upstream-authorization-file`, set `-upstream-credential-ref release-service` and optionally `-upstream-credential-scopes '["repository:read","repository:write"]'`. Use an inventory label for the credential reference and keep actual credentials in the private authorization file. This example shows `repository:write` added at the downstream credential boundary.

Use the same literal permission vocabulary for reported delegation and configured credential scopes. Each identity can report up to six labels, and a context can carry up to two sub-agents. Omit scopes when unknown and supply an empty list when the effective set is empty. Scope inventories are application or operator declarations, with no live introspection of OAuth tokens, provider IAM roles, or upstream acceptance. An expansion is an audit finding and does not grant permissions. User and logical agent references are application-reported, while the collector verifies the enrollment that requested the context. A one-time approval remains bound to the delegation used to request it. Upgrade the control plane and collectors before their gateways, then update applications that supply delegation metadata.

### Track agent tooling

Open **Agent Tooling** to search and filter MCP servers, plugins, skills, and hooks by collector, type, and approval status. Operators can register a source, version or digest, and owner on collectors they manage. Each registered version starts in **Pending review**. Approvers can record a decision and note. Guardrail adds registration, owner changes, and review decisions to the fleet audit log.

Verified completed receipts from connected collectors add MCP server names and link to the signed gateway evidence. Gateway receipts report the server name, so register the installed source and version before approving it. Plugin, skill, and hook entries come from operator registration. Approval is inventory metadata, and gateway policy controls runtime access.

### Review MCP tool changes

Open **Agent Tooling → MCP tool changes** after a connected collector delivers a completed receipt containing a gateway tool listing. Guardrail fingerprints each tool’s description and input schema from successful JSON `tools/list` responses. The gateway also records the verified HTTPS endpoint and upstream TLS public key fingerprint. JSON object key order and whitespace do not affect schema fingerprints. **Compare definition** shows the baseline and current values side by side, highlights changes, and links to the signed receipt. The inventory stores fingerprints. In **Inventory**, **View details** shows the tooling version, source, owner, and approval details when available.

An updated definition returns to **Pending review** and retains the last approved fingerprints for comparison. An approver can approve or reject the observed revision, and Guardrail rejects stale review submissions. This capture path supports JSON responses up to 256 KiB with up to 128 tools per response. Gateway policy controls runtime access. Upgrade the control plane and collector before enabling capture with the updated gateway.

### Bind network egress to a workload

Under **Policies → Network egress → Workload egress bindings**, choose **Add rule**. Select the enrolled systemd unit or exact Kubernetes namespace and Pod name, then enter its allowed destinations and optional protocol and port restrictions. **Review changes → Publish revision** sends the saved profile to assigned collectors. Use **Advanced JSON** to import or edit the same rules in bulk. A binding sets the egress destinations and services for an enrolled workload even when another workload on the same collector runs as the same UID.

```json
{
  "principals": [],
  "workloads": [
    {
      "systemd_unit": "codex.service",
      "allowed_domains": ["codex-api.example.com"],
      "allowed_services": [{"protocol": "tcp", "port": 443}]
    },
    {
      "systemd_unit": "claude.service",
      "allowed_domains": ["claude-api.example.com"],
      "allowed_services": [{"protocol": "tcp", "port": 443}]
    },
    {
      "kubernetes_namespace": "agents",
      "kubernetes_pod": "claude-0",
      "allowed_domains": ["claude-api.example.com"],
      "allowed_services": [{"protocol": "tcp", "port": 443}]
    }
  ]
}
```

Replace the example destinations with the addresses or hostnames approved for each workload.

- **systemd**. Run the named service directly under the collector’s managed cgroup slice and enroll it through the launcher. The unit name comes from the verified host cgroup. Start a bound service without `-enroll-domains` because its binding supplies the destinations.
- **Kubernetes**. Use the Guardrail RuntimeClass and updated OCI hook on a supported containerd/systemd node. Set the exact namespace and Pod name. The hook reads the container runtime’s Pod identity, and the collector checks the Pod UID against the cgroup. Protect the selected namespace and Pod names with Kubernetes access controls.
- **Live changes**. Save the profile revision to update the egress of existing bound workloads. Removing a binding revokes egress grants for its active enrolled instances. Use a new managed enrollment to select a binding for a workload that was already enrolled through the UID fallback.

The signed receipt shows the selected binding under **Policy & coverage**. File protection and the other feature settings continue to come from the collector’s assigned profile.

### Safer policy rollout

In **Policies**, edit an existing profile and select **Review changes**. The preview lists affected collectors and the workloads they currently report. Select up to 32 online collectors and choose **Deploy canary**. The revision applies to that profile on the selected collectors, including workloads that use it through an assignment. A standard **Publish revision** deploys immediately to all assigned collectors.

Choose **Preview impact** before deploying a draft or Git candidate. The preview compares the proposed policy with up to 12 signed completed runs from the prior 30 days. Selecting canary collectors narrows the comparison to those collectors. The results highlight new blocks and show the recorded outcome beside the predicted one. Guardrail evaluates gateway allowlists, recorded host-root and cross-enrollment memory attempts, and explicit egress address denies. It marks decisions that need live DNS, file identity, or other collector evidence as **Undetermined**. The preview uses the recorded assignment mode where available and the collector’s current default profile for receipts that lack a profile name. Previewing leaves the draft open for review.

The **Policy rollout** panel shows applied, waiting, failed, and offline collectors, with server-side search and pagination. Review the signed receipt block count and recent Monitor mode would-deny count for the canary revision. Promotion requires acknowledgments from all selected collectors, including any outside the current page. **Promote to all collectors** then releases the revision to all assigned collectors, including those that connect later.

**Roll back** publishes the previous policy bytes as a new revision. During a canary, only selected collectors receive the rollback. After promotion, the rollback becomes the released revision for all affected collectors. Offline collectors receive their desired revision on their next successful check-in.

### Policy as code

Keep Guardrail profiles and shared rules in your organization’s Git repository. CI submits the policy at a merged commit. An operator reviews the compiled diff and publishes it using the existing rollout controls. Linux collectors pull the resulting revision and report what they applied.

```mermaid
flowchart LR
    Git["Organization Git repository"] -->|"Merged policy commit"| CI["CI runner"]
    CI -->|"Validate and stage over HTTPS"| API["Guardrail API"]
    UI["Operator in Policies"] -->|"Review, deploy canary, promote or roll back"| API
    Feed["Configured HTTPS deny lists"] -->|"Periodic validated snapshots"| API
    Linux["Linux collectors"] -->|"Pull desired revision and report status"| API
```

Set these environment variables on the control plane, or in the Compose environment. Give the CI secret to the protected-branch job.

| Variable | Value |
| --- | --- |
| `GUARDRAIL_POLICY_CI_TOKEN` | Dedicated secret of at least 32 characters, distinct from all console tokens |
| `GUARDRAIL_POLICY_REPOSITORY` | Git repository identity such as `acme/security-policies` |
| `GUARDRAIL_POLICY_PROFILES` | Comma-separated names that this CI token may submit |
| `GUARDRAIL_POLICY_FEEDS` | Optional JSON object of named public HTTPS endpoints, for example `{"restricted-egress":"https://feeds.example.com/denies.json"}` |
| `GUARDRAIL_POLICY_FEED_INTERVAL` | Refresh interval. Defaults to `5m` and accepts `1m` through `24h`. |

Start with [the example policy document](deploy/console/policy-source.example.json). The `profile` object uses the normal profile format and supports every profile control. Put shared named rules in a committed JSON file and bundle it as `rulesets` in each profile document that uses it. The compiler processes only the rule sets named in `imports`. A rule set may contain `allow_destinations`, `deny_destinations`, `deny_feeds`, and `protected_paths`. Allow entries must opt in through `allow_for`, targeting an existing `uid:501`, `systemd:unit.service`, `kubernetes:namespace/pod`, or `process:<instance-id>` registration rule. They keep that rule’s service restrictions. Protected paths and explicit denies apply across workloads using the compiled profile.

Define each external list as a JSON array of up to 1,024 IPv4 or IPv6 addresses and canonical CIDRs. Reference its configured name in `deny_feeds`. Guardrail validates the entire list, keeps the last valid snapshot if a fetch fails, and makes changed content available as a new candidate. Feed refreshes require operator review before they reach collectors. Allow a configured feed to complete its first refresh before submitting a policy that uses it.

Use a CI job with `git`, `jq`, and `curl`. Set `GUARDRAIL_URL` to the HTTPS console origin, `GUARDRAIL_PROFILE` to an allowed name, and `POLICY_FILE` to the committed path. Serialize submissions per profile and verify the checked-out commit is still the protected branch tip before staging it.

```sh
set -eu
: "${GUARDRAIL_URL:?}" "${GUARDRAIL_PROFILE:?}" "${GUARDRAIL_POLICY_CI_TOKEN:?}" "${POLICY_FILE:?}"
case "$GUARDRAIL_URL" in https://*) ;; *) exit 1 ;; esac
endpoint="${GUARDRAIL_URL%/}/api/policy-code/$GUARDRAIL_PROFILE"
commit=$(git rev-parse HEAD)
head=$(printf 'Authorization: Bearer %s\n' "$GUARDRAIL_POLICY_CI_TOKEN" |
  curl --proto '=https' -fsS --header @- "$endpoint/head")
source_file=$(mktemp)
submission=$(mktemp)
trap 'rm -f "$source_file" "$submission"' EXIT
git show "$commit:$POLICY_FILE" > "$source_file"
jq -n --arg commit "$commit" --argjson head "$head" --slurpfile document "$source_file" '
  if ($document | length) == 1 then
    {commit: $commit, previous_commit: $head.commit, base_revision: $head.revision, document: $document[0]}
  else error("expected one policy document") end
' > "$submission"
printf 'Authorization: Bearer %s\n' "$GUARDRAIL_POLICY_CI_TOKEN" |
  curl --proto '=https' -fsS --header @- --header 'Content-Type: application/json' \
    --request PUT --data-binary "@$submission" "$endpoint/source"
```

Append `?validate=true` to the submission URL for a validation-only job. The token can read the profile head and submit or validate candidates for its permitted names. A conflict means the base revision or staged commit changed. Read the current head and rerun CI against the protected branch tip.

In the console, open **Policies → Policy as code → Review Git candidate**. Inspect the diff and use **Explain a destination IP** to see which prefix matches and its source. Start with a canary when the profile is assigned to collectors. A new or unassigned profile can be published directly. After publishing a Git candidate, revise the profile through Git. Rollback remains available in **Policy rollout** and restores the previous policy and provenance. Resubmit from CI against the rollback revision to resume Git publishing.

An explicit destination deny wins over network allowlists and scoped network grants. Overlapping denies use the longest matching prefix for explanation, with the other matches shown below it. Network **Monitor** records the match as a would-deny, **Enforce** blocks it, and **Off** turns off network egress decisions. Sensitive-data rules evaluate independently. Deploy updated collectors before publishing a profile that uses explicit destination denies.

### Executable allowlists

Open **Policies → Executable allowlists** and enter Linux paths under **Allowed executables** or **Blocked executables**. Guardrail assigns the rule IDs. Choose what happens to **Unlisted executables**:

- **Allow unless blocked** lets unlisted programs run.
- **Block unless allowed** blocks unlisted programs. If the allowed list is empty, every covered exec is blocked in Enforce mode.
- A block wins when the same executable matches both lists.

Choose **Monitor** to see what would be blocked, **Enforce** to apply the decisions, or **Off** to pause checks and keep the saved rules.

Git-managed profiles and JSON use these fields in the `sensitivity` section. Keep IDs unique across both lists. Older profiles with an allowlist and no explicit default continue to block unlisted executables.

```json
{
  "executable_default": "deny",
  "executable_allowlist": [{"id": 41, "path": "/usr/bin/git"}],
  "executable_blocklist": [{"id": 42, "path": "/usr/bin/curl"}]
}
```

The collector pins approved files by Linux identity. A blocked executable matches the current file and the name inside its pinned, root-managed parent directory, so hard-link aliases to the current file and replacements installed at that name are covered. A path with an existing trusted parent can be blocked before the file is installed. Use canonical, collector-visible paths without symlinks. For either list, parent directories must be root-owned and free of group or world write access. Allowed executables must also be root-owned regular files with the same write restrictions and without set-ID bits. A path-only approval can resolve to a new administrator-installed version when the collector next loads the rule. Rules containing a stored digest continue to require a match.

Checks apply to exec attempts by enrolled workloads and their descendants. With the launcher, include the workload entry executable itself. For kernel-handled interpreter scripts, both the script and its interpreter must match. An approved interpreter may still run code inside its own process. Use separate policy controls for file access and network egress. In Kubernetes, the approved file identity must be visible from the collector and match the inode that the container actually executes.

Use **Workloads → Protection → Executable allowlists** to look up rule IDs. In **Incidents → Evidence timeline**, filter for **Executable allowlists** to see a matching rule ID or the unmatched decision. **Monitor impact** groups recent would-deny checks for the feature. Build or upgrade the collector before publishing profiles with these rules.

### Control privilege changes and process memory access

Open **Policies → Privilege & Process Protection**. Set **Privilege changes** and **Process memory access** independently to **Off**, **Monitor**, or **Enforce**, then choose **Review changes → Publish revision**. Existing profiles default to Off. Use **Hosts → Host diagnostics** to check the modes reported by the collector.

| Control | What Guardrail checks |
| --- | --- |
| Privilege changes | A covered process proposes changing its effective UID from non-root to host UID 0 through a UID change or executable startup |
| Process memory access | A covered process requests debugger attachment, `process_vm_readv` or `process_vm_writev`, or a new open of `/proc/<pid>/mem` for a process outside its enrollment |

The memory rule uses enrollment identity. If Python and Codex have separate PID enrollments, they remain separate even under one Linux UID. UID enrollment groups processes covered by the same UID membership. Within one enrollment, ordinary Linux permissions still apply. The rule checks new requests and does not revoke existing debugger attachments, open memory descriptors, or shared mappings. Privilege changes that only add capabilities without gaining host effective UID 0 are outside this control.

Monitor records would-deny decisions without overriding other Linux checks. Review **Incidents → Monitor impact** before using Enforce. With signed capture enabled, a decision identifies the calling process, the rule, the target PID for process memory access, and the applied revision for managed collectors. It records no target memory contents. The API and collector must both support the new runtime fields.

### Quarantine a managed systemd workload

1. Open **Workloads → Managed systemd services**, choose the collector, and open an enrolled systemd service with an applied workload profile.
2. Choose **Quarantine workload**, enter a reason, and confirm. The collector freezes the service's dedicated cgroup v2 subtree. All tasks in that subtree pause, including children. Workloads in other service cgroups keep running.
3. Open **Workloads → Quarantines** to review the audit and current status. The control plane records the request and release reasons, the authenticated operator's configured label, and the collector's first and latest confirmations. Set `GUARDRAIL_OPERATOR_NAME` on the control plane to choose the label. A shared operator credential identifies a shared operator account.
4. On the workload details page or in the quarantine history, choose **Release quarantine** and enter a reason. The collector checks the same cgroup instance. If it lost the original enrollment during a restart, it verifies the original process identity and reinstalls that enrollment. It checks the live eBPF cgroup mapping and enforcement links before resuming the workload. Failed verification leaves the workload paused.

A confirmed freeze stays in the kernel while the collector is down. On restart, the collector checks `cgroup.events` and a boot-specific cgroup identity before reporting it again. The UI shows the last confirmation separately while fresh verification is unavailable. Collector replacements must preserve the collector ID and its private state under `/var/lib/agent-guardrail/receipts/quarantine-<collector-id>`. The service's own lifecycle must also preserve the target cgroup for the workload to resume in place. A service stopped by systemd's existing `BindsTo` dependency may end its quarantine case when its original cgroup disappears.

Managed systemd quarantine applies to non-root services in dedicated cgroups under the collector's configured root. Use root-controlled, non-delegated cgroups. Keep the originally enrolled process alive for in-place recovery. A host reboot or cgroup replacement ends the old target's identity. [Linux cgroup v2 freezer semantics](https://docs.kernel.org/admin-guide/cgroup-v2.html#core-interface-files)

### Quarantine an automatically discovered agent

Open **Workloads → Discovered agents → Manage policy**. **Quarantine workload** is available when the collector verifies that an enrolled, non-root agent and its descendants occupy a dedicated, root-controlled cgroup v2 with no nested cgroups. The collector checks again before freezing the group. A shared group displays an explanation, and its processes continue running.

Use **Release quarantine** on the workload or in **Workloads → Quarantines**. After a collector restart, keep discovery enabled so the collector can re-enroll the original agent and verify its process tracking before resuming it. The freeze applies to the original cgroup and process instance.

### Keep systemd workload enforcement active during collector replacement

Set `GUARDRAIL_PRESERVE_ENFORCEMENT=1` in the root collector service running with `-collector-config`. Use a mounted bpffs at `/sys/fs/bpf` and a profile with a managed `cgroup_root`. Enroll non-root systemd services in dedicated, non-delegated cgroups under that root. This mode requires UID monitoring, automatic agent enrollment, and Kubernetes enrollment to be disabled. Use a systemd `RuntimeDirectory` for the registration socket so a restart can recreate it.

Keep the collector ID, cgroup root, environment setting, and private state directory across restarts and binary upgrades. The collector pins the Linux enforcement links and maps under `/sys/fs/bpf/agent_guardrail/<collector-id>`. The replacement checks the retained kernel objects and re-enrolls the same live processes and cgroups using their saved identities before it retires the old hooks. Failed recovery keeps the previous enforcement active. Systemd workload units must remain running independently of the collector service for an in-place handoff.

Audit collection and receipt delivery can pause during an outage. A host reboot clears the pinned state. To decommission this mode, stop its enrolled services and collector, then remove only that collector's pin directory and its matching journal at `/var/lib/agent-guardrail/receipts/continuity-<collector-id>`.

### Gate Linux service startup on managed enforcement

For a service that needs coverage from its first application instruction, put the `-enroll-exec -require-managed-startup` launcher in its systemd unit. Use a non-root account and a dedicated service cgroup under the managed collector's configured root. Grant the account access to the registration socket and authorize it in the assigned profile.

```ini
[Unit]
Wants=agent-guardrail-collector.service
After=agent-guardrail-collector.service
StartLimitIntervalSec=0

[Service]
Type=exec
User=my-agent
SupplementaryGroups=agent-guardrail
Slice=agentguardrail.slice
Delegate=no
NoNewPrivileges=yes
ExecStart=/usr/bin/guardrail -enroll-exec -require-managed-startup -- /opt/my-agent/bin/start
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

The packaged collector verifies its assigned policy before serving the socket. The launcher waits for confirmation that its cgroup membership, enforcement hooks, and profile route are installed before replacing its process with the application. A failed attempt exits so systemd can retry. Use the collector unit and executable paths for your installation. Apply this gate to each entry point that must start protected.

### Temporary scoped exceptions

Open **Workloads**, select a covered workload, and open **Exceptions**. For a manually enrolled process, use **Enroll workload → Enroll by PID → Exceptions** on its enrollment row. Choose the policy control, enter the exact target, and record a reason and duration between 1 and 1,440 minutes. The collector must report the workload as covered before creation. A grant can be revoked from the same view. Open **Hosts → Scoped exceptions** to review current and recent grants, including ones from ended workloads.

An operator submits the request. A different user with the **Approver** role for the collector’s host group opens **Hosts → Scoped exceptions** and selects **Approve exception**. A deployment can also configure a distinct bootstrap approver using `GUARDRAIL_APPROVER_NAME` and `GUARDRAIL_APPROVER_TOKEN` of at least 32 characters. Requests await review for up to 24 hours. The grant duration starts at approval, and history records the approver and approval time. Previously installed grants keep their existing expiry.

| Control | Grant target |
| --- | --- |
| File protection | One existing, host-visible regular file and read, write, or both |
| Network egress | One IPv4 or IPv6 address, TCP or UDP, and one destination port |
| Sensitive data egress | The same exact network tuple plus the sensitivity labels the destination may receive |

Process grants use the collector’s enrollment ID and cover its descendants. A new discovery or PID enrollment has a new identity. Managed grants follow the exact systemd unit or Kubernetes namespace and Pod name on the selected collector until expiry. For container files, use the collector-visible path to the same inode. File grants follow the selected inode, including hard-link aliases, and Linux permissions still apply. Use a new file grant when a path is replaced or the collector restarts. Built-in private keys and file-backed memory mappings remain protected.

**Installed** means the collector confirmed the overlay. A grant only changes a denial from its selected enforcement control. For example, the destination must pass network egress and sensitive data egress independently. Monitor mode continues to show would-deny activity. Exception use is recorded as an allowed decision in signed receipts when the workload has recording enabled.

The kernel compares the deadline with Linux boot time on each covered operation. Expiry works while the control plane is unreachable. Early revocation takes effect at the collector’s next successful poll, and the UI shows it as pending until acknowledged. File I/O, descriptor truncation, and socket sends are rechecked after expiry even when the descriptor or connection was open. TLS audit, signed receipts, and runtime findings are observational controls. GPU policies are outside this workflow.

### Set up your first monitored workload

In the sidebar’s **Setup** group, use **Create Policy** to publish a profile. Turn on **Automatically discover AI agents** in the draft if you want assigned Linux collectors to discover supported agents. The next step opens **Add Linux Host** if no hosts are registered, or **Enroll & Assign** if you already have a host. Guardrail carries the profile forward and preselects a host when it can identify one.

The host registration form shows whether the saved policy enables AI discovery. Once the new host checks in, select **Continue to enrollment** to see the applied policy and enrollment options. Guardrail offers a shortcut to assign a different profile once the host reports an enrolled workload. Under **Monitor → Workloads**, check the host, applied policy, and latest matching signed evidence, or open **Setup guide** for a walkthrough.

Under **Enroll & Assign → Enroll a workload**, choose the method for that workload.

| Choice | Where enrollment happens |
| --- | --- |
| AI workload | Enable automatic discovery in the host’s assigned profile. The Linux collector discovers and enrolls supported agents |
| Manual workload | Use the console to enroll a running process by PID or monitor a Linux account by UID |
| systemd service | Configure the systemd enrollment root and service assignment, then start the service with the [Guardrail launcher](#start-a-single-server-workload-without-an-sdk) |
| Kubernetes workload | Configure enrollment and assign a policy by Pod, controller, or labels. A Pod enrolls at startup with the [Guardrail RuntimeClass](#enroll-kubernetes-pods-without-an-application-sdk) |

### Give a running agent its own egress rule

In **Workloads → Discovered agents**, choose **Manage policy** next to the agent. Choose **Network egress** for a process override, or open **File protection** or **Sensitive data egress** to see the shared rules from the applied profile. **Edit shared rules** opens the corresponding editor on the agent page. Before publishing, check the profile assignment summary and review the rule changes. The page reports whether this collector applied the revision. **View evidence** opens receipts filtered to this agent name and collector. The page shows the collector’s reported policy revision and the agent’s inherited UID rule or applied override. Under **This running process and its children**, add allowed destinations, optionally restrict ports, and choose **Keep rule → Review override → Publish process override**. Check the collector-reported revision before relying on it. Removing the override restores the UID egress rule.

The override uses the discovery enrollment’s random identifier rather than the PID. A new discovery enrollment, including after collector restart, starts with the UID policy. To keep a rule across workload restarts, use a managed service or Pod binding. Use **Policies → Network egress → Running-process overrides** to remove entries for ended enrollments.

### Assign a full policy profile to a workload

Open **Enroll & Assign**, select a Linux host, and choose **Assign a policy**. Choose a discovered agent, a manually enrolled process, a systemd service unit, or a Kubernetes selector. Select a saved policy profile, then choose **Review assignment** to confirm the host, workload, and policy before publishing. After publication, the console shows whether the collector acknowledged the assignment and which policy revision it reports for the workload. Remove the assignment, review, and publish again to restore the collector default.

Under **Workloads → Manual enrollments**, choose a process to review its protection, rollout, or evidence. Choose **Assign profile** on an active PID row to open its profile assignment. You can also select **Manually enrolled process** in the collector’s workload assignments. The profile covers that process and its descendants until its root exits. UID enrollments use the collector’s default profile.

A discovered process assignment covers that enrollment and its descendants. Select **Keep policy across restarts** for a verified native executable to apply the profile on subsequent launches with the same executable path and binary fingerprint. This works across PID and Unix UID changes. For an administrator-managed installation, you can also select **Follow upgrades installed by the Linux administrator at this path**. Guardrail verifies the running inode against the host file and requires root ownership and no group or world write access on the file and each path component. Only that opt-in lets administrator-installed replacement binaries inherit the assignment. A move requires a new approval. Interpreter-based launches can receive a profile for their current enrollment.

In **Workloads**, compare the desired profile with the collector-reported applied revision and last check-in. Automatic enforcement begins after discovery. Use the [systemd launcher](#start-a-single-server-workload-without-an-sdk) for enforcement before the first application action. For Kubernetes, use [controller assignments](#assign-a-profile-to-a-kubernetes-controller). Configure the cgroup roots and OpenSSL library on the collector profile. A single collector can hold up to 128 workload assignments, and workloads can share a policy profile.

In **Enrollment settings → Linux host enrollment**, choose **Enroll by PID** or **Enroll by UID** and select the target host. Open **Advanced systemd settings** to configure the systemd cgroup root. Use **Kubernetes enrollment** for the Pod cgroup root and policy UID. Use **AI discovery** to configure automatic detection. The enrollment switch applies across the profile.

### Automatically discover AI agent process trees

Open **Enroll & Assign**, select the Linux host, and choose **Enroll a workload → AI workload → Configure AI discovery**. This opens the assigned profile. Turn on **Automatically discover AI agents**, then choose **Review changes → Publish revision**. The Linux collector scans for supported executable names and vendor launchers. Existing agents and their descendants become eligible for policy as the collector discovers them. The Linux fork hook tracks subsequent children and grandchildren. Open **Workloads → Discovered agents** for each reported root’s name, PID, collector, and applied policy revision. Very short-lived processes may exit before the first scan.

| Agent | Name shown in inventory |
| --- | --- |
| OpenAI Codex, Anthropic Claude Code | `codex`, `claude` |
| Google Gemini CLI and Antigravity CLI | `gemini`, `agy` |
| GitHub Copilot CLI, Amazon Kiro CLI | `copilot`, `kiro-cli` |
| Cursor Agent, Grok Build, Factory Droid, JetBrains Junie | `cursor-agent`, `grok`, `droid`, `junie` |
| Augment Auggie, IBM Bob Shell, Mistral Vibe, Warp Agent CLI | `auggie`, `bob`, `vibe`, `warp` |
| Kimi Code, Qwen Code, CodeBuddy Code, iFlow CLI | `kimi`, `qwen`, `codebuddy`, `iflow` |
| Aider, Amp, Cline, Continue, Crush, Goose, Hermes Agent, Kilo, OpenClaw, OpenCode, OpenHands, Pi, SWE-agent | `aider`, `amp`, `cline`, `continue`, `crush`, `goose`, `hermes`, `kilo`, `openclaw`, `opencode`, `openhands`, `pi`, `sweagent` |

Detection covers the Linux launch variants listed in the [signature catalog](internal/registration/agent_signatures_linux.go). Shared executable names such as `copilot` and `goose` require a known package path or a recognizable agent subcommand. Browser-only sessions and cloud workers have no distinct local process for the Linux collector to identify. For a custom or unsupported local launcher, use manual UID enrollment or explicit workload enrollment.

**Detected by** lists the signals the collector observed for a process. Executable identity uses the Linux process executable and supported launcher layouts. Model file opens cover .gguf, .onnx, and .safetensors. DNS detects supported public AI-provider domains passed to the host glibc resolver. An SDK-enrolled root can report SDK and authenticated MCP activity. Workloads that use a different resolver library or bypass glibc need another detection signal. MCP reason reporting uses accepted SDK evidence. Upgrade the control plane before collectors so it accepts the new inventory fields.

**Workloads → Coverage** distinguishes discovered, monitored, and enforced agents. **Enforced** means at least one listed control is in enforcement mode. Check the file, network egress, and MCP columns for gaps such as monitor-only rules, disabled controls, and unverified coverage. Reports become stale after two minutes without a collector status update. An MCP gateway policy alone leaves the agent’s routing unverified.

A recognized executable can be enrolled automatically. Model and DNS signals can identify other workloads as **Observed only** in the agent inventory. Enroll those by PID or UID to apply policy. After a detected workload is enrolled by PID, open its details to inspect detection reasons, edit the applied profile, or choose **Assign full profile**. You can select a saved profile or create a new one. The assignment follows that verified enrollment and expires when it ends. The inventory retains reason categories and process identity. It does not retain model paths, resolver query text, or MCP arguments as discovery metadata.

Discovery is off by default and works alongside manual UID enrollment. Discovered trees receive the same file, egress, and other policies as enrolled workloads. Egress grants use the discovered root's host UID unless the operator has published an override for its current discovery enrollment. With network egress enforcement enabled and no matching principal, covered non-loopback egress is blocked. A standalone root collector can enable the same discovery with `"agent_discovery": true` in `runtime.json`. The UI inventory is reported by connected collectors on check-in.

### Start the collector manually on a Linux host

Use the foreground collector for a standalone test. With the binary built and the registration file installed, open a terminal as the workload account and run the following command. The collector needs elevated privilege to attach eBPF. The shell evaluates `id -g` before `sudo` so the registration socket is accessible to your workload group.

```sh
sudo ./agent-guardrail \
  -socket-gid "$(id -g)" \
  -registration-policy /etc/agent-guardrail/registration.json
```

To apply an exported runtime policy or protected path rules, add `-runtime-policy /etc/agent-guardrail/runtime.json` or `-sensitivity-policy /etc/agent-guardrail/sensitivity.json` when those files are installed. Runtime findings are enabled by default. Use `-layer8=false` or set `"layer8": false` in the runtime file to turn them off. Remove any configured OSV snapshot if you disable Runtime findings. The default registration socket is `/run/agent-guardrail/agent.sock`. The parent directory must be root-owned and must not be writable by the group or by others. Run only one collector for this socket.

Leave the collector running. In a second terminal, as the enrolled workload's normal Linux account, launch the application with the following command from the repository root.

```sh
./agent-guardrail -enroll-exec -- /usr/bin/python3 /opt/my-agent/main.py
```

Replace the Python command and script with your workload's absolute executable and arguments. For an app that needs outbound access, place `-enroll-domains api.example.com` before `--` and use a destination authorized for that UID. The launcher waits for acknowledgment and then replaces itself with the workload. A program you start separately is outside that enrollment. Stop the foreground collector with Ctrl+C after the test.

### Installing the control plane

One control plane serves native Linux collectors, Docker collectors, and Kubernetes nodes. Choose the signed installer for an Ubuntu host or start Docker Compose directly from a repository checkout.

#### Linux host with the signed installer

Run this once on an AMD64 or ARM64 host with Ubuntu 24.04 or newer and systemd. Choose a published version from [GitHub Releases](https://github.com/ranganatha76/AI-eBPF-security/releases) that includes `guardrail-console-<version>.run` and its matching `.sigstore.json` bundle. Install Cosign on the machine where you verify the downloads. Set `VERSION` to the tag you downloaded. The broader Ubuntu version range applies to releases built with this installer change.

From the download directory, verify the installer and run it:

```sh
VERSION=vX.Y.Z
INSTALLER="guardrail-console-${VERSION}.run"
cosign verify-blob \
  --certificate-identity "https://github.com/ranganatha76/AI-eBPF-security/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle "${INSTALLER}.sigstore.json" "$INSTALLER" &&
sudo bash "./${INSTALLER}"
```

The installer sets up Docker Compose, builds the UI and API images locally, and starts seven services. The UI, API, and PostgreSQL provide the control plane. Prometheus, the OpenTelemetry Collector, Loki, and Grafana provide bundled observability. The installer creates a `starter` profile with AI discovery enabled and file protection, network egress, and sensitive data egress in Monitor mode.

Some newer Ubuntu kernels expose a Docker AppArmor regression that prevents the bundled PostgreSQL container from starting. On an affected host, install Docker Engine 29.10.1 or newer, or a distro package with the equivalent fix, before running the installer. [Docker Engine fix](https://docs.docker.com/engine/release-notes/29/#29101) · [Docker installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)

Open `http://127.0.0.1:5173` on the control-plane host. Retrieve the operator token with `sudo sed -n 's/^GUARDRAIL_OPERATOR_TOKEN=//p' /var/lib/guardrail-console/console.env`. On a first installation you can pass another port, for example `sudo bash "./${INSTALLER}" 5174`. For remote collectors, put the console behind a reachable HTTPS reverse proxy and use that URL in collector credentials.

#### Container host with Docker Compose

On a host with Docker Engine, the Compose plugin, and OpenSSL, run the following from the repository checkout on first startup. The script builds the UI and API images and starts them with PostgreSQL and the observability bundle.

```sh
install -d -m 0755 "$PWD/console-public-keys"
export GUARDRAIL_TRUSTED_KEYS_PATH="$PWD/console-public-keys"
export GUARDRAIL_DB_PASSWORD="$(openssl rand -hex 32)"
export GUARDRAIL_READER_TOKEN="$(openssl rand -hex 32)"
export GUARDRAIL_OPERATOR_TOKEN="$(openssl rand -hex 32)"
./deploy/console/observability/start.sh --wait --wait-timeout 120
```

Save the secrets in your deployment secret store and reuse them on later starts. Open `http://127.0.0.1:5173` and sign in with `GUARDRAIL_OPERATOR_TOKEN`. Create a profile under **Policies** before registering collectors. For remote collectors, expose the UI through a reachable HTTPS reverse proxy. Add trusted collector `.pub` files to `GUARDRAIL_TRUSTED_KEYS_PATH` and restart the API before binding receipt keys. See [automatic receipt delivery](#deliver-signed-receipts-automatically).

### Installing the data plane

Install a collector on each Linux host or Kubernetes node you want to protect. Each collector uses its own credential and connects to the shared control plane.

#### Install and enroll a Linux collector

##### Signed collector installer

On each Ubuntu 24.04 or newer host you want to protect, check [Linux kernel requirements and verified platforms](deploy/packages/SUPPORT.md), including BTF, BPF LSM, and cgroup v2. In **Hosts → Add Linux host**, enter the control-plane URL reachable from that host and select a profile. Download that host’s `guardrail-collector.json` and transfer it privately. Download the installer for the host architecture and its matching `.sigstore.json` bundle from the same release.

```sh
VERSION=vX.Y.Z
INSTALLER="guardrail-collector-${VERSION}-linux-$(dpkg --print-architecture).run"
cosign verify-blob \
  --certificate-identity "https://github.com/ranganatha76/AI-eBPF-security/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle "${INSTALLER}.sigstore.json" "$INSTALLER" &&
sudo bash "./${INSTALLER}" ./guardrail-collector.json
```

The installer verifies the signed `.deb`, enrolls the host, starts the systemd service, and runs diagnostics. On the **Collectors** page, check **Online** and compare **Active** with **Latest**. For automatic receipt delivery, add the collector’s public key to `/var/lib/guardrail-console/trusted-keys` on the control-plane host, run `sudo docker restart guardrail-console-api-1` to reload trust, and bind the key in the console. See [receipt signing and trust setup](#deliver-signed-receipts-automatically).

##### Install the collector package directly

1. Check the [Linux support matrix](deploy/packages/SUPPORT.md). Download the `agent-guardrail_<version>_<arch>.deb` package and its matching `.deb.sigstore.json` bundle from [Guardrail releases](https://github.com/ranganatha76/AI-eBPF-security/releases). Use the signed release assets and a trusted copy of the installer from this repository. Install Cosign 3.1.5 or newer and the OS packages `systemd` and `ca-certificates` first.
2. Verify and install the release on Linux.

   ```sh
   sudo ./deploy/packages/install-signed-deb.sh ./agent-guardrail_VERSION_ARCH.deb ./agent-guardrail_VERSION_ARCH.deb.sigstore.json
   ```

   The installer verifies the package against the Guardrail release workflow identity before passing it to `dpkg`. On a fresh host, package installation leaves the collector stopped until it has a credential.
3. In **Hosts → Add Linux host**, select a published policy profile and enter the HTTPS control plane URL reachable from that Linux host. Download `guardrail-collector.json` and transfer it privately to that host. Run:

   ```sh
   sudo guardrail enroll < guardrail-collector.json
   sudo guardrail doctor
   ```

   Enrollment verifies access to the assigned profile, writes `/etc/agent-guardrail/collector.json` as root with mode `0600`, and enables and starts the systemd service. Run the same enrollment command to retry a failed startup. A different credential requires an explicit identity replacement. Remove the downloaded copy when finished.
4. Under **Hosts**, open **Linux fleet readiness** to compare collector and Debian package versions, kernel prerequisites, bpffs, and enforcement continuity. **Host diagnostics** shows the applied default-profile modes. An offline host shows its last report. For scoped profiles and exceptions, open the individual workload.

For automation, use `sudo guardrail doctor --json`. It checks BTF, BPF LSM, cgroup v2, bpffs, local collector readiness, credential file permissions, and authenticated access to the assigned policy. The profile shown by the control-plane check is the assigned revision. The collector's applied revision appears in the console. For a custom service, pass `--collector-config /path/to/collector.json` and `--socket /path/to/agent.sock`.

##### Upgrade or roll back the collector package

Upgrade the control plane first so it accepts the new diagnostics fields. Run `sudo guardrail-install-package PACKAGE SIGNATURE_BUNDLE` with the new package and bundle. A running packaged collector restarts. Keep the same collector credential, systemd settings, and private state directory to preserve identity and receipt signing. Check `sudo guardrail doctor`, the reported build version, and the applied revision after the upgrade.

To restore a previous supported version, run `sudo guardrail-install-package --allow-downgrade PACKAGE SIGNATURE_BUNDLE`. A binary rollback keeps the current control-plane assignment. Roll back an incompatible policy revision in **Policies → Rollout** before starting the older collector. Keep the last verified package and bundle available.

For in-place enforcement continuity on supported systemd workloads, set `GUARDRAIL_PRESERVE_ENFORCEMENT=1` in the root-owned `/etc/agent-guardrail/collector.env` before initial enrollment. This requires a dedicated managed cgroup root, mounted bpffs, and systemd workloads that stay running independently of the collector. See [enforcement continuity](#keep-systemd-workload-enforcement-active-during-collector-replacement) for its scope, state paths, and decommissioning steps. Decommission pinned enforcement before removing the package.

For a canary, choose a protected systemd service that is already running on one host with enforcement continuity enabled. Keep the installed release package and its bundle alongside the candidate. Run the wrapper from a trusted checkout or use `/usr/sbin/guardrail-canary-upgrade` from the package.

```sh
sudo ./deploy/packages/canary-upgrade.sh my-workload.service \
  candidate.deb candidate.deb.sigstore.json \
  previous.deb previous.deb.sigstore.json
```

The wrapper verifies both bundles before installing anything and checks that the rollback package matches the installed version. It checks local collector readiness, authenticated policy retrieval, continuity configuration, and the workload's main PID and start time. A failed canary attempts to restore the previous package and exits nonzero. Verify a representative denied action and a newly delivered signed receipt before promoting to another host.

#### Container host with Docker

The GHCR image contains the collector. Run it on an AMD64 Linux host with rootful Docker, a compatible eBPF kernel, and cgroup v2. The collector needs access to the host’s processes and cgroups. Use one collector per host for this setup.

1. In **Hosts → Add Linux host**, create a credential using the HTTPS control-plane URL reachable from the container. Download `guardrail-collector.json` and copy it privately to the host. Download `agent-guardrail.image` from the [same release](https://github.com/ranganatha76/AI-eBPF-security/releases). It contains the exact image digest. If the GHCR package is private, sign in to GHCR with the Docker client you use to pull the image.
2. Verify the image and start it. The example uses the Ubuntu host CA bundle and a named Docker volume for signing keys, receipts, and collector state.

   ```sh
   VERSION=v0.1.1-rc.2
   IMAGE=$(cat agent-guardrail.image)
   cosign verify \
     --certificate-identity "https://github.com/ranganatha76/AI-eBPF-security/.github/workflows/release.yml@refs/tags/${VERSION}" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     "$IMAGE" &&
   sudo install -D -o root -g root -m 0600 ./guardrail-collector.json \
     /etc/agent-guardrail/collector.json &&
   sudo docker run -d --name guardrail-collector --restart unless-stopped \
     --privileged --pid=host --cgroupns=host \
     --hostname "$(hostname)" \
     --mount type=bind,src=/sys/fs/cgroup,dst=/sys/fs/cgroup \
     --mount type=bind,src=/etc/ssl/certs/ca-certificates.crt,dst=/etc/ssl/certs/ca-certificates.crt,readonly \
     --mount type=bind,src=/etc/agent-guardrail/collector.json,dst=/etc/agent-guardrail/collector.json,readonly \
     --mount type=volume,src=guardrail-collector-state,dst=/var/lib/agent-guardrail \
     "$IMAGE" -collector-config=/etc/agent-guardrail/collector.json
   ```

   The container’s `127.0.0.1` refers to the container itself. For policies that refer to host files or a host OpenSSL library, mount the required paths so the collector can resolve them at the configured locations. To use the host launcher or SDK, make `/run/agent-guardrail` available to both the collector and the workload and configure the socket group for that workload.
3. Check readiness and confirm the applied revision on the **Collectors** page.

   ```sh
   sudo docker logs --tail 50 guardrail-collector
   sudo docker exec guardrail-collector agent-guardrail -check-ready
   ```

For Kubernetes, [deploy the same image through Helm](#deploy-collectors-with-helm) on prepared nodes.

### Managed Linux deployment

The systemd service starts a root BPF loader and a separate `agent-guardrail-worker` process. The worker receives the public listener and the runtime maps it needs. It handles enrollment, DNS, audit, responses, and receipt signing. The loader retains the BPF programs and links. systemd waits for worker readiness before starting dependent workload services.

Create the accounts and install the units after preparing the authorization JSON above:

```sh
sudo systemd-sysusers deploy/agent-guardrail.sysusers
sudo chgrp agent-guardrail-worker /etc/agent-guardrail /etc/agent-guardrail/registration.json
sudo install -D -m 0755 agent-guardrail /usr/local/sbin/agent-guardrail
sudo install -t /etc/systemd/system -m 0644 deploy/agent-guardrail.service deploy/agentguardrail.slice deploy/agent-guardrail-workload@.service
sudo systemctl daemon-reload
sudo systemctl start agent-guardrail.service
sudo systemctl status agent-guardrail.service --no-pager
sudo journalctl -u agent-guardrail.service -n 50 --no-pager
```

Use `sudo systemctl enable --now agent-guardrail.service` if you also want the collector to start on future boots. The shipped unit loads `registration.json` by default. To load other exported policy files, install them and use `sudo systemctl edit agent-guardrail.service` to replace `ExecStart` as described in the [systemd policy example](#apply-exported-policy-files-with-systemd).

Run each agent as a separate, nonprivileged service account. For an account named `demo-agent`, list its UID and approved destinations in the authorization JSON. Use `sudo systemctl edit agent-guardrail-workload@demo-agent.service` to add an instance drop-in:

```ini
[Service]
ExecStart=/usr/bin/python3 /opt/my-agent/main.py
```

Start that instance with `sudo systemctl start agent-guardrail-workload@demo-agent.service`. The agent must enroll through the SDK before starting children and exit if enrollment fails. The template runs it in a dedicated cgroup v2 subtree and grants the worker write access to that workload's `cgroup.kill`. Keep agent accounts out of the worker group. Use a nondelegated workload cgroup with no nested cgroups, and leave cgroup migration under the supervisor's control. Managed enrollment requires Linux 6.5 or later for `SO_PEERPIDFD`, a visible host cgroup namespace, and working BPF LSM and uprobes. After enrollment, managed enforcement looks up the cgroup directly. Fork events describe lineage without allocating a policy entry for each child. The cgroup policy stays active until the workload stops and the cgroup empties during normal reaping. The systemd workload unit also stops with the guardrail service. Use one enrollment per workload unit. Keep worker-owned receipts in the private `/var/lib/agent-guardrail/worker-receipts` directory. The direct command above remains available for local demos.

### Preview policy impact with Monitor mode

Open a profile in **Policies** and choose **Monitor** for **File protection**, **Network egress**, or **Sensitive data egress**. **Monitor all enabled enforcement features** previews the enabled rules across these controls and any configured accelerator rules. The **GPU policies** tab is disabled. Review and publish the revision, then wait for the collector to report it applied. A collector uses the configured mode for that profile, including a profile assigned to a single workload.

In a workload's **Protection** view, **TLS audit** and **Runtime findings** use **Monitor** to record observations or **Off** to pause them. Use the separate **Publish signed receipts** switch to control receipt creation.

Open a workload’s **Activity** tab or choose **Incidents → Live monitor impact** for the fleet. A published profile also has a **Review live impact** link. The console groups the last 15 minutes of would-deny decisions by collector, workload enrollment, applied profile revision, and rule. Filter by feature, collector, or profile and review which rules would disrupt the workload before you publish **Enforce**. A managed Linux collector reports the counts while a workload is running. The stream carries no file paths, destinations, or payloads. Counts reflect the events the collector captures and aggregates.

Open **Incident Explorer → Monitor evidence** for verified receipts with would-deny events. The default **Incidents** view shows receipts with recorded blocks or runtime findings. Within a receipt, **Review monitor impact** filters the signed timeline. Download the original receipt to inspect recorded event details. Signed evidence requires receipt capture and upload or import.

For local JSON, set `"monitor_layers": [2, 3, 6, 7]` in the runtime configuration, or list only the features you want to preview. Remove the entries to enforce again. Disabled features stay off. Monitor lets a matching policy denial proceed and still records the decision. Linux permissions, other enforcing features, administrative revocation, existing quarantine, and coverage-loss safeguards can still block or stop the workload.

### Draft allowlists from a signed receipt

In **Incident Explorer → All receipts**, open an execution receipt and select **Policy suggestions** as an operator. **Needs review** shows would-deny checks first. **Observed activity** lists commands, files and destinations already observed. Each candidate links to a signed event. A protected file stays protected until an operator explicitly changes its policy. Enforced denials are excluded from candidate generation.

Choose **Same workload** when related receipts are available to review up to eight collector-attributed runs in the seven days ending with the selected receipt. Guardrail matches signed systemd or Kubernetes workload bindings, monitored UIDs, or discovered executable identities on the same collector. Counts distinguish repeated events from separate runs and surface incomplete capture.

For a would-deny destination, choose **Draft network rule**, select the target profile and workload, and confirm TCP or UDP. The console previews the exact address and port against the current revision. When an existing destination and service list cannot represent the new pair without widening access, review that rule in Policies. Publish the reviewed revision explicitly.

You can also select individual entries and download a review draft. It contains no file contents or application payloads. Command and file entries remain review artifacts.

### Start a single-server workload without an SDK

Use the [managed systemd setup](#managed-linux-deployment). Replace `demo-agent` with an existing service account and add that account's UID to `registration.json`. Run `sudo systemctl edit agent-guardrail-workload@demo-agent.service` and replace its `ExecStart` with the launcher. Use an absolute command path and authorize the requested destinations for the account.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/sbin/agent-guardrail -enroll-exec -enroll-domains api.example.com -- /usr/bin/python3 /opt/my-agent/main.py
```

```sh
sudo systemctl start agent-guardrail-workload@demo-agent.service
sudo journalctl -u agent-guardrail-workload@demo-agent.service -n 50 --no-pager
sudo journalctl -u agent-guardrail.service -n 50 --no-pager
```

Look for a successful registration in the collector log before checking the workload output. After the enrolled root exits, the collector logs the receipt path.

The launcher authenticates the root-bound registration socket, waits for the daemon to acknowledge policy, and uses `exec` to run the application in the same PID and cgroup. If enrollment fails, the application does not start. In UID-based enrollment, omit `-enroll-domains` to request an empty nonloopback address allowlist. A matching workload binding supplies the operator’s allowlist directly. Set `-enroll-session` if the default session label needs to change.

### Enroll Kubernetes Pods without an application SDK

In the console, open **Enroll & Assign**, select the Linux host, then choose **Enroll a workload → Kubernetes workload** to configure enrollment or publish a policy assignment.

The included integration targets **Linux nodes running rootful containerd 2.x, runc, the systemd cgroup driver, and a unified cgroup v2 hierarchy**. The OCI hook runs in the host runtime context during `createRuntime`, while container init waits. It grants the worker access to that container's `cgroup.kill` file and waits for policy acknowledgment before runc can continue. The SDK and launcher modes remain available.

#### Deploy collectors with Helm

1. Use the shared [control plane](#installing-the-control-plane). On each target AMD64 node, check the kernel and runtime prerequisites in the [node preparation guide](#prepare-each-kubernetes-node). The Helm chart installs the collector DaemonSet and RuntimeClass. If you have a host collector service on the same node, stop it before starting the DaemonSet.
2. Create a default policy profile for the cluster. Set `kubernetes_cgroup_root` to match the OCI hook and set `kubernetes_policy_uid` to the profile’s nonzero registration principal UID. Register each node with that profile and a distinct credential. On each node, run these commands with its downloaded `guardrail-collector.json`, `agent-guardrail` release binary, and `agent-guardrail.sigstore.json` bundle:

   ```sh
   VERSION=v0.1.1-rc.2
   cosign verify-blob \
     --certificate-identity "https://github.com/ranganatha76/AI-eBPF-security/.github/workflows/release.yml@refs/tags/${VERSION}" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --bundle agent-guardrail.sigstore.json agent-guardrail &&
   sudo install -o root -g root -m 0755 ./agent-guardrail /usr/local/sbin/agent-guardrail &&
   sudo install -d -m 0755 /etc/agent-guardrail /run/agent-guardrail /var/lib/agent-guardrail &&
   sudo install -o root -g root -m 0600 ./guardrail-collector.json \
     /etc/agent-guardrail/collector.json
   ```

   The binary runs the host OCI hook. Once it is installed, [configure the containerd handler](#configure-the-containerd-handler) on each node.

3. On your Kubernetes admin machine, use a repo checkout at the release tag and download `agent-guardrail.image` from that release. Replace `worker-node-1` with a prepared node and repeat the label command for each prepared node. Use a dedicated namespace that permits privileged Pods, with access restricted to administrators. For a private GHCR package, configure registry pull access on the cluster before installing the chart.

   ```sh
   kubectl label node worker-node-1 agent-guardrail.io/runtime=enabled

   VERSION=v0.1.1-rc.2
   IMAGE=$(cat agent-guardrail.image)
   cosign verify \
     --certificate-identity "https://github.com/ranganatha76/AI-eBPF-security/.github/workflows/release.yml@refs/tags/${VERSION}" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     "$IMAGE" &&
   helm upgrade --install guardrail deploy/helm/guardrail \
     --namespace guardrail-system --create-namespace \
     --set-string image.repository="${IMAGE%@*}" \
     --set-string image.digest="${IMAGE##*@}" \
     --wait --timeout 5m

   kubectl -n guardrail-system get pods -o wide
   ```

4. Set `runtimeClassName: guardrail` on managed Pod templates and redeploy those workloads. For a Deployment, set it under `spec.template.spec`. Check acknowledged revisions under **Deployments → Per-node rollout** and the applied profile under **Reported Pods**. For automatic RuntimeClass selection, install Kyverno with the `policies.kyverno.io/v1` MutatingPolicy and ValidatingPolicy APIs (tested on Kyverno 1.20), enable `admission.kyverno.enabled` in the chart, and set both `admission.namespaceSelector` and `admission.podSelector`. Both selectors must match. The admission policy requires the Guardrail RuntimeClass on selected Pods and excludes the collector namespace. Only trusted principals should control targeting labels and Pod specifications in enrolled namespaces.

The chart uses a projected service-account token. The collector reads Pod identity, controller ownership, and namespace labels, and lists Pods in the inventory namespaces you configure. [Kubernetes RuntimeClass](https://kubernetes.io/docs/concepts/containers/runtime-class/) · [Kyverno MutatingPolicy](https://kyverno.io/docs/policy-types/mutating-policy/)

#### Target a profile by namespace and Pod labels

Open **Deployments → Workload assignments → Kubernetes labels**. Enter one or both selectors as comma-separated `key=value` pairs, select a profile, and publish. For example, `team=agents` under namespace labels and `app=codex` under Pod labels match Codex Pods in the selected namespaces. The selectors are ANDed when both are present. To target all prepared nodes in the cluster, share the assignment with collectors using that group's dedicated default profile.

The collector reads labels from the Kubernetes API during startup and in-place enrollment. Exact Pod assignments take precedence over controller bindings, followed by label assignments. The label assignment with the most matching terms wins. Ties use the canonical selector text in ascending order. Profile edits can update enrolled Pods using their verified enrollment labels. For an existing Pod that needs a policy now, use an [in-place assignment](#enroll-running-pods-in-place) in an enabled namespace. For startup enrollment with new template labels, roll out replacement Pods. If Kubernetes identity verification fails, the hook halts container startup.

Open **Per-node rollout** to see each node's desired and acknowledged assignment revisions and any failure. **Reported Pods** shows the applied profile revision for workloads reported by the selected collector. Wait for the collector to acknowledge the publication before starting Pods that need the new revision.

#### Prepare each Kubernetes node

1. **Check the node.** Verify that the Linux kernel exposes BTF and lists `bpf` among the enabled LSMs. The runtime hook and collector need the node's unified cgroup hierarchy. On the node, confirm the runtime version and the cgroup filesystem.

   ```sh
   uname -r
   containerd --version
   stat -fc %T /sys/fs/cgroup
   test -r /sys/kernel/btf/vmlinux
   sudo cat /sys/kernel/security/lsm
   ```

   Use Linux 6.5 or later for managed enrollment. The cgroup filesystem should be `cgroup2fs`. Confirm the Kubernetes cgroup root on the node. The example uses `/sys/fs/cgroup/kubepods.slice`.

2. **Install the collector.** Use the [managed Linux installation](#managed-linux-deployment) on each selected node. Create a registration principal with a nonzero, unused UID such as `2000` and give it only the destinations and services approved for the Pods. Enter that same number as the **Kubernetes profile UID** if you author the policy in the console. This number identifies the collector's policy profile. The UID used by an application inside the Pod can be different.

3. **Configure the node service for Kubernetes.** Open `sudo systemctl edit agent-guardrail.service` on each node. For a profile UID of `2000`, the following drop-in shows a collector with Runtime findings enabled. Replace the UID and cgroup paths if needed. Preserve the listener and worker settings. Add optional exported policy flags using the [same drop-in pattern](#apply-exported-policy-files-with-systemd).

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/local/sbin/agent-guardrail --socket=/run/agent-guardrail/agent.sock --registration-policy=/etc/agent-guardrail/registration.json --receipt-dir=/var/lib/agent-guardrail/worker-receipts --worker-user=agent-guardrail-worker --cgroup-root=/sys/fs/cgroup/agentguardrail.slice --kubernetes-cgroup-root=/sys/fs/cgroup/kubepods.slice --kubernetes-policy-uid=2000 --layer8
   ```

   ```sh
   sudo systemctl restart agent-guardrail.service
   sudo systemctl status agent-guardrail.service --no-pager
   ```

   Alternatively, set the Kubernetes cgroup root and profile UID in an exported `runtime.json` and pass `-runtime-policy`. Explicit flags take precedence. Keep the OCI hook's cgroup root aligned with the collector.

#### Configure the containerd handler

Merge the [containerd runtime stanza](deploy/kubernetes/containerd-runtime.toml) into the node's version-3 configuration. In the node's approved OCI base spec, append the [Guardrail hook](deploy/kubernetes/oci-hook.json) to the `hooks.createRuntime` array. Preserve the other hooks and security settings. Save the resulting root-owned spec as `/etc/containerd/guardrail-oci.json`. Use an approved local OCI spec as the starting point. If you need a base spec, generate and review one with the node's installed runc first. Set `process.terminal` to `false` in a generated base spec so a Pod without a TTY can start. On an approved maintenance node, restart containerd and verify the handler.

```sh
sudo systemctl restart containerd
sudo systemctl status containerd --no-pager
sudo containerd config dump | grep -A 10 'runtimes.guardrail'
```

#### Enroll and verify a Pod

From a machine with administrative `kubectl` access and the repository checked out, label only nodes where the collector and containerd handler are ready. Replace `worker-node-1` with an actual Kubernetes node name.

```sh
kubectl label node worker-node-1 agent-guardrail.io/runtime=enabled
kubectl apply -f deploy/kubernetes/runtime-class.yaml
kubectl get runtimeclass guardrail
```

The RuntimeClass uses the label as a scheduler selector and the `guardrail` handler to invoke the configured runtime on the node. To enroll explicitly, set `spec.runtimeClassName: guardrail` on a Pod or `spec.template.spec.runtimeClassName: guardrail` on a Deployment. Existing Pods must be recreated to enroll. [Kubernetes RuntimeClass](https://kubernetes.io/docs/concepts/containers/runtime-class/)

For a disposable test, create a namespace and a read-only fixture ConfigMap. If the optional Kyverno policy below is already installed, label the namespace for Guardrail enrollment before creating the Pod.

```sh
kubectl create namespace guardrail-lab
kubectl label namespace guardrail-lab pod-security.kubernetes.io/enforce=restricted
kubectl -n guardrail-lab create configmap guardrail-fixtures \
  --from-literal=message.txt=allowed \
  --from-literal=fixture.env=synthetic
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: guardrail-smoke
  namespace: guardrail-lab
  labels:
    ai-agent: "true"
spec:
  runtimeClassName: guardrail
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: smoke
      image: busybox:1.37.0
      command: ["/bin/sh", "-ec", "cat /fixtures/message.txt && cat /fixtures/fixture.env"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: fixtures
          mountPath: /fixtures
          readOnly: true
  volumes:
    - name: fixtures
      configMap:
        name: guardrail-fixtures
YAML
kubectl -n guardrail-lab get pod guardrail-smoke -o wide
kubectl -n guardrail-lab logs guardrail-smoke
```

Use an approved BusyBox image from your registry if your cluster requires one. The Pod should complete and log `allowed` followed by `synthetic`. Ordinary application `.env` files remain readable by default. Use the single-host test below to verify an explicit deny rule. Use `kubectl -n guardrail-lab describe pod guardrail-smoke` if it fails to start. On the selected node, check `sudo journalctl -u agent-guardrail.service -n 100 --no-pager` for container enrollment and the signed receipt path. [Restricted Pod Security requirements](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

#### Preview Kubernetes coverage

To view running Pods in **Enroll & Assign → Kubernetes workload**, enable read-only inventory for selected namespaces on each collector. The Helm chart accepts up to four existing namespaces in `collector.inventoryNamespaces` and grants Pod listing only in those namespaces. For a host collector, set `GUARDRAIL_KUBE_NODE` to its Kubernetes node name and `GUARDRAIL_KUBE_INVENTORY_NAMESPACES` to the comma-separated namespace names. Grant its existing Kubernetes API identity permission to list Pods and read namespace metadata in that scope.

Choose **All workloads** to see labeled and unlabeled Pods, or **AI-labeled workloads** to see Pods labeled `ai-agent=true`. Both views also support namespace and Pod label filters. Coverage joins the API's Pod UID and running container IDs with active collector enrollments. The console flags partial coverage, stale reports, and truncated or unavailable namespace data. Inventory reads do not enroll a running container. The preview includes a Pod-template patch for both Kyverno and NRI enrollment.

#### Enroll running Pods in place

Enable `collector.inPlaceEnrollment: true` in Helm and list approved namespaces in `collector.inventoryNamespaces`. For a host-installed root Kubernetes collector, set `GUARDRAIL_KUBE_ADOPT_NAMESPACES` to a comma-separated list, configure `GUARDRAIL_KUBE_NODE` and the existing Kubernetes API credentials with label access, and grant the collector namespaced Pod listing. This path supports rootful containerd with runc state at `/run/containerd/runc/k8s.io` and systemd-managed cgroup v2. Reserve the namespace for workloads you want eligible for policy and restrict Pod label updates to authorized principals.

In **Enroll & Assign → Kubernetes workload**, choose **Select workload** next to a running Pod, pick a saved policy, review the change, and publish assignments. This works for unlabeled Pods in enabled namespaces. **This Pod** binds to the discovered Pod UID. Select a Deployment, StatefulSet, DaemonSet, Job, or CronJob to include its current and future Pods. A scheduled Job's Pods appear under their verified CronJob. Choose **Prepared collectors in this cluster, host group, and default policy** to publish once across matching collectors. Guardrail derives the cluster identity from the Kubernetes API's `kube-system` namespace UID. Grant `get` for that namespace and enable inventory and in-place enrollment for the workload namespace on each participating collector. Local Pod-specific assignments take precedence. A namespace or Service can still scope policy through the existing policy controls. Upgrade the control plane and Kubernetes collectors before publishing in-place assignments.

For label-driven enrollment, add `ai-agent: "true"` to an existing Pod in a configured namespace. Use the Pod template to carry the label to replacements. Both flows verify the Pod UID, container scope, and runtime init PID and start time. The coverage table reports how many containers have enrolled.

**Review assignment** shows each reporting node, its matching Pods, any Pod-specific overrides, and their reported policy. Start with **Monitor** to record would-block decisions for the assignment, then choose **Use the policy’s configured modes** and publish to promote. This changes the workload assignment while preserving the saved policy for its other workloads.

For short Jobs and CronJobs, add the workload controller UID to an assignment before starting it. Put `ai-agent: "true"` in the Job's Pod template or in the CronJob's `spec.jobTemplate.spec.template.metadata.labels`, and use Kyverno or NRI for the pre-start hook. Use a suspended Job during setup so the collector can acknowledge the assignment before any Pods start.

Coverage starts when policy installation succeeds. Earlier operations and resources already open at that time are outside the initial enforcement guarantee. Use the NRI or RuntimeClass startup hook when protection must apply before the first application instruction. Removing the opt-in label stops label-driven enrollment for future containers in that Pod. A published in-place assignment remains an independent enrollment trigger. The collector reconciles policy assignments for containers that are already enrolled.

#### Keep Kubernetes enforcement active during collector replacement

On prepared Linux nodes, set Helm `collector.preserveEnforcement: true` or set `GUARDRAIL_KUBE_PRESERVE_ENFORCEMENT=1` for a host-installed collector. The mode requires a dedicated Kubernetes collector profile, an authenticated Kubernetes API connection, `GUARDRAIL_KUBE_NODE`, host bpffs mounted at `/sys/fs/bpf`, and read access to the root-controlled containerd runc state. For pre-start enrollment, install the [Guardrail host accounts](deploy/agent-guardrail.sysusers) and runtime hook on every eligible node before labeling it ready. Leave the systemd cgroup root, UID monitoring, and Linux agent discovery disabled on these collectors. **Hosts → Host diagnostics** reports whether continuity is active.

Keep the node name, collector ID, Kubernetes cgroup root, policy UID, and private collector state across replacements. During handoff, the previous kernel links remain pinned. The new collector verifies the runc init PID and start time, cgroup inode, and Pod UID and node against the Kubernetes API. It installs the authenticated profile and verifies the kernel route before retiring the previous links. If verification fails, the replacement stays unready and the prior hooks stay attached. Workloads with the pre-start OCI hook wait or fail startup during a collector outage until policy installation succeeds.

Enable continuity during a maintenance window. The first replacement of a collector running without continuity can restart enrolled containers. Keep continuity enabled in both the candidate and rollback builds. Receipt delivery and userspace audit can pause. A node reboot clears the pins, and a drained Pod receives a new identity. Use RuntimeClass or NRI pre-start enrollment on eligible destination nodes when the replacement Pod must start protected.

To decommission the mode, first drain the covered workloads from the node and stop its collector. Remove only the departing collector's pin directory at `/sys/fs/bpf/agent_guardrail/<collector-id>` and its matching journal under the collector's private receipts state directory. Start the next collector or remove the node after that cleanup.

#### Gate protected Kubernetes workloads after a worker reboot

On each eligible worker, install the [boot gate files](deploy/kubernetes/readiness). Copy the executable to `/usr/local/sbin/`, the two services to `/etc/systemd/system/`, and `kubelet-guardrail.conf` to `/etc/systemd/system/kubelet.service.d/`. Set `GUARDRAIL_KUBE_NODE` to the Kubernetes node name in the root-owned `/etc/agent-guardrail/kubernetes-readiness.env`. For a non-default install, set `GUARDRAIL_COLLECTOR_BIN` and `GUARDRAIL_COLLECTOR_SOCKET` to absolute paths. The operator must provide `kubectl` and a root-private `/etc/agent-guardrail/node-readiness.kubeconfig` with renewable authentication to the Kubernetes API. Give its identity `get` and `patch` on that one Node with RBAC `resourceNames`. Use a separate identity per node and enable the cluster's NodeRestriction admission plugin. [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)

Reload systemd and enable and start `guardrail-kubernetes-readiness.service`. Add `"-require-managed-startup"` to the arguments of the [Guardrail OCI hook](deploy/kubernetes/oci-hook.json) in the host's containerd base spec and reload containerd in a maintenance window. Set Helm `runtimeClass.requireReadyNode: true`. For the standalone RuntimeClass, add `guardrail.io.node-restriction.kubernetes.io/ready: "true"` to its `scheduling.nodeSelector`. Recreate workloads during a maintenance window to apply the updated selector to their Pod specs. The collector DaemonSet keeps its regular node selector so it can initialize while protected workloads wait. [RuntimeClass scheduling](https://kubernetes.io/docs/concepts/containers/runtime-class/#scheduling)

At boot, kubelet waits for the Kubernetes API to acknowledge removal of the previous readiness label. The publisher sets the label once the managed collector can verify its local eBPF hooks and accepts startup enrollment. The OCI hook also requires a kernel-verified enrollment for each container, including Pods already bound to the worker. A crashed node can retain an old label in the API until the boot gate runs. The startup hook covers prebound Pods and closes that race in enforcement. Kubernetes can reject an old Pod whose selector no longer matches the worker during boot. Its workload controller can schedule a replacement when a protected node becomes ready. Use this boot gate on workers with an independently reachable Kubernetes API.

#### Upgrade Kubernetes collectors one node at a time

Upgrade the console first. The collector pilot uses fresh inventory from a rollout namespace with at least one fully covered Pod per node. Both the running DaemonSet and the target must use signed Guardrail release digests. Run the tool from an operator machine with `kubectl`, `cosign`, and Python 3. Use a private token file with read access to the selected collectors. The Kubernetes context needs to read the cluster identity and collector Pods, patch the collector DaemonSet, and delete collector Pods in its namespace.

```sh
./deploy/kubernetes/upgrade-collectors.py \
  --context prod-cluster --namespace guardrail --daemonset guardrail-collector \
  --image "$(cat agent-guardrail.image)" --console https://guardrail.example.com \
  --token-file ~/.config/guardrail/rollout-reader.token \
  --watch-namespace canary --timeout 180 \
  --collector node-a=FIRST_COLLECTOR_ID --collector node-b=SECOND_COLLECTOR_ID
```

Pass one `--collector` for every DaemonSet node, in the order you want to upgrade. The tool locks the DaemonSet, switches it to `OnDelete`, and replaces one collector Pod at a time. It waits for an inventory report received after the replacement is Ready, then checks each previously covered Pod's UID, container coverage, applied profile, and restart count. Coverage is unconfirmed while waiting. A timeout leaves later nodes untouched. Kubernetes collectors running without [continuity](#keep-kubernetes-enforcement-active-during-collector-replacement) can restart enrolled containers during shutdown. Use `--allow-workload-restarts` only during an approved maintenance window. Each original Pod must still recover coverage. **Enroll & Assign → Kubernetes workload** shows the reported container restart counts alongside coverage.

To roll back a healthy or partially upgraded DaemonSet, run the same command with the previous signed digest. Nodes already running that digest retain their collector Pods. If a collector is stuck in an unready state, keep the DaemonSet on `OnDelete`, verify the previous digest, restore it in the DaemonSet template, and replace only the affected collector Pod. Verify its coverage before resuming. Coordinate any Helm or GitOps reconciliation so it does not change the template during the rollout. If a terminated operator process left the rollout lock, confirm it has exited before removing the `guardrail.inetlens.io/collector-rollout` DaemonSet annotation.

#### Optional enrollment with containerd NRI

On a dedicated Linux node with containerd NRI and its default validator enabled (tested on containerd 2.4.3), Guardrail can add its existing OCI enrollment hook to a labeled Pod using the default runtime. Select approved namespaces in the node's NRI configuration. Set `ai-agent: "true"` on the workload template. Use this path in namespaces separate from the Kyverno policy that requires the Guardrail RuntimeClass.

1. Configure the collector with verified Kubernetes API identity, the `/sys/fs/cgroup/kubepods.slice` root, and a Kubernetes profile UID. Build the optional plugin from `cmd/guardrail-nri` with Go 1.24 or later and `go build -tags nri_no_wasm`. Install it as `/usr/local/sbin/guardrail-nri`.
2. On dedicated nodes, merge [the NRI validator configuration](deploy/kubernetes/nri/default-validator.toml) into containerd's configuration. It requires the Guardrail plugin for container creation on those nodes. Install [the NRI service](deploy/kubernetes/nri/guardrail-nri.service) and set `GUARDRAIL_NRI_NAMESPACES` to the comma-separated approved namespaces in `/etc/agent-guardrail/nri.env`. Configure those namespaces on every node eligible to run the workload. Use node placement rules to keep the selected workloads on prepared nodes.
3. Restart containerd, then enable and start `guardrail-nri.service`. Create a disposable labeled Pod on a prepared node and verify coverage in the console. Stop the plugin briefly on a test node and verify that container creation fails. Use in-place enrollment for existing Pods or recreate them to get pre-start enforcement.

#### Optional automatic enrollment with Kyverno

With Kyverno's `policies.kyverno.io/v1` APIs available, apply the [enrollment policies](deploy/kubernetes/enrollment.yaml), label an administrator-approved namespace, and put `ai-agent: "true"` on the workload's Pod template. Kyverno selects `runtimeClassName: guardrail` when the qualifying new Pod doesn't already specify it. The policy rejects a conflicting runtime and reserves the Guardrail runtime for labeled Pods in approved namespaces. These standalone manifests use the CEL policy APIs. When upgrading an existing installation, migrate the old `kyverno.io/v1` ClusterPolicies to the new resources and verify admission before removing any legacy rules still enforced by your Kyverno release.

```sh
kubectl apply -f deploy/kubernetes/enrollment.yaml
kubectl label namespace guardrail-lab agent-guardrail.io/enrollment=enabled
```

Keep namespace and node enrollment labels under administrator control. Grant socket access only to the enrolled container using the [AI and MCP gateway](#manage-ai-and-mcp-gateway-access). Keep other host control sockets, host privileges, and cgroup delegation outside enrolled workloads. A failed OCI enrollment blocks container startup. If the collector or node fails abruptly, confirm coverage for existing and replacement Pods. Use the continuity mode on Kubernetes collectors whose enrolled workloads must stay protected while the collector restarts. Verify these paths on the target cluster before relying on rollout or recovery. [containerd CRI configuration](https://containerd.io/docs/2.4/cri/config/) · [OCI hook lifecycle](https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks)

### Assign a profile to a Kubernetes controller

Use [in-place enrollment](#enroll-running-pods-in-place) to select a discovered workload in the console. The controller assignment follows current and future Pods in its publication scope. Choose **This Pod** to bind the assignment to one discovered Pod UID.

For short-lived workloads that need coverage at startup, publish the controller assignment before starting the Pods.

1. Prepare the node with the Guardrail RuntimeClass or NRI startup hook. With Kyverno or NRI automatic enrollment, put `ai-agent: "true"` on the Pod template in an approved namespace.
2. Give the collector a Kubernetes identity with read access to the Pod and its owner chain. For a host-installed collector, start with the [controller identity role](deploy/kubernetes/controller-identity-rbac.yaml). Add namespaced `get` for `apps/daemonsets` and `batch/jobs` and `batch/cronjobs` where you use those controllers. For discovery, grant namespaced Pod listing and read access to the configured namespace metadata. For cluster-wide assignment, grant `get` on the `kube-system` namespace. Helm configures the controller reads and can grant Pod listing in selected inventory namespaces.
3. In **Enroll & Assign → Enroll a workload → Kubernetes workload**, choose a controller kind in the assignment form, enter its namespace and metadata UID, and choose a policy. Start with a suspended Job or CronJob while you set up its assignment.

   ```sh
   kubectl -n agents get deployment codex -o jsonpath='{.metadata.uid}{"\n"}'
   ```

4. Review the current assignments and coverage by node. Publish and wait for the relevant collectors to acknowledge the revision before starting Pods that need protection from their first instruction. For a controller shared across nodes, prepare each node that can run it, enable inventory and in-place enrollment for the workload namespace, and use the same host group and dedicated default policy.

Guardrail verifies the Pod UID against the container cgroup and verifies the controller owner chain through the Kubernetes API. Deployments resolve through ReplicaSets. Scheduled Jobs resolve through their owning CronJob, while standalone Jobs keep their own identity. Deleting and recreating a controller changes its UID and requires a new assignment. Keep Pod and controller writes restricted to trusted principals in enrolled namespaces. A failed identity lookup blocks OCI enrollment when Kubernetes API verification is enabled. [Kubernetes owners and dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)

### Check both enrollment paths on Linux

With Runtime findings enabled, create readable test files at `/fixtures/message.txt` and `/fixtures/fixture.env` on a disposable Linux host. Add `{"path":"/fixtures/fixture.env","deny_access":true}` to the sensitivity policy's `paths` array and load it in the collector. Run the following under the single-server launcher:

```sh
cat /fixtures/message.txt && ! cat /fixtures/fixture.env
```

The first read succeeds and the second reports `Operation not permitted`. After the workload exits, verify the receipt with `-layer8-report`. The finding should reference the `protected_file` denial. The Pod test above verifies enrollment with a readable ConfigMap. In a disposable environment, also confirm that a new workload cannot start through either explicit enrollment path when the Guardrail socket is unavailable.

### Verify releases and enforce Kubernetes admission

Install Cosign and GitHub CLI and run `deploy/verify-release.sh agent-guardrail` to verify a downloaded binary. Version tags also publish a Linux amd64 image to GHCR, sign its digest, and attach build provenance. Use the digest reference in the release's `agent-guardrail.image` asset in deployment manifests.

Install Kyverno with the `policies.kyverno.io/v1` ImageValidatingPolicy API, grant its admission controller read access to the GHCR package and signatures if private, and apply `deploy/kubernetes/verify-image.yaml`. The policy verifies images from the project repository, requires the release workflow identity, and pins admitted references to their digest. It leaves images from other repositories outside its scope. For clusters that deploy the guardrail as a node service, configure host PID and cgroup visibility, BPF and probe privileges for the loader, and mount the actual host TLS library used by the workloads. The image defaults to managed mode. Set its worker group ID to match the group authorized to write the host workloads’ kill controls, and mount the registration policy and private receipt storage. The workload supervisor provisions dedicated, root-owned child cgroups.

If Clang lives outside the default path, use `make build CLANG=/path/to/clang`. The daemon looks for system OpenSSL and accepts an override with `-libssl /path/to/libssl.so`. Select the library that the agent actually loads. With TLS audit enabled (the default), startup requires at least one working OpenSSL probe. Use `-tls-audit=false` when an approved gateway handles content checks or plaintext samples must stay out of the daemon. Receipt storage remains required.

To run the demo, create a readable synthetic file at an absolute path such as `/path/to/demo/.env`. Add that path to the sensitivity policy with `deny_access: true` and load it using `-sensitivity-policy` or deploy it from the console. Then run the demo as the ordinary workload user:

```sh
python3 agent_demo.py --protected-file /path/to/demo/.env
```

The demo starts a local HTTPS fixture, sends a synthetic DLP marker, and checks that the explicitly protected `.env` open and an unapproved IPv4 connection fail with `EPERM`. It uses synthetic data. Pass `--listen-ip` to select a local IPv4 address, or `--socket` to use a custom collector socket.

The daemon should emit `[TLS AUDIT]`, `[DLP SECRET LEAK DETECTED]`, `[FILE BLOCKED]`, and `[EGRESS BLOCKED]`. The first two require that the agent's OpenSSL library matches the attached probes.

<a name="layer-5-signed-execution-receipts-and-replay"></a>

## Signed receipts

Normal daemon startup activates the security features and stores signed receipts in `/var/lib/agent-guardrail/receipts`. Use `-receipt-dir /path/to/receipts` to choose another private directory.

After the registered root process exits, the daemon logs the path to its signed JSON receipt. Pass that file and a trusted copy of `signing.pub`, generated in the receipt directory on first startup, to replay.

```sh
./agent-guardrail -replay /path/to/receipt.json -receipt-public-key /trusted/path/signing.pub
```

- Each receipt covers one enrollment and includes process forks, execs, and exits, observed file opens, IPv4 and IPv6 connection decisions, process-tracking failures, and TLS audit metadata. File opens include flags, device, inode, and resolved path when available. Successful regular-file transfers through `vfs_read` and `vfs_write` include the returned byte count, device, inode, and basename. This includes normal reads and writes using a descriptor opened before enrollment.
- `ALLOWED` means the guardrail permitted the operation at its hook. The eventual open, read, or connection can still fail. TLS entries contain an HTTP method or a secret-pattern label when detected. They omit request bodies, URLs, and matched secret values. Clients may attach a short `declared_intent` string to the enrollment request. Use a non-sensitive summary there.
- The daemon buffers up to 4,096 events per enrollment and 32,768 events across all enrollments. Receipts report recorder drops, kernel event drops, and PID tracking failures separately, along with the managed cgroup ID when applicable and the TLS audit setting. Recording ends at root exit, so descendants that outlive the root can generate activity outside the signed timeline. On orderly daemon shutdown, open recordings are sealed with a `daemon_shutdown` completion reason. An abrupt stop can lose in-memory events.
- Replay displays captured events in ring-buffer order and verifies every SHA-256 chain link and the Ed25519 signature. The signature detects changes to the recorded data. The receipt's scope is the activity observed by the configured hooks. Keep the directory and `signing.key` private, and distribute `signing.pub` to reviewers through a trusted channel.

### Application evidence and offline MCP replay

The enrolled root process can explicitly attach a prompt, an MCP call and result, or plaintext HTTP text through the Python SDK. The daemon links the evidence to that enrollment using Unix peer credentials and marks it as application-reported in the signed receipt.

```python
from guardrail_sdk import GuardrailSDK

with GuardrailSDK(777, ["127.0.0.1"]) as audit:
    audit.record_prompt("Look up the example item")
    audit.record_mcp("mcp_call", "lookup", "call-1", {"item": "example"})
    # Submit the tool call through your MCP client and pass its JSON result here.
    audit.record_mcp("mcp_result", "lookup", "call-1", {"found": True})
    audit.record_http_request("GET /fixture HTTP/1.1\r\nHost: localhost\r\n\r\n")
```

Each submission accepts up to 2 KiB of UTF-8 data. The receipt includes the submitted text, so use sanitized inputs and omit credentials or customer data unless authorized for storage. Normal timeline replay displays the event metadata. To print a verified tool result, put the original arguments JSON in a file and supply the matching tool name and call ID.

```sh
./agent-guardrail -replay receipt.json -receipt-public-key signing.pub \
  -replay-mcp-tool lookup -replay-mcp-call call-1 -replay-mcp-arguments arguments.json
```

The replay command returns the captured result without contacting the MCP server. Full agent re-execution would also require instrumenting model responses and replaying other external inputs. The VFS probes cover their named functions, so memory-mapped, vectored, and other I/O paths require additional instrumentation. TLS probes still save redacted metadata for automatically observed writes.

### Replay the Python demo end to end

A normal demo run records its synthetic prompt, the plaintext HTTPS bytes sent by the fixture client, and the inputs and results of its four checks. Use the explicitly protected fixture from the demo instructions above.

```sh
python3 agent_demo.py --protected-file /path/to/demo/.env
```

After the daemon seals the receipt, rerun the same Python checks against the signed outcomes. Replay works with the daemon stopped and the fixture removed.

```sh
python3 agent_demo.py --replay receipt.json --receipt-public-key signing.pub
```

Replay checks the expected operations, their order, arguments, and results. The recorded responses stand in for the HTTPS server, child process, and network connection.

### Export a Sigstore bundle

With Cosign 3.1 on `PATH` and a configured signing key, export a keyed Sigstore bundle for a finished receipt. The export first verifies the receipt against the daemon's trusted public key. [Cosign release](https://github.com/sigstore/cosign/releases/tag/v3.1.6)

```sh
./agent-guardrail -replay receipt.json -receipt-public-key signing.pub \
  -cosign-sign-key cosign.key -cosign-bundle receipt.sigstore.json
cosign verify-blob --key cosign.pub --bundle receipt.sigstore.json \
  --insecure-ignore-tlog receipt.json
```

This keyed workflow relies on a separately trusted Cosign public key. The export creates a private bundle without uploading evidence to a public transparency service. [Cosign blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/)

<a name="layer-6-sensitivity-based-egress-control"></a>

## Sensitive data egress

An operator supplies a JSON policy through `-sensitivity-policy`. For example, classify a local directory and trust one internal receiver.

```json
{
  "paths": [{"path": "/data/customer_exports", "tags": ["customer_info"]}],
  "xattr_files": ["/data/finance-summary.csv"],
  "trusted_ipv4": ["10.20.30.40/32"],
  "sensitive_sources": [{"cidr": "10.20.30.40/32", "tags": ["finance"]}]
}
```

- `paths` accepts absolute paths to existing regular files and directories. Explicitly classified files are pinned by device and inode at startup. Directory rules are checked when a file is accessed and apply to descendants up to 32 levels deep within the same mount.
- `xattr_files` lists explicitly selected files whose `user.sensitivity` attribute contains comma-separated labels. Supported labels are `customer_info`, `finance`, and `credentials`. The daemon snapshots these labels at startup. Control write access to the policy and the files whose labels you import.
- `trusted_ipv4` is a list of IPv4 ranges allowed to receive every supported label. Use `trusted_receivers` for label-specific IPv4 or IPv6 ranges, for example `[{"cidr":"2001:db8::10/128","tags":["customer_info"]}]`. A receiver must permit every label held by the enrollment. Overlapping prefixes grant the union of their labels.
- Set `"deny_access": true` in a `paths` entry to block a file or directory tree at covered opens, file I/O, and file-backed mappings. These rules can omit `tags`. They use filesystem identity, so a second name for an explicitly protected file remains protected.
- `sensitive_sources` labels trusted IPv4 ranges. An allowed connection attempt to a listed source marks the session. Covered writes from a tagged session label the output inode for subsequent enrolled sessions during the daemon's lifetime.

All tracked processes under the same enrollment share its accumulated labels. This is a session-wide rule, so a covered send can be blocked even if it contains unrelated bytes. The configured hooks define coverage. Without operator classifications there are no initial sensitivity labels. See the design for the treatment of session end and coverage limits. [Sensitive data egress design](DESIGN.md#sensitive-data-egress)

To exercise it with synthetic CSV data and local sockets, create the fixtures as the user who will run the demo.

```sh
demo_dir=$(mktemp -d)
python3 sensitivity_demo.py "$demo_dir" --prepare
sudo ./agent-guardrail -sensitivity-policy "$demo_dir/sensitivity.json"
```

In another terminal, run `python3 sensitivity_demo.py /path/to/demo_dir` using the parent directory of the policy path printed by `--prepare`. The demo tests a send on an already-open connection, a new connection, and a second session that reads the labeled output. Replay the receipts for sessions 611 and 612 to see the labels and block decisions.

<a name="layer-7-multi-vendor-accelerator-access-and-runtime-audit"></a>

## Accelerator access

Supply an administrator-controlled policy with `-gpu-policy /etc/agent-guardrail/gpu.json`. The daemon selects a profile using the Unix UID of the enrollment socket peer. For example, these rules grant UID 1000 access to GPU 0 and the listed NVIDIA support nodes.

```json
{
  "managed_devices": ["/dev/nvidia0", "/dev/nvidia1", "/dev/nvidiactl", "/dev/nvidia-uvm"],
  "runtime_libraries": {"cuda": "/usr/lib/x86_64-linux-gnu/libcuda.so.1"},
  "profiles": [
    {
      "uid": 1000,
      "allowed_devices": ["/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"],
      "vram_limit_bytes": 4294967296,
      "launch_limit_per_second": 500,
      "require_zero_fill": true,
      "terminate_on_vram_overage": false,
      "audit_ioctls": false,
      "audit_dma_buf": false
    }
  ]
}
```

- The daemon maps the listed character devices to their Linux major and minor numbers. It manages every minor of a listed major. List all GPU driver majors the workload can reach, including the applicable control, UVM, and MIG capability nodes. Enrolled UIDs without a matching profile are denied access to managed majors. Linux also checks covered ioctls, file I/O, mappings, and descriptor receipt operations when a handle is already available. [NVIDIA device nodes and MIG capabilities](https://docs.nvidia.com/datacenter/tesla/mig-user-guide/latest/device-nodes-and-capabilities.html)
- Replace the example library path with the file the worker loads. The optional `runtime_libraries` map accepts absolute paths keyed by `cuda`, `hip`, `level-zero`, `synapse`, or `neuron`. Omit it to search known installation paths. The legacy `libcuda` field remains available as the CUDA path override. Leave the runtime limits and zero-fill option unset for device-only policy, including TPU deployments.
- A VRAM alert reports the observed outstanding bytes after a successful allocation. Optional `terminate_on_vram_overage` quarantines managed device access and requests termination of the managed cgroup or, in standalone mode, of its root through a verified pidfd. CUDA and HIP launch-rate alerts count API submissions. Accelerator platform controls enforce hard memory and compute limits.
- `require_zero_fill` records whether a successful covered CUDA or HIP zero-fill call spanned the tracked allocation before free. It reports unavailable zero-fill coverage for the remaining adapters. Completion and later writes determine the buffer's actual contents.
- `audit_ioctls` records command numbers when the LSM hook observes an ioctl. `audit_dma_buf` records successful shared-buffer exports when the kernel exposes a probeable `dma_buf_export` symbol. Exports are separate receipt events.

Use a separate enrolled worker for each tenant. A shared inference process needs application-level request and KV-cache attribution. [Accelerator access design and runtime matrix](DESIGN.md#accelerator-access)

<a name="layer-8-runtime-vulnerability-indicators"></a>

## Runtime findings

Pass `-layer8` to the daemon or add it to the managed systemd service's arguments. The runtime findings detector logs categorical findings and adds them to signed receipts. The [Runtime findings design](DESIGN.md#runtime-findings) lists all 12 scenarios and the evidence each uses. Keep TLS audit, Sensitive data egress, and Accelerator access configured where their observations are needed.

Application adapters can report metadata from their HTTP middleware, query adapter, serializer, authorization logic, TLS configuration, runtime inventory, or sanitizer. Call the SDK from the authenticated enrollment root. A typical application would use the same server-issued opaque request ID at HTTP ingress and in its database error handling.

```python
guardrail.record_security_signal("external_input", request_id="req-52d0")
# In the database adapter, report a query error only if one occurred.
guardrail.record_security_signal("sql_query_error", request_id="req-52d0")
```

| Signal kinds | Adapter input |
| --- | --- |
| `external_input`, `untrusted_content`, `sql_query_error`, `nosql_query_error` | Include the middleware's opaque `request_id`. |
| `unsafe_deserialization`, `native_fault`, `out_of_bounds_write`, `path_policy_violation` | Report only when the relevant runtime, sanitizer, or policy check observes the condition. |
| `weak_crypto`, `cleartext_credentials`, `privilege_policy_violation`, `tool_policy_violation`, `object_authorization_mismatch` | Report the result of an actual application or platform check. An object mismatch means the operation's outcome disagreed with the expected object-level authorization decision. |
| `dependency_loaded` | Include the exact `ecosystem`, `package`, and `version`. Optionally configure `-layer8-advisories /etc/agent-guardrail/osv.json`, a JSON array of OSV records with explicit affected versions. Installed packages, unevaluated ranges, and unloaded artifacts do not produce matches through this adapter. |

Do not submit request bodies, prompts, headers, database text, credentials, or user-provided identifiers through these signals. The signed receipt records structured application reports separately from kernel observations.

```sh
./agent-guardrail -layer8-report -replay /path/to/receipt.json \
  -receipt-public-key /trusted/path/signing.pub
```

New receipts include stable references to the triggering and supporting events. The report resolves them to final receipt sequence numbers and shows the kernel rule when the hook recorded one. It includes signature verification status, the trusted signer, and a SHA-256 fingerprint of the enrollment's network policy snapshot. The digest covers managed or standalone mode, resolved addresses, and service restrictions. It does not identify the full host policy, file rules, or sensitivity policy.

For optional AI-assisted review, run a local model in Ollama on `127.0.0.1:11434` and add `-layer8-triage-model MODEL_NAME` to the report command. Priorities are suggestions about existing findings. Detection and enforcement run independently of the model. [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs)

### Run the signed network incident demo on Linux

Use a disposable Linux host with the guardrail enabled. Authorize the demo account's UID for `127.0.0.1` and only TCP port `18080` in registration policy. For example, merge this principal into your lab's root-owned JSON file and replace UID `1000` if needed:

```json
{
  "principals": [
    {
      "uid": 1000,
      "allowed_domains": ["127.0.0.1"],
      "allowed_services": [{"protocol": "tcp", "port": 18080}]
    }
  ]
}
```

Start the daemon with `-layer8` and start `python3 layer8_demo.py serve` in a separate terminal outside the enrolled workload cgroup. When both loopback listeners are ready, run the workload from an authorized account. If the daemon uses a managed cgroup root, run the workload command as the application of a dedicated managed systemd unit, without wrapping it in another enrollment launcher. The demo itself uses the SDK to attach synthetic application evidence and measurements.

```sh
python3 layer8_demo.py run --iterations 40
```

The workload must complete its approved HTTP requests before attempting the denied loopback port. It accepts only permission errors as evidence of denial. Use the receipt path logged by the daemon for the emitted session ID. Verify against a trusted copy of the public key:

```sh
python3 layer8_demo.py verify \
  --receipt /path/to/receipt.json --public-key /trusted/path/signing.pub
```

The verifier prints the linked kernel denial, its supporting application report, the effective network settings, and the signed coverage counters. It also shows application-reported enrollment latency and p50, p95, and p99 for approved HTTP requests and denied connect calls. These are measurements for this workload and machine. They do not represent isolated syscall overhead or production latency targets.

## Registration and policy scope

- **Automatic UID monitoring** applies to every process with a selected host UID and tracks forks. **Enroll by UID** saves the list for one collector. The assigned profile’s **Network egress** editor supplies any destinations and service restrictions for that UID. Linux permissions still apply and Guardrail can further deny covered operations.
- The socket defaults to `/run/agent-guardrail/agent.sock` and mode `0660`. The JSON request specifies `pid`, a positive `session_id`, and `allowed_domains` as hostnames or IP literals. The daemon validates the PID against kernel peer credentials and authorizes the UID and destinations through the required root-managed registration policy. A successful response is `{"status":"protected"}`. Run the daemon and agent in the host PID namespace.
- For **explicit enrollment**, start the launcher or SDK before spawning children, or use the configured Kubernetes OCI hook. Surviving descendants retain file enforcement and lose allowlisted egress after the root's registration is reaped. DNS results are snapshotted at enrollment.
- Network egress checks new IPv4 and IPv6 `connect()` calls against the resolved address allowlist; loopback is allowed. Tagged-session sends are rechecked at send time, including IPv6 and explicit datagram destinations. Managed mode checks covered IP sends for unlabeled sessions too, including explicit datagrams and existing sockets. Hostname ambiguity on shared IPs still requires an egress gateway for hostname-level authorization.
- File protection covers standard OpenSSH host private keys, the Debian/Ubuntu snakeoil TLS private key when present, and the collector’s receipt signing key. It also enforces explicit file and directory deny rules on covered opens, I/O, and mappings. Public certificates and ordinary `.env` files follow regular Linux permissions unless explicitly protected. The TLS audit examines the first 512 bytes of each OpenSSL `SSL_write` or `SSL_write_ex` independently. Alerts are observational and omit raw request data.
- Protection lasts while enforcement hooks are attached, including pinned hooks in systemd enforcement continuity mode. The collector bounds PID tracking, managed cgroups, and egress memory per host. Per-enrollment event drops and process-tracking failures are counted. Standalone mode uses PID lineage and may lose coverage after a failed child insertion. Managed mode applies the policy directly to the enrolled cgroup.

### Enforcement during capacity and connectivity failures

Open **Fleet Health**, expand a collector row, and select **BPF map capacity** to see entries in use, the peak, and insertion and cleanup failures. Process occupancy and peaks are sampled at check-in. A stale collector shows its last report.

Collectors can grow their managed cgroup, enrollment egress, and process maps while existing workloads continue. Identical normalized address sets share entries, with separate enrollment references and service rules. New PID enrollments go to a larger hash table during growth. The kernel continues to find existing processes in their original tables until they exit. In split mode, the root loader allocates and publishes replacements on behalf of the unprivileged worker. See the [collector capacity design](DESIGN.md#collector-map-capacity).

Expand **Audit ring** on the collector row to review sampled backlog, the largest backlog observed by the reader, Go queue usage, and losses by event type. The collector sizes its ring from 4 to 32 MiB at startup using host and cgroup memory headroom. Under load, the kernel limits routine traffic by policy and preserves ring space for denials and other critical evidence. The Go intake queue and receipt recorder reserve space for critical events as well. A pressure-related observation loss appears in the corresponding receipt when recording is active. The collector continues enforcing covered kernel decisions under capture pressure.


| Condition | What an operator should expect |
| --- | --- |
| BPF map fills during enrollment | A new cgroup, PID, or address entry that cannot be installed causes enrollment to fail. The collector attempts to remove the entries staged for that enrollment. The SDK-free launcher and OCI hook fail before starting the workload. An existing process that requests enrollment can continue running, and Guardrail does not report that failed enrollment as protected. |
| A child PID cannot inherit its parent's entry | The fork still proceeds. Guardrail attempts quarantine and can report a tracking failure. A child without a matching cgroup, PID, or UID policy can run outside Guardrail coverage. |
| A required hostname does not resolve | The new enrollment fails. An already applied explicit enrollment uses its installed IP addresses, subject to configured policy updates and enrollment cleanup. DNS record TTLs do not expire those addresses in the BPF map. |
| The split-mode policy worker stops responding | Existing covered kernel operations continue under the installed policy while the loader holds the hooks. New launcher and OCI enrollment requests time out and stop startup. User-space event capture and responses can stall. |
| The control plane is unreachable | A running collector retains its applied policy. A console-managed collector needs a successful startup fetch before installing a new policy. Base policy revisions have no time-based expiry. Temporary scoped exceptions expire in the kernel and normal policy evaluation resumes even during a partition. |

See the [detailed failure behavior](DETALIED-DESIGN.md#limits-and-what-a-failure-means) for map limits, cleanup, and the distinction between a hung worker and detached hooks.

## Enterprise deployment assets

- For offline testing, download the Linux AMD64 image archive (`agent-guardrail-<version>-linux-amd64.tar.gz`) with its checksum and Cosign signature bundle from the release. Verify the archive before loading it with `docker load -i agent-guardrail-<version>-linux-amd64.tar.gz`.
- `deploy/agent-guardrail.service` supplies a systemd unit with a constrained capability set, private state storage, and a protected filesystem view. Confirm the capability set against the target kernel and attachment mode before deployment.
- To build without publishing, open **Actions → Build and test → Run workflow** and choose a branch. This manual workflow builds the Linux AMD64 collector and test `.deb`, the control plane, and the UI. It has read-only repository permissions.
- In GitHub, go to **Actions → Signed Linux release → Run workflow**, select `main`, enter a **version** such as `v0.1.0`, and click **Run workflow**. The first run creates the version tag on the selected commit and starts the release on that tag. The tagged run publishes the signed control-plane installer, AMD64 and ARM64 collector installers and `.deb` packages, and the AMD64 collector image. The installers, packages, checksums, signature bundles, and `agent-guardrail.image` digest reference appear in GitHub Releases. The signed collector image is stored in GitHub Container Registry. GitHub build attestations are enabled for public repositories. Private repositories with an eligible GitHub plan can enable them with the `ENABLE_GITHUB_ATTESTATIONS` repository variable set to `true`.

## Standalone security console

The React console, Go control-plane API, and PostgreSQL run as separate services. Linux collectors enforce policy and seal receipts locally. One console can manage multiple collectors and show incidents from multiple hosts, including hosts that enforce local policy files. Import signed checkpoints and final receipts through the UI or API, or enable automatic delivery for a managed collector. Manual imports use a trusted copy of the collector’s `signing.pub` in the console trust directory. Automatic delivery verifies receipts with the public key bound to that collector’s credential. See [receipt delivery](#deliver-signed-receipts-automatically).

### Find your way around the console

| Sidebar group | Where to start |
| --- | --- |
| Setup | Use **Guided setup** where available, then **Create Policy**, **Enroll & Assign**, or **Add Linux Host**. A read-only session shows **Policies** and **Hosts** and explains which enrollment actions require an Operator role. |
| Monitor | **Operations Overview** brings together items that need attention. **Fleet Health** shows collector status and delivery pressure. **Workloads** shows workload protection, reported risk, and last seen, with owner and environment when available. **Coverage & risk** shows gaps and open remediation work. |
| Investigate | Open **Incidents** to inspect a decision or work on a case. Use **CI Runs** for CI evidence, **Compare** for side-by-side review, and **Saved views** to return to investigations. |
| Manage | Use **Action Approvals** to review a specific requested action, **Deployments** to compare desired and applied revisions, **Agent Tooling** to review observed tooling, and **Package Guard** to review package decisions. |

Use global search with **Ctrl+K** or **⌘K**. Incident, run, decision, and receipt links open in the same console and require access to the underlying evidence.

### Configure the console ports

The UI defaults to `http://127.0.0.1:5173` on the console host. When a port is busy, copy the [configuration template](.env.example) to `.env` at the repository root if you haven't created it yet. Edit the port and restart the affected service.

| Setting | Default | Used by |
| --- | --- | --- |
| `GUARDRAIL_CONSOLE_PORT` | `5173` | Docker Compose, `npm run dev`, and `npm run preview` |
| `GUARDRAIL_LOCAL_API_PORT` | `8081` | The native Go API startup command and the Vite API proxy |

Run Compose from the repository root so it loads `.env`. If you change the native API port, restart the API and the UI so the listener and proxy use the same port. If you change the UI port, update the browser URL and any HTTPS reverse proxy that forwards to it.

### Fleet and team administration

Sign in with the configured operator token and open **Settings → Fleet administration**. Create host groups such as Development and Production. Assign a group when registering a collector or move an existing collector from **Collector membership**. A collector belongs to one group. Moving it changes which named users can access the collector and its evidence.

Create a named user and share the one-time sign-in token with that person privately. The token is displayed once and PostgreSQL stores its digest. Disabling the account blocks subsequent requests and dashboard access. The configured operator token remains available for administering the console.

| Role | Access |
| --- | --- |
| Viewer | Review collectors, workloads, incidents, and audit entries in assigned host groups |
| Operator | View evidence, manage eligible policies and workload enrollment, and request quarantine or scoped exceptions |
| Approver | View evidence and approve scoped exceptions requested by another person |
| Fleet administrator | Manage host groups, named users, fleet roles, and console-wide settings |

A named user can have a different role in each host group. Administrators create profiles before assigning them to collectors or workloads. A scoped user can open a shared profile when every affected collector is in one of their assigned groups. Publishing policy or changing a rollout requires the Operator role across every affected group.

**Settings → Audit trail** records accepted policy publishes, rollout changes, workload assignments, quarantine and exception actions, and changes to fleet access. Each entry records the actor, target, time, and affected groups, with a revision or reason where available. Emergency entries record the request. The workload view shows whether the collector applied it.

### Fleet scale and delivery health

Use **Monitor → Fleet Health** to review BPF map occupancy and growth errors, audit ring and Go queue pressure, receipt outbox depth, oldest pending receipt, and reported event loss. Use **Deployments** to compare desired and applied revisions, reported startup readiness, coverage changes, and rollback results. Read those values alongside the collector’s last check-in and sample time. A health report can be unreported or stale, and event loss can include kernel drops, tracking failures, and recorder drops. The policy rollout view also supports server-side collector search and pagination. See [fleet scale and delivery health](docs/fleet-scale.md) for field definitions, benchmark results, and test commands.

### Measure runtime overhead

On December 18, 2026, a synthetic A/B benchmark saturated three vCPUs on an ARM64 Linux Lima VM. Each cell shows the median worker p50, p95, and p99 in nanoseconds.

| Operation | Detached p50 / p95 / p99 (ns) | Attached, unenrolled p50 / p95 / p99 (ns) | Attached, enrolled p50 / p95 / p99 (ns) | p99 change from detached, unenrolled / enrolled |
| --- | ---: | ---: | ---: | ---: |
| Cached file open | 584 / 667 / 791 | 708 / 791 / 875 | 1,250 / 5,584 / 6,332 | +11% / +701% |
| Cached file read | 292 / 333 / 458 | 458 / 500 / 625 | 917 / 5,167 / 5,917 | +36% / +1,192% |
| 512-byte OpenSSL-backed TLS write | 500 / 500 / 542 | 1,958 / 2,167 / 3,459 | 2,416 / 6,916 / 9,999 | +538% / +1,745% |

For the same fixed batch, median guest CPU time was **1.91 s detached**, **3.47 s attached and unenrolled (+82%)**, and **7.45 s attached and enrolled (+290%)**. The enrolled trials reported audit losses under load. Production inference latency and CPU overhead remain unmeasured. [Full results and qualification procedure](docs/runtime-overhead.md#december-18-2026-linux-ab-results)

### Evidence and activity retention

| Data | Central retention |
| --- | --- |
| Signed receipt bodies from managed collectors | Seven days from first acceptance. Receipt summaries and hashes remain available for search and retry verification. |
| Managed incident details | Seven days of activity. The worker removes old contributions and empty recordings, updates group totals, and removes aged-out groups without a case. A case remains accessible with its retained activity count, which can reach zero. |
| Trace spans and package decisions | Seven days. |
| Completed or failed PID enrollment history | The background worker removes history older than seven days. The collector exchange can clear its history sooner. |
| Monitor and live denial snapshots | Their existing 15-minute windows. Expired dashboard sessions are also removed. |

Receipts used to verify a case remain available, including proof from earlier case revisions. Case notes and history, policies, users, roles, assignments, and audit records are outside scheduled evidence cleanup. Unattributed manual imports and collector-local files have separate lifecycles. Existing receipt bodies start their seven-day window at database upgrade. The existing checkpoint limit can rotate older checkpoints sooner. [Retention design](DETALIED-DESIGN.md#evidence-and-activity-retention)

### Import signed receipts

Copy each collector’s trusted `signing.pub` into the console trust directory under a distinct `.pub` name. Keep `signing.key` on its collector. The API reloads the trust directory on restart. Keep old public keys during rotation if reviewers still need to verify their receipts.

```sh
curl --fail-with-body \
  --header "Authorization: Bearer ${GUARDRAIL_OPERATOR_TOKEN}" \
  --header "Content-Type: application/octet-stream" \
  --data-binary @/path/to/receipt.json \
  http://127.0.0.1:5173/api/receipts
```

Readers and operators can investigate and download the signed original. Only operators can import. Identical imports can be retried safely. For independent verification, use the downloaded file and the collector's trusted public key with the replay command above.

The signed receipt view organizes the recording’s evidence by security feature. It links runtime findings to their original trigger and supporting events when present. Review capture loss, the effective network policy digest, and rule IDs alongside any recorded denial. The coverage catalog describes all 12 runtime finding scenarios and shows which ones produced findings in the selected receipt.

For customer access, run an HTTPS reverse proxy on the console host, forward requests to the configured loopback UI port, and share the proxy's HTTPS URL with users and remote collectors. Keep the API and database private. Use a dedicated database and configure backup and retention for both metadata and receipt bytes. The bundled deployment uses one administrative trust domain with shared role tokens. The console displays verified checkpoints and final receipts alongside the separate live feeds from connected collectors. Linux collectors enforce policy. Downloads contain the complete signed receipt, which can include sensitive application evidence. Limit token distribution accordingly. The signer and hash chain authenticate the signed record. Capture counters and evidence sources qualify what that record can establish.

### Run directly on macOS without Docker

This setup runs the console, API, and PostgreSQL on your Mac. Use a Linux VM or host for [live kernel enforcement and receipt generation](#check-both-enrollment-paths-on-linux).

You need Go 1.24 or later, Node.js 22.12 or later with npm, the PostgreSQL 17 command-line tools on your `PATH`, and a trusted `signing.pub` from a Linux collector or signed test run.

**1. Start a dedicated local database.** In the first terminal, run the following. The database and credentials persist in your user directory. On later starts, reuse the same files.

```sh
umask 077
console_state="$HOME/Library/Application Support/Guardrail Console"
mkdir -p "$console_state/trust"
for secret in database-password reader-token operator-token; do
  if [ ! -s "$console_state/$secret.txt" ]; then
    openssl rand -hex 32 > "$console_state/$secret.txt"
  fi
done

if [ ! -f "$console_state/postgres/PG_VERSION" ]; then
  initdb -D "$console_state/postgres" --username=guardrail \
    --auth=scram-sha-256 --pwfile="$console_state/database-password.txt"
fi

pg_ctl -D "$console_state/postgres" -l "$console_state/postgres.log" \
  -o '-h 127.0.0.1 -p 15447 -c unix_socket_directories=' -w start
```

The API uses PostgreSQL's existing `postgres` database in this dedicated instance and creates its tables at startup.

**2. Start the Go API.** From the repository root in a second terminal, replace the sample public key path with your trusted key. Add one `.pub` file per trusted collector.

```sh
console_state="$HOME/Library/Application Support/Guardrail Console"
cp /path/to/signing.pub "$console_state/trust/collector.pub"

export GUARDRAIL_TRUSTED_KEY_DIR="$console_state/trust"
export GUARDRAIL_OPERATOR_TOKEN="$(cat "$console_state/operator-token.txt")"
export GUARDRAIL_READER_TOKEN="$(cat "$console_state/reader-token.txt")"
if [ -f .env ]; then . ./.env; fi
export GUARDRAIL_API_ADDRESS="127.0.0.1:${GUARDRAIL_LOCAL_API_PORT:-8081}"
export DATABASE_URL="postgres://guardrail:$(cat "$console_state/database-password.txt")@127.0.0.1:15447/postgres?sslmode=disable"
(cd controlplane && go run .)
```

**3. Start the React console.** From the repository root in a third terminal, check the API and serve the local build.

```sh
if [ -f .env ]; then . ./.env; fi
curl --fail "http://127.0.0.1:${GUARDRAIL_LOCAL_API_PORT:-8081}/readyz"
cd ui
npm ci
npm run build
npm run preview
```

Open `http://127.0.0.1:5173` or use the UI port you set in `.env`. Sign in with the contents of `operator-token.txt`. In **Policies**, create a profile, add a registration principal with the workload's host UID, and open **File protection**. The **ⓘ** buttons show examples for each feature. To add an explicit rule for a file on the Linux collector, enter the following in **File protection JSON** and save the revision.

```json
{
  "paths": [
    { "path": "/srv/app/.env", "deny_access": true }
  ]
}
```

Use the collector's actual file path. If a policy already has a `paths` array, append the entry there. Use this rule when an environment file contains secrets. Application private keys and files that bundle a certificate with a private key can use the same rule. Saving a revision makes it available to connected collectors and creates exportable files for standalone deployment. [Policy deployment](#author-and-deploy-a-policy-profile)

Open **Incidents → Signed receipts → Import receipt** and choose a signed receipt whose public key is configured on the API. Open the imported receipt in **Incident Explorer** to review its findings and evidence or download the signed original.

**Stop the local setup.** Press Ctrl+C in the React and Go API terminals. Then stop the dedicated PostgreSQL instance with `pg_ctl -D "$HOME/Library/Application Support/Guardrail Console/postgres" -m fast -w stop`. Its data directory remains available for the next run.

### Author and deploy a policy profile

Open **Policies** as an operator and create a named profile. Readers can review and download saved revisions. The editor flows through **Scope → Rules → Impact Preview → Canary**. Use **Scope** to see affected collectors and workloads, and **Rules** to edit and validate the draft. Use **Impact Preview** on an existing profile to compare supported decisions against recent signed runs, optionally scoped to selected canary collectors. Replay marks actions that require missing or live inputs as unknown. Review acknowledgments and reported coverage before promoting a canary. [Live Monitor mode](#preview-policy-impact-with-monitor-mode) evaluates the active policy on new workload activity.

| Policy section | UI settings | Export |
| --- | --- | --- |
| Workload enrollment | Profile cgroup roots and Kubernetes profile UID | `runtime.json` |
| AI discovery | Automatic process discovery switch | `runtime.json` |
| Network egress | Principal destinations and TCP/UDP services | `registration.json` |
| File protection | Paths denied to monitored workloads | `sensitivity.json` |
| Sensitive data egress | Classified paths, extended-attribute sources, trusted receivers, and sensitive source ranges | `sensitivity.json` |
| TLS audit & signed receipts | OpenSSL library path, custom audit patterns, receipt publishing, and output directory | `runtime.json` |
| Accelerator access | Managed devices, UID profiles, approved devices, runtime libraries, thresholds, and audit controls | `gpu.json` |
| Runtime findings | Optional OSV advisory JSON or path | `runtime.json`, optional `osv.json` |
| Privilege changes and process memory access | Off, Monitor, or Enforce for each control | `runtime.json` |

See the [feature ID mapping](DESIGN.md#what-the-features-address) for the numeric values used in `disabled_layers` and evidence metadata.

File protection and Sensitive data egress have separate switches and clear actions. A path can have a denial and sensitivity labels. Clearing either tab removes its part of the rule and preserves the other. **Clear custom file rules** preserves the built-in private-key protection. Turn off **Enable file protection** to pause it too. Saving combines both tabs into the same `sensitivity.json` export.

The API saves immutable revisions and validates the policy schema. Edit a JSON entry to replace it. Use **Add policy** and fill in the new entry to extend a list. **Delete** removes one entry. **Clear section policies** removes editable settings for the selected section, and **Reset receipt directory** restores the default output path. Save the revision to publish the draft. Connected collectors fetch it automatically. Review paths, devices, library locations, and cgroups against each target host.

For manual file deployment, install the exported files in a root-owned directory with mode `0640`, readable by the collector or its worker. Configure the daemon with the matching options.

```text
-registration-policy /etc/agent-guardrail/registration.json
-runtime-policy /etc/agent-guardrail/runtime.json
-sensitivity-policy /etc/agent-guardrail/sensitivity.json
-gpu-policy /etc/agent-guardrail/gpu.json
```

Each line shows a daemon argument and its value. Include the sensitivity and accelerator options when those files are present. In manual systemd deployments preserve arguments for privileges, listener settings, and the worker identity. Where runtime JSON owns a setting, remove the corresponding explicit CLI flag. Explicit flags take precedence. The OCI hook uses the Kubernetes cgroup root in its own runtime configuration. Restart manually configured collectors to load the files and re-enroll managed workloads or recreate selected Pods as appropriate. Roll back by redeploying an earlier export. For connected collectors, save the desired earlier settings as a new revision.

Built-in rules such as default private-key protection and runtime findings detector logic are part of the collector. The signed-receipt database uses its own trust directory and retention settings.

Use the feature switches to pause policy during an incident. For example, turn off **Enable file protection** to pause file monitoring, custom path denials, and default private-key protection. Clearing custom paths preserves default private-key protection while file protection is enabled. Reload the policy or restart the collector after rotating keys at protected paths so the new inodes are picked up. The switches preserve saved rules and store the paused layer numbers in `disabled_layers` in `runtime.json`. Save after changing a switch, confirm the active revision under **Collectors**, and save another revision after turning the feature back on. [Feature switch behavior](DESIGN.md#live-rollout-and-feature-switches)

Workload enrollment determines which processes the other security features cover. Turning it off pauses monitoring and enforcement for enrolled workloads and prevents new enrollment. Turning it back on resumes coverage for workloads that are still enrolled. Pausing signed receipt capture skips activity during the pause and suppresses receipts for sessions that end during it. TLS audit and runtime findings continue if those features remain enabled.

#### Connect a Linux collector to the console

Register each Linux collector once from **Add Linux Host**. Select one saved profile and enter the control-plane URL from the collector host's point of view. Use a reachable HTTPS endpoint for another host. The localhost URL shown by the local UI refers to the machine running the collector. An HTTP loopback endpoint works for same-host development or a local SSH tunnel. Collectors can share a profile. Each collector has its own UID list under **Workloads → Enroll workload**. Use separate profiles when hosts need different rules.

After check-in, collectors get a name based on the Linux hostname and a stable number, such as `payments-vm-1` and `payments-vm-2`. The number is assigned per hostname for each registration and is retained across restarts with the same credential. The list also shows the reported hostname, assigned profile, and short collector ID. Optionally enter a custom **Host display name** during registration or use **Rename** later. Clear the custom name to restore the automatically assigned name.

Copy the credential JSON when shown and save it on the Linux host at `/etc/agent-guardrail/collector.json` with owner root and mode `0600`. Start the collector in root mode.

```sh
sudo /usr/local/sbin/agent-guardrail -collector-config /etc/agent-guardrail/collector.json
```

The collector fetches its profile at startup and checks for changes about every 30 seconds. The **Registered hosts** list shows one row per credential. **Active r0 / Latest r1 · Offline** on a new row means the collector has yet to report an applied revision. **Active r2 / Latest r2 · Online** means revision 2 is in effect. A pending update or collector error appears on that row. For the next change, edit the assigned profile and select **Save revision**. The collector keeps enforcing its last applied policy if a later revision fails validation or the control plane becomes unavailable.

Workload enrollment, network egress, file protection, TLS audit, signed receipts, sensitive data egress, accelerator access, and runtime findings can change while the collector is running. Policy check-ins carry revisions and status. [Rollout design and scope](DESIGN.md#live-rollout-and-feature-switches)

#### Deliver signed receipts automatically

1. Add the collector’s `/var/lib/agent-guardrail/receipts/signing.pub` to the console API’s trusted public-key directory and restart the API to load it. This public key stays in the same directory when the output directory changes.
2. In **Collectors**, choose **Receipt key** on that collector. Paste the hex public key and save it. A trusted public key can be bound to one collector at a time.
3. In **Deployments → Collectors**, turn **Receipt delivery** on for that collector. It starts sending newly sealed checkpoints and final receipts after its next successful check-in.

Turning delivery off immediately pauses receipt acceptance at the control plane. After its next check-in, the collector saves newly signed files only on the Linux host. Queued files stay in the private outbox and resume delivery when you turn it back on. Temporary delivery failures leave queued copies across restarts. **Publish signed receipts** in the workload policy controls whether evidence files are created. Manual import remains available.

An older collector config with `"upload_receipts": true` still supplies the local preference until you set the toggle in the UI.

#### Investigate a running workload

Open a workload under **Monitor → Workloads**, select **Overview**, and expand **Live activity and signed evidence**. Use **Investigate → Incidents → Live denials** for the fleet. Managed collectors send up to 100 recent enforced denials per collector. The feed shows the operation, rule, process, collector, and recording ID. It omits paths, destinations, command arguments, and payloads. The console shows the most recent 100 matching denials in a 15-minute window and refreshes every few seconds.

Open **Running checkpoints** under the signed evidence table to review or download a checkpoint before the workload exits. With signed receipt publication enabled, the collector periodically signs a cumulative snapshot using its existing receipt key. The first snapshot is eligible after one minute. Later snapshots require new evidence or a change in reported losses. Each snapshot marks the still-open capture boundary and includes the recording ID of the eventual final receipt. The collector and console retain up to three checkpoint files per recording. The console preserves the verified head within that limit, and the collector keeps undelivered files in its private outbox. Configure automatic receipt delivery to see checkpoints in the console, or import the signed local files. The final receipt still seals separately when the session ends.

Each checkpoint signs its sequence number and the SHA-256 digest of its predecessor. **Checkpoint chain** shows the latest continuous head verified and stored in the control plane. A later upload with a missing predecessor stays pending until the gap is filled. If delivery was off when a predecessor was signed, import that checkpoint manually to close the gap. **Download verified head** saves a small reference you can keep independently of both the workload host and the console. Verify a signed checkpoint against that saved reference with:

```sh
agent-guardrail -replay receipt-<checkpoint-id>.json -receipt-public-key signing.pub -checkpoint-head checkpoint-head-<recording-id>.json
```

To verify multiple retained links, give the oldest file to `-replay`, and append the remaining files in sequence order after the flags. Verification fails if a link is missing or if the supplied files end before the saved head. The head covers checkpoints received and verified by the control plane. Events or checkpoints that never reached it are outside that verification boundary.



#### Incident groups and integrations

Open **Incidents → Investigate** and use **Signed decision sample** when the group has multiple samples. The **Decision summary** shows the attempted action, the matching rule, and the policy revision recorded for that decision. Select **Open event** to inspect the original signed receipt.

The summary shows the **Enrolled workload** and the **Process that attempted the action**. When the receipt records the ancestry of a blocked subprocess, the **Process tree** shows the chain from the enrolled process to that subprocess. For example, `codex (PID 29285) → bash (PID 29300) → cat (PID 29317)` shows that `cat` attempted the blocked file open. The console reports when ancestry is unavailable or the recording has capture gaps. Gateway decisions can identify the enrolled workload while leaving the caller PID unreported.

The **Investigation timeline** combines signed decisions, nearby gateway calls from the same receipt, and application traces. A shared trace ID can link an application span to a gateway call. A workload and time match provides context about activity around the selected decision.

Use **New since rollout** to see groups first observed after a collector’s applicable rollout started, where the receipts report that revision. **Signed receipts** opens the execution evidence archive. **Monitor impact** and **Live denials** show activity before signed evidence arrives.

The console counts verified policy blocks, would-deny decisions, and runtime findings. Each recording contributes its newest checkpoint or final receipt, so retries and cumulative snapshots do not multiply counts. A final receipt can revise the count when it trims post-exit events. Linux systemd bindings and verified executable identities can group across restarts. Kubernetes groups are scoped to the signed Pod UID when available. PID-only recordings have their own scope. New receipts include signed collector observation times. Historical entries without an observation time use the signed capture time. The console indexes retained historical receipts in the background.

##### Install the bundled observability stack

The standard [Docker Compose launch](#container-host-with-docker-compose) includes the observability bundle. You can also run the launcher directly:

```sh
./deploy/console/observability/start.sh
```

The bundle includes Prometheus, Grafana, OpenTelemetry Collector, and Loki. Guardrail configures metrics scraping and sends redacted incident logs and signed OCSF findings to the bundled receiver. Grafana has dashboards for fleet health, OTLP incident logs, and OCSF findings. Each incident links to the applicable dashboards under **Investigate in connected tools**. The Grafana metrics dashboard also works as a fleet-wide view using its own time range. Historical Grafana samples start when Prometheus first scrapes Guardrail.

Open the bundled Grafana dashboards from a signed-in Guardrail console. Guardrail opens a short-lived Grafana viewer session and proxies dashboard requests through `/dashboards/`. For an HTTPS deployment, set `GUARDRAIL_BUNDLED_GRAFANA_URL` to the public console origin followed by `/dashboards/`. Customer-managed dashboard links use the customer’s existing login. Prometheus, Loki, and the bundled OCSF listener stay on the internal Docker network. The OTLP/HTTP receiver binds to loopback on port `4318` by default. The launcher requires Docker Compose and OpenSSL with Ed25519 support. On macOS it uses Homebrew OpenSSL 3 when available. Keep the private state directory and the Compose volumes to preserve credentials and data across restarts. Prometheus and Loki retain 15 days by default.

Keep the bundle running when you connect customer tools. Set `GUARDRAIL_OTLP_ENDPOINT` or `GUARDRAIL_OCSF_ENDPOINT` in `.env` or the launch environment to send that export to a customer endpoint. Each unset endpoint uses the bundled receiver. This changes delivery for that integration. The bundled dashboard links remain available, and a bundled dashboard may have no new data if its input is routed to a customer endpoint.

Set customer dashboard URLs in **Settings → Integrations → Investigation links**. These browser links can use bundled and customer destinations together. The delivery endpoints below configure where records go. A console deployment that uses only customer tools can start with `docker compose -f compose.console.yaml up --build`.

Configure delivery on the control plane, then open **Settings → Integrations** to check pending groups, retry errors, and last successful delivery. An operator can pause and resume any configured integration. Pending push exports stay queued while paused. An operator can save Grafana, observability, and SIEM links from this screen. Link query values support `{incident_id}`, `{collector_id}`, `{workload_id}`, `{rule}`, `{from_ms}`, and `{to_ms}`. For example, use `https://grafana.example.com/d/guardrail-incidents?from={from_ms}&to={to_ms}`. Set `GUARDRAIL_INCIDENT_CONSOLE_URL` to the public HTTPS console URL to include go-back links in exports.

| Integration | Control plane configuration |
| --- | --- |
| Prometheus | Set a distinct `GUARDRAIL_METRICS_TOKEN` of at least 32 characters. Scrape `/metrics` with that bearer token over your HTTPS console or API endpoint. Import [the Grafana dashboard](deploy/console/guardrail-incidents-dashboard.json) and select the Guardrail Prometheus data source. |
| OpenTelemetry | Set `GUARDRAIL_OTLP_ENDPOINT` to the HTTPS OTLP/HTTP JSON logs URL, usually ending in `/v1/logs`. Search logs by `guardrail.incident_id`. |
| OCSF | Set `GUARDRAIL_OCSF_ENDPOINT` to an HTTPS ingestion endpoint that accepts one OCSF 1.9 Detection Finding JSON document per POST. Use `finding_info.uid` as the group key and `metadata.uid` to deduplicate retries. |
| Kubernetes OpenReports | Install the [OpenReports CRD](https://openreports.io/docs/api/) in the target cluster. Set `GUARDRAIL_OPENREPORTS_ENDPOINT` to the Kubernetes HTTPS API origin, `GUARDRAIL_OPENREPORTS_TOKEN_FILE` to the service account bearer token file, and `GUARDRAIL_OPENREPORTS_COLLECTORS` and `GUARDRAIL_OPENREPORTS_NAMESPACES` to space-separated values for that cluster. The service account needs `create` and `patch` access to `reports.openreports.io` in those namespaces. Use the cluster CA if it is outside the system trust store. Reports are attached to the signed Pod UID so Kubernetes can garbage-collect them when the Pod is removed. |

For HTTPS push integrations, each prefix accepts `_TOKEN_FILE` and `_CA_FILE`. Mount these files read-only into the API container in a Compose override, readable by its service user. Pass that file to the default launcher with `GUARDRAIL_COMPOSE_OVERRIDE=/absolute/path/to/customer.compose.yaml make console-up`. Customer HTTPS endpoints use the system trust store unless a private CA is configured. Outbound endpoints are set by the deployment administrator. Updates are asynchronous and retry from PostgreSQL. A destination can receive the same revision again if an acknowledgement is lost. Each export carries a group ID and revision. Payloads omit commands, file paths, destination addresses, and application payloads. Prometheus exposes bounded outcome and health labels. The signed occurrence metric is a gauge because a final receipt can lower a count.

For Prometheus Operator, configure a `ServiceMonitor` matching your Guardrail metrics Service. Use a named HTTPS port, `path: /metrics`, and `authorization.credentials` pointing to a Secret in the ServiceMonitor namespace. Use the metrics token as the Secret value and set `tlsConfig` for your private CA where required. The base and bundled installers leave Kubernetes reporting opt-in. Set `GUARDRAIL_OPENREPORTS_EVENTS=true` to also publish a Kubernetes Event for each incident group when it first reaches the API. Grant `create` on `events.events.k8s.io` in the selected namespaces for this option.

##### Correlate workload traces with Guardrail decisions

The bundled OpenTelemetry receiver accepts traces, metrics, and logs over OTLP/HTTP without an authorization header. Point the workload’s exporter at the private receiver URL. For a workload on the same host as the bundle, use:

```sh
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_EXPORTER_OTLP_ENDPOINT=https://localhost:4318
export OTEL_EXPORTER_OTLP_CERTIFICATE=/path/to/guardrail/observability/telemetry.crt
```

For workloads on another Linux host, use the receiver’s internal HTTPS address and trusted CA. Keep the default loopback binding behind a private TLS reverse proxy, or set `GUARDRAIL_OTLP_BIND_ADDRESS` to a specific private interface and limit source access with a firewall. The bundled certificate covers loopback and the Docker service name. For Kubernetes, point the same environment variables at your internal OpenTelemetry Service or private gateway. Restrict who can send telemetry using a NetworkPolicy or private network controls. A customer-managed OpenTelemetry Collector can forward traces to the Guardrail timeline over a private listener when `GUARDRAIL_TRACE_ADDRESS` is set for a native console. The listener accepts OTLP/HTTP at `/v1/traces`. Terminate TLS at a private gateway before forwarding to that listener across a trusted local network.

To send telemetry onwards, set `GUARDRAIL_CONNECTED_OTLP_ENDPOINT` to the customer’s private HTTPS OTLP/HTTP base URL before running the bundle launcher. Set `GUARDRAIL_CONNECTED_OTLP_CA_FILE` to a PEM CA bundle if the destination uses a private CA. The receiver forwards traces, logs, and metrics using the standard `/v1/traces`, `/v1/logs`, and `/v1/metrics` paths. It also sends logs to bundled Loki and exposes application metrics to bundled Prometheus. Customer-configured sinks receive the telemetry supplied by the exporter. Configure redaction at the source or in your OpenTelemetry Collector when application payloads should stay private.

Guardrail automatically links trace spans to the workload timeline when standard OpenTelemetry metadata identifies one workload. For Kubernetes, it uses `k8s.pod.uid` emitted by the exporter or enriched by the cluster’s OpenTelemetry Collector. For Linux, it matches `host.name` and `process.pid` to a current collector inventory. Applications still need to emit OTLP telemetry. Applications that already emit it can use their existing exporter and resource detectors. Guardrail leaves ambiguous spans unassigned and continues forwarding them to the configured OTLP destination. Older exporters can continue using the optional `guardrail.workload.id` resource attribute.

Open **Workloads → Activity → Workload trace timeline** to see matched spans. Guardrail keeps up to seven days and the latest 4,096 spans per workload. The metadata is supplied by the exporter and intended for investigation. Kernel decisions remain in signed execution receipts.

Open an enrolled workload and choose **Agent Runs** to review a completed execution receipt or a running checkpoint. The timeline combines recorded commands, file operations, gateway and SDK calls, and policy decisions with available OTLP spans. A shared gateway trace ID links application spans more directly. Spans matched by workload and time overlap provide context and can include concurrent activity. Events from older receipts may appear with sequence numbers and no wall-clock time. The timeline uses the redacted receipt view and lets readers open the original event in the signed evidence.

Choose **Inspect decision** in **Agent Runs** or a receipt’s **Evidence timeline**. The inspector shows the recorded outcome and rule, the process and its ancestry when the receipt captures them, and the signed event’s reference. Gateway evidence identifies the enrolled workload, while a kernel event can identify the process that attempted the action. Older receipts can lack a recorded rule or reason. Upgrade the control plane before collectors that record gateway match reasons in signed receipts.

**Sensitive data movement** in **Agent Runs** and the signed receipt shows classified file exposure, observed file reads and writes, classified network source attempts, and outbound decisions with destinations and sensitivity labels. Positive file I/O links to the earlier classification of the same recorded file identity. The view uses receipt-local file numbers and keeps paths and payloads out of the console.

For an inspected model prompt admitted with its original content, the gateway can sign a separate transfer event after it fully writes the request and receives a successful response over verified HTTPS. The transfer links to the original signed decision. Kernel connect and send events show a block, a would-block, or an unverified transfer. Kernel classification applies to the enrollment and cannot establish which bytes reached a destination. A verified gateway transfer establishes the request and HTTPS response, with upstream processing and storage outside that evidence. Use supported prompt protection in Monitor mode to record verified transfers of matched prompts. Upgrade the control plane and collector before their gateways to receive the new delivery evidence.

### Protect agent steps on self-hosted Linux CI

On a self-hosted GitHub Actions Linux runner, configure the Guardrail collector and authorize the dedicated non-root runner account and the destinations the step needs. Use a Guardrail launcher installed by the runner operator, then wrap each agent-driven `run` step. The command starts after the collector acknowledges enrollment, and the step's covered process tree uses the host's configured process, file, and network policy.

```yaml
jobs:
  review:
    runs-on: [self-hosted, Linux, guardrail]
    steps:
      # Check out the trusted revision before this step.
      - id: agent_review
        name: Review changes with the agent
        shell: bash
        run: |
          /usr/bin/guardrail ci-step -step agent_review -- /bin/bash -e ./ci/review.sh
```

Set `-step` to the workflow step ID. Where the profile uses explicit destination requests, pass `-domains` with the comma-separated names approved for this runner account. The wrapper reads the repository, workflow commit, workflow ref, run ID, run attempt, and job ID from GitHub Actions' runner environment. `GITHUB_SHA` is the workflow event's commit. Keep the checkout aligned with it if you want the receipt label to describe the code being executed. The signed receipt binds that runner-reported context to the enrolled process and its captured decisions. It is not a GitHub provenance attestation. [GitHub Actions default variables](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables)

Open **CI Runs** to search completed step receipts grouped by repository, workflow, run attempt, job, and step. **Load older receipts** adds evidence to those groups. The signed evidence timeline and Decision Inspector show the same repository, commit, workflow, job, and step. Wrap each protected step separately. Checkout, `uses` actions, runner bootstrap, and other commands outside the wrapped process tree are outside the step receipt. Upgrade the control plane and runner collector before using the wrapper.

### Guard npm package installs

Run the Guardrail package proxy at an approved HTTPS endpoint for your runners. The first version serves public npm downloads from `registry.npmjs.org`. It removes known-bad versions from package metadata and checks every tarball request, including downloads pinned in a lockfile. The optional minimum age uses npm's per-version publish time. If an age policy is active, a version with a missing, invalid, or future publish time is blocked. Tags pointing to blocked versions are removed, so jobs can use an explicitly pinned approved version.

```sh
go build -o guardrail-package-proxy ./cmd/guardrail-package-proxy
./guardrail-package-proxy -listen 10.0.0.20:8446 \
  -origin https://packages.example.internal:8446 \
  -tls-cert /etc/guardrail/package-proxy.crt \
  -tls-key /etc/guardrail/package-proxy.key \
  -advisories /etc/guardrail/osv.json -minimum-age 24h
```

Use an operator-managed OSV snapshot with explicit `affected[].versions` for the `npm` ecosystem, including scoped names such as `@example/helper`. An empty array is valid when you want the age policy alone. Refresh the snapshot from your trusted source and restart the proxy to load it. Set `-minimum-age 0` to disable the age rule. Run the proxy as a dedicated non-root user on a runner-only network or set `-client-ca` to require client certificates. Direct denials log the package, version, reason, and advisory ID when available.

Configure npm on the runner and use a fresh cache for each protected job so cached artifacts are evaluated against current policy. Use lockfiles that resolve to this proxy or npm's default registry, which npm can map to the configured registry. When the server certificate uses a private CA, configure npm's `cafile` with that CA.

```sh
export npm_config_registry=https://packages.example.internal:8446
export npm_config_cache="$(mktemp -d)"
trap 'rm -rf -- "$npm_config_cache"' EXIT
npm ci --no-audit
```

Use the runner's enforced egress policy to allow the proxy and deny direct registry and alternate download routes for the dependency-install workload. Preview the egress policy before enforcement. Local archives, shared caches, preinstalled modules, bundled dependencies, Git URLs, and other registries are outside the proxy's inspection. This endpoint supports read-only metadata and tarball downloads. It uses the configured advisory snapshot and package age as its decision inputs.

#### View package decisions in the console

Associate the proxy with a registered collector on the control plane. Generate a dedicated reporting credential on the proxy host and keep the file readable only by the proxy account.

```sh
umask 077
printf 'gr_pkg_%s' "$(openssl rand -hex 32)" > package-proxy.token
sha256sum package-proxy.token
```

On the console API, set `GUARDRAIL_PACKAGE_PROXIES` to a JSON object keyed by proxy name. Supply the registered collector's full ID and the SHA-256 digest of the token file.

```json
{
  "runner-packages": {
    "collector_id": "REPLACE_WITH_REGISTERED_COLLECTOR_ID",
    "token_sha256": "REPLACE_WITH_TOKEN_SHA256"
  }
}
```

Restart the API to load this configuration. Add these flags to the proxy start command. If the console uses a private CA, also supply `-console-ca` with the trusted CA file.

```text
-console https://guardrail.example.internal
-proxy-name runner-packages
-console-token-file /etc/guardrail/package-proxy.token
```

Open **Manage → Package Guard** and filter by outcome, package, version, advisory, or proxy. Each decision shows the reason, the minimum release age configured on that proxy at the time, and the package's age when its publish time was available. Inspect a release-age block to see when it meets the age threshold. The console records completed proxy downloads and direct tarball requests blocked by policy and keeps them for seven days. Fleet access follows the configured collector. Metadata filtering can make a version unavailable before npm requests its tarball, so it does not create a download decision. An allowed download confirms that the proxy transferred an artifact. The package manager reports its own installation result.

The proxy keeps blocking requests when the console is unavailable. It logs blocks locally and retries console delivery from a bounded memory queue. A long outage, a full queue, or a proxy restart can leave gaps in the console history. Protect local proxy logs as operational evidence.

### Investigate an agent run

Open a workload under **Monitor → Workloads**, then select **Runs**. Use **Overview** for current activity, **Access** for reported access, and **Coverage** for the state of protection. The Agent Runs timeline brings together recorded processes, files, network activity, model and MCP calls, and policy decisions. Filter by activity type or select **Only show findings**. Database and retrieval activity appears when the integration reports it.

Open a decision in the timeline to see the outcome, reported process, target, rule, and signed receipt when available. Use behavior drift to compare observed commands, tools, destinations, identities, or sensitive access with matching earlier verified runs. A limited baseline or missing evidence can reduce what this comparison shows.

### Investigate an incident and verify deployment

Open an incident under **Investigate → Incidents**. Review the attempted action, resource, outcome, and reason. Open **Process tree** or **Signed receipt** when available. Select **Create case** to enter an owner, record the remediation plan, and track its status. Put the case in **Awaiting verification** and save the exact policy name and revision before collecting proof. Use the existing policy rollout and workload assignment controls to deploy the revision.

After deployment, use a completed signed receipt for a run started after the plan was saved. Enter its ID and select **Verify deployment**. Guardrail checks the archived signature and collector attribution, the same workload identity and Pod UID when present, and the exact applied policy digest and revision. An operator can reopen a verified case. The receipt records deployment on that workload. Confirm behavior separately when the remediation requires a specific runtime outcome.

### Export coverage and open risks

Open **Monitor → Coverage & risk** to review stale collectors, reported workload protection gaps, uncovered running Kubernetes containers, and open incident risks. The report uses the current fleet scope and includes case owners, recommended actions, and evidence links. Use the quick filters for unassigned risks, stale collectors, and cases awaiting verification. **Export JSON** downloads the displayed snapshot with absolute links back to Guardrail. The console marks reports that reach an inventory or result limit. A case's owner is an operator-entered name or team label.

### Record database and retrieval activity

Open a workload, select **Runs**, and filter the execution timeline by **Database queries** or **RAG retrieval**. The timeline shows the operation, system, namespace, resource references, reported labels, and outcome. A signed SDK report with the same trace and span IDs as an OpenTelemetry span shows both evidence references on one row. Other telemetry shows a shared trace ID or workload and time overlap. SDK reports with labeled resources also appear under **Sensitive data movement**.

Use the enrolled Python SDK to submit structured metadata after the database or retrieval call. Use stable query names and opaque document references.

```python
sdk.record_database_query(
    "SELECT",
    system="postgresql",
    namespace="billing",
    query_ref="lookup-customer",
    resources=[{"kind": "table", "ref": "customer_accounts", "labels": ["customer_info"]}],
    status="success",
    result_count=1,
)
sdk.record_retrieval(
    system="qdrant",
    resources=[
        {"kind": "index", "ref": "support-knowledge"},
        {"kind": "document", "ref": "doc-0182", "labels": ["customer_info"]},
    ],
    status="success",
    result_count=1,
)
```

Pass `trace_id` and `span_id` from the instrumented operation for an exact link. Guardrail indexes bounded database span attributes such as `db.system.name`, `db.namespace`, `db.operation.name`, and `db.collection.name`. It recognizes RAG spans with `gen_ai.operation.name=retrieval` and uses `gen_ai.data_source.id` when present. The optional OTLP `guardrail.data.classifications` string array labels the reported table, collection, or source. Use the SDK to attach different labels to several resources in one operation. [OpenTelemetry database spans](https://opentelemetry.io/docs/specs/semconv/db/database-spans/) · [OpenTelemetry GenAI span conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/model/gen-ai/spans.yaml)

The receipt and trace index store metadata. SQL text, bind parameters, retrieval queries, connection strings, returned values, and document bodies are outside the schema. SDK and span labels are reported by the application or instrumentation. This feature does not intercept database traffic or establish what values a database or retriever returned. Configure instrumentation to omit sensitive payload fields when exporting to external telemetry sinks. Upgrade the control plane and collector before deploying the updated SDK.

**Behavior drift** in **Agent Runs** compares signed observations with up to five completed runs from the prior 30 days. It requires at least two verified baselines with complete capture from the same workload scope, signer, and collector when registered. It flags new tool calls, executable names, destinations, enrollment UIDs, gateway identity fingerprints, and sensitive-data categories by operation. Blocked and would-deny attempts are compared separately from recorded activity. Use the event link to inspect the evidence. The comparison uses signed metadata and excludes raw payloads and file paths. Identity comparisons need prior receipts that record the same type of identity. Upgrade the control plane before collectors that record enrollment and gateway identities for drift.

##### Verify OCSF findings

Bundled exports are signed with a dedicated Ed25519 key. For an external installation, generate an Ed25519 PEM key and mount it read-only using `GUARDRAIL_OCSF_SIGNING_KEY_FILE`. Download the verification key in **Settings → Integrations** and distribute it to the receiving system through a trusted channel. Preserve the original export at the receiver for independent checking.

```sh
go run ./cmd/guardrail-verify-ocsf -key guardrail-ocsf.pub.pem finding.json
```

Each signed export includes the incident revision and sample receipt IDs, event sequence numbers, and SHA-256 digests of the archived receipts. Open a sample receipt in Guardrail or compare a downloaded receipt’s SHA-256 digest to the exported sample, then verify the receipt using its trusted collector key.

#### Apply exported policy files with systemd

On the Linux collector, install the files you exported from the UI. The following example assumes `registration.json`, `runtime.json`, and `sensitivity.json` are in the current directory and the Guardrail worker account already exists.

```sh
sudo install -d -o root -g agent-guardrail-worker -m 0750 /etc/agent-guardrail
sudo install -o root -g agent-guardrail-worker -m 0640 \
  registration.json runtime.json sensitivity.json /etc/agent-guardrail/
sudo systemctl edit agent-guardrail.service
```

For a standalone managed collector, use this replacement `ExecStart`. The empty assignment clears the original command. Omit an optional policy flag when you did not export its file. On a Kubernetes node, keep the Kubernetes arguments from the [node service setup](#prepare-each-kubernetes-node) if they are set on the command line.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/sbin/agent-guardrail --socket=/run/agent-guardrail/agent.sock --registration-policy=/etc/agent-guardrail/registration.json --runtime-policy=/etc/agent-guardrail/runtime.json --sensitivity-policy=/etc/agent-guardrail/sensitivity.json --receipt-dir=/var/lib/agent-guardrail/worker-receipts --worker-user=agent-guardrail-worker --cgroup-root=/sys/fs/cgroup/agentguardrail.slice
```

This example keeps the packaged receipt directory and managed cgroup root as explicit service settings. To manage either setting from the UI, remove the corresponding CLI flag after confirming the exported value and the worker's filesystem permissions. A collector restart can also stop its bound systemd workloads. Restart those workload units or recreate enrolled Pods as part of the rollout.

```sh
sudo systemctl restart agent-guardrail.service
sudo systemctl status agent-guardrail.service --no-pager
sudo journalctl -u agent-guardrail.service -n 50 --no-pager
```


### Add custom TLS audit patterns

In **Policies → TLS & signed receipts**, enter a JSON array in **Custom TLS patterns JSON**. For example, this rule looks for a header name without needing a credential value.

```json
[
  {
    "label": "INTERNAL_TOKEN_HEADER",
    "match": "literal",
    "pattern": "X-Internal-Token:"
  }
]
```

The policy supports up to 32 custom rules. Use a unique label of up to 48 uppercase letters, digits, or underscores, starting with a letter. A pattern can use up to 256 bytes. Omit `match` or use `literal` for exact text, or use `regex` for a Go regular expression. Keep credential values out of the policy because the exported configuration contains the pattern text.

Save the revision with TLS audit enabled. Connected collectors receive it on check-in. For manual deployment, export and install `runtime.json`. The collector checks the built-in rules first, followed by custom rules in order. The first matching label appears in the audit log and signed receipt. Each check samples up to 512 bytes of one hooked OpenSSL write, and a match produces audit evidence while the write continues.

### Include an OSV snapshot with a policy revision

Under **Policies → Runtime findings**, enable **Collect runtime findings** and paste an OSV JSON array into **OSV advisory snapshot JSON**. The example shows Python and Maven package identifiers with explicitly listed affected versions. Save the revision to deliver the bundled snapshot to connected collectors. For manual deployment, export both `runtime.json` and `osv.json`. Install the snapshot at `/etc/agent-guardrail/osv.json` so the exported runtime path resolves, and ensure the collector's worker can read it.

If you manage the snapshot separately, expand **Use a file already on the collector** and supply its absolute path. Runtime matching requires an application report with an exact ecosystem, package name, and version.

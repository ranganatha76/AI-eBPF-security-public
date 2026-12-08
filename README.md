# AI eBPF Runtime Guardrail

The Go daemon enrolls an agent over a group-restricted Unix socket. A root-managed authorization policy binds kernel-authenticated UIDs to approved destinations. Linux BPF LSM checks new IPv4 and IPv6 connections against per-registration allowlists, blocks `.env` opens, and applies sensitivity controls to covered sends. A process-tracking failure quarantines the known tracked tree and triggers termination of the enrollment root. OpenSSL probes audit individual TLS writes and log redacted secret-pattern labels and HTTP methods.

## Layout

| Path | Responsibility |
| --- | --- |
| `main.go` | Calls `daemon.Main()` |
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

### Start the collector manually on a Linux host

Use the foreground collector for a standalone test. With the binary built and the registration file installed, open a terminal as the workload account and run the following command. The collector needs elevated privilege to attach eBPF. The shell evaluates `id -g` before `sudo` so the registration socket is accessible to your workload group.

```sh
sudo ./agent-guardrail \
  -socket-gid "$(id -g)" \
  -registration-policy /etc/agent-guardrail/registration.json
```

To apply an exported runtime policy or protected path rules, add `-runtime-policy /etc/agent-guardrail/runtime.json` or `-sensitivity-policy /etc/agent-guardrail/sensitivity.json` when those files are installed. Layer 8 runtime findings are enabled by default. Use `-layer8=false` or set `"layer8": false` in the runtime file to turn them off. Remove any configured OSV snapshot if you disable Layer 8. The default registration socket is `/run/agent-guardrail/agent.sock`. The parent directory must be root-owned and must not be writable by the group or by others. Run only one collector for this socket.

Leave the collector running. In a second terminal, as the enrolled workload's normal Linux account, launch the application with the following command from the repository root.

```sh
./agent-guardrail -enroll-exec -- /usr/bin/python3 /opt/my-agent/main.py
```

Replace the Python command and script with your workload's absolute executable and arguments. For an app that needs outbound access, place `-enroll-domains api.example.com` before `--` and use a destination authorized for that UID. The launcher waits for acknowledgment and then replaces itself with the workload. A program you start separately is outside that enrollment. Stop the foreground collector with Ctrl+C after the test.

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

The launcher authenticates the root-bound registration socket, waits for the daemon to acknowledge policy, and uses `exec` to run the application in the same PID and cgroup. If enrollment fails, the application does not start. Omit `-enroll-domains` to request an empty nonloopback address allowlist. Set `-enroll-session` if the default session label needs to change.

### Enroll Kubernetes Pods without an application SDK

The included integration targets **Linux nodes running rootful containerd 2.x, runc, the systemd cgroup driver, and a unified cgroup v2 hierarchy**. The OCI hook runs in the host runtime context during `createRuntime`, while container init waits. It grants the worker access to that container's `cgroup.kill` file and waits for policy acknowledgment before runc can continue. The SDK and launcher modes remain available.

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

3. **Configure the node service for Kubernetes.** Open `sudo systemctl edit agent-guardrail.service` on each node. For a profile UID of `2000`, the following drop-in shows a collector with Layer 8 enabled. Replace the UID and cgroup paths if needed. Preserve the listener and worker settings. Add optional exported policy flags using the [same drop-in pattern](#apply-exported-policy-files-with-systemd).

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

4. **Enable the containerd handler.** Merge the [containerd runtime stanza](deploy/kubernetes/containerd-runtime.toml) into the node's version-3 configuration. In the node's approved OCI base spec, append the [Guardrail hook](deploy/kubernetes/oci-hook.json) to the `hooks.createRuntime` array. Preserve the other hooks and security settings. Save the resulting root-owned spec as `/etc/containerd/guardrail-oci.json`, which is the path used by the provided stanza. Use an approved local OCI spec as the starting point. If you don't have one, generate and review a base spec with the node's installed runc first. On an approved maintenance node, restart containerd and verify that the Guardrail handler appears in the resulting configuration.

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
      command: ["/bin/sh", "-ec", "test -f /fixtures/fixture.env && cat /fixtures/message.txt && ! cat /fixtures/fixture.env"]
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

Use an approved BusyBox image from your registry if your cluster requires one. The Pod should complete, and its log should show `allowed` followed by an `Operation not permitted` error for the synthetic `.env` file. A different error is not evidence of the Guardrail denial. Use `kubectl -n guardrail-lab describe pod guardrail-smoke` if it fails to start. On the selected node, check `sudo journalctl -u agent-guardrail.service -n 100 --no-pager` for container enrollment and the signed receipt path. [Restricted Pod Security requirements](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

#### Optional automatic enrollment with Kyverno

With Kyverno already installed, apply the [enrollment policy](deploy/kubernetes/enrollment.yaml), label an administrator-approved namespace, and put `ai-agent: "true"` on the workload's Pod template. Kyverno selects `runtimeClassName: guardrail` when the qualifying new Pod doesn't already specify it. The policy rejects a conflicting runtime and reserves the Guardrail runtime for labeled Pods in approved namespaces.

```sh
kubectl apply -f deploy/kubernetes/enrollment.yaml
kubectl label namespace guardrail-lab agent-guardrail.io/enrollment=enabled
```

Keep namespace and node enrollment labels under administrator control, and keep host socket mounts, host privileges, and cgroup delegation out of enrolled workloads. A failed OCI enrollment blocks container startup. If the collector or node fails abruptly, confirm recovery and recreate affected Pods to reestablish coverage. Verify these paths on the target cluster before relying on rollout or recovery. [containerd CRI configuration](https://containerd.io/docs/2.4/cri/config/) · [OCI hook lifecycle](https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks)

### Check both enrollment paths on Linux

With Layer 8 enabled, prepare two harmless files before launch in a disposable lab workload, one named `message.txt` and the other `fixture.env`. For a single server, make them readable to the workload account. For Kubernetes, mount them from a read-only ConfigMap. Run the following command under the single-server launcher or as the selected Pod's application command, using the fixture paths for that deployment:

```sh
cat /fixtures/message.txt && ! cat /fixtures/fixture.env
```

Confirm that the first read succeeds and the second reports `Operation not permitted`. After the workload exits, verify the receipt with `-layer8-report`. The file finding's trigger should resolve to the kernel denial and show `protected_basename`. For Kubernetes, repeat after recreating the Pod and confirm the new receipt has a different container ID. In a disposable environment, also confirm that a new process cannot start through either enrollment path when the guardrail socket is unavailable.

### Verify releases and enforce Kubernetes admission

Install Cosign and GitHub CLI and run `deploy/verify-release.sh agent-guardrail` to verify a downloaded binary. Version tags also publish a Linux amd64 image to GHCR, sign its digest, and attach build provenance. Use the digest reference in the release's `agent-guardrail.image` asset in deployment manifests.

Install Kyverno with ClusterPolicy support, grant its admission controller read access to the GHCR package and signatures if private, and apply `deploy/kubernetes/verify-image.yaml`. The policy verifies images from the project repository, requires the release workflow identity, and pins admitted references to their digest. It leaves images from other repositories outside its scope. For clusters that deploy the guardrail as a node service, configure host PID and cgroup visibility, BPF and probe privileges for the loader, and mount the actual host TLS library used by the workloads. The image defaults to managed mode. Set its worker group ID to match the group authorized to write the host workloads’ kill controls, and mount the registration policy and private receipt storage. The workload supervisor provisions dedicated, root-owned child cgroups.

If Clang lives outside the default path, use `make build CLANG=/path/to/clang`. The daemon looks for system OpenSSL and accepts an override with `-libssl /path/to/libssl.so`. Select the library that the agent actually loads. With TLS audit enabled (the default), startup requires at least one working OpenSSL probe. Use `-tls-audit=false` when an approved gateway handles content checks or plaintext samples must stay out of the daemon. Receipt storage remains required.

Run the demo as an ordinary user in a second terminal.

```sh
python3 agent_demo.py
```

The demo starts a local HTTPS fixture, sends a synthetic DLP marker to it, and checks that a child opening a temporary `.env` and an unapproved IPv4 `connect()` both fail with `EPERM`. It uses no API credentials. The fixture prefers the host's routed IPv4 address so it exercises the allowlist and falls back to loopback on a host without a route. Use `--listen-ip` to specify an assigned address. If the daemon uses `-socket`, pass the same path via the demo's `--socket` option.

The daemon should emit `[TLS AUDIT]`, `[DLP SECRET LEAK DETECTED]`, `[FILE BLOCKED]`, and `[EGRESS BLOCKED]`. The first two require that the agent's OpenSSL library matches the attached probes.

## Layer 5. Signed execution receipts and replay

Normal daemon startup activates the guardrail layers and stores signed receipts in `/var/lib/agent-guardrail/receipts`. Use `-receipt-dir /path/to/receipts` to choose another private directory.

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

A normal demo run records its synthetic prompt, the plaintext HTTPS bytes sent by the fixture client, and the inputs and results of its four checks.

```sh
python3 agent_demo.py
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

## Layer 6. Sensitivity-based egress control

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

All tracked processes under the same enrollment share its accumulated labels. This is a session-wide rule, so a covered send can be blocked even if it contains unrelated bytes. The configured hooks define coverage. Without operator classifications there are no initial sensitivity labels. See the design for the treatment of session end and coverage limits. [Layer 6 design](DESIGN.md#layer-6-sensitivity-based-egress-control)

To exercise it with synthetic CSV data and local sockets, create the fixtures as the user who will run the demo.

```sh
demo_dir=$(mktemp -d)
python3 sensitivity_demo.py "$demo_dir" --prepare
sudo ./agent-guardrail -sensitivity-policy "$demo_dir/sensitivity.json"
```

In another terminal, run `python3 sensitivity_demo.py /path/to/demo_dir` using the parent directory of the policy path printed by `--prepare`. The demo tests a send on an already-open connection, a new connection, and a second session that reads the labeled output. Replay the receipts for sessions 611 and 612 to see the labels and block decisions.

## Layer 7. Multi-vendor accelerator access and runtime audit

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

Use a separate enrolled worker for each tenant. A shared inference process needs application-level request and KV-cache attribution. [Layer 7 design and runtime matrix](DESIGN.md#layer-7-multi-vendor-accelerator-access-and-runtime-audit)

## Layer 8. Runtime vulnerability indicators

Pass `-layer8` to the daemon or add it to the managed systemd service's arguments. Layer 8 logs categorical findings and adds them to signed receipts. The [Layer 8 design](DESIGN.md#layer-8-runtime-vulnerability-indicators) lists all 12 scenarios and the evidence each uses. Keep Layers 4, 6, and 7 configured where their observations are needed.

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

- The socket defaults to `/run/agent-guardrail/agent.sock` and mode `0660`. The JSON request specifies `pid`, a positive `session_id`, and `allowed_domains` as hostnames or IP literals. The daemon validates the PID against kernel peer credentials and authorizes the UID and destinations through the required root-managed registration policy. A successful response is `{"status":"protected"}`. Run the daemon and agent in the host PID namespace.
- Enroll before running agent code or spawning children. The policy applies until process exit. Surviving descendants retain file enforcement and lose allowlisted egress after the root's registration is reaped. DNS results are snapshotted at enrollment.
- Layer 3 checks new IPv4 and IPv6 `connect()` calls against the resolved address allowlist; loopback is allowed. Tagged-session sends are rechecked at send time, including IPv6 and explicit datagram destinations. Managed mode checks covered IP sends for unlabeled sessions too, including explicit datagrams and existing sockets. Hostname ambiguity on shared IPs still requires an egress gateway for hostname-level authorization.
- File enforcement applies to `.env` basenames at open time. The TLS audit examines the first 512 bytes of each OpenSSL `SSL_write` or `SSL_write_ex` independently. Alerts are observational and omit raw request data.
- Protection lasts while the daemon is attached. The PID map, allowlist, quarantine map, and event buffer have fixed capacities. Per-enrollment event drops and process-tracking failures are counted. Standalone mode uses PID lineage and may lose coverage after a failed child insertion. Managed mode applies the policy directly to the enrolled cgroup.

## Enterprise deployment assets

- `deploy/agent-guardrail.service` supplies a systemd unit with a constrained capability set, private state storage, and a protected filesystem view. Confirm the capability set against the target kernel and attachment mode before deployment.
- `.github/workflows/release.yml` builds Linux releases from version tags, signs the binary with GitHub OIDC through Cosign, and publishes build provenance. Verify the signature and attestation against the expected repository and workflow identity before installation.

## Standalone security console

The React console, Go evidence API, and PostgreSQL run as separate services. Linux nodes and Kubernetes collectors continue to enforce policy and seal receipts locally. Import completed receipts through the console or the API to investigate them centrally.

### Run with Docker Compose

Create a directory with the trusted `signing.pub` from each collector, giving each file a distinct `.pub` name. Distribute these files through a trusted channel. Keep `signing.key` on its collector. The API reloads the trust directory on restart. Keep old public keys during rotation if reviewers still need to verify their receipts.

```sh
export GUARDRAIL_TRUSTED_KEYS_PATH=/absolute/path/to/public-keys
export GUARDRAIL_DB_PASSWORD="$(openssl rand -hex 32)"
export GUARDRAIL_READER_TOKEN="$(openssl rand -hex 32)"
export GUARDRAIL_OPERATOR_TOKEN="$(openssl rand -hex 32)"
docker compose -f compose.console.yaml up --build
```

Open `http://127.0.0.1:8080` and sign in with the operator token to import a completed receipt. Save the initial secrets in your deployment secret store. The Compose database initializes its password when its data volume is empty. Restarting an existing deployment requires the configured database password.

```sh
curl --fail-with-body \
  --header "Authorization: Bearer ${GUARDRAIL_OPERATOR_TOKEN}" \
  --header "Content-Type: application/octet-stream" \
  --data-binary @/path/to/receipt.json \
  http://127.0.0.1:8080/api/receipts
```

Readers and operators can investigate and download the signed original. Only operators can import. Identical imports can be retried safely. For independent verification, use the downloaded file and the collector's trusted public key with the replay command above.

The incident view shows signed Layer 1–8 evidence available in each receipt. It links Layer 8 findings to their original trigger and supporting events when present. Review capture loss, the effective network policy digest, and rule IDs alongside any recorded denial. The coverage catalog describes all 12 Layer 8 scenarios and shows which ones produced findings in the selected receipt.

For a shared deployment, terminate HTTPS at your ingress and keep the API and database private. Use a dedicated database and configure backup and retention for both metadata and receipt bytes. The bundled deployment uses one administrative trust domain with shared role tokens. The UI reports imported, sealed evidence and does not provide live workload telemetry or enforce policy. Downloads contain the complete signed receipt, which can include sensitive application evidence. Limit token distribution accordingly. The signer and hash chain authenticate the signed record. Capture counters and evidence sources qualify what that record can establish.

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
export GUARDRAIL_API_ADDRESS=127.0.0.1:8081
export DATABASE_URL="postgres://guardrail:$(cat "$console_state/database-password.txt")@127.0.0.1:15447/postgres?sslmode=disable"
(cd controlplane && go run .)
```

**3. Start the React console.** From the repository root in a third terminal, check the API and serve the local build.

```sh
curl --fail http://127.0.0.1:8081/readyz
cd ui
npm ci
npm run build
npm exec -- vite preview --host 127.0.0.1 --port 5173 --strictPort
```

Open http://127.0.0.1:5173 and sign in with the contents of `operator-token.txt`. In **Policies**, create a profile, add a registration principal with the workload's host UID, and open **L2, L6 · File & data protection**. The **ⓘ** buttons show examples for each layer. To add an explicit rule for a file on the Linux collector, enter the following in **Sensitivity policy JSON** and save the revision.

```json
{
  "paths": [
    { "path": "/srv/app/.env", "deny_access": true }
  ]
}
```

Use the collector's actual file path. If a policy already has a `paths` array, append the entry there. The collector also has a built-in rule for filenames ending in `.env`. Saving a revision prepares deployment files. See [how to apply them on Linux](#author-and-deploy-a-policy-profile).

Use **Import receipt** with a signed receipt and its corresponding trusted public key configured on the API. Open the imported receipt in **Incident Explorer** to review its findings and evidence or download the signed original.

**Stop the local setup.** Press Ctrl+C in the React and Go API terminals. Then stop the dedicated PostgreSQL instance with `pg_ctl -D "$HOME/Library/Application Support/Guardrail Console/postgres" -m fast -w stop`. Its data directory remains available for the next run.

### Author and deploy a policy profile

Open **Policies** as an operator and create a named profile. Readers can review and download saved revisions. The editor groups the collector settings by layer.

| Layers | UI settings | Export |
| --- | --- | --- |
| 1 | Selected host UIDs, cgroup roots and Kubernetes profile UID | `runtime.json` |
| 3 | Principal destinations and TCP/UDP services | `registration.json` |
| 2 and 6 | Protected paths, labels, extended-attribute sources, trusted receivers and sensitive source ranges | `sensitivity.json` |
| 4 and 5 | TLS audit, OpenSSL library path, custom TLS patterns and signed receipt directory | `runtime.json` |
| 7 | Managed devices, UID profiles, approved devices, runtime libraries, observation thresholds and audit controls | `gpu.json` |
| 8 | Runtime findings and an optional OSV advisory snapshot entered as JSON or an existing collector path | `runtime.json`, optional `osv.json` |

The API saves immutable revisions and validates the exported schema. Review the change against the target host's files, devices, runtimes and cgroup layout before deploying. Install the selected files in a root-owned directory, mode `0640`, readable by the collector or its worker. Configure the daemon with the matching options.

```text
-registration-policy /etc/agent-guardrail/registration.json
-runtime-policy /etc/agent-guardrail/runtime.json
-sensitivity-policy /etc/agent-guardrail/sensitivity.json
-gpu-policy /etc/agent-guardrail/gpu.json
```

Each line shows a daemon argument and its value. Include the sensitivity and accelerator options only when those files are present. In systemd deployments preserve existing arguments for privileges, listener settings, and the worker identity. Where the runtime JSON owns a setting, remove the corresponding explicit CLI flag. Explicit flags take precedence. The OCI hook continues to use the Kubernetes cgroup root in its own runtime configuration. Apply through your deployment process and restart collectors within a maintenance window. Re-enroll managed workloads or recreate selected Pods as appropriate. For rollback, deploy the files from the previous saved revision. The UI and API track saved versions. Deployment status comes from the target environment.

Built-in rules such as covered `.env` protection and Layer 8 detector logic are part of the collector. The signed-receipt database uses its own trust directory and retention settings.

Use the layer switches to pause policy during an incident. For example, turn off **Enable filesystem protection** to pause both custom path denials and the built-in `.env` block. The switches preserve saved rules. **Clear layer policies** removes the layer’s editable rules. Save a revision after either action. Each connected collector assigned to the profile applies the revision on its next successful check-in. Use **Linux collectors** to confirm the active revision before proceeding. Turn the layer back on and save another revision to restore it.

Enrollment is the scope for the other layers. Turning it off pauses monitoring and enforcement for enrolled workloads and prevents new enrollment. Turning it back on resumes coverage for workloads that are still enrolled. Pausing signed receipt capture skips activity during the pause and suppresses receipts for sessions that end during it. Live TLS and runtime findings continue if those layers remain enabled.

#### Connect a Linux collector to the console

Under **Policies → Linux collectors**, register the collector against one saved profile and copy the credential JSON. Use the console HTTPS URL reachable from the collector. Save the file on the Linux host with owner root and mode `0600`, then start the collector in root mode.

```sh
sudo /usr/local/sbin/agent-guardrail -collector-config /etc/agent-guardrail/collector.json
```

In this mode the assigned profile supplies the policy settings. The collector fetches the profile at startup and periodically checks for revisions. The console shows the latest saved revision, the revision applied by each collector, and any update error. In console-managed mode the verification key stays at `/var/lib/agent-guardrail/receipts/signing.pub` when the receipt output directory changes. Protected paths, file labels, trusted receivers, sensitive source ranges, TLS sampling settings and custom patterns, the signed receipt directory, and Layer 8 settings and OSV advisories can apply while the collector is running. The selected UID list and egress rules for automatically monitored UIDs also update live. A changed UID allowlist starts a new signed recording for that UID. Egress authorization changes also apply to running launcher and OCI enrollments. A running session keeps its original requested destination ceiling and DNS snapshot. Removing a principal revokes IP egress for its active explicit sessions. Eligible receipts include the effective egress grant fingerprint when a revision updates those sessions. Enrollment root changes apply to new registrations. Existing cgroup enrollments keep their original pinned scope. Accelerator changes replace device grants and runtime probes together. An active session can still report overages after a probe change, but automatic termination is suppressed when earlier allocations are unavailable. Automatic UID monitoring checks the host UID in the kernel and tracks forks from enrolled processes.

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

Save the revision, export `runtime.json`, and deploy it to the Linux collector with TLS audit enabled. The collector checks the built-in rules first, followed by custom rules in order. The first matching label appears in the audit log and signed receipt. Each check samples up to 512 bytes of one hooked OpenSSL write, and a match produces audit evidence while the write continues.

### Include an OSV snapshot with a policy revision

Under **Policies → Runtime findings**, enable **Collect runtime findings** and paste an OSV JSON array into **OSV advisory snapshot JSON**. The example button shows Python and Maven package identifiers with explicitly listed affected versions. Save the revision and download both `runtime.json` and `osv.json`. Install the snapshot at `/etc/agent-guardrail/osv.json` on the Linux collector so the path in the exported runtime config resolves at startup. Ensure the collector’s worker can read the file.

If you manage the snapshot separately, expand **Use a file already on the collector** and supply its absolute path. Runtime matching requires an application report with an exact ecosystem, package name, and version.

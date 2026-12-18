# Guardrail user guide

Guardrail gives operators a way to discover workloads, monitor their behavior, enforce supported runtime policies on Linux and Kubernetes, and review the resulting evidence. This guide starts with the first protected workload and ends with a scenario checklist for qualifying an installation.

- [Install and sign in](#1-install-and-sign-in)
- [Create a policy and connect a collector](#2-create-a-policy-and-connect-a-collector)
- [Enroll Linux workloads](#3-enroll-linux-workloads)
- [Enroll Kubernetes workloads](#4-enroll-kubernetes-workloads)
- [Configure runtime policy](#5-configure-runtime-policy)
- [Configure model and tool controls](#6-configure-model-and-tool-controls)
- [Manage changes and respond](#7-manage-changes-and-respond)
- [Investigate runs, decisions, and signed evidence](#8-investigate-runs-decisions-and-signed-evidence)
- [Control CI dependencies and agent tooling](#9-control-ci-dependencies-and-agent-tooling)
- [Operate the fleet](#10-operate-the-fleet)
- [Run the acceptance scenarios](#11-run-the-acceptance-scenarios)

## 1. Install and sign in

### Plan the deployment

1. Choose a control-plane host for the console, API, and PostgreSQL. The console can run on a developer machine. Kernel enforcement runs on the Linux host or Kubernetes node where the workload executes.
2. On each protected Linux host, check the supported OS and kernel matrix. Verify BTF, BPF LSM, cgroup v2, and bpffs with `sudo guardrail doctor` after installing the collector.
3. Choose a disposable non-root workload for the first test. Use synthetic files and local endpoints. For Kubernetes, use a dedicated lab namespace and check the node runtime and the collector's Kubernetes permissions.
4. Give operators a browser URL and collectors a reachable HTTPS control-plane URL. Use loopback HTTP only for a same-host development setup or through an appropriate local tunnel. An address starting with `127.0.0.1` resolves on the machine that opens it.

### Start the console

Choose one supported installation path.

| Path | Steps |
| --- | --- |
| Signed Linux installer | Download the console installer and its matching Sigstore bundle for the selected release. Verify the release identity with Cosign. Run the verified installer, then start the console session with its generated Operator token. Installer commands |
| Docker Compose | Install Docker with the Compose plugin and OpenSSL. From the checkout, follow the commands below. Reuse the resulting secrets and trusted-key directory on restarts. |
| Local macOS development | Start the dedicated PostgreSQL instance, start the Go control-plane API, and build and serve the React console. For live enforcement, connect a separate Linux collector. Native console commands |

For a new Compose deployment, run from the repository root:

```sh
install -d -m 0755 "$PWD/console-public-keys"
export GUARDRAIL_TRUSTED_KEYS_PATH="$PWD/console-public-keys"
export GUARDRAIL_DB_PASSWORD="$(openssl rand -hex 32)"
export GUARDRAIL_READER_TOKEN="$(openssl rand -hex 32)"
export GUARDRAIL_OPERATOR_TOKEN="$(openssl rand -hex 32)"
./deploy/console/observability/start.sh --wait --wait-timeout 120
```

Save the generated secrets in the deployment's secret store. Open the console on port `5173` by default. Review port settings for custom installations.

### Pick the right session

1. Open the console and enter the token provided by your administrator.
2. Read the session badge near the top of the screen. A Reader session shows **Policies** and **Hosts** for inspection. An authorized Operator can use **Create Policy**, **Enroll & Assign**, and **Add Linux Host**. The collector's host group also affects which controls appear.
3. Sign out and use the authorized role when an action calls for it. Use an Approver session for held actions and applicable reviews. Use the fleet administrator account to manage access and host groups.
4. Open evidence links from the same signed-in console. A different origin, browser profile, private window, or expired session can prompt for sign-in. Open the link with the same origin and an account with access to the evidence. Use the console's own evidence links and back controls to return to your investigation.

![Reader enrollment guidance](docs/user-guide/evidence/reader-access.png)

*UI capture · Reader access and guidance to switch to an authorized Operator.*

## 2. Create a policy and connect a collector

### Create the first policy

1. In an Operator session, open **Setup → Create Policy → New policy**. Enter a recognizable name such as `linux-lab`.
2. In **Scope**, review target hosts and workloads. Enable automatic discovery only if the target Linux profile should discover supported AI agents.
3. In **Rules**, configure the first control. Start in **Monitor** for controls that support it, using a rule aimed at your lab workload and file or destination.
4. Resolve validation errors. Use **Impact Preview** when the profile has earlier signed runs. Review replay results and unknown outcomes.
5. Choose **Review changes** and inspect the affected scope, then publish. Record the revision. Review the **Canary** step before widening a later change.

![Policy editor showing Scope, Rules, Impact Preview, and Canary](docs/user-guide/evidence/policy-editor.png)

*UI capture · The policy editor showing the four stages.*

### Install and register a Linux collector

1. Open **Add Linux Host**, choose the saved default profile and host group where available, and enter the control-plane URL reachable from the Linux host. Add a display name if helpful.
2. Download the host-specific JSON credential and transfer it privately to that host. Protect the file and use one credential for each collector.
3. Install a verified collector. Use the signed installer, verified Debian package, or the supported Linux container deployment. For a signed Debian package, run from a trusted checkout:

   ```sh
   sudo ./deploy/packages/install-signed-deb.sh ./agent-guardrail_VERSION_ARCH.deb ./agent-guardrail_VERSION_ARCH.deb.sigstore.json
   sudo guardrail enroll < guardrail-collector.json
   sudo guardrail doctor
   ```

   For the signed collector installer, verify the bundle first and pass the downloaded credential file to the verified installer. Signed collector installer steps
4. Open **Hosts** or **Deployments**. Wait for **Online**, confirm the collector name and last check-in, then compare desired and applied revisions. Under **Host diagnostics**, inspect reported package and kernel readiness, policy modes, and continuity where configured.
5. Remove the transient local copy of the downloaded credential after successful installation. Keep the root-owned credential and private collector state on the collector.

![Online Linux collector with an applied profile](docs/user-guide/evidence/linux-host.png)

*Lima lab · Registered collector online with policy revision applied.*

### Set up receipt trust and delivery

1. Enable signed receipt publishing in the policy. From the collector, obtain the **public** key, normally `/var/lib/agent-guardrail/receipts/signing.pub`.
2. Add the public key to the API's configured trusted-key directory and reload the API. Select the collector's **Receipt key** control, paste the trusted hex public key, and save. Bind each key to its own registered collector.
3. Enable **Receipt delivery** for that collector. Run a scoped lab action and either wait for a signed checkpoint or end the workload to obtain a final receipt.
4. Open **Incidents → Signed receipts** and confirm receipt, signer, recording, and revision. Use **Import receipt** for a signed file from a trusted collector when working offline.
5. If delivery fails, check trusted-key loading, collector binding, publishing and delivery switches, last check-in, and outbox depth. When delivery resumes, monitor whether the queue drains and fresh evidence appears.

## 3. Enroll Linux workloads

**Enrollment** selects the activity to cover. **Policy assignment** selects the rules. **Applied revision** and the workload's **Coverage** show what the collector reported.

1. Open **Setup → Guided setup** for the guided checks, or open **Enroll & Assign**, select the Linux collector, then select **Enroll a workload**.
2. Select the method that fits the workflow and follow its verification step below.
3. Use **Assign a policy** to review a workload-specific profile or use the collector's default where appropriate. Confirm the applied revision on the workload before testing.
4. In **Monitor → Workloads**, open **Overview**, **Runs**, **Access**, and **Coverage**. Check the observation time and whether the active mode is discovered, monitoring, or enforcing.

| Method | Steps and verification |
| --- | --- |
| Automatic AI discovery | Enable **Automatically discover AI agents** in the applied Linux profile. Run a supported agent as a dedicated non-root user. Open **Workloads → Discovered agents**, inspect the match reason and coverage, and select the agent to review its policy. An observation alone is discovery. Check the enrollment state before testing. Discovery configuration |
| Manual PID | Choose **By PID**. Enter active non-root PIDs, use **Preview**, then choose **Monitor processes**. Check **Active and pending** and test a child process under the enrollment. Exit the enrolled root and review **Recent history**. A new process with the same PID needs a verified enrollment of its own. |
| Manual UID | Choose **By UID** and add the numeric non-root host UID. Verify the collector applied the change, then start a test process with that user. Remove the UID after qualification. Choose separate PID or cgroup enrollment for workloads that require independent trust boundaries under the same UID. |
| Managed systemd | Configure the collector's managed cgroup root and deploy a dedicated non-root service in the configured slice. Start the service using the managed service setup. Verify the unit, active PID, applied profile, and coverage under **Managed systemd services**. Use the startup gate when protection must be confirmed before starting. |
| Startup launcher or Python SDK | Use the documented startup launcher or SDK and application evidence when the app needs to enroll at launch or report application telemetry. These paths use the collector socket and an authorized workload identity. Check receipt creation and scope after the run. |

For executable-specific assignment, bind to the verified executable identity and inspect the reported applied workload profile. A network-only binding limits egress for the selected scope. A full profile can apply other enabled rules. Confirm precedence on the workload before promoting a change. Workload profile assignment

![Linux guided setup before final verification](docs/user-guide/evidence/linux-setup.png)

*UI fixture · The guided workflow checks host, enrollment, policy, and evidence separately.*

## 4. Enroll Kubernetes workloads

### Prepare the cluster

1. Choose the workload namespaces and Linux nodes. For in-place enrollment, use a supported rootful containerd/runc and systemd-managed cgroup v2 installation.
2. Create a Kubernetes default profile. Deploy a collector per eligible node with the Helm chart and node setup. Supply a trusted image, collector credentials, and Kubernetes API permissions for the intended inventory and owner chain. Check each node's registration and last report.
3. For in-place inventory, set `collector.inPlaceEnrollment: true` and list permitted namespaces in `collector.inventoryNamespaces`. A host-installed collector uses the corresponding adoption settings.
4. In **Enroll & Assign → Kubernetes workload**, select the collector and wait for a fresh inventory. Use **All workloads** or filter using namespace or Pod labels. Inventory is scoped to configured namespaces and permissions.

### Apply a policy to a running workload

1. Start a disposable workload in an enabled namespace. Record names, UIDs, and restart counts:

   ```sh
   kubectl -n guardrail-lab get pods -o custom-columns='NAME:.metadata.name,UID:.metadata.uid,RESTARTS:.status.containerStatuses[*].restartCount'
   ```

2. Select the running Pod and click **Select workload**. Choose a saved profile and pick a target.

   | Target | Effect and check |
   | --- | --- |
   | This Pod | Binds to the discovered Pod UID. Verify the original Pod is covered. A replacement has a different UID. |
   | Deployment | Select the verified Deployment owner. Check matching replicas and a future replacement. |
   | StatefulSet | Select the verified StatefulSet owner. Use a lab replica and check current and replacement Pods. |
   | DaemonSet | Select the verified DaemonSet owner. Verify coverage by node, including a prepared destination node. |
   | Job | Select the verified Job owner. For a short-lived Job needing startup protection, publish the assignment before starting it. |
   | CronJob | Select the verified CronJob owner. Inspect an actual scheduled Job and its Pods. A separately created Job must have the expected verified owner chain to inherit the assignment. |

3. Use **Review assignment**. Check the matched Pods, nodes, overrides, and reported profile. Choose **Monitor** first if you want would-block evidence.
4. Use the prepared-collectors scope when publishing across matching nodes in the same cluster, host group, and default policy. Grant access to the cluster identity and enable inventory on each participating collector. Check Pod-specific overrides separately.
5. Publish the assignment. Verify the applied policy and the count of covered containers. Repeat the `kubectl` query and compare UID and restart count for the existing Pod. Exercise one harmless permitted action and one expected denial after applying Enforce.
6. Optionally add the `ai-agent: "true"` label for label-driven enrollment in an enabled namespace. Add it to the Pod template for replacements. Explicit in-place assignments can enroll eligible unlabeled Pods. Coverage begins after installation of the policy.

![Kubernetes inventory with All workloads and label filters](docs/user-guide/evidence/kubernetes-setup.png)

*UI fixture · Kubernetes enrollment inventory and discovery filters.*

### Require coverage at startup

- **RuntimeClass** · On prepared nodes, install the Guardrail containerd runtime handler and OCI hook, then use the configured RuntimeClass in the Pod template. Verify enrollment on a newly created test Pod.
- **Kyverno** · Where configured, mark the approved namespace and workload template. Verify that a qualifying new Pod receives the Guardrail RuntimeClass, and that the admission policy rejects a conflicting runtime. Keep admission and label changes scoped to authorized administrators.
- **NRI** · On compatible dedicated containerd nodes, install and configure the Guardrail NRI plugin and validator. A labeled workload in an approved namespace can receive the same startup hook through the default runtime. Test a labeled workload and plugin unavailability on a dedicated lab node. Use separate namespaces for the NRI path and Kyverno RuntimeClass requirements.
- **Node reboot gate** · On a prepared worker with independent Kubernetes API reachability, configure the readiness publisher, kubelet dependency, and managed startup hook. Reboot a disposable node and check that the readiness label returns only after the collector is ready. Verify the workload's new startup and coverage report. Startup and reboot configuration

Observe the difference between adopting a running container and protecting it before application startup. To test already-open resources, open a harmless lab file before an in-place enrollment and open a second file after coverage. The initial enforcement guarantee covers the latter operation. Startup enrollment options

## 5. Configure runtime policy

Open **Create Policy → select profile → Rules**, choose a control, enter the lab scope, validate, and publish. Confirm the applied revision on the host and workload. Where supported, run each operation in **Monitor** and inspect would-deny evidence, then apply **Enforce** and repeat both the allowed and denied controls. **Off** pauses the selected control as described in the rule, and preserves saved settings. Check the collector's report after any mode change.

### Files, executables, privilege, and memory

For a first end-to-end file test, open a regular non-root shell on the lab collector and prepare two dummy files:

```sh
lab_dir="$(mktemp -d)"
printf 'approved sample\n' > "$lab_dir/allowed.txt"
printf 'protected sample\n' > "$lab_dir/protected.txt"
printf 'shell PID %s, protected path %s\n' "$$" "$lab_dir/protected.txt"
```

1. In **File protection**, set the absolute path printed by the shell and enable **Deny access**. Use **Monitor** first where supported and publish to the lab scope.
2. Enroll the printed PID and confirm its applied profile in **Workloads**. Leave the shell running for both phases so the enrolled root stays the same.
3. Run `cat "$lab_dir/allowed.txt"` and `cat "$lab_dir/protected.txt"` from that shell. Check the protected file's would-deny record in **Monitor impact**.
4. Publish the lab rule in **Enforce** and wait for the new revision to apply. Repeat the two commands. Confirm that the allowed file opens and the protected file fails with a permission error. In **Incidents**, match the blocked action to the protected rule, revision, and child `cat` process. Inspect the tree when ancestry was captured.
5. Exit the shell to seal the recording. Verify the receipt and compare the Monitor and Enforce results. Remove the lab rule and dummy files using an administrator session outside the enrollment.

| Control | Configure and exercise | Confirm in the console |
| --- | --- | --- |
| Protected files | In **File protection**, choose a synthetic file under the lab directory, set a denial, and open an unprotected control file and the protected file from the enrolled process. Default private-key protection is separate from custom paths. After a protected inode changes, verify that the rule covers the new file before relying on it. | Open **Incidents** and the receipt's file decision. Match outcome, attempted resource, process, and revision. |
| Read-only directories and individual operations | Configure the directory and denied operations under **File protection**. Create separate disposable cases for open/read, write or truncate, create, unlink, and rename as supported by the chosen rule. Run setup actions from a separate administrator shell so test preparation is outside the workload scope. | Compare denied operations with an allowed read or sibling path. Check a signed filesystem decision for each failed action. File rule examples |
| Executable allowlist | Identify the approved executables, including the helper your workload needs. Configure **Executable allowlist**. Start the approved binary and a harmless unlisted lab executable from the enrolled root. Test a subprocess separately. | Verify an exec allow or block outcome as recorded and compare the applying workload policy. Executable setup |
| Privilege changes | Set **Privilege & Process Protection → Privilege changes** to Monitor and then Enforce in a disposable lab. Use a controlled test identity and the qualification fixture to request a transition from non-root to host effective UID 0. Check a non-root operation as the control. Linux may independently deny an attempt. | Verify the Guardrail rule and revision. A capability-only change and a host UID 0 transition are different events. Privilege control |
| Process memory access | Enroll two benign dummy processes separately, even if they share a UID. Exercise a new cross-enrollment request using the supported test fixture and compare an in-enrollment control subject to normal Linux permissions. Supported request paths cover debugger attach, `process_vm_readv`, `process_vm_writev`, and a new open of `/proc/<pid>/mem`. | Check the requesting process, target PID, Guardrail rule, and outcome. The rule examines new requests and preserves existing descriptor lifetimes. Memory control |

![Signed Linux file denial investigation](docs/user-guide/evidence/investigated-denial.png)

*Lima lab · A recorded kernel file denial appears in Incident investigation with the process, reason, and signed receipt entry point. This capture shows a direct actor. For a blocked child, expand **Process tree** and look for the enrolled root and its descendant where ancestry is recorded.*

### Network, TLS, and data movement

| Control | Configure and exercise | Confirm in the console |
| --- | --- | --- |
| Network egress | Choose a UID or workload egress rule. Add the approved IPv4 or IPv6 address or CIDR, TCP/UDP protocol, and port or range. Add an explicit deny for a separate address or service and confirm a matching deny wins. Run both requests against disposable listeners. Use protocol-matched listeners to distinguish a real denial from a refused connection. | Compare the allowed control and Guardrail’s denied or would-deny result. Check the matching destination rule ID where available. |
| Kubernetes Service | Configure collector permissions for Services and EndpointSlices. Add a destination such as `svc:guardrail-lab/demo-api` with its protocol and port. Test a normal ClusterIP Service and a supported headless Service. Rotate the lab endpoint and check the refreshed report before retesting. | Expand **Hosts → Kubernetes Service destinations** to inspect addresses and last refresh. Compare enrolled workload verdicts for the approved and unapproved services. ExternalName, NodePort addresses, and service translation before the hook fall outside this matching path. |
| DNS visibility | Turn on **Record DNS questions and answers**. Resolve a controlled hostname using a supported resolver path and connect to its returned address. | In receipt evidence, look for **DNS lookups** and the later connection. A DNS observation provides context with a time limit. DNS coverage |
| Verified HTTPS hostname | Run the configured HTTPS egress gateway, configure the authorized targets and certificate trust, and use network egress rules to constrain direct upstream access. Try two lab hostnames sharing an IP, with only one authorized. | Compare the gateway decision and network policy. A kernel IP/port rule alone identifies the destination address and port. Gateway setup |
| TLS audit | Configure the supported OpenSSL library and audit patterns. Send recognizable synthetic text through the covered library path. | In a signed receipt, inspect the bounded, redacted TLS observation. A write sample shows attempted input. Confirm delivery through separate evidence if delivery matters. TLS patterns |
| Classified data and sensitive egress | In **Sensitive data egress**, configure classified paths, applicable extended attributes or source ranges, and trusted receivers. Have the workload read the synthetic classified data, then attempt an approved and an unapproved destination using the same enrollment. | In **Runs → Sensitive data movement**, review provided labels, source, attempted receiver, and evidence type or verdict. Separate application-reported access, kernel-observed denial, and supported delivery evidence. Sensitive data policy |

For a repeatable network probe, approve loopback TCP port `18080` only for the demo UID, enable runtime findings and signed capture, and run `python3 layer8_demo.py serve` from a separate unenrolled terminal on the disposable collector. Launch `python3 layer8_demo.py run --iterations 40` from the authorized account using the documented enrollment flow. Review the approved loopback requests and the denied port in the receipt. Verify the emitted file with `python3 layer8_demo.py verify --receipt /path/to/receipt.json --public-key /trusted/path/signing.pub`. Demo setup and expected output

### Accelerators and runtime findings

1. In **Accelerator access**, list the managed Linux devices and configure a UID profile with the approved devices. Test an approved and an unapproved device on the matching hardware. Review device-open, supported I/O, mappings, and descriptor receipt coverage.
2. Fill in the runtime library path only when using a supported adapter. Review allocation and launch observations, CUDA/HIP zero-fill observations, optional quota response, and applicable ioctl or DMA-BUF events. Use accelerator platform controls for hard memory and compute limits. Confirm live hardware qualification for the specific device and library. Accelerator setup and limits
3. Enable **Runtime findings** and the supporting audit, data, or accelerator controls. Instrument applications with the SDK or adapter where a scenario needs application context. Supply opaque references and controlled fixtures. View the indicator, evidence source, confidence, and linked event in the receipt.

| Finding scenario | Safe acceptance input and expected signal |
| --- | --- |
| SSRF or metadata access | Run the built-in signed network incident demo. An approved loopback request succeeds, then the denied lab port produces a signed network decision that the demo verifies. Test metadata indicators with synthetic evidence or an isolated fixture. |
| Command injection or unexpected helper | Launch a harmless designated helper in a lab after an adapter reports test external input. Inspect helper-exec observation and temporal context. |
| Deserialization or unsafe memory behavior | Use a synthetic serializer or sanitizer report in the lab and look for the matching finding. An anonymous writable/executable mapping can also be a legitimate runtime behavior. |
| Data exposure or exfiltration | Use the classified data test or a synthetic TLS match. Check whether the evidence shows a denied send or an observed pattern. |
| SQL or NoSQL injection indicators | Report a controlled database error and prior external input using the same test request reference. Compare a query error from a different request. |
| Path traversal or arbitrary read | Use a protected dummy file or an adapter-reported canonical-path violation. Inspect the file finding and the actual signed decision. |
| Affected runtime dependency | Load a lab dependency whose version exactly matches an entry in the supplied OSV snapshot. Confirm the report comes from the runtime adapter and the version matched. |
| Weak crypto or cleartext credentials | Have the adapter report a controlled weak algorithm or cleartext transport with dummy data. Check the category without exposing secrets. |
| Privilege escalation indicator | Use the controlled host-root transition scenario above. Compare the attempted elevation finding and the separate policy verdict. |
| Prompt injection or tool abuse | Submit an untrusted-content signal from a synthetic adapter, then attempt a lab helper execution, protected file action, or blocked egress. Inspect the indicators and their correlation. |
| GPU isolation or VRAM hygiene | On supported test hardware or in a synthetic adapter fixture, check a device denial or a free without a covering zero-fill observation. Record the hardware or fixture used. |
| BOLA or IDOR | Exercise a dummy authorization adapter that reports an expected-versus-actual object decision mismatch for a synthetic identity and resource. Verify the reported result and reference. |

A finding is a reason to investigate. Check the signed evidence and application context before attributing root cause or exploit success. Signals and evidence boundaries

## 6. Configure model and tool controls

### Connect approved gateway targets

1. Start the gateway on the collector host with its own service identity and collector socket access. Configure target endpoints, the gateway trust mapping, and client mTLS. Keep upstream credentials with the gateway.
2. Configure the workload's client to use the gateway and its supported enrollment headers. Verify the enrollment is active and outbound policy constrains direct access where the gateway is your enforcement boundary.
3. In **Rules → AI & MCP Gateway**, configure a named OpenAI-compatible provider and model, an HTTP MCP server and tool, or approved Jira Cloud or Confluence Cloud operations. Test a permitted target and an unapproved target from the same workload.
4. Confirm the gateway profile revision and outcome in **Agent Runs** or **Signed receipts → Evidence timeline → AI & MCP Gateway**. For local stdio MCP, use separate process, file, and network controls where applicable.

| Control | Steps and acceptance |
| --- | --- |
| Fine-grained MCP scopes | Allow the exact server and tool. Add required top-level string arguments for approved projects, repositories, canonical paths, or resources. Send an exact match, then change one value. In Enforce, verify the second is blocked and inspect the scope result. Test the same tool name on a different server separately. |
| One-time approvals | Put the high-risk values or eligible text argument under approval. Submit the exact request in Enforce and observe the hold. Sign in as an authorized Approver, open **Manage → Action Approvals**, expand **Review arguments**, and check requester, target, arguments, expiry, and policy revision. Approve once or reject. After the collector receives approval, retry with the original request and approval value as documented. Verify successful consumption and rejection of a modified, expired, or reused approval. Request and retry contract |
| Run limits | Set caps for model calls, tool calls, upstream failures, run duration, or requested model output tokens. First stay under each limit, then exceed one at a time using a harmless fixture. Review the exact limit and mode in the decision. Requested output reservations use supported upstream request fields. |
| Prompt and tool-output protection | Set separate Monitor, Block, or Redact modes for model prompts and MCP responses. Use dummy credentials, a synthetic email, or a test payment-card number. Inspect returned/redacted JSON and the recorded categories. Try an unsupported body under the configured policy. Supported request paths and behavior |
| Delegated identity | Report stable opaque user, agent, and sub-agent references through the SDK. Configure the credential reference and declared scope at the gateway. Make an allowlisted call with an extra downstream scope. Inspect **Delegated identity** for the verified enrollment and gateway identity, the reported application identities, and the scope expansion. Identity setup and scope semantics |

![One-time MCP approval with exact arguments](docs/user-guide/evidence/one-time-approval.png)

*UI fixture · An Approver can review the exact held MCP call and its expiry.*

[Approval history screenshot](docs/user-guide/evidence/approval-history.png)

## 7. Manage changes and respond

### Preview, publish, canary, and roll back

1. Open the current profile and compare **Scope** with the intended targets. Select workload scope, host group, or applicable collector set.
2. Make the smallest rule change. Resolve validation messages, then open **Impact Preview** on a saved profile. Run it against recorded runs and narrow to intended collectors when applicable.
3. Review changed outcomes, unchanged outcomes, and unknowns. Expand the drill-down to an action and its evidence. To test current conditions with a live workload, use Monitor mode independently and review **Monitor impact**.
4. Select **Canary**. Choose a small collector set, review the confirmation, publish to the canary, then wait for collector acknowledgment of the desired revision. Open one workload per target to review effective coverage and run positive and negative actions.
5. Promote when the canary results match expectations. On a regression, choose the earlier revision for rollback and confirm the restored policy becomes applied. Run the same checks after rollback.
6. For **Policy as code**, configure an approved source, submit the staged policy change with its provenance, review required validation and scope, and publish or reject it. Export a revision when supplying files for standalone Linux deployment. Policy as code

![Policy impact preview with recorded-run drill-down](docs/user-guide/evidence/policy-impact.png)

*UI fixture · Replay results can be inspected before release.*

[Policy validation screenshot](docs/user-guide/evidence/policy-validation.png) · [Canary review screenshot](docs/user-guide/evidence/canary-review.png) · [Rollback review screenshot](docs/user-guide/evidence/rollback-review.png)

### Quarantine and scoped exceptions

1. For an eligible non-root systemd workload or a supported discovered agent in a dedicated, root-controlled cgroup, open its workload page and choose **Quarantine workload**. Enter why and confirm.
2. Under **Quarantines**, verify the collector reported the freeze. Use a heartbeat on the target and a sibling workload to check the intended scope. A shared or otherwise ineligible cgroup shows why the action is unavailable.
3. Use **Release quarantine** with a reason. Wait for the collector to verify policy and identity before it resumes the workload. Check the heartbeat and enforcement again.
4. To request a policy exception, scope it to the affected workload, permitted operation or destination, and a limited validity period. Record a reason, use a separate authorized Approver when required, and wait for collector application. Verify that the approved action works within scope and that normal enforcement resumes after revocation or expiry. Exceptions · Quarantine recovery conditions

## 8. Investigate runs, decisions, and signed evidence

### Review a workload or agent run

1. Open **Monitor → Workloads**. Compare protection status, reported top risk, and last seen. Review owner and environment where reported.
2. Open a row. Use **Overview** for status and recent evidence, **Runs** for captured runs, **Access** for reported resources, and **Coverage** for applied protection and gaps.
3. Open a run. Use one timeline to filter processes and commands, files, network, models, MCP, or supported database and retrieval activity. Toggle **Only show findings** to narrow triage.
4. Open the decision in place. Check the outcome, attempting process or reported workload, target, matched rule, policy revision, and evidence link. Review process ancestry when captured. Use the console back control to return to the selected item.
5. For **Behavior drift**, collect at least two eligible verified baselines and a subsequent run for the same scope, signer, and registered collector. In the new run, check flags for previously unseen tools, commands, destinations, identities, or sensitive access. Compare observed and blocked attempts separately.
6. For **Database queries** and **RAG retrieval**, supply SDK metadata or supported OpenTelemetry span attributes. Record opaque query, table, index, collection, or document references and classification labels. Match SDK and trace evidence using trace and span IDs where available. Instrumentation steps

### Investigate an incident and create a case

1. Open **Investigate → Incidents**, filter by rule, workload, outcome, or rollout, and select **Investigate**. Use **Live denials** for recent collector reports and **Monitor impact** for would-block activity.
2. Review the attempted action, affected resource, outcome, and reason. Expand **Process tree** to see the enrolled root and attempting subprocess where available. Use the **Investigation timeline** for nearby evidence and **Signed receipt** for the original artifact.
3. Copy the incident or decision link for authorized colleagues. Confirm it opens the exact item in the same console. Use the triage controls, disposition, or handoff tools when available. Preserve the selected action or time range in the handoff.
4. Choose **Create case** when the incident requires tracked remediation. Add an owner, a remediation plan, and a status. Move the case to **Awaiting verification** with the exact target policy and revision.
5. Deploy the fix. Collect a completed signed receipt from a run started after the plan was recorded, with the same applicable workload identity and expected revision. Choose **Verify deployment** with the receipt ID.
6. Verify the case displays the deployment proof. For a fix that must change behavior, rerun the same test action and inspect the new verdict. Export the case or reopen it when a recurrence needs review.

![Incident case with verified collector deployment](docs/user-guide/evidence/case-verification.png)

*UI fixture · A case showing verified collector deployment and its linked evidence.*

### Verify the signed record

1. With receipt publishing enabled, inspect the running workload's checkpoints. Check sequence and the verified chain head where present. Export the verified head if you need an independent chain reference.
2. End the lab session to seal a final receipt, then open the archive or import the signed file. The latest verified checkpoint or final receipt contributes the recording's incident counts, so repeated uploads do not multiply the displayed total.
3. Verify the downloaded receipt with the trusted collector public key. Review its timestamps, workload attribution, applied policy, and any capture gaps. Receipt replay and Sigstore export
4. For managed evidence, plan around seven days of central receipt body and activity retention. Case verification receipts remain available under the case retention rules. Policies, assignments, users, roles, and case history have separate lifecycles. Exact retention windows

## 9. Control CI dependencies and agent tooling

### Review what agents can use

1. Open **Manage → Agent Tooling → Inventory**. Filter by collector, tooling type, and approval state.
2. Register an MCP server, plugin, skill, or hook. Record source, version or digest, and owner. Review the details panel. An authorized reviewer records a decision and note. Registration and approval are inventory metadata. Configure a gateway policy to govern runtime access to supported MCP tools.
3. Run a supported HTTP MCP tool listing through the guarded gateway and deliver the completed signed receipt.
4. Open **MCP tool changes → Compare definition**. Compare approved and observed description and argument-schema fingerprints, endpoint and identity information. Change an approved lab tool's description or schema, capture a new listing, and verify its new revision appears for review. Open the signed receipt from the comparison. Tooling review workflow

![MCP tool definition comparison](docs/user-guide/evidence/mcp-tool-review.png)

*UI fixture · A changed MCP definition awaiting review, with baseline and observed fingerprints.*

[Tooling details screenshot](docs/user-guide/evidence/tooling-details.png)

### Protect an agent-driven CI step

1. Prepare a self-hosted GitHub Actions Linux runner with the collector and a dedicated, authorized non-root runner account.
2. In a trusted workflow revision, wrap each desired `run` step with the Guardrail launcher. Use the workflow step ID.

   ```sh
   /usr/bin/guardrail ci-step -step agent_review -- /bin/bash -e ./ci/review.sh
   ```

3. Configure the runner's process, file, and network policies. Run a fixture workflow that reads a permitted file and attempts a protected lab action. Verify the wrapped step executes as planned and the expected policy verdict appears in its receipt.
4. In **Investigate → CI Runs**, search by repository, commit, workflow, job, or step. Expand the correct run attempt, open signed step evidence, and confirm the runner-reported commit and workflow context. Each wrapped step scopes its own process tree. Protect other steps by configuring them individually. CI scope and configuration

![CI evidence grouped by repository, workflow, job, and step](docs/user-guide/evidence/ci-runs.png)

*UI fixture · Signed step evidence listed under separate run attempts.*

### Guard public npm downloads

1. Deploy the Guardrail package proxy at the approved HTTPS endpoint. Supply an approved OSV advisory snapshot and optionally a minimum package release age.
2. Set npm's registry to the approved proxy and use a fresh test cache. Review the lockfile registry mapping. Put approved-proxy egress on the install step's enforcing policy and verify direct registry access is denied.
3. Try an allowed version, a known-bad lab version, a recent version, and a version with unavailable publish time while age policy is enabled. Use a pinned tarball request for one case to confirm the proxy applies policy to downloads as well as metadata.
4. Open **Manage → Package Guard**. Filter by package and outcome, and expand a decision to check version, reason, advisory, published time, minimum release age, and when the version meets it. Cached and preinstalled packages, local artifacts, Git URLs, and other registries need separate controls.

![Package decisions and release-age details](docs/user-guide/evidence/package-guard.png)

*UI fixture · Package decisions for too-recent, known-bad, unverified-time, and allowed versions.*

## 10. Operate the fleet

### Daily operations

| Screen | What to do |
| --- | --- |
| **Operations Overview** | Review expiring approvals in an eligible session, unassigned risks, cases awaiting verification, stale collectors, and failed rollouts. Use each row's link to open the exact incident, case, collector, or rollout. |
| **Fleet Health** | Filter by host group and Linux/Kubernetes collector. Expand a host and check report time, reported workload coverage, BPF map pressure and growth, ring and recorder queue drops, queued receipts, and age of oldest pending receipt. Recheck after the collector reports. Field definitions and scale tests |
| **Coverage & risk** | Review discovered, monitored, and enforced workloads. Identify missing File, Network, or MCP coverage, stale reports, uncovered Kubernetes containers, and open risks. Filter **Unassigned risks**, **Stale collectors**, or **Awaiting verification**. Review owners and recommended actions, then **Export JSON** and open its evidence links. |
| **Deployments** | Compare desired and applied revisions. Check startup readiness, coverage changes, rollback results, and whether current reports are fresh. Drill down into workload assignments for workload-specific rollouts. |
| **Compare** | Choose two reported workloads or two saved policy revisions. Review coverage, ownership and last-seen values or rule changes as applicable. Open either target for its original evidence. |
| **Saved views** | Save filters on supported pages such as Coverage & risk or Deployments. Reopen the view in the same browser. Review the scope and filters before exporting or sharing underlying evidence. |
| **Search and navigation** | Press **Ctrl+K** or **⌘K**, choose a result, open the evidence item, and return using the labeled back control. Check selection, filters, and scroll restoration on the originating view. Use **Retry** for recoverable load failures. |
| **Settings and access** | Create host groups and named users as a fleet administrator. Set scoped roles and test access with a Reader, Operator, and Approver. Verify an out-of-scope account cannot read the evidence. Review accepted changes in **Audit trail**. |
| **Integrations** | Configure bundled Grafana, Prometheus, Loki, and OpenTelemetry or customer-managed endpoints and investigation links. Generate a scoped test incident, check queue and delivery time, then open the applicable dashboard. For signed OCSF evidence, verify the export with the configured public key. Integration setup |

![Operations Overview with work requiring attention](docs/user-guide/evidence/operations-overview.png)

*UI fixture · Operations Overview links pending work to its source.*

![Coverage and risk with owners, suggested actions, and evidence](docs/user-guide/evidence/coverage-risk.png)

*UI fixture · Coverage checks and evidence links in an Operator session.*

![Fleet delivery health and BPF map status](docs/user-guide/evidence/fleet-health.png)

*Scale lab · Fleet Health for the reported collector. Read usage, drops, and queue state with the report timestamp.*

[Current navigation screenshot](docs/user-guide/evidence/navigation.png) · [Retry state screenshot](docs/user-guide/evidence/request-retry.png) · [Saved views screenshot](docs/user-guide/evidence/saved-views.png) · [Workload comparison screenshot](docs/user-guide/evidence/compare-workloads.png)

### Upgrade and recover

1. **Linux package canary** · Choose an independently running managed systemd lab workload with supported continuity enabled. Verify candidate and rollback packages and their bundles. Record the applied policy, service PID and start time, and a signed test verdict. Run the signed package canary and check readiness and identity, then verify another denial and fresh signed delivery. Test rollback with the known previous package. Test reboot coverage separately using the configured startup gate. Confirm capture and receipt delivery recovered.
2. **Kubernetes collector upgrade** · Prepare a signed candidate image, a signed rollback image, and a two-node lab with covered Pods on each node. Record UIDs, per-container coverage, applied revision, and restart counts. Run the node-by-node upgrade tool and verify a newer report after each replacement. In a dedicated lab run, exercise a failure on the first node and check the rollout pauses before touching the next node. Test rollback, then drain one lab node and verify the new Pod's identity and coverage on the destination. Reboot continuity and collector-replacement continuity are separate checks.
3. **Control-plane partition** · In an isolated lab, interrupt the collector's management connection while keeping the workload probes reachable. Verify the last valid applied policy, effective rules with their feature-specific TTL behavior, stalled check-ins, and queued receipts. Restore connectivity and check acknowledged revisions and delivery.
4. **Map and audit pressure** · Inspect Fleet Health before and after controlled load. Observe growth, constrained state, insertion failures, kernel and user-space drops, and delivery backlog. Check that signature verification and reported losses describe the actual coverage. Use the documented lab tests and follow the specific failure behavior for DNS, expired policy, and unrecoverable capacity constraints.
5. **Qualification benchmarks** · Run the runtime overhead procedure with your actual workload and record latency, CPU, and audit loss. The repository A/B numbers are synthetic ARM64 Lima results. Use the separate scale report for Linux and Kubernetes lab growth, audit pressure, and the simulated 10,000-collector control plane.

![Deployments with desired and applied revisions, reported readiness, and rollback status](docs/user-guide/evidence/deployments.png)

*UI fixture · Compare desired and applied state and the reported rollback result.*

### Troubleshoot common conditions

| Symptom | Where to look |
| --- | --- |
| Setup actions are missing | Check the session badge and host group scope. Verify the named user's role in **Settings → Fleet administration**. |
| Console opens but has no data | Verify API readiness and PostgreSQL connectivity. In a native setup, check the configured API port matches the UI proxy. Try the page's retry control after restoring service. |
| Host never checks in | On the Linux host, run `sudo guardrail doctor`, `sudo systemctl status agent-guardrail-collector`, and `sudo journalctl -u agent-guardrail-collector -n 80` for a packaged collector. Check URL, TLS trust, credential ownership, assigned profile, and reachability. |
| Desired and applied revisions differ | Check the last collector response and policy validation. Confirm the correct default profile, workload override, approval, and canary scope. Recheck after a fresh report. |
| Pod is visible and coverage is incomplete | Check the freshness of inventory, namespace configuration, assigned UID/owner, runtime, and each container's coverage. Confirm applicable startup or in-place options and the collector's Kubernetes permissions. |
| Expected decision is missing | Confirm the action was performed by an enrolled process after the applied revision and capture began. Check rule priority, mode, recent telemetry, and capture loss. |
| Receipt is missing or untrusted | Check receipt capture, delivery toggle, trusted public key and collector binding, queue age, and whether the recording sealed. Review reported loss separately from delivery. |
| Approval stays pending or an approved call cannot be retried | Verify the expiry, assigned collector’s check-in, original request and session, current revision, and whether the approval was already consumed. |
| A saved link asks for sign-in | Compare the origin and browser context with the current console. Sign in using an authorized role, then open the exact link again. |

## 11. Run the acceptance scenarios

Check the applied revision before each probe. Record the workload and collector identity, timestamp, configuration, action, expected result, actual result, and receipt or observation. Capture the exact screen showing the relevant verdict. For command-line and burst tests, keep the original output and the before/after identity report with the screenshot. Use synthetic data and omit credentials, tokens, unredacted prompts, and sensitive payloads from attachments.

**Evidence labels** · **Lab capture** shows a real lab console for the stated scenario. **UI fixture** verifies the screen or workflow with supplied test data. **Lab record** links to retained test results or logs. **Test source** identifies automated coverage that can be run to reproduce a result. **Capture in target lab** indicates the guide has no direct screenshot of that specific outcome.

| Scenario | Pass condition | Evidence and remaining capture |
| --- | --- | --- |
| Role-aware access, retry, search, and returning from evidence | Reader sees read-only guidance. Operator sees authorized actions. Evidence links open exact items and the original view restores its state. Failed requests expose retry. | UI fixtures [Reader](docs/user-guide/evidence/reader-access.png), [navigation](docs/user-guide/evidence/navigation.png), [retry](docs/user-guide/evidence/request-retry.png). Evidence link tests and handoff tests. |
| Linux register, diagnose, and sign | Collector becomes Online, reports applied policy and readiness, and delivers an independently verifiable signed receipt. | [Lab host capture](docs/user-guide/evidence/linux-host.png) and [lab incident capture](docs/user-guide/evidence/investigated-denial.png). |
| AI discovery, PID/UID, systemd, launcher, and SDK | Each configured method enrolls the intended process or group and produces only the expected scope of activity. A PID enrollment ends with its root. | UI fixtures [guided setup](docs/user-guide/evidence/linux-setup.png), [reported Linux coverage](docs/user-guide/evidence/linux-coverage.png). Capture per-method verdicts in target lab. |
| Kubernetes in-place, all eligible versus labeled discovery, Pod and controller selection | Unlabeled explicitly selected Pods and eligible labeled Pods show intended coverage. Pod overrides apply only to that UID. Deployments, StatefulSets, DaemonSets, Jobs, and CronJobs cover matching current/future Pods. Verify each controller kind separately. | UI fixtures [inventory](docs/user-guide/evidence/kubernetes-setup.png), [reported workload](docs/user-guide/evidence/kubernetes-coverage.png). Discovery test source and owner identity test source. Capture per-controller verdicts in target lab. |
| Kubernetes Service, in-place identity, policy canary, and rollback | Service address/port changes reconcile. The same Pod switches from baseline to canary verdicts and back without restart during the policy-only test. | [Lab records](#kubernetes-policy-canary-and-rollback). Service test source. Capture Service and per-container decision screens in target lab. |
| OCI, RuntimeClass, Kyverno, NRI, reboot readiness | Qualifying new Pods enroll before workload starts. Unprepared nodes and conflicting runtime selections behave according to the configured startup path. | Startup test source and NRI test source. Capture admission and reboot runs in the target cluster. |
| Files and parent/child decisions | Allowed peer access works; protected read or mutation is blocked. Signed event names the attempting process, and recorded ancestry identifies the child when available. | [Live file-denial capture](docs/user-guide/evidence/investigated-denial.png), file test source, process-history test source. Capture each operation and a blocked child’s tree in target lab. |
| Execute, privilege change, and memory isolation | Compare allowed and disallowed executable, host-root transition, and supported new memory request using separate enrollments. | Receipt test source. Capture separate allowed, Monitor, and Enforce outcomes in target lab. |
| Network egress, DNS, HTTPS, sensitivity, TLS, and accelerator controls | Confirm allowed and denied endpoints, resolver observation, host verification, sensitivity rule, redacted pattern, or device signal on supported paths. | DNS test source, sensitive movement test source, gateway test source, accelerator tracker test source. Capture exact verdicts in your lab and qualify actual accelerator hardware. |
| Runtime findings | Reproduce the 12 controlled scenarios in section 5 and inspect their signal and evidence source. | [Lima file-finding capture](docs/user-guide/evidence/investigated-denial.png) and repeatable Linux demo. Capture each remaining finding in the target lab or adapter fixture. |
| Model provider, HTTP MCP target, Jira and Confluence rules, and argument constraints | Correct provider, model, server, tool, or action passes. An unapproved tuple or argument blocks in Enforce. | Gateway test source and tool scope test source. Capture approvals and blocks with your configured targets. |
| One-time approvals, limits, and content protection | Unapproved call is held. Exact approved retry consumes authorization once. Limits and supported content policies produce matching gateway outcomes. | UI fixtures [held call](docs/user-guide/evidence/one-time-approval.png), [review history](docs/user-guide/evidence/approval-history.png). Limits test source and content protection test source. Capture actual limited or redacted gateway decisions in the target lab. |
| Run timeline, drift, delegated identity, and database/RAG | Correlate available event sources, use findings-only view, compare earlier runs, and inspect declared identity changes and reported queries or retrieval. | Drift test source, delegation test source, data evidence test source. Capture completed run screenshots with the configured telemetry. |
| Preview, validation, policies as code, canary, and rollback | Invalid draft is rejected, replay reports changed or unknown outcomes, scoped revision applies, and rollback restores the prior rules. | UI fixtures [validation](docs/user-guide/evidence/policy-validation.png), [preview](docs/user-guide/evidence/policy-impact.png), [canary](docs/user-guide/evidence/canary-review.png), [rollback](docs/user-guide/evidence/rollback-review.png). Policy-source test. |
| Checkpoints, final proof, incident cases, and coverage export | Signed evidence verifies, case references exact revision and workload, and reports point back to the correct evidence. | UI fixtures [verified case](docs/user-guide/evidence/case-verification.png), [risk report](docs/user-guide/evidence/coverage-risk.png). Checkpoint tests and case tests. |
| Tooling, MCP review, agent CI, and package guard | Inventory metadata is traceable, tool changes go to review, step evidence identifies its run, and package attempts report exact block reasons. | UI fixtures [tooling](docs/user-guide/evidence/tooling-details.png), [MCP review](docs/user-guide/evidence/mcp-tool-review.png), [CI evidence](docs/user-guide/evidence/ci-runs.png), [package decisions](docs/user-guide/evidence/package-guard.png). |
| Quarantine, scoped exceptions, integrations, and retention | A confirmed freeze/release affects the dedicated lab workload, exception expiry restores normal policy, exports arrive, and aged managed activity is pruned without removing policy or saved case proof. | Quarantine test source, exception test source, integration test source, retention test source. Capture the target workflow statuses. |
| Linux and Kubernetes upgrades, pressure, and fleet scale | Compare before/after protection, verify fresh evidence after restart, inspect pressure and report loss, and confirm canary halts on failed recovery. | [Live scale console](docs/user-guide/evidence/fleet-health.png), [lab records](#lab-record), Kubernetes upgrade tests. Capture package, node-drain, reboot, and timeout evidence in your target environment. |

### Finish a qualification run

1. Export the relevant receipt, case, or coverage snapshot and preserve the authorized evidence with its scenario and revision.
2. Remove disposable PID and UID enrollments, temporary assignments, exceptions, and test rules. Release an active test quarantine and verify its status.
3. Delete disposable Kubernetes fixtures using the test namespace and restore the intended lab rollout or configuration.
4. Confirm production assignments and collectors were outside the test scope or were restored as planned. Keep any unresolved differences and missing captures on the qualification record.

## Lab record

These are selected excerpts from the retained Lima and Kubernetes lab runs dated December 18, 2026. UI fixtures elsewhere in the guide show workflows using supplied records. This page identifies the live probes and simulated load separately so a screenshot of a console state does not have to stand in for a runtime verdict.

### Kubernetes policy canary and rollback

The lab applied a baseline, promoted a scoped canary revision for the same enrolled Pod, then restored the baseline settings as revision 3. Each sequence represents three synthetic destination probes in the same order.

| Report | Recorded outcome |
| --- | --- |
| Baseline revision 1 | Allowed, blocked, blocked |
| Canary revision 2 | Blocked, allowed, blocked |
| Rollback revision 3 restoring revision 1 | Allowed, blocked, blocked |
| Workload identity during policy rollout | Pod UID and container ID unchanged, zero restarts |
| Later collector shutdown with continuity disabled | Managed container stopped in this separate shutdown exercise |

The signed receipt replay output for a running checkpoint included the following lines. The capture boundary was still open.

```text
Verified Ed25519 receipt for session 1, policy 1, root PID 2214
Recorded blocks 2, reported kernel losses 0, recorder drops 0, kernel stats read true, incomplete drain true
```

Source artifacts in the retained lab run were `kubernetes-canary-verdicts.log`, `kubernetes-rollback.log`, and `kubernetes-receipt-replay.log`. This is evidence for policy changes on an enrolled Pod. The collector upgrade tool and node reboot gate have their own verification procedures.

### Live map growth and audit pressure

A separate Kubernetes workload exercised live map replacements. The runtime probe recorded continuing enforcement and the following output.

```text
running Pod enforced during both live map replacements
cgroups 1302/2048, egress prefixes 5002/8192, tracked processes 12001/65536
Pod UID and container ID unchanged with zero restarts during map growth
```

The scale report summarizes the wider Linux and Kubernetes lab runs. The Linux split-worker smoke test also recorded: `Split worker opened inherited maps and enrolled a managed workload`.

| Pressure probe | Verified denials retained | Routine events shed | Recorder drops |
| --- | ---: | ---: | ---: |
| Linux, paused reader | 24 | 66,182 | 10,243 |
| Linux, active reader | 72 | 0 | 236,425 |
| Kubernetes, paused reader | 24 | 72,932 | 3,521 |
| Kubernetes, active reader | 72 | 5,328 | 231,125 |

Each listed pressure run reported zero denial drops. The routine shedding and recorder drops are visible coverage limits of these test runs. The Kubernetes pressure check also recorded unchanged Pod and container identity with zero restarts. The retained source logs were `kubernetes-live-map-scale.log`, `linux-split-smoke.log`, `linux-audit-pressure.log`, and `kubernetes-audit-pressure.log`.

### Simulated fleet and runtime overhead

The PostgreSQL and HTTP fleet test exercised 10,000 simulated collectors and 200 inventory pages. A separate phase reconnected 100 simulated collectors and delivered 300 signed receipts. This run used an in-process test driver and recorded HTTP 429 retries. Consult the fleet benchmark for details and a reproduction procedure.

The runtime overhead report contains separate synthetic Linux A/B measurements for cached file open, cached file read, TLS write and guest CPU time. The enrolled trials reported audit losses. Qualify the exact hooks and expected runtime traffic before setting customer latency and capacity budgets.

### Reproduction and documentation checks

- Linux file operations test
- Live map capacity test
- Audit pressure test
- Kubernetes collector replacement unit tests
- Fleet inventory and delivery load test

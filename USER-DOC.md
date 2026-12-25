# Guardrail user guide

Guardrail gives operators a way to discover workloads, monitor their behavior, enforce supported runtime policies on Linux and Kubernetes, and review the resulting evidence. Start with the first sign-in and complete the initial console setup. Follow the walkthroughs and screen reference to operate Guardrail and verify the result of each change.

- [Security coverage](#security-coverage)
- [First sign-in and guided setup](#1-first-sign-in-and-guided-setup)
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
- [Screen and button reference](#12-screen-and-button-reference)

## Security coverage

Select **Explore coverage** on the sign-in screen to see the controls Guardrail supports. Use **Coverage & risk** after sign-in to check which enrolled workloads report coverage and where evidence is missing or stale.

| Control | What it covers |
| --- | --- |
| [Runtime policy](#5-configure-runtime-policy) | Covered operations on enrolled Linux and Kubernetes workloads, including executable launches, file access, network egress, privilege changes, process memory, and accelerator access. |
| [Encryption Policy](#require-tls-for-a-gateway-destination) | Minimum TLS version and optional client certificate presentation from the managed gateway to a configured HTTPS destination. Direct workload connections and TLS-terminating third-party proxies require their own controls. |
| [TLS audit](#network-tls-and-data-movement) | Optional redacted observations from supported OpenSSL writes. Use gateway TLS decisions for evidence of the negotiated TLS version. |
| [Model and tool policy](#6-configure-model-and-tool-controls) | Supported gateway model and tool calls, MCP argument restrictions, one-time approvals, and prompt or tool-output protection where configured. |
| [Signed evidence and investigation](#8-investigate-runs-decisions-and-signed-evidence) | Verified evidence, policy decisions, and runtime findings for each recorded workload. |

## 1. First sign-in and guided setup

Start at the Guardrail console URL your administrator provides. Use an Operator token for the first setup. The first session may have no profiles, collectors, workloads, or evidence.

| Role | What you can do |
| --- | --- |
| **Reader / Viewer** | Inspect accessible hosts, profiles, workloads, evidence and reports. |
| **Operator** | Manage policies, workload enrollment and assignments in scope. Request quarantine and temporary exceptions. |
| **Approver** | Review applicable scoped exceptions and exact held MCP actions. See the target, arguments, requester and expiry before deciding where the action exposes them. |
| **Fleet administrator** | Manage user access, public signing-key trust coordination, host groups, collector membership and console-wide settings. |

| Control | What it does |
| --- | --- |
| **Console token** and **Sign in** | Opens a session with the permissions assigned to the token. A newly opened browser tab may require sign-in. |
| **Explore coverage** | Opens the public capability overview from the sign-in screen. |
| **Search** or **Ctrl+K / ⌘K** | Opens console search. Search within the accessible fleet and open a matching item. |
| **Host group scope** | Filters supported fleet lists to the selected group. Access to a record and write permissions still depend on your role. |
| **Session menu → Compact tables** | Toggles a denser table layout. |
| **Session menu → Sign out** | Ends the browser session. Sign in again with the role required for your task. |

![Sign-in screen with the console token field empty](docs/user-guide/evidence/current-sign-in.png)

![Global search results for a lab collector and its policy](docs/user-guide/evidence/current-global-search.png)

### Read the Dashboard

**Dashboard** opens after sign-in. Use it to see what is connected, what needs attention, and where to start investigating. Screenshots throughout this guide show a lab fleet. The counts and available actions in your console depend on your role, scope, and collector reports.

| Dashboard control | How to use it |
| --- | --- |
| **Total hosts** and **Healthy hosts** | Open the registered hosts or the healthy collector view. The total includes Linux hosts and Kubernetes nodes. Health reflects collector connectivity and reported rollout status. |
| **Open incidents** | Opens the incident queue for tracked cases needing action. An incident group can appear in **Recent Incidents** before anyone creates a case. |
| **Monitored workloads** | Opens the workload inventory. The card counts reported active workload roots. Use the workload’s **Coverage** tab to see which controls apply. |
| **Last 24 hours** or **Last 7 days** | Changes the chart, Recent Incidents, and Runtime Findings window. **View exact counts** shows the chart buckets. Select a legend item to open the incident queue filtered to that outcome. |
| **Recent Incidents** and **Runtime Findings** | Read **Severity** for priority and **Outcome** for what Guardrail did or observed. **Investigate** opens one incident group. **View all findings** opens triage with the runtime finding filter and the selected time window. |
| **Recent Activity** | Shows recorded administrative changes when your role permits audit access. **View All** opens the Audit trail. |
| **Bell → Needs attention** | Goes to the Dashboard queues for approvals, cases, risks, stale collectors, or failed rollouts. Choose a queue and open the specific item. |

![Dashboard showing fleet counts, the security chart, and collector health](docs/user-guide/evidence/current-dashboard.png)

![Dashboard showing Recent Incidents and Runtime Findings with severity and investigation actions](docs/user-guide/evidence/current-dashboard-findings.png)

### Start with your first workload

1. Sign in as **Operator** and open **Setup → Guided setup**. Choose a **Setup policy** and select an existing Linux host or Kubernetes node under **Setup host**, when available.
2. Create the first policy with a narrow test scope. Start supported enforcement features in **Monitor** so you can review what would be blocked before enforcement.
3. To connect a new target, choose **Add Host**. The same page supports Linux installation, automatic K3s setup, and an advanced Kubernetes API connection. Follow the [setup walkthroughs](#2-create-a-policy-and-connect-a-collector).
4. Enroll the workload, confirm the applied policy revision and reported coverage, then exercise an approved test action. Open the signed receipt to verify the first recording.
5. Use **Continue to enrollment** when you are ready to enroll a workload. On the target's host or node row, use **View rollout** to check the applied policy and readiness.

![Guided setup in the current Operator console](docs/user-guide/evidence/current-guided-setup.png)

An item marked complete reflects the corresponding report. A connected host and an applied default profile are separate from a covered workload. Choose a specific workload and confirm coverage before relying on a rule.

## 2. Create a policy and connect a collector

### Create the first policy

1. In an Operator session, open **Setup → Policies → New policy**. Enter a recognizable name such as `linux-lab`.
2. In **Scope**, review target hosts and workloads. Enable automatic discovery only if the target Linux profile should discover supported AI agents.
3. In **Rules**, configure the first control. Start in **Monitor** for controls that support it, using a rule aimed at your lab workload and file or destination.
4. Resolve validation errors. Use **Impact Preview** when the profile has earlier signed runs. Review replay results and unknown outcomes.
5. Choose **Review changes** and inspect the affected scope, then publish. Record the revision. Review the **Canary** step before widening a later change.

![Current policy editor with Scope, Rules, Impact Preview and Canary](docs/user-guide/evidence/current-policy-scope.png)

Use **Go to rule section** to jump to a control or use **Previous** and **Next** to review the sections in order. Draft edits remain in the editor while you switch sections. The **Policies** list shows saved profiles. Open the profile row to review its settings and attachments.

![Policies inventory showing saved profiles and controls for opening or creating a policy](docs/user-guide/evidence/current-policy-inventory.png)

### Add a Linux host

1. Open **Setup → Add Host**. Enter a host IP or CIDR range and the SSH port. Select **Check SSH reachability**.
2. Compare the displayed SSH fingerprints with a trusted source and select the verified hosts. Enter the SSH credentials, choose the default policy and optional host group, then select **Install Guardrail**. Keep **Set up signed receipt delivery** selected for supported installers if the collector should send signed evidence automatically.
3. If a supported Ubuntu host needs boot preparation, schedule a maintenance window. Select **Reboot host** and confirm. Guardrail resumes installation after the host restarts.
4. Wait for **Ready** in **Installation progress**. The collector has checked in and applied policy. Choose **Enroll workloads** to open optional enrollment or **View rollout** to review the reported revision.
5. To remove a Linux collector, open **Hosts → Remove host** and choose the SSH uninstall workflow. Verify removal in **Hosts**. **Revoke registration only** revokes the credential and leaves the collector service on the host.

![Add Host showing the Linux SSH reachability form and Kubernetes setup option](docs/user-guide/evidence/current-add-linux-host.png)

![Hosts inventory showing registered Linux hosts and Kubernetes nodes](docs/user-guide/evidence/current-hosts.png)

### Set up K3s automatically

1. Sign in as **Fleet administrator**. Under **Setup → Add Host**, select **Automatically set up Kubernetes protection**, enter the K3s server address and SSH port, then select **Check SSH reachability**. Verify the SSH fingerprint and select the server.
2. Enter the server's SSH credentials with root or sudo access, then select **Add host and set up Kubernetes**. Guardrail gets the cluster connection details over SSH and uses the Kubernetes starter policy.
3. Review **Kubernetes rollout**. Guardrail finds eligible workers and active workload namespaces. When there are no dedicated workers, it can deploy to eligible server nodes. A **Ready** row means the collector checked in, applied policy, and reported inventory. **Needs attention** explains what blocked a node. **Enroll workloads** opens optional workload setup for a ready node.
4. If your fleet administrator preauthorized a worker's SSH fingerprint for automatic maintenance, Guardrail can drain and reboot that worker when required. If a disruption budget blocks the drain, the status shows why the worker was skipped for reboot.

The customer control plane supplies the collector image for AMD64 and ARM64 nodes. Guardrail creates the pull credential during setup. Each Kubernetes node needs trusted HTTPS access to the control plane.

![Add Host with automatic Kubernetes protection selected and a K3s server address field](docs/user-guide/evidence/current-automatic-k3s-setup.png)

### Connect via Kubernetes API

1. For a managed cluster or API-only connection, open **Add Host → Advanced setup** as a **Fleet administrator**. The **ⓘ** button beside **Connect to the Kubernetes API** explains when to use this path and what each credential does. Enter the Kubernetes API HTTPS URL, an authorized setup token, and the cluster CA certificate for a private CA. Select **Discover nodes**.
2. Select eligible nodes. Enter one to four existing workload namespaces and choose a default policy or use the Kubernetes starter policy, which begins with blocking disabled. Choose a host group if needed.
3. For prepared nodes, select **Deploy collectors**. If one eligible self-managed Ubuntu/GRUB worker needs boot preparation, select **Prepare the selected Ubuntu worker if needed**. Use **Check worker SSH**, verify the fingerprint, and explicitly approve the drain and reboot. Then select **Prepare worker and deploy collector**.
4. Read each worker's status under **Collector rollout**. A blocked drain stops the reboot. Check the reported reason, including any PodDisruptionBudget, before retrying. If recovery after a reboot cannot be verified, the console can leave the worker cordoned. Review the reason and resume from cluster setup.
5. **Ready** means the collector is online, policy is applied, and the selected namespaces reported Pod inventory. Once maintenance succeeds, the worker resumes scheduling. Use **Enroll workloads** for the selected node or **View rollout** for its policy. **Hosts** and **Fleet Health** each let you filter by **Platform**. **Revoke registration** for a node revokes its Guardrail credential. Coordinate removal of cluster resources separately.

![The information dialog for the Kubernetes API option under Advanced setup](docs/user-guide/evidence/current-advanced-kubernetes-api-help.png)

![Advanced setup showing the Kubernetes API connection form](docs/user-guide/evidence/current-add-kubernetes-cluster.png)

### Set up receipt trust and delivery

1. Enable signed receipt publishing in the policy. For automatic Linux receipt setup, confirm **Receipt key bound** and **Receipt delivery** under **Hosts** after policy applies, then go to step 4. If you need to bind an existing collector manually, obtain its **public** key, normally `/var/lib/agent-guardrail/receipts/signing.pub`.
2. Add the public key to the API's configured trusted-key directory and reload the API. Select the collector's **Receipt key** control, paste the trusted hex public key, and save. Bind each key to its own registered collector.
3. Enable **Receipt delivery** for that collector. Run a scoped lab action and either wait for a signed checkpoint or end the workload to obtain a final receipt.
4. Open **Incidents → Signed receipts** and confirm receipt, signer, recording, and revision. Use **Import receipt** for a signed file from a trusted collector when working offline.
5. If delivery fails, check trusted-key loading, collector binding, publishing and delivery switches, last check-in, and outbox depth. When delivery resumes, monitor whether the queue drains and fresh evidence appears.

## 3. Enroll Linux workloads

**Enrollment** selects the activity to cover. **Policy assignment** selects the rules. **Applied revision** and the workload's **Coverage** show what the collector reported.

1. Open **Setup → Guided setup** for the guided checks, or open **Enroll & Assign**. In **Hosts and enrolled workloads**, select a **Linux host** row. Use **Manage enrollment and assignments** to jump to the controls, then select **Enroll a workload**.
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

![Enroll and Assign showing a selected Linux host and the link to its enrollment controls](docs/user-guide/evidence/current-enrollment-linux.png)

![Linux enrollment controls showing workload type, PID and UID selection](docs/user-guide/evidence/current-linux-enrollment-controls.png)

For executable-specific assignment, bind to the verified executable identity and inspect the reported applied workload profile. A network-only binding limits egress for the selected scope. A full profile can apply other enabled rules. Confirm precedence on the workload before promoting a change. Workload profile assignment

#### Workload inventory

![Workloads showing the discovered agent list and inventory tabs](docs/user-guide/evidence/current-workloads.png)

## 4. Enroll Kubernetes workloads

### Select a Kubernetes collector

1. Open **Enroll & Assign**, select the intended Kubernetes node, and choose **Enroll a workload → Kubernetes workload**.
2. Use **Enrollment settings** to review the assigned Kubernetes profile's configured cgroup root and policy UID. Inventory and in-place enrollment depend on which namespaces and permissions your platform administrator enabled.
3. Under **Show workloads**, choose **All workloads** or **AI-labeled workloads**. Use comma-separated `key=value` selectors in **Namespace labels** and **Pod labels**. Refresh before selecting a Pod. A visible Pod can have zero enrolled containers.
4. Expand **Enroll by label** for the current-Pod workflow. Expand **Enroll replacement Pods** for a template example. Choose the **Workload template** type and use **Copy Pod template patch** to copy the matching YAML snippet. The button only copies the snippet.

![Enroll and Assign for a Kubernetes node with Kubernetes workload selected](docs/user-guide/evidence/current-enrollment-kubernetes.png)

### Verify discovery of an AI agent running in a Pod

1. In a namespace enabled for inventory, run your agent in a test Pod with the label `ai-agent: "true"` under the Pod's `metadata.labels`. For a Deployment or other workload controller, put the label on its Pod template so replacements inherit it.
2. Open **Hosts**, find the Kubernetes node, and choose **Enroll workloads**. In the Kubernetes inventory set **Show workloads** to **AI-labeled workloads** and find the Pod by namespace and name. This filter uses the Pod label. Use **All workloads** to look for an unlabeled Pod.
3. Read **Coverage** and **Applied policy** on that row. The covered-container count and applied revision show what the collector has reported. If the Pod is listed with zero containers covered, check the node's enrollment settings and use the assignment workflow below if needed.

In the lab, the Pod `default/demo-codex-agent` ran the Codex CLI as its main process. The collector reported one of one running containers covered at policy revision 3.

### Apply a policy to a running workload

1. Start a disposable workload in an enabled namespace. Record names, UIDs, and restart counts:

   ```sh
   kubectl -n guardrail-lab get pods -o custom-columns='NAME:.metadata.name,UID:.metadata.uid,RESTARTS:.status.containerStatuses[*].restartCount'
   ```

2. Find the running Pod in the Kubernetes inventory and click **Select workload**. In **Configure assignment**, confirm the namespace and name under **Enroll in place**. Use **Clear selection** to choose a different Pod. This clears the selected target. To remove a published assignment, use its remove action and publish that change.

   | Target | Effect and check |
   | --- | --- |
   | This Pod | Binds to the discovered Pod UID. Verify the original Pod is covered. A replacement has a different UID. |
   | Deployment | Select the verified Deployment owner. Check matching replicas and a future replacement. |
   | StatefulSet | Select the verified StatefulSet owner. Use a lab replica and check current and replacement Pods. |
   | DaemonSet | Select the verified DaemonSet owner. Verify coverage by node, including a prepared destination node. |
   | Job | Select the verified Job owner. For a short-lived Job needing startup protection, publish the assignment before starting it. |
   | CronJob | Select the verified CronJob owner. Inspect an actual scheduled Job and its Pods. A separately created Job must have the expected verified owner chain to inherit the assignment. |

3. Choose a saved **Policy profile**. New in-place selections start with **Monitor · record would-block decisions** under **Rollout mode**. Choose **Use the policy’s configured modes** to apply the profile’s modes. Click **Review assignment** to stage and review the change. Check the matched Pods, nodes, overrides, and reported profile.
4. Use the prepared-collectors scope when publishing across matching nodes in the same cluster, host group, and default policy. Grant access to the cluster identity and enable inventory on each participating collector. Check Pod-specific overrides separately.
5. Use **Back to editing** if you need to make another change. **Review pending changes** reopens the review, and **Discard local edits** drops the draft. Click **Publish assignments** when ready. Wait for **Acknowledged by collector**, then verify the applied policy and covered-container count. Repeat the `kubectl` query and compare UID and restart count for the existing Pod. Exercise one harmless permitted action and one expected denial after applying Enforce.
6. Optionally add the `ai-agent: "true"` label for label-driven enrollment in an enabled namespace. Add it to the Pod template for replacements. Explicit in-place assignments can enroll eligible unlabeled Pods. Coverage begins after installation of the policy.

![Kubernetes assignment editor showing the reported revision, workload selectors, and assignment form](docs/user-guide/evidence/current-kubernetes-assignment-editor.png)

### Choose between running-Pod and startup coverage

| Path | What users should verify |
| --- | --- |
| **In-place enrollment** | An eligible existing Pod starts reporting covered containers after the policy applies. Compare its UID and restart count before and after. Earlier activity and already-open resources are outside the initial enforcement guarantee. |
| **RuntimeClass** | A workload configured to use the prepared Guardrail runtime gets the startup hook on new Pods. Check policy and container coverage after startup. |
| **Kyverno** | Where enabled, approved labels and namespaces can cause the admission policy to select the correct RuntimeClass for a new Pod. An incompatible RuntimeClass can be rejected. |
| **Containerd NRI** | Where enabled, approved labeled workloads can receive the startup hook through the default runtime. Confirm the actual coverage of the new Pod. |
| **Node startup readiness** | Use **Deployments**, **Fleet Health**, and Pod inventory to confirm readiness and coverage before treating a restarted node's workload as protected. |

#### Kubernetes workload inventory

![Kubernetes Pods with the collector selector and live inventory status](docs/user-guide/evidence/current-kubernetes-pods.png)

### Review Kubernetes audit findings

![Kubernetes audit screen for reviewing API activity](docs/user-guide/evidence/current-kubernetes-audit.png)

Open **Incidents → Kubernetes audit**. Use **Cluster**, **Detector**, and **Namespace** to narrow the list. Each row shows the actor, any impersonated identity, resource, API outcome, and audit ID. **Related Pod receipt** opens signed runtime evidence for the same Pod when available. The outcome describes the Kubernetes API request. For Pod exec, command output and exit status are outside this view.

Fleet administrators use **Configure audit intake** to enable the detectors, limit Pod exec to selected namespaces, and enter expected exec identities. **Save settings** keeps the current credential. **Issue intake token** or **Rotate intake token** displays a new credential once for the webhook client. **Revoke intake token** stops delivery while leaving retained findings available.



## 5. Configure runtime policy

### Understand Off, Monitor, and Enforce

Open **Create Policy → select profile → Rules**. Set each control's mode independently. The mode you see in the editor is a draft until you review and publish it. A published revision is the desired state. Confirm the collector's **Applied** revision and the workload's **Coverage** before testing.

| Mode | What Guardrail does | Where to check |
| --- | --- | --- |
| **Off** | Pauses the selected kernel control and leaves its saved configuration available. The gateway's **Off** mode closes access through that profile and preserves its rules. Other enabled controls continue in their own modes. | **Workloads → Coverage** and **Hosts → Host diagnostics** show the collector's reported modes. **Review changes** shows what is being paused. |
| **Monitor** | Evaluates covered activity against the configured rule. A matching denial is recorded as **Would deny**, and that control lets the action proceed. Linux permissions, other Enforce controls, quarantine and coverage safeguards can still stop it. In gateway Monitor, supported calls are forwarded and would-deny or would-require-approval outcomes are recorded. | Use **Incidents → Monitor impact** or a profile's **Review live impact** for recent counts. Open the signed receipt for the recorded decision when capture and delivery are enabled. |
| **Enforce** | Applies the configured verdict to covered activity. It can block a file, process, destination or tool action, hold a gateway call for approval, or redact supported content depending on the control. | Compare **Blocked** or the exact gateway result with a permitted test action. Inspect the attempted actor, target, rule and applied revision. |

| Policy control | Modes and scope |
| --- | --- |
| **File protection**, **Network egress**, **Sensitive data egress** | Off, Monitor, Enforce. These operate independently. A path can have both an access-denial rule and a classification label. |
| **Executable allowlist** | Off, Monitor, Enforce when configured. Review **Unlisted executables** and the separate allowed and blocked lists. A matching block wins. With deny-unlisted, include required workload entry points and helpers before enforcement. |
| **Privilege & Process Protection** | Separate Off, Monitor and Enforce selectors for **Privilege changes** and **Process memory access**. Existing profiles may start with both Off. |
| **AI & MCP Gateway** | Off, Monitor, Enforce for the gateway, with its own target rules, argument scopes, approvals and run limits. Prompt and MCP tool-output protection have separate Monitor, Block or Redact settings that apply on supported paths. |
| **GPU policies** | Accelerator access supports Off, Monitor and Enforce on a supported profile. The tab can be unavailable for a profile without accelerator settings. Device policy and runtime-library observations have different coverage. |
| **TLS audit** and **Runtime findings** | Monitor records observations. Off pauses the observation feature. They have no Enforce mode of their own. A related runtime finding can still reference a denial from another control. |
| **Publish signed receipts** | Separate on/off setting for capture. **Receipt delivery** controls upload to the console. Recordings and delivery queues follow their own retention and completeness rules. |
| **Workload enrollment and AI discovery** | Enrollment controls scope. Discovery can identify an agent without proving enforcement. Turning enrollment off prevents new enrollment and pauses coverage for affected workloads. Confirm scope after re-enabling. |

**Monitor all enabled enforcement features** changes supported enabled controls in the draft, including configured executables, eligible process controls and the gateway when Enforce is enabled. **Return to enforcement** switches those monitored rules back to enforcement mode in the draft. Controls set to Off stay off. Review each proposed change before publishing either bulk action. **Impact Preview** replays supported decisions from recorded runs. **Monitor impact** reflects actual new activity under the applied Monitor policy.

**Assignment Monitor** is a separate workload override. For a Kubernetes assignment, choose **Monitor** to preview the selected policy just for the matching workloads. **Use the policy’s configured modes** removes that override for the assignment. The shared profile keeps its own modes.

### Verify the three modes on a test workload

1. Choose a disposable enrolled workload and an otherwise permitted test file or destination. Preserve an unrelated permitted action as a control. Use the same workload and target in each phase.
2. Publish the specific feature in **Off**. Confirm the applied revision and look for no verdict from that feature. The operation result may still reflect other configured controls.
3. Publish **Monitor**. Confirm the applied revision, repeat the action and look for **Would deny** in Monitor impact or the signed timeline. Compare against the permitted control.
4. Publish **Enforce** for that feature. Confirm the applied revision again, then check the tested action is blocked and the permitted action still works. Open the signed decision and match the rule, process and revision.
5. For the **gateway**, run a separate check. Off closes the configured gateway path. Monitor forwards supported calls and records decisions. Enforce applies the configured allow, deny, hold or content behavior. Review these outcomes in the gateway decision timeline.

![Current policy Rules with Network egress mode and bulk Monitor control](docs/user-guide/evidence/current-policy-rules.png)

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

![Current Privilege and Process Protection mode selectors](docs/user-guide/evidence/current-privilege-process.png)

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

### Require TLS for a gateway destination

1. Open **Policies → Rules → Encryption Policy** and choose **Add destination rule**. Enter the exact hostname configured on the managed AI & MCP gateway, such as `ledger.internal`.
2. Choose **Minimum TLS version** and start with **Monitor**. Select **Require an upstream client certificate** if the gateway is configured to present a client identity and the destination verifies it. The gateway always verifies the destination's server certificate.
3. Publish to an enrolled Linux or Kubernetes workload that uses this gateway. Inspect **Incidents** and the **Decision Inspector** for the destination, negotiated TLS version and cipher suite, whether a client certificate was presented, and the applied profile revision. An unavailable handshake appears as unverified evidence. The evidence does not show how the peer configured client certificate verification.
4. After reviewing Monitor results, change the rule to **Enforce** and apply it to a canary. The **AI & MCP Gateway** must also be in **Enforce**. With a gateway in Monitor, TLS rule violations are recorded without policy blocking. Use **Off** to pause a destination rule while keeping it in the profile.
5. Verify that compliant requests reach the service. Use the existing **Network egress** controls where you need to restrict direct connections outside the gateway. This rule examines gateway-mediated HTTPS API traffic over HTTP/1.1. Direct workload sockets, inbound application TLS, SSH, and encryption at rest need separate coverage.

For multiple destinations, open **Advanced JSON** and paste a JSON array or select **Load example** to fill in two sample Monitor rules. Replace the example hostnames, then choose **Apply JSON to draft** to replace the destination rules shown in the form. Publish the policy when ready to apply those rules to workloads.

![Encryption Policy Advanced JSON with two example destination rules](docs/user-guide/evidence/current-encryption-policy-json.png)

In a Lima qualification run, the gateway negotiated TLS 1.3 but the destination requested no client certificate. The Enforce rule required a client certificate, so the gateway blocked the request and the simulated bank received zero requests. Reproduce with your lab route and use the signed decision to confirm the gateway’s reason. Gateway TLS qualification

### Accelerators and runtime findings

1. In **Accelerator access**, list the managed Linux devices and configure a UID profile with the approved devices. Test an approved and an unapproved device on the matching hardware. Review device-open, supported I/O, mappings, and descriptor receipt coverage.
2. Fill in the runtime library path only when using a supported adapter. Review allocation and launch observations, CUDA/HIP zero-fill observations, optional quota response, and applicable ioctl or DMA-BUF events. Use accelerator platform controls for hard memory and compute limits. Confirm live hardware qualification for the specific device and library. Accelerator setup and limits
3. Enable **Runtime findings** and the supporting audit, data, or accelerator controls. Instrument applications with the SDK or adapter where a scenario needs application context. Supply opaque references and controlled fixtures. View the indicator, evidence source, confidence, and linked event in the receipt.

**Credential access followed by new egress** appears under **Data Exposure** with Runtime findings in **Monitor**. The collector needs recorded credential classification, positive file-read evidence, and network egress telemetry. If an enrolled process tree reads the classified file and attempts a connection to a new IP and port within 10 seconds, the finding links both signed events. The collector first needs a recorded allowed destination in that enrollment. Open the signed receipt and select **Findings** to see the reader PID, connecting PID, destination, and network policy decision. The finding indicates possible exposure. Whether any credential bytes were sent or delivered is unknown.

Under **Workloads → Runs → Behavior drift**, look for **Executable path** and **Parent–child launch**. Guardrail compares completed signed runs of the same workload and needs at least two prior runs with comparable evidence for each signal. With **Runtime findings** in **Monitor**, **Unexpected execution** also appears in **Incidents** when a covered workload writes a file and its recorded process tree executes that file within 10 seconds. Use the signed receipt’s **Findings** tab to review the write and launch together.

**Correlated incident** shows signed events in recorded order. For **Execution followed by unusual egress**, Guardrail links a write, execution of the same file, and a new or policy-denied destination attempted by that process or a descendant recorded after launch. The connection must follow within 10 seconds. The combined rule has High severity because an unusual network action followed execution. Open any **Signed event** to review its source. A connection attempt cannot establish data delivery.

#### Tune runtime detections

1. Open **Policies → Rules → Runtime findings** and set the mode to **Monitor**. The **Detection catalog** lists the 24 configurable detectors and the evidence each one needs. Expand **Detector prerequisites** to see the required evidence by detector.
2. Select **Add tuning rule**. Choose the detector and set **Mode** to **Monitor**, **Off**, or **Suppress exact match**. Choose a profile-wide scope, a Kubernetes namespace, or an exact workload binding. Use the workload’s existing binding, such as `systemd:worker.service` or `kubernetes:payments/worker-abc`. To tune a host group, assign a dedicated profile to that group’s collectors.
3. Select **Save tuning rule** to add the rule to the draft. Use **Edit** to change a rule, the remove button to delete it from the draft, or **Cancel** to close the form. With Runtime findings in **Monitor** and no tuning rules, detectors use their defaults wherever their prerequisites are met.
4. Open **Impact Preview**, select **Preview impact**, and expand **Detector matches** to compare the draft against signed matches from sampled runs. Review capture gaps. The preview can evaluate retained matches from a detector tuned Off when the recording includes the evidence. With Runtime findings entirely Off, a recording may contain no detector evidence to replay.
5. Publish the revision, confirm it is applied on the target in **Deployments**, then review a fresh receipt in **Incidents → Signed receipts**.

Use **Suppress exact match** for expected activity. Enter the detector, scope, original recorded action and exact target, a reason, and an expiry with a time zone. After expiry, matching activity is eligible for new findings. The signed receipt retains the muted match and suppression reason. Network, file, and executable enforcement continue according to their published policies.

![Detection catalog with a row for each detector and its required evidence](docs/user-guide/evidence/current-detection-catalog.png)

![Add tuning rule form with detector, mode, and scope](docs/user-guide/evidence/current-detector-tuning.png)

For **Container boundary violations**, keep **Runtime findings** set to **Monitor** on the Kubernetes workload’s applied policy. Open **Incidents → Runtime finding → Investigate** to see the Pod, reporting node, operation, target, and observed result. Use **Signed receipt** to review the triggering event. A namespace-handle open reports the permission check. A runtime socket finding identifies a recognized destination path and the connect result.

For **Unusual internal network activity**, set **Runtime findings** to **Monitor**. Guardrail reports an enrolled workload attempting 12 distinct private IP and port pairs or retrying a policy-denied private endpoint three times within five seconds. After two clean completed recordings of the same systemd service or verified Kubernetes controller on the same collector, it can also report three attempts to a new endpoint within five seconds. A Deployment keeps the same baseline across its revisions on that collector. The baseline expires after 24 hours without a qualifying recording and starts fresh after collector restart. Open **Investigate → Signed receipt → Findings** to review the process and supporting connection attempts. These attempts do not confirm that a connection completed or data was transferred.

For **Resource abuse indicators**, leave **Runtime findings** in **Monitor**. Guardrail samples CPU use for enrolled cgroup v2 workloads with a local CPU quota. A finding requires at least 80% of that quota in each sampled interval for at least one minute, plus an unexpected execution or unusual network finding in the same workload during that window. Open **Investigate → Correlated incident** for the measured quota, usage, duration, and signed behavior evidence. CPU usage is measured for the whole cgroup.

For **Workload image drift**, use **Runtime findings → Monitor** on an enrolled Kubernetes Deployment. Guardrail matches the running container to its Kubernetes inventory entry and verifies the ReplicaSet and Deployment owner UIDs. The first observed digest establishes a collector-local reference. A newly observed digest raises a finding when rollout approval is unknown. A digest outside the approved set raises a finding even on first observation. The reference history resets when the collector restarts.

Under **Policies → Rules → Runtime findings → Approved Deployment images**, add the namespace, Deployment UID, ReplicaSet UID, container name, and approved runtime SHA-256 digests. Use the digest from the running container’s Kubernetes `imageID`. Record each approved digest if nodes report different platform images. Save and publish the policy and check that the collector applied the revision. In **Incidents → Investigate**, compare the observed digest and rollout approval, then open **Signed receipt** for the Kubernetes observation and any existing executable findings in that recording.

To detect **Workload filesystem drift**, add application directories under **Policies → Rules → Runtime findings → Watched container directories**. Guardrail records supported completed regular-file writes and renames into those directories by enrolled Kubernetes workloads. Vectored writes are covered on kernels that expose the corresponding hook. The incident includes the process and resolved path. The detector uses kernel activity within the selected directories.

For persistence changes, set **Runtime findings** to **Monitor**. If an enrolled process or Pod writes to a covered systemd unit, cron file, or SSH authorized keys file, open **Incidents → Runtime finding → Investigate**. The signed trigger shows the process and path. Use separate evidence to establish whether the new configuration ran or was used.

For **Security tampering**, open the finding in **Incidents** to review the process, collector target, and observed result. A signal permission check describes what the kernel allowed or denied. A later collector outage appears separately in **Fleet Health**, where nearby verified tampering evidence is linked when available.

#### MITRE ATT&CK tags

Open **Incidents → Investigate** or **Signed receipt → Findings** to see applicable tags. Pod exec tags appear in **Incidents → Kubernetes audit**.

Supported findings show a **MITRE ATT&CK** technique tag based on the recorded behavior. The tag describes the technique associated with the observation. Evidence outcomes still describe what Guardrail or the Kubernetes API observed.

| Finding | Behavior and ATT&CK technique |
| --- | --- |
| Persistence configuration changes | Covered systemd service changes [T1543.002](https://attack.mitre.org/techniques/T1543/002/), systemd timers [T1053.006](https://attack.mitre.org/techniques/T1053/006/), cron [T1053.003](https://attack.mitre.org/techniques/T1053/003/), and SSH authorized keys [T1098.004](https://attack.mitre.org/techniques/T1098/004/). |
| Security tampering | Covered Guardrail collector signal or protected file operations [T1685](https://attack.mitre.org/techniques/T1685/). |
| Container boundary violations | Covered host namespace, mount, or runtime socket behavior consistent with an escape attempt [T1611](https://attack.mitre.org/techniques/T1611/). |
| Kubernetes audit findings | Pod exec that matches the audit detector [T1609](https://attack.mitre.org/techniques/T1609/). Privileged workload and RBAC findings currently have no technique tag. |
| Unusual internal network activity | Scanning-like connection bursts [T1046](https://attack.mitre.org/techniques/T1046/). A newly observed path or repeated denials alone have no tag. |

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

### Use an approved gateway target

1. Confirm the target name with your administrator and use the configured HTTPS gateway from an enrolled client. The gateway uses workload authentication and its configured upstream credential.
2. In **Create Policy → Rules → AI & MCP Gateway**, set **Gateway mode** and enter the exact configured target name. Use **Model providers**, **MCP servers**, and the **Jira Cloud** or **Confluence Cloud** action lists to scope use.
3. Test one permitted target and one unapproved target with a disposable workload. Confirm direct upstream routes are restricted where gateway policy is the intended boundary.
4. Inspect **Agent Runs** or **Signed receipts → Evidence timeline → AI & MCP Gateway** for the policy revision and verdict. **Include request bodies in signed receipts** is a separate opt-in that also requires compatible gateway configuration. Supported content protection can suppress capture. Local stdio MCP calls use the applicable process, file and network controls.

| Control | Steps and acceptance |
| --- | --- |
| Fine-grained MCP scopes | Allow the exact server and tool. Add required top-level string arguments for approved projects, repositories, canonical paths, or resources. Send an exact match, then change one value. In Enforce, verify the second is blocked and inspect the scope result. Test the same tool name on a different server separately. |
| One-time approvals | Put the high-risk values or eligible text argument under approval. Submit the exact request in Enforce and observe the hold. Sign in as an authorized Approver, open **Manage → Action Approvals**, expand **Review arguments**, and check requester, target, arguments, expiry, and policy revision. Approve once or reject. After the collector receives approval, retry with the original request and approval value as documented. Verify successful consumption and rejection of a modified, expired, or reused approval. Request and retry contract |
| Run limits | Set caps for model calls, tool calls, upstream failures, run duration, or requested model output tokens. First stay under each limit, then exceed one at a time using a harmless fixture. Review the exact limit and mode in the decision. Requested output reservations use supported upstream request fields. |
| Prompt and tool-output protection | Set separate Monitor, Block, or Redact modes for model prompts and MCP responses. Use dummy credentials, a synthetic email, or a test payment-card number. Inspect returned/redacted JSON and the recorded categories. Try an unsupported body under the configured policy. Supported request paths and behavior |
| Delegated identity | Report stable opaque user, agent, and sub-agent references through the SDK. Configure the credential reference and declared scope at the gateway. Make an allowlisted call with an extra downstream scope. Inspect **Delegated identity** for the verified enrollment and gateway identity, the reported application identities, and the scope expansion. Identity setup and scope semantics |

Use **Tool calls per run**, **Model calls per run**, **Upstream failures per run**, **Run duration in seconds**, and **Reserved model output tokens per run** to set limits independently. A blank field disables that limit. The output budget reserves the supported request's declared maximum. It does not measure the provider bill. Review **Decision Inspector** to distinguish a rejected destination, argument scope, approval requirement, run limit, or content verdict.

For **MCP argument scopes**, **Approved values** lists the exact values accepted for the argument. **Values that require approval** selects the higher-risk subset. **Text requiring approval** holds edits for review when the text is supplied as an argument. The original authorization is bound to the workload, policy revision and exact request. Check **History** to see the decision and whether it was used.

![Current AI and MCP Gateway rules, modes and run limits](docs/user-guide/evidence/current-gateway-rules.png)

## 7. Manage changes and respond

### Preview, publish, canary, and roll back

1. Open the current profile and compare **Scope** with the intended targets. Select workload scope, host group, or applicable collector set.
2. Make the smallest rule change. Resolve validation messages, then open **Impact Preview** on a saved profile. Run it against recorded runs and narrow to intended collectors when applicable.
3. Review changed outcomes, unchanged outcomes, and unknowns. Expand the drill-down to an action and its evidence. To test current conditions with a live workload, use Monitor mode independently and review **Monitor impact**.
4. Select **Canary**. Choose a small collector set, review the confirmation, publish to the canary, then wait for collector acknowledgment of the desired revision. Open one workload per target to review effective coverage and run positive and negative actions.
5. Promote when the canary results match expectations. On a regression, choose the earlier revision for rollback and confirm the restored policy becomes applied. Run the same checks after rollback.
6. For **Policy as code**, use a configured approved source and submit the staged policy change with its provenance, review required validation and scope, and publish or reject it. Export a revision when supplying files for standalone Linux deployment. Policy as code

![Impact Preview stage of the policy editor](docs/user-guide/evidence/current-policy-impact-preview.png)

### Quarantine and scoped exceptions

1. For an eligible non-root systemd workload or a supported discovered agent in a dedicated, root-controlled cgroup, open its workload page and choose **Quarantine workload**. Enter why and confirm.
2. Under **Quarantines**, verify the collector reported the freeze. Use a heartbeat on the target and a sibling workload to check the intended scope. A shared or otherwise ineligible cgroup shows why the action is unavailable.
3. Use **Release quarantine** with a reason. Wait for the collector to verify policy and identity before it resumes the workload. Check the heartbeat and enforcement again.
4. To request a policy exception, scope it to the affected workload, permitted operation or destination, and a limited validity period. Record a reason, use a separate authorized Approver when required, and wait for collector application. Verify that the approved action works within scope and that normal enforcement resumes after revocation or expiry. Exceptions · Quarantine recovery conditions

### Review one-time action approvals

1. In **Manage → Action Approvals**, select **Pending** to review held requests that have time remaining. The console orders requests by expiry. Use **Review arguments** to expand the request.
2. Check the requester, target server, tool, arguments, policy revision and expiry. Use **Approve once** or **Reject**, review the confirmation, then submit the decision.
3. Use **History → View history** to review the recorded disposition, reviewer and consumption or expiry where reported. **Close details** collapses the row. A session without the required role shows how to obtain access.

![Action Approvals explaining which role is required to review or decide requests](docs/user-guide/evidence/current-action-approvals.png)

## 8. Investigate runs, decisions, and signed evidence

### Review a workload or agent run

1. Open **Monitor → Workloads**. Compare protection status, reported top risk, and last seen. Review owner and environment where reported.
2. Open a row. Use **Overview** for status and recent evidence, **Runs** for captured runs, **Access** for reported resources, and **Coverage** for applied protection and gaps.
3. Open a run. Use one timeline to filter processes and commands, files, network, models, MCP, or supported database and retrieval activity. Toggle **Only show findings** to narrow triage.
4. Open the decision in place. Check the outcome, attempting process or reported workload, target, matched rule, policy revision, and evidence link. Review process ancestry when captured. Use the console back control to return to the selected item.
5. For **Behavior drift**, collect at least two eligible verified baselines and a subsequent run for the same scope, signer, and registered collector. In the new run, check flags for previously unseen tools, commands, destinations, identities, or sensitive access. Compare observed and blocked attempts separately.
6. For **Database queries** and **RAG retrieval**, supply SDK metadata or supported OpenTelemetry span attributes. Record opaque query, table, index, collection, or document references and classification labels. Match SDK and trace evidence using trace and span IDs where available. Instrumentation steps

If **Runs** is empty, check the selected collector and workload identity. Review **Run checkpoints** for active work and **Completed runs** after the recording seals and arrives. A signed checkpoint can give you an earlier view while the workload is running. [Verify the signed record](#verify-the-signed-record)

![Execution timeline for a signed lab run showing event filters, Only show findings, and Open signed receipt](docs/user-guide/evidence/current-agent-runs.png)

### Investigate an incident and create a case

On the **Dashboard**, choose **Last 24 hours** or **Last 7 days**. The chart and recent incident panels use that window. Open a chart outcome or **View All** to keep the time window in incident triage. In **Fleet Health**, the **Rollout errors** and **Offline** filters open the corresponding host lists.

1. Open **Investigate → Incidents**, filter by rule, workload, outcome, or rollout, and select **Investigate**. Use **Live denials** for recent collector reports and **Monitor impact** for would-block activity.
2. Review the attempted action, affected resource, outcome, and reason. Open **Process tree** to review the recorded path from the enrolled root to the event process in the process workspace. Select a process to see its PID and recorded parent, or use **Select event process** to return to the event details. **Open signed event** opens the exact entry in the receipt. Use the **Investigation timeline** for nearby evidence and **Signed receipt** for the original artifact. **Affected workload and related incidents** opens the reporting host or recorded Pod when available and lists other incident groups for the same recorded workload.
3. Copy the incident or decision link for authorized colleagues. Confirm it opens the exact item in the same console. Use the triage controls, disposition, or handoff tools when available. Preserve the selected action or time range in the handoff.
4. Choose **Create case** when the incident requires tracked remediation. Add an owner, a remediation plan, and a status. Move the case to **Awaiting verification** with the exact target policy and revision.
5. Deploy the fix. Collect a completed signed receipt from a run started after the plan was recorded, with the same applicable workload identity and expected revision. Choose **Verify deployment** with the receipt ID.
6. Verify the case displays the deployment proof. For a fix that must change behavior, rerun the same test action and inspect the new verdict. Export the case or reopen it when a recurrence needs review.

The rule supplies the default severity where available. **Unreported** means no severity was supplied for that group. A permitted Operator can select **Edit severity**, choose an override, give a **Reason for change**, and select **Save severity**. Choose **Use rule default** with a reason to clear an override. An override changes triage priority. The signed event and its original outcome remain the evidence. **Previous** and **Next** in a split investigation browse the visible results in the current queue.

#### Incident investigation

![Incident triage with search, outcome filters, and investigation controls](docs/user-guide/evidence/current-incidents.png)

![Incident investigation showing the recorded event, severity, outcome, and evidence actions](docs/user-guide/evidence/current-incident-investigation.png)

The lab receipt below recorded three processes in the selected event’s path. The highlighted `sh` process is the event actor, with `git` recorded as its parent. Select another node to inspect its identity. Use **Select event process** to return to the actor, then **Open signed event** to inspect event #32 in its receipt. When the tree shows **Ancestry unavailable**, use the event attribution and receipt to see what was recorded for the selected event.

![Live Process tree showing the enrolled root, git parent, sh event process, and signed event action](docs/user-guide/evidence/current-process-tree.png)

![Incident case workspace showing tracked remediation fields](docs/user-guide/evidence/current-incident-case.png)

![Live denial feed with the lookback window and current empty state](docs/user-guide/evidence/current-live-denials.png)

![Monitor impact with would-deny summaries](docs/user-guide/evidence/current-monitor-impact.png)

### Verify the signed record

1. With receipt publishing enabled, inspect the running workload's checkpoints. Check sequence and the verified chain head where present. Export the verified head if you need an independent chain reference.
2. End the lab session to seal a final receipt, then open the archive or import the signed file. The latest verified checkpoint or final receipt contributes the recording's incident counts, so repeated uploads do not multiply the displayed total.
3. Verify the downloaded receipt with the trusted collector public key. Review its timestamps, workload attribution, applied policy, and any capture gaps. Receipt replay and Sigstore export
4. For managed evidence, plan around seven days of central receipt body and activity retention. Case verification receipts remain available under the case retention rules. Policies, assignments, users, roles, and case history have separate lifecycles. Exact retention windows

| Evidence age or status | What you can expect |
| --- | --- |
| **Recent live denials and monitor impact** | A short live window. Use signed receipts for independent verification after the live window. |
| **Managed receipt body, incident activity, traces and package decisions** | The normal central retention window is seven days. Receipt summaries and hashes have separate lifetimes. An aged incident case can remain after its ordinary activity rolls off. |
| **Case verification proof** | A signed receipt used as verification remains available under case retention, including prior case proof where retained. |
| **Manual imports and collector-local evidence** | These have separate lifecycles. Check the original evidence source when the central console has aged out the record. |

#### Receipt evidence and Decision Inspector

![Verified receipt and its evidence timeline](docs/user-guide/evidence/current-signed-receipt.png)

![Decision Inspector opened from a signed runtime finding showing event attribution](docs/user-guide/evidence/current-decision-inspector.png)

## 9. Control CI dependencies and agent tooling

### Review what agents can use

1. Open **Manage → Agent Tooling → Inventory**. Filter by collector, tooling type, and approval state.
2. Register an MCP server, plugin, skill, or hook. Record source, version or digest, and owner. Review the details panel. An authorized reviewer records a decision and note. Registration and approval are inventory metadata. Configure a gateway policy to govern runtime access to supported MCP tools.
3. Run a supported HTTP MCP tool listing through the guarded gateway and deliver the completed signed receipt.
4. Open **MCP tool changes → Compare definition**. Compare approved and observed description and argument-schema fingerprints, endpoint and identity information. Change an approved lab tool's description or schema, capture a new listing, and verify its new revision appears for review. Open the signed receipt from the comparison. Tooling review workflow

#### Tooling inventory and MCP change review

![Agent Tooling inventory with type, approval status, collector, and search filters](docs/user-guide/evidence/current-agent-tooling.png)

![Register tooling form for selecting the collector, type, source, version, and owner](docs/user-guide/evidence/current-tooling-registration.png)

![MCP tool changes screen with filters for reviewing observed definitions](docs/user-guide/evidence/current-mcp-tool-changes.png)

### Prepare a workflow from the console

1. As a fleet administrator, open **Investigate → CI Runs → Set up CI protection**. On the customer control plane, select **Connect GitHub** if an installation has not been configured. Use the authorized GitHub App ID, installation ID, and private PEM file supplied by your administrator. Restrict the installation to the repositories you intend to manage. GitHub App setup and permissions
2. Select a repository, workflow, and job with explicit `self-hosted` and `Linux` runner labels. Select the eligible shell `run` steps. For npm routing, use **Manage → Package Guard → Set up Package Guard** and select the npm install step once a trusted HTTPS package proxy is configured.
3. Select **Preview workflow changes** and review the diff. Select **Create draft pull request**, then review and merge it in GitHub when ready. The runner needs a running Guardrail collector and an authorized non-root runner account.
4. Run the updated workflow. Open **CI Runs** for signed step receipts and **Package Guard** for decisions reported by the proxy. To revert workflow setup, choose **Roll back a merged setup pull request**, enter its number and preview the rollback before creating the draft.

![CI workflow setup showing the GitHub App prerequisite](docs/user-guide/evidence/current-ci-workflow-setup.png)

### Protect an agent-driven CI step

1. Prepare a self-hosted GitHub Actions Linux runner with the collector and a dedicated, authorized non-root runner account.
2. In a trusted workflow revision, wrap each desired `run` step with the Guardrail launcher. Use the workflow step ID.

   ```sh
   /usr/bin/guardrail ci-step -step agent_review -- /bin/bash -e ./ci/review.sh
   ```

3. Configure the runner's process, file, and network policies. Run a fixture workflow that reads a permitted file and attempts a protected lab action. Verify the wrapped step executes as planned and the expected policy verdict appears in its receipt.
4. In **Investigate → CI Runs**, search by repository, commit, workflow, job, or step. Expand the correct run attempt, open signed step evidence, and confirm the runner-reported commit and workflow context. Each wrapped step scopes its own process tree. Protect other steps by configuring them individually. CI scope and configuration

![CI Runs showing search and the initial state before signed CI receipts arrive](docs/user-guide/evidence/current-ci-runs.png)

### Guard public npm downloads

1. Use your approved HTTPS package proxy. Confirm which advisory snapshot and minimum release age apply to the test.
2. Set npm's registry to the approved proxy and use a fresh test cache. Review the lockfile registry mapping. Put approved-proxy egress on the install step's enforcing policy and verify direct registry access is denied.
3. Try an allowed version, a known-bad lab version, a recent version, and a version with unavailable publish time while age policy is enabled. Use a pinned tarball request for one case to confirm the proxy applies policy to downloads as well as metadata.
4. Open **Manage → Package Guard**. Filter by package and outcome, and expand a decision to check version, reason, advisory, published time, minimum release age, and when the version meets it. Cached and preinstalled packages, local artifacts, Git URLs, and other registries need separate controls.

![Package Guard showing the filters and initial state before the proxy reports decisions](docs/user-guide/evidence/current-package-guard.png)

![Package Guard setup showing the proxy and workflow configuration entry point](docs/user-guide/evidence/current-package-guard-setup.png)

## 10. Operate the fleet

### Daily operations

| Screen | What to do |
| --- | --- |
| **Dashboard → Needs attention** | Review expiring approvals in an eligible session, unassigned risks, cases awaiting verification, stale collectors, and failed rollouts. Use each row's link to open the exact incident, case, collector, or rollout. |
| **Fleet Health** | Filter by host group and Linux/Kubernetes collector. Expand a host and check report time, reported workload coverage, BPF map pressure and growth, ring and recorder queue drops, queued receipts, and age of oldest pending receipt. Recheck after the collector reports. Field definitions and scale tests |
| **Coverage & risk** | Review discovered, monitored, and enforced workloads. Identify missing File, Network, or MCP coverage, stale reports, uncovered Kubernetes containers, and open risks. Filter **Unassigned risks**, **Stale collectors**, or **Awaiting verification**. Review owners and recommended actions, then **Export JSON** and open its evidence links. |
| **Deployments** | Compare desired and applied revisions. Check startup readiness, coverage changes, rollback results, and whether current reports are fresh. Drill down into workload assignments for workload-specific rollouts. |
| **Compare** | Choose two reported workloads or two saved policy revisions. Review coverage, ownership and last-seen values or rule changes as applicable. Open either target for its original evidence. |
| **Saved views** | Save filters on supported pages such as Coverage & risk or Deployments. Reopen the view in the same browser. Review the scope and filters before exporting or sharing underlying evidence. |
| **Search and navigation** | Press **Ctrl+K** or **⌘K**, choose a result, open the evidence item, and return using the labeled back control. Check selection, filters, and scroll restoration on the originating view. Use **Retry** for recoverable load failures. |
| **Settings and access** | Create host groups and named users as a fleet administrator. Set scoped roles and test access with a Reader, Operator, and Approver. Verify an out-of-scope account cannot read the evidence. Review accepted changes in **Audit trail**. |
| **Integrations** | Configure bundled Grafana, Prometheus, Loki, and OpenTelemetry or customer-managed endpoints and investigation links. Generate a scoped test incident, check queue and delivery time, then open the applicable dashboard. For signed OCSF evidence, verify the export with the configured public key. Integration setup |

#### Monitor views

![Dashboard Needs attention queues showing fleet items to review](docs/user-guide/evidence/current-operations-overview.png)

![Fleet Health showing collector status and capacity summaries](docs/user-guide/evidence/current-fleet-health.png)

![Coverage and Risk showing quick filters, evidence links, and JSON export](docs/user-guide/evidence/current-coverage-risk.png)

Select a risk title to open **Risk details** beside the report. Review **Severity**, **Outcome**, **Owner**, and **Recommended action**. **Open incident** and **Signed receipt** take you to the underlying evidence. Use **Go back** to return to the report and its active filters.

![Coverage and Risk showing the selected risk and evidence details](docs/user-guide/evidence/current-coverage-risk-detail.png)

#### Rollouts and investigation shortcuts

![Deployments showing rollout status and desired versus applied revision](docs/user-guide/evidence/current-deployments.png)

In **Deployments**, select a collector name to open **Rollout details**. Compare **Desired** with **Applied**, then inspect readiness, coverage changes, and rollback status. Use **Open host** for diagnostics or **Workload assignments** to review the workload-specific configuration. Use **Go back** from the host to return to the same rollout and filters.

![Deployments showing the rollout list and the selected collector’s details](docs/user-guide/evidence/current-deployment-detail.png)

![Compare with Workloads and Policy revisions selectors](docs/user-guide/evidence/current-compare.png)

![Saved views and the empty state before filters are saved](docs/user-guide/evidence/current-saved-views.png)

### Review collector upgrades and recovery

- After a Linux collector change, check the reported package and kernel readiness, continuity, service identity, applied revision and receipt delivery. Check a new test verdict after any restart or rollback.
- After a Kubernetes collector change, inspect each node's fresh report and compare Pod UID, per-container coverage, policy revision and restart count. Treat stale coverage as unconfirmed until a new report arrives.
- During a control-plane partition, consult last check-in, the last applied revision and receipt backlog. After recovery, confirm the collector acknowledges changes and delivers new evidence. Policy validity and DNS behavior depend on the control.
- Under audit pressure, check map growth, insertion failures, kernel losses and queue/recorder drops alongside the signed evidence. Read data gaps as reported.

### Troubleshoot common conditions

| Symptom | Where to look |
| --- | --- |
| Setup actions are missing | Check the session badge and host group scope. Verify the named user's role in **Settings → Fleet administration**. |
| Console opens but has no data | Verify API readiness and PostgreSQL connectivity. In a native setup, check the configured API port matches the UI proxy. Try the page's retry control after restoring service. |
| Host never checks in | Check **Host diagnostics**, last check-in, assigned profile, and the control-plane URL from the collector. Ask the host administrator for the collector readiness and credential check when the console has no recent report. |
| Desired and applied revisions differ | Check the last collector response and policy validation. Confirm the correct default profile, workload override, approval, and canary scope. Recheck after a fresh report. |
| Pod is visible and coverage is incomplete | Check the freshness of inventory, namespace configuration, assigned UID/owner, runtime, and each container's coverage. Confirm applicable startup or in-place options and the collector's Kubernetes permissions. |
| Expected decision is missing | Confirm the action was performed by an enrolled process after the applied revision and capture began. Check rule priority, mode, recent telemetry, and capture loss. |
| Receipt is missing or untrusted | Check receipt capture, delivery toggle, trusted public key and collector binding, queue age, and whether the recording sealed. Review reported loss separately from delivery. |
| Approval stays pending or an approved call cannot be retried | Verify the expiry, assigned collector’s check-in, original request and session, current revision, and whether the approval was already consumed. |
| A saved link asks for sign-in | Compare the origin and browser context with the current console. Sign in using an authorized role, then open the exact link again. |

### Console administration

Open **Settings** and choose the action you need. **Enrollment and discovery** opens the settings for the selected profile. **Security coverage** lists the supported controls and the evidence they can report. Use the following screens for day-to-day administration.

![Settings with enrollment, fleet administration, audit, integration, and coverage entry points](docs/user-guide/evidence/current-settings.png)

![Enrollment settings for automatic discovery and profile-level workload enrollment](docs/user-guide/evidence/current-enrollment-settings.png)

![Security coverage catalog showing protection capabilities and evidence](docs/user-guide/evidence/current-security-coverage.png)

In **Fleet administration**, review **Host groups**, **Collector membership**, **Named users**, and **Fleet roles**. In **Audit trail**, review the actor, action, target and time.

![Fleet administration showing host groups and collector membership](docs/user-guide/evidence/current-fleet-administration.png)

![Audit trail showing recorded policy and configuration activity](docs/user-guide/evidence/current-audit-trail.png)

In **Integrations**, check delivery status, view available controls for configured destinations, or change the evidence links used by investigators. The console reports Prometheus, OpenTelemetry, OCSF, and Kubernetes OpenReports separately. The OpenReports exporter associates supported incident findings with the signed Pod UID in the target cluster. A destination without configuration displays **Not configured**.

![Integration delivery status and investigation link settings](docs/user-guide/evidence/current-integrations.png)

## 11. Run the acceptance scenarios

Check the applied revision before each probe. Record the workload and collector identity, timestamp, configuration, action, expected result, actual result, and receipt or observation. Capture the exact screen showing the relevant verdict. For command-line and burst tests, keep the original output and the before/after identity report with the screenshot. Use synthetic data and omit credentials, tokens, unredacted prompts, and sensitive payloads from attachments.

**Evidence labels** · The screenshots come from the current console build on December 18, 2026. They illustrate the controls visible at capture time. Approval, CI, tooling, package, and selected workload examples use an isolated lab dataset. The lab record describes prior runtime tests and their results. A test source link identifies a reproducible test. Capture an actual verdict in your environment when qualifying a rule.

| Scenario | Pass condition | Evidence and remaining capture |
| --- | --- | --- |
| Role-aware access, retry, search, and returning from evidence | Reader sees read-only guidance. Operator sees authorized actions. Evidence links open exact items and the original view restores its state. Failed requests expose retry. | Evidence link tests and handoff tests. |
| Linux register, diagnose, and sign | Collector becomes Online, reports applied policy and readiness, and delivers an independently verifiable signed receipt. | Verify the host check-in and open the verified receipt from the incident. |
| AI discovery, PID/UID, systemd, launcher, and SDK | Each configured method enrolls the intended process or group and produces only the expected scope of activity. A PID enrollment ends with its root. | Capture per-method verdicts in target lab. |
| Kubernetes in-place, all eligible versus labeled discovery, Pod and controller selection | Unlabeled explicitly selected Pods and eligible labeled Pods show intended coverage. Pod overrides apply only to that UID. Deployments, StatefulSets, DaemonSets, Jobs, and CronJobs cover matching current/future Pods. Verify each controller kind separately. | Discovery test source and owner identity test source. Capture per-controller verdicts in target lab. |
| Kubernetes Service, in-place identity, policy canary, and rollback | Service address/port changes reconcile. The same Pod switches from baseline to canary verdicts and back without restart during the policy-only test. | [Lab records](#kubernetes-policy-canary-and-rollback). Service test source. Capture Service and per-container decision screens in target lab. |
| OCI, RuntimeClass, Kyverno, NRI, reboot readiness | Qualifying new Pods enroll before workload starts. Unprepared nodes and conflicting runtime selections behave according to the configured startup path. | Startup test source and NRI test source. Capture admission and reboot runs in the target cluster. |
| Files and parent/child decisions | Allowed peer access works; protected read or mutation is blocked. Signed event names the attempting process, and recorded ancestry identifies the child when available. | file test source, process-history test source. Capture each operation and a blocked child’s tree in target lab. |
| Execute, privilege change, and memory isolation | Compare allowed and disallowed executable, host-root transition, and supported new memory request using separate enrollments. | Receipt test source. Capture separate allowed, Monitor, and Enforce outcomes in target lab. |
| Network egress, DNS, HTTPS, sensitivity, TLS, and accelerator controls | Confirm allowed and denied endpoints, resolver observation, host verification, sensitivity rule, redacted pattern, or device signal on supported paths. | DNS test source, sensitive movement test source, gateway test source, accelerator tracker test source. Capture exact verdicts in your lab and qualify actual accelerator hardware. |
| Runtime findings | Review the 17 supported scenarios in section 5 and inspect their signal and evidence source. | Repeatable Linux demo. Capture each remaining finding in the target lab or adapter fixture. |
| Model provider, HTTP MCP target, Jira and Confluence rules, and argument constraints | Correct provider, model, server, tool, or action passes. An unapproved tuple or argument blocks in Enforce. | Gateway test source and tool scope test source. Capture approvals and blocks with your configured targets. |
| One-time approvals, limits, and content protection | Unapproved call is held. Exact approved retry consumes authorization once. Limits and supported content policies produce matching gateway outcomes. | Limits test source and content protection test source. Capture actual limited or redacted gateway decisions in the target lab. |
| Run timeline, drift, delegated identity, and database/RAG | Correlate available event sources, use findings-only view, compare earlier runs, and inspect declared identity changes and reported queries or retrieval. | Drift test source, delegation test source, data evidence test source. Capture completed run screenshots with the configured telemetry. |
| Preview, validation, policies as code, canary, and rollback | Invalid draft is rejected, replay reports changed or unknown outcomes, scoped revision applies, and rollback restores the prior rules. | Policy-source test. |
| Checkpoints, final proof, incident cases, and coverage export | Signed evidence verifies, case references exact revision and workload, and reports point back to the correct evidence. | Checkpoint tests and case tests. |
| Tooling, MCP review, agent CI, and package guard | Inventory metadata is traceable, tool changes go to review, step evidence identifies its run, and package attempts report exact block reasons. | Use a fixture version, signed tool listing, wrapped step and controlled package decision. |
| Quarantine, scoped exceptions, integrations, and retention | A confirmed freeze/release affects the dedicated lab workload, exception expiry restores normal policy, exports arrive, and aged managed activity is pruned without removing policy or saved case proof. | Quarantine test source, exception test source, integration test source, retention test source. Capture the target workflow statuses. |
| Linux and Kubernetes upgrades, pressure, and fleet scale | Compare before/after protection, verify fresh evidence after restart, inspect pressure and report loss, and confirm canary halts on failed recovery. | [lab records](#lab-record), Kubernetes upgrade tests. Capture package, node-drain, reboot, and timeout evidence in your target environment. |

### Finish a qualification run

1. Export the relevant receipt, case, or coverage snapshot and preserve the authorized evidence with its scenario and revision.
2. Remove disposable PID and UID enrollments, temporary assignments, exceptions, and test rules. Release an active test quarantine and verify its status.
3. Delete disposable Kubernetes fixtures using the test namespace and restore the intended lab rollout or configuration.
4. Confirm production assignments and collectors were outside the test scope or were restored as planned. Keep any unresolved differences and missing captures on the qualification record.

## 12. Screen and button reference

Use this section while the console is open. Controls appear according to the session, the selected host group, the kinds of evidence available, and the workflow's current state. An empty result, a stale result, a failed request and a denied role have different meanings. **Retry** repeats a failed request. **Refresh** requests fresh data. **Cancel** closes the editor or confirmation without applying its pending change. **Previous**, **Next**, **Newer**, and **Older** page through the current results where shown.

### Sign-in, top bar, and navigation

| Control | What it does |
| --- | --- |
| **Explore coverage**, **Security coverage**, **Sign in** | Opens the product coverage catalog, lists protections and their requirements, or returns to the sign-in form. |
| **Console host group** | Changes the group filter for supported lists and search. **All accessible host groups** includes the groups permitted by the session. |
| **Search** | Searches workload names, collectors, profiles, incidents, CI runs and signed receipts. Select a result to open it. The session determines what can be found. |
| **Go back**, **Refresh current view**, **Live** | Returns from a detail view, refreshes the current view, or shows the current console connection state. Individual collectors have their own check-in status. |
| **View items that need attention**, **Session menu** | Opens the Dashboard attention queues or shows your session, **Compact tables**, **Settings** and **Sign out**. |
| **Menu**, **Skip to content**, **Sign out** | Opens navigation on narrow screens, moves keyboard focus to the main content, or ends the session. |
| **Copy investigation link**, **Copy run link**, **Copy decision link**, **Copy evidence link**, **Back to …** | Copies an exact console destination or returns to the originating screen. Share evidence with authorized users and open it at the same console origin. |

### Setup screens

| Screen and controls | What the controls do |
| --- | --- |
| **Guided setup** · **Setup policy**, **Setup host**, **Enrollment method** | Select the policy, the registered Linux host or Kubernetes node, and an enrollment method available for that target. |
| **Guided setup** · **Add Linux host**, **Connect via Kubernetes API (Optional)**, **ⓘ** | Opens Linux SSH setup or optional K3s discovery. Linux help explains AI discovery, PID and UID enrollment, and systemd services. The API connection has separate help for managed or API-only clusters. |
| **Guided setup** · **Open policies**, **Open selected host**, **Continue to enrollment** | Opens the policy list, the selected registered host or node, or optional workload enrollment. |
| **Policies** · **New policy**, profile row, **Scope**, **Continue to rules** | Starts a new draft, opens an existing profile, sets name and discovery, then moves to editable controls. |
| **Policies** · **Rules**, section tabs, **ⓘ**, **Advanced JSON** | Opens specific controls, shows field examples, or edits supported structured rules in bulk. In **Enrollment settings**, choose **Automatic discovery**, **Linux enrollment**, or **Kubernetes enrollment** for profile-level defaults. |
| **Policy rule lists** · **Add rule** or **Add policy**, **Edit**, **Delete**, **Clear** and reset controls | Adds, changes or removes draft entries. Clear actions are scoped by section. Clearing file-denial rules preserves path classification and built-in private-key protection while File protection remains enabled. Clearing classification preserves file denials. **Reset receipt directory** returns to the collector default after publish. |
| **Policies** · **Monitor all enabled enforcement features**, **Return to enforcement** | Changes the applicable mode selectors in the draft. Inspect the scoped edit before publishing. See [Understand Off, Monitor, and Enforce](#understand-off-monitor-and-enforce). |
| **Policies** · **Review changes**, **Continue to impact preview**, **Preview impact**, preview verdict rows | Validates the draft, shows its diff and affected scope, runs a comparison against available recorded activity, and drills into each result. **Retry validation** repeats a failed validation request. A policy needs an earlier saved revision and relevant records for replay results. |
| **Policies** · **Encryption Policy**, **Add destination rule**, **Remove rule**, **Clear destination TLS rules** | Defines exact gateway destinations, minimum TLS versions, and upstream client certificate requirements. Remove changes one draft rule. Clear removes all destination TLS rules from the draft. Publish a revision to apply the change. |
| **Policies** · **Detection catalog**, **Detector prerequisites**, **Add tuning rule**, **Save tuning rule** | Shows required evidence by detector and configures detector-specific mode or exact suppression in a draft revision. |
| **Policies** · **Canary**, collector checkboxes, **Clear canary selection**, **Deploy canary**, **Publish revision** | Selects the collectors that receive the candidate. Publish without a canary only after reviewing the intended target scope. Confirm dialogs show the requested revision and impact before the change is submitted. |
| **Policies** · **Promote to all collectors**, **Roll back**, revision history, **Compare revisions**, **Compare with previous**, **View latest revision**, **Edit latest revision**, revision downloads | Promotes a verified candidate, restores prior settings in a new revision, or opens previous immutable revisions and their exports. Use Compare to see changed settings. |
| **Policy as code** · source settings, staged candidate, **Review changes**, publish or reject candidate | Identifies an approved policy source, examines the proposed change and its provenance, and accepts or rejects the candidate. Git-managed profiles have a separate review path. |
| **Add Host** · **Check SSH reachability**, host checkboxes, fingerprint confirmation, **Install Guardrail**, **Close setup** | Finds SSH targets, lets you choose verified hosts, submits Linux installation, or closes the setup panel. |
| **Add Host** · **Prepare supported Ubuntu boot settings if needed**, **Set up signed receipt delivery**, **Reboot host** | Stages supported boot settings when needed, requests automatic receipt binding with a supported Linux installer, or opens the reboot confirmation. |
| **Add Host** · **Automatically set up Kubernetes protection**, **Add host and set up Kubernetes** | Uses the verified K3s server to discover its cluster and deploy collectors to eligible nodes. |
| **Advanced setup** · **ⓘ**, **Discover nodes**, **Select eligible nodes**, **Clear selection**, **Deploy collectors** | Explains the API option, loads cluster nodes, chooses or clears eligible targets, and starts deployment. |
| **Advanced setup** · **Prepare the selected Ubuntu worker if needed**, **Check worker SSH**, fingerprint and maintenance approval, **Prepare worker and deploy collector** | Verifies one eligible worker over SSH and authorizes drain and reboot only if needed, then deploys the collector. |
| **Collector rollout** · **Review worker maintenance**, **Retry nodes needing attention**, **Enroll workloads**, **View rollout**, **Start another setup** | Opens worker preparation for eligible failed rows, retries selected failures, opens enrollment for a ready node, inspects policy rollout, or resets the setup form. |
| **Hosts** · **Platform**, **Remove host**, **Revoke registration** | Filters Linux hosts or Kubernetes nodes. A Linux host can be uninstalled over SSH. Revocation removes the collector's access to the control plane. |
| **Hosts** · **Download collector credential**, **View credential JSON** | Provides credentials for this collector. Handle credential material privately. |
| **Hosts** · **Rename**, **Save name**, **Receipt key**, **Save receipt key**, **Receipt delivery**, **Revoke collector credential** | Updates the display name or trusted signing-key binding, controls upload to the console, or revokes the collector's credential. Read the confirmation and check the intended collector before revoking. |
| **Hosts** · **Linux fleet readiness**, **Host diagnostics**, **Applied workload profiles**, **Kubernetes Service destinations**, **View rollout**, **View evidence** | Shows collector-reported readiness, profile modes and cohort, resolved Service addresses, or goes to the matching rollout and signed evidence. |
| **Enroll & Assign** · **Enroll a workload**, **Assign a policy**, **Assign a different policy**, **Enrollment settings** | Chooses between enrollment and policy binding. Opens settings for the collector's default profile. |
| **Enroll & Assign** · **AI workload**, **Configure AI discovery**, **Manual workload**, **By PID**, **By UID**, **systemd service**, **Kubernetes workload** | Selects the workload type. AI discovery comes from the applied default profile. PID enrollment targets a process tree. UID enrollment covers the configured user. The managed views use service or Kubernetes identity. |
| **Manual enrollment** · **Preview**, **Monitor processes**, **Recent history**, **Remove** or **Revoke** | Validates the requested PID scope, submits the enrollment, or removes a selected existing entry. Recent history distinguishes completed and failed requests. Protection follows the applied policy modes. |
| **Manual UID** · **Reload UID list**, **Save UID list** | Reloads collector-specific UIDs or submits the updated list for the selected collector. |
| **Kubernetes workload inventory** · **Show workloads**, **Namespace labels**, **Pod labels**, **Enroll by label**, **Enroll replacement Pods**, **Copy Pod template patch** | Filters inventory, explains the label path and copies example template YAML. Filters change the displayed Pods. Publishing an assignment changes coverage. |
| **Managed assignments** · **Configure systemd enrollment**, **Configure Kubernetes enrollment**, **Select workload**, **Clear selection** | Opens profile enrollment settings, selects a reported workload for in-place enrollment, or clears the selected Pod from the editor. Select **This Pod** to bind to one UID. Select a controller to match its verified owner chain. |
| **Managed assignments** · **Review assignment**, **Back to editing**, **Review pending changes**, **Discard local edits**, **Publish assignments** | Stages the current change, returns to editing, reopens the review for a draft, discards unpublished edits, or publishes the staged changes for the collector to apply. |

### Monitor screens

| Screen and controls | What the controls do |
| --- | --- |
| **Dashboard → Needs attention** · **Refresh current view**, **Open approval**, **Open case**, **Open incident**, **Open collector**, **Open rollout** | Refreshes the fleet attention list or goes directly to an approval, case, risk, stale collector, or failed rollout. Approvals require an eligible session. |
| **Fleet Health** · **Find collector**, platform and group filters, collector row, **Collector diagnostics**, **Deployment**, **Open node inventory**, page controls | Narrows the list, expands one collector's health and workloads, or opens its detailed evidence and rollout. Read check-in freshness with coverage. |
| **Workloads** · **Refresh**, **Compare workloads**, **Enroll workload**, **Enrollment settings**, inventory filters | Updates workload inventory, opens comparison, starts enrollment or configures its default settings. Select **Discovered agents**, **Coverage**, **Manual enrollments**, **Managed systemd services**, **Kubernetes Pods**, or **Quarantines**. |
| **Workload details** · **Overview**, **Runs**, **Access**, **Coverage**, **Host**, policy revision | Switches between summary, timelines, observed access and per-feature modes. Host and policy links open the matching report or revision. |
| **Workload details** · **Manage policy**, **Assign policy**, **Edit rules**, **View changes**, **Review changes**, **Publish revision** | Opens the assignment or eligible rule editor, inspects the diff and submits the revision to the chosen scope. Shared profiles can affect several workloads. Check scope before publication. |
| **Workload details** · **Quarantine workload**, **Release quarantine**, quarantine history | Requests a scoped freeze or release for an eligible workload. Verify the collector confirmed the requested state. |
| **Workload details** · **Scoped exceptions**, request, approve or reject, revoke | Opens narrowly scoped exception requests. Select the applicable authorization path and check the collector applied it. |
| **Coverage & risk** · **All results**, **Unassigned risks**, **Stale collectors**, **Awaiting verification** | Filters the report by issue type. Review the owner, collector or workload, recommended action, and evidence in each row. |
| **Coverage & risk** · **Export JSON**, **Save view**, **Open collector**, **Open evidence**, **Open incident**, **Signed receipt** | Downloads the report snapshot, saves its filters in the browser, or opens the exact collector or evidence. |

### Investigate screens

| Screen and controls | What the controls do |
| --- | --- |
| **Incidents** · **Live denials**, **Monitor impact**, **Signed receipts** | Switches to recent decisions, live would-deny aggregates, or trusted signed evidence. |
| **Incident triage** · search and outcome filters, **New since rollout**, **Clear filters**, **Investigate** | Narrows the current incident queue, clears active filters, or opens a group. Blocked, would-deny and categorical findings are distinct outcomes. |
| **Investigation** · **Process tree**, **Signed receipt**, **Copy incident link**, **Incident details** | Opens recorded ancestry, original signed evidence, a shareable link or expanded incident context. |
| **Process tree** · process node, **Select event process**, **Open signed event**, close button | Shows a process’s recorded PID and parent, returns to the event process, opens the exact receipt event, or returns to the investigation. The tree is built from recorded ancestry. **Ancestry unavailable** means the evidence lacks enough process context for a tree. |
| **Investigation** · **Edit severity**, **Use rule default**, **Save severity**, **Previous**, **Next** | Records or clears a triage priority override with a reason, or browses visible results in the current queue. |
| **Investigation timeline** · source filter, time window, **Refresh traces**, decision row, **Open event** | Selects evidence type or time range, reloads linked spans, opens Decision Inspector, or jumps to the exact signed event. |
| **Decision Inspector** · **Close Decision Inspector**, share control, receipt link | Closes the panel without leaving the timeline, shares the exact decision, or opens the signed receipt when present. |
| **Incident case** · **Create case**, **Save case**, **Reload case**, export, **Close incident case** | Records a case or edits its owner, status and remediation. Export saves the evidence report. Reload helps when a concurrent update changed the case. |
| **Incident case** · **Awaiting verification**, **Verify deployment**, **Reopen case** | Stores a target policy revision, verifies a later signed receipt for the same workload, or reopens a verified case if more work is needed. |
| **Signed receipts** · **Import receipt**, receipt list, timeline filters, **Download**, **Download verified head** | Imports a signed artifact using configured trust, opens a verified timeline, or downloads the receipt or checkpoint-chain reference. |
| **Receipt suggestions** · **Needs review**, **Observed activity**, **Same workload**, **Draft network rule**, download draft | Switches between would-deny and observed items, correlates available recordings, or creates a reviewable suggestion. Publish a rule separately after reviewing scope. |
| **Agent Runs** · run row, event filters, **Only show findings**, decisions, **Behavior drift**, **Delegated identity**, **Sensitive data movement** | Opens a run, filters the timeline, inspects the exact decision, or opens the evidence views for baseline differences, delegation and sensitive labels. Database and retrieval events appear when reported. |
| **CI Runs** · **Search**, grouped rows, **Load older receipts**, **Open step receipt** | Finds repository or workflow context, expands run attempts, jobs and steps, and opens their signed evidence. |
| **Compare** · **Workloads**, **Policy revisions**, left/right selectors, **Show differences only**, **Open workload**, **Load revision** | Compares two reported workloads or two saved revisions. Use **Show differences only** to hide matching rows. Open the original workload or load the selected revision for comparison. |
| **Saved views** · named view and **Remove …** | Restores a saved report filter or removes that browser-local view. |

### Manage and Settings screens

| Screen and controls | What the controls do |
| --- | --- |
| **Action Approvals** · **Pending**, **History**, **Refresh**, **Review arguments**, **Close details** | Changes the queue, reloads it, and opens or closes the selected request and its argument values. |
| **Action Approvals** · **Approve once**, **Reject**, confirmation controls | Submits a single exact-request decision. Confirm requester, resource, arguments and expiry. The requesting workload follows the supported retry contract. |
| **Deployments** · filter, **Clear filters**, **Save view**, summary counts | Narrows the reported rollouts and saves a browser view. Summary counts reflect the reported page and filters. |
| **Deployments** · applied revision link, **View changes and current coverage**, **Collector health**, **Workload assignments** | Opens the exact applied revision, shows coverage deltas and readiness, or narrows to workload assignments. Desired and applied can differ. |
| **Agent Tooling** · **Inventory**, **MCP tool changes**, filters, **Register tooling**, **Register version**, **View details** | Selects inventory or comparison, filters by collector/type/status, creates an inventory version, or opens its details. |
| **Agent Tooling** · **Change owner**, **Review approval**, **Compare definition**, **Changed fields only**, **Review latest definition**, **Approve definition**, **Reject definition**, **Signed receipt** | Updates inventory metadata, reviews exact fingerprints, filters the diff, reloads a concurrent change, or records the review. The runtime policy is controlled separately in the gateway. |
| **Package Guard** · package search and outcome, **Search**, **Inspect**, **Hide details** | Finds a version or advisory and exposes the applied minimum age, release timestamp, advisory, outcome, and reason. |
| **Settings** · **Open enrollment and discovery**, **Open fleet administration**, **Open audit trail**, **Open integrations**, **Open security coverage** | Opens the corresponding profile defaults, access administration, change log, delivery settings or product coverage screen. |
| **Fleet administration** · **Create group**, **Rename**, **Save name**, **Save membership** | Creates or renames a host group and updates the group for a collector. Membership changes which scoped users can access its evidence. |
| **Fleet administration** · **Create user**, **Hide token**, enable or disable user, **Save role** | Creates a named credential, hides its one-time displayed value, changes access, or updates a user's role on one group. |
| **Audit trail** · **Refresh**, **Newer**, **Older** | Reloads logged changes or pages through them. Inspect actor, target, time, group and applicable revision. |
| **Integrations** · **Pause**, **Resume**, **Configure investigation links**, **Save links**, **Download OCSF verification key** | Stops or resumes export to the selected destination, saves dashboard or SIEM links, or downloads the public key for validating signed OCSF exports. |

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

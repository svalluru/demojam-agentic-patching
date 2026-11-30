# Agentic CVE Patching

One console, three sides, the same shape on each: **find** a CVE, **assess** where it matters, **prepare** a checked
change, **run** it through an Automation Orchestrator (AO) workflow driving Ansible Automation Platform (AAP), with
**production behind a person**, then **verify** the result independently. The header toggle switches between them:

| Side | A CVE in… | Found by | The fix | Run by | Verified by |
|---|---|---|---|---|---|
| **[Infrastructure](#infrastructure)** | RHEL packages on hosts | Red Hat Insights (Lightspeed) | a dnf update, planned per host with a risk score (XGBoost) and patch history (RAG) | AO "RHEL CVE Remediation", AAP | `dnf updateinfo` on the host, then a health check and rollback route |
| **[Applications](#applications)** | Java libraries in apps on RHEL servers | a Red Hat Lightwell build arriving in Nexus | the jars swapped for the Lightwell build (or the app rebuilt from source), tested in a pod first | AO "App Patch v2", AAP, OpenShift Pipelines | the app's `/health` naming the new jars |
| **[Containers](#containers-red-hat-acs)** | Java libraries inside running container images | Red Hat Advanced Cluster Security (ACS) | the image rebuilt with the Lightwell jars, scanned (`roxctl`), signed (cosign), rolled out through GitOps (Argo CD) | AO "Container Patch", AAP, OpenShift Pipelines | ACS reporting the new image and component versions |

Infrastructure is built around a **Supervisor agent** and four specialist agents (below); Applications and
Containers use the same pattern with their own intake, impact and change agents. Every side has a **demo mode**
(staged data, nothing contacted) and a **live mode** (real endpoints, no fallback), a **Patch runs** history, a
presenter's guide, and a section in the **ROI report**.

> **New here?** Start with **[QUICKSTART.md](QUICKSTART.md)** — clone to running
> in about a minute, no cluster and no credentials.

```bash
./demo.sh            # staged data, no network          → see Demo mode
./demo.sh --live     # real endpoints, no fallback      → see Live mode
```

Both open <http://127.0.0.1:8788>.

## Contents

| | |
|---|---|
| [Architecture](#architecture) | The agents on each side, what is built here, what lives in Automation Orchestrator |
| [Demo mode](#demo-mode) | Run it with nothing installed. What is staged on each side, what is not real |
| [Live mode](#live-mode) | Prerequisites, one-command setup, and running it on your laptop or on the cluster |
| [Using the console](#using-the-console) | [Infrastructure](#infrastructure), [Applications](#applications), [Containers](#containers-red-hat-acs), the dashboard, the presenter's guide, the CLI |
| [Configuration](#configuration) | Every switch, and where it is set |
| [ROI report](#roi-report) | What is measured, what is assumed, and how the two are kept apart |
| [The learning loop](#the-learning-loop) | Agent 4 — feeding outcomes back to RAG and the model |
| [Design notes](#design-notes) | The decisions worth knowing before changing anything |
| [Deferred and known gaps](#deferred-and-known-gaps) | Differences from the diagram, by decision and by defect |
| [Repository layout](#repository-layout) | Where everything lives |

## Architecture

The console (`agentic-patching.py`, one Python process with no dependencies to install) serves the page and the API
for all three sides: `agentic-patching.py` for Infrastructure, `appv2.py` for Applications, `ctr.py` for Containers.
Everything that changes a machine, a repository or a cluster runs in an AO workflow driving AAP job templates; the
console decides, explains and follows, and never patches anything itself.

Each side below has its **live-mode component diagram**, the same drawing as the console's *How to run* panel (the
icon beside the book). The top row is the products the side calls, the bottom row its steps, and each numbered arrow
is one call, described under it. Red: a Red Hat product. Blue: an agent running in this console. Amber: where a
person decides. Grey: everything else. In demo mode every red and grey box is replaced by staged data.

### Infrastructure: the Supervisor and its agents

![architecture](multi-agent/architecture.jpg)

Common code pulls the CVE list and its affected hosts from Insights. For each
CVE, the **Supervisor** owns the control flow and the per-CVE state, and calls
four specialist agents in turn. The agents are stateless.

| | Agent | Does | State |
|---|---|---|---|
| — | Common code *(not an agent)* | CVE list and affected hosts | Done — Insights REST |
| 1 | cve-gather-info-agent | RAG history · scheduler · risk · patch plan | Done |
| 2 | Patching Agent | Triggers the AO workflow per host, approve/reject | Done |
| 3 | Communication Agent | PDF status report | Done as scoped — Slack/SNOW deferred |
| 4 | Results Agent | RAG record + risk-model training row | Done |

Steps 5–10 of the diagram (env gate, playbook, git, AAP sync, schedule,
remediation) are **not** in this repo. They are an Automation Orchestrator
workflow; agent 2 is a client of it, resolved by name from
`AO_WORKFLOW_NAME`.

The workflow in use is `RHEL CVE Remediation - Intelligent Patching - Demo
Jam`, derived from the lab's own: the AI triage agent is removed, because
the console's risk score already decides the route, and a verification step
is added after each remediation. A copy is committed at
[`ao-setup/demojam_lab_workflow.json`](ao-setup/demojam_lab_workflow.json).

**Components, live mode:** Red Hat Lightspeed (Insights) for the CVEs and hosts, the risk model (XGBoost on OpenShift
AI) and the patch-history store (Llama Stack over Milvus), Automation Orchestrator, AAP and the RHEL hosts.

![How to run, live mode: Infrastructure](docs/images/how-to-run-infrastructure.png)

### Applications: from a Nexus build to the servers

A Nexus poller notices a new `.rhlw-` build of a library version the apps run. The **intake** agent asks the Lightwell
API which CVEs that exact build fixes; the **impact** agent finds every app site running the version it replaces (the
app BOMs, `app-data/bom/`); the **playbook** agent drafts the change (an LLM draft, replaced by a template if it fails
the checks). **Run** starts one AO "App Patch v2" execution per site: commit to Gitea, a test in a pod on OpenShift
Pipelines (*Swap libraries* or *Rebuild from source*), the approval gate for live sites, then AAP swaps the jars on the
RHEL server and checks `/health`, rolling back on failure. Workflow: [`ao-setup/app_v2_workflow.json`](ao-setup/app_v2_workflow.json).

**Components, live mode:** Nexus (a proxy of Lightwell's repository), the Lightwell API, the app BOMs, an LLM, Gitea,
OpenShift Pipelines, Automation Orchestrator, AAP, the RHEL app servers and Mattermost.

![How to run, live mode: Applications](docs/images/how-to-run-applications.png)

### Containers: from ACS to a verified rollout

The same Lightwell builds, found by **ACS** inside running images. **Intake** asks ACS one targeted question per build
(never "scan every image"); **assess** turns the deployments running the image into the sites (env, replicas, risk,
window); **prepare** writes the change (every Lightwell build for the image in one rebuild, GitOps by digest) and
checks it. **Run** starts one AO "Container Patch" execution per deployment: commit to GitLab, one Tekton build
(Maven through Nexus, buildah, `roxctl image check`, cosign), the digest pinned in GitOps and synced by Argo CD, rollout
health, then ACS verifies the deployment runs every planned build; production waits for approval. Workflow:
[`ao-setup/ctr_workflow.json`](ao-setup/ctr_workflow.json).

**Components, live mode:** Nexus, Red Hat Advanced Cluster Security (Central and Sensor), GitLab (app repos and the
GitOps repo), OpenShift Pipelines (Tekton, `roxctl`, cosign), Automation Orchestrator, AAP, OpenShift GitOps (Argo CD),
the OpenShift namespaces running the apps, and Mattermost.

![How to run, live mode: Containers](docs/images/how-to-run-containers.png)

---

## Demo mode

The default. Shows the entire flow with no cluster, no `.env` and no network.

```bash
./demo.sh
```

**No endpoint is contacted** — not attempted and timed out, but never dialled.
Demo mode skips the reachability probe entirely and opens no socket, so the
flow cannot be slowed down or broken by a backend being down.

### What you get

Every step serves stored defaults from one file,
[`fallbacks.py`](fallbacks.py):

| Step | Real backend | Staged instead |
|---|---|---|
| C1 CVE list | Insights | 2 real CVEs with real CVSS |
| C2 affected hosts | Insights | 5 hosts for CVE-2024-3094, 2 for CVE-2024-1086 |
| 1 patch history | Llama Stack / Milvus | Canned per-host summaries |
| 3 risk score | XGBoost on OpenShift | Heuristic, gated at 55 rather than the model's 30 — the two are not on the same scale |
| 5–10 remediation | Automation Orchestrator | Simulated run, local to this console |

The two CVEs route differently on purpose, so one sitting covers both branches:

- **CVE-2024-3094** (CVSS 10.0) — all five hosts exceed the threshold and stop
  at the approval gate.
- **CVE-2024-1086** (CVSS 7.8) — both hosts fall below it and patch unattended.

**Applications** stages three Lightwell builds in place of Nexus, saved Lightwell and osv.dev answers, the app
inventory and its reasoning, and simulates the App Patch v2 run and the test in a pod, with one live site
(workflow-engine on edge-site-1) staged to fail its health check and roll back.

**Containers** answers ACS from fixtures shaped like its API (images, deployments, alerts) and simulates the
Container Patch run, gate included. The intake, the assessment and the change checks run for real on the fixtures.

### What is not real

**Nothing is ever patched.** A simulated run pauses at the approval gate and
resolves to `patched` or `rejected` inside this process, so the approval path
stays demonstrable — but no host is touched and the execution exists in no AO
instance.

**By default the page does not say any of this.** No banner, no `SIMULATED`
chips, no `(heuristic)` beside a risk score — a banner reading *running on
fallback data* is the thing a room fixates on. Nothing is suppressed, only
moved: every substitution is logged to `/tmp/demo-console.log`, named in the
agent trace on screen, and carried on the API as `degraded` / `source` /
`simulated`. Set `LABEL_SOURCES=1` to put the marks back on the page.

Simulated Infrastructure runs persist to `runs/simulated.json` so **Patch runs** survives a
restart. Delete that file to reset.

---

## Live mode

Real endpoints only, with **no fallback at any step**. An unreachable service
fails the run and names itself.

There is deliberately no third mode mixing real endpoints with stored defaults.
That combination produces the one artefact an operator must not be handed: a
patch plan that looks measured but is partly fabricated.

The steps below set up the **Infrastructure** side. Each of the other sides has its own live setup, which can live on
a different cluster: [Applications live setup](#live-setup) and [Containers live setup](#containers-live-setup). A
side whose settings are blank stays out of the way (Containers, for example, answers from fixtures until `ACS_URL` is
set).

### 1. Prerequisites

Two things are yours to prepare, because both are judgement calls about real
machines and credentials.

**A target host, from the lab.** The requirement is stricter than it looks:
one machine registered in the same Insights organisation as your
`LIGHTSPEED_*` credentials **and** reachable over SSH from AAP. Most hosts
satisfy one or the other, and the two halves can each look perfectly healthy
while never overlapping.

`./discover-hosts.py --write` answers it. It reads the AAP inventory, finds
each host in Insights, and writes `HOSTS_TAG` — the tag that selects exactly
those hosts — into `.env`. It says plainly when a host is in AAP but *not*
registered in your Insights organisation, which otherwise surfaces as a
confusing empty assessment, and it refuses to write a tag that also selects
other people's machines. `setup.sh` runs it for you when neither `HOSTS_TAG`
nor `HOSTS_FILTER` is set.

**Live mode will not assess without one of them.** With both empty the
console would ask which hosts in the whole Insights organisation a CVE
affects — in a shared lab, everyone's — so it refuses and says why.

This branch assumes the lab provides the hosts. Building one from scratch is
a different exercise and is not covered here.

Set `HOSTS_FILTER` to a **uuid**, not a name. Insights reports whatever a host
last called itself, which changes — patching one rebooted it and its display
name went from `node1` to the full FQDN. A uuid names one machine or none.

**Credentials in `.env`.** Quote any value containing a space — an unquoted one
breaks every script that sources it, with an error naming the wrong thing.

```bash
cp .env.example .env     # then edit
```

**`OCP_API_URL` is mandatory.** Every script that creates OpenShift objects
first checks that `oc` is logged in to exactly that cluster, and refuses —
before creating anything — if it is a different one, or if the value is
unset. `oc` acts on whichever cluster you last logged in to, from any
terminal, and with more than one lab that is easy to get wrong.

```
✗ oc is logged in to the wrong cluster
    logged in : https://api.cluster-kqn6x…:6443
    .env says : https://api.cluster-jrvvt…:6443
    run: oc login https://api.cluster-jrvvt…:6443   — nothing has been created
```

Set `NAMESPACE` to the one that already holds Milvus, Llama Stack and the risk
model. The scripts create it if it is missing, so a typo there does not fail —
it builds a second, empty stack.

### 2. Setup

```bash
./setup.sh --check       # preflight only — changes nothing
./setup.sh --dry-run     # show every stage without running it
./setup.sh               # do it
```

**Run `--check` first.** It answers in seconds the question that otherwise
costs a day — whether the target host is visible to both Insights *and* AAP —
and it names the `.env` line number when a value is unquoted.

`setup.sh` runs the stages in dependency order: OpenShift (Milvus, Llama Stack,
the risk model, the RAG ingest) → AAP objects → AO objects and workflow →
live-mode settings → a smoke test of one real assessment. Each stage is
idempotent, so re-running after a failure resumes rather than duplicates, and
`--skip-openshift` / `--skip-aap` / `--skip-ao` / `--skip-smoke` pick stages.

It also writes `LLAMA_STACK_URL`, `RISK_URL` and `VECTOR_DB_ID` back into
`.env`. That copy-paste is the step that silently goes stale — the vector store
id changes on every rebuild, and a stale one returns no hits with no error.

<details>
<summary>Running the stages individually instead</summary>

```bash
./rag-setup/deploy.sh                          # Milvus + Llama Stack
./rag-setup/ingest.py --route https://$ROUTE --dir ./rag-setup/data --ensure
./risk_score/openshift/deploy-risk-score.sh    # XGBoost model (rebuilds and rolls the pod when its sources change;
                                               #  logs each request: CVE, host, inputs, score)
./aap-setup/create-verify-template.sh          # our one AAP template
./ao-setup/create-ao-objects.sh                # AO credentials + integrations
./ao-setup/create-ao-workflow.sh               # the AO workflow, published
```

</details>

### Tearing it down

```bash
./cleanup.sh --dry-run        # show what would go, change nothing
./cleanup.sh                  # remove it — asks you to type the namespace
./cleanup.sh --keep-data      # keep the volumes: vector store, model cache
```

Removes what `setup.sh` and the console deploy created: the console, risk
model and RAG stack in `NAMESPACE`, the `CVE - Verify Patch` template, and
the AO workflow, credential and integration. It deletes each object by name
and never touches the lab's own templates, projects or workflows, anything
outside `NAMESPACE`, or `.env`. It makes the same cluster check as setup and
refuses on a mismatch.

The namespace itself is kept unless you pass `--delete-namespace`, since
deleting it removes everything inside, including anything that isn't ours.

### 3. Run it — two ways, same `.env`

| | |
|---|---|
| **Locally** | fastest to start and to restart, and nothing to rebuild between changes. Only you can reach it |
| **On OpenShift** | reachable by anyone with the URL, and the console sits beside the services it calls instead of crossing the internet to reach them |

Either way live mode behaves identically: real endpoints, no fallback at any
step, and a banner that stays on screen. That banner is not a source label —
it means the opposite, that nothing will be substituted and an unreachable
service fails the run outright, which someone needs to know before they
start.

#### Locally

```bash
./demo.sh --live
```

Opens <http://127.0.0.1:8788>. If `.env` is missing it is created from
`.env.example` and the console **refuses to start**, naming the keys that
matter. A blank key in live mode is not a step that degrades; it is a run
that cannot finish.

#### On OpenShift

```bash
oc login <api-url>
./console-app-ocp-setup/deploy.sh          # build, configure, deploy; prints the Route
```

No second copy of the configuration: it splits `.env` into a ConfigMap and a
Secret, and rewrites `LLAMA_STACK_URL` and `RISK_URL` to in-cluster Services
so the console stops going out to the router to reach a pod beside it. It
checks Llama Stack and the risk model are up before it starts, and deploys
neither — those are `rag-setup/` and `risk_score/openshift/`.

```bash
./console-app-ocp-setup/deploy.sh --config-only   # after editing .env — no rebuild
./console-app-ocp-setup/deploy.sh --delete
```

Two things to know before a demo.

**`--config-only` restarts the pod**, which is the point — a running process
does not pick up a changed ConfigMap, and one holding last week's
`VECTOR_DB_ID` looks healthy while returning no RAG hits. But the run state
lives in memory, so **a restart clears any assessment open in a browser**.
The page says so and asks for a fresh Assess rather than failing at the next
button. Do not redeploy mid-run.

**The console has no authentication.** The Route is reachable by anyone with
the URL and it can patch real machines. Acceptable in a lab; drop the Route
and use `oc port-forward` if it is not.

[console-app-ocp-setup/README.md](console-app-ocp-setup/README.md) covers the pod layout, the
timeout chain and what it does not deploy.

---

## Using the console

The header toggle, **Infrastructure | Applications | Containers**, picks the side; the URL follows it (`#apps-v2`,
`#containers`). The header icons are shared: the **dashboard** (tiles), the **presenter's guide** (book), **How to
run** (a flow diagram per side, live and demo), the **settings** (gear) and **Calculate ROI**. Each side keeps its
own run and its own **Patch runs** history. Applications and Containers save their run to `runs/` in live mode and
pick it up after a console restart; an Infrastructure assessment lives in memory (its runs are read back from AO).

### Infrastructure

Hit **Assess** on a CVE row, review the patch plan, then dispatch it.

**Known-exploited CVEs come first.** Insights flags a CVE `known_exploit` when Red Hat has evidence it is exploited in
the wild (the red **EXPLOIT** tag). Those are listed first, then the rest, each newest first, and paging runs across
both as one list. Insights cannot sort by the flag but can filter by it, so a page is two filtered queries (three after
the first page, which also counts the exploited ones). Assessing an exploited CVE adds a first plan note ("known to be
exploited in the wild … patch ahead of the window, and check the hosts for signs of compromise first"), and the
history summary for each review host is asked whether the host can be patched quickly and safely. The flag does not
change the risk score or the route.

**Find a CVE…** in the list header searches by id or description, server-side —
a live estate runs to thousands of CVEs over hundreds of pages, and filtering
the twenty on screen would report "nothing found" for almost all of them.
Results are cached per query, so clearing the box or returning to an earlier
search costs nothing.

**Tick the hosts to send.** With more than one host the table gains a
checkbox per row, all selected to begin with. Dispatch goes only to the ones
ticked, which is how you patch one machine and watch it before committing the
rest. Hosts left unticked stay on the table with no status, rather than
disappearing.

**The dispatch button is labelled from the selection** — *Patch N hosts* in
red when the press really does patch them unattended, *Send N for approval* in
black when every selected host will halt at the gate instead. Deselecting
every gated host turns it red; deselecting every ungated one turns it black.
The colour is the page's one safety signal, so it tracks what this press will
actually do rather than what the plan as a whole says.

Hosts on the approval branch show Approve / Reject, and once approved the row
tracks its execution through the remaining workflow nodes to *Patched*.

**A green run is not the same claim as a patched host.** The workflow's last
node goes back to the machine, runs `dnf updateinfo list --cve` and publishes
`patched` and `outstanding_advisories` as job artifacts; the console reads
them. When the execution exits cleanly and that node says the advisory is
still listed, the outcome is ***Not verified*** — its own tile and its own
badge, not a kind of *Failed*. Nothing failed, and an operator who reads it as
a failure goes looking for a stack trace that does not exist. A `dnf`
transaction can succeed without clearing the advisory, so inferring *patched*
from exit code 0 is a guess the console no longer makes. The correction only
runs one way: a run that failed is never talked back up to *Patched* by a
verify node that happened to find the advisory gone.

*Not verified* is the one terminal state with an action still attached, so the
row carries **Fix & retry**. It opens a panel with what the verify node found
and a field for each parameter the remediation playbook declares — drain
timeout, free-space pre-check, post-restart grace. The fields are pre-filled
from *that host's* patch history where the history prescribes something, and
from the playbook's own defaults where it does not. They are never filled from
a fleet default: a number the console invented, sitting under a heading that
says the history recommends it, would be the page lying about its own
provenance on the one screen built to catch exactly that. **Retry this host**
re-dispatches that host alone with the values on screen and merges the result
into the table in place, so the other rows keep their outcome and their order.
Only parameters that differ from the default reach the trigger payload, so an
ordinary dispatch sends byte for byte what it always sent.

**A patch that breaks the host is taken back out.** Before the remediation runs, the workflow's **Pre-patch
Checkpoint** (`aap-setup/playbooks/cve_checkpoint.yml`) records the dnf transaction, the running and default kernel,
and the enabled services that are running. After verify, the **Post-patch Health Check** (`cve_health_check.yml`)
requires each of those services still running and no newly failed units. A host that fails it takes the workflow's
health switch to **CVE - Rollback Patch** (`cve_rollback.yml`): the checkpoint's kernel back as the default boot
entry and a reboot into it if the patch rebooted the host (dnf will not remove the running kernel), then `dnf history
undo` of every transaction after the checkpoint, newest first, then the services started and checked again. The row
reads ***Rolled back*** (healthy again, and the CVE open again: the rollback undid the fix with whatever it broke) or
***Rollback failed*** (a person must restore it). **What happened** opens the health check's finding, the packages
put back, whether it rebooted, and the rollback job; **Patch again** re-dispatches the host once the cause is fixed.
Only enabled services count, because D-Bus-activated ones (rhsm) start on demand and are often down after a reboot.

If the **remediation job itself fails**, AO stops before its own rollback route (it has no on-failure edge). The row
then offers **Roll back this host**: the console launches CVE - Rollback Patch through the AAP API with the checkpoint
the run took. It is refused on a timed-out row (AO may still be working, and its own rollback would race this one)
and after a healthy health check (the patch was fine; a later step failed). While it runs the row reads *Rolling back*,
and a later refresh from AO never overwrites a hand rollback.

To show it on purpose, turn on **Force a health failure** (`INFRA_FORCE_FAIL`, Automation Orchestrator section of the
settings, test only). On the next dispatch one host (the first behind the gate, never one with its own staged
not-verified story) has its health check require a service that does not exist. Retries are never forced. Rollback
needs the old package versions still in the enabled repositories.

**Patch runs** lists past executions, read live from AO. **Details** on any
row opens that execution: its nodes, their status, and how long each took. A finished run's outcome is read from its
steps once (verify, health check, rollback, gate) and cached, so a rolled-back or not-verified run is not listed as
patched.

**Calculate ROI** is in the page header rather than on this view, because the
report covers every side of the console. It appears as soon as *any* side
has run something and opens a full-width destination; the toggle still
reads as the side you came from, and **Close** or `Esc` goes back to it.

**Elapsed is workflow time, not wall clock.** Any wait at the approval gate
is subtracted, because that measures how long an operator took to look at
the screen rather than anything the automation did — the same patch would
otherwise read 4m or 40m depending on when someone glanced at it. The wait
is still shown, against the approval node and as *Waited at gate*. Nodes on
the branch a run did not take are left out of the count, so a complete
approved run reads 7/7 rather than 7/11.

The Agent trace reports each workflow node as AO moves through it, with its
elapsed time, for both the dispatch and the post-approval run. A run sitting
at four minutes is normal or stuck depending on which node it is in, and a
progress bar cannot tell you which.

### Checking on the host itself

The console reports what Automation Orchestrator reports. Worth confirming on
the machine at least once, and worth doing in front of an audience, because
it is the only step nothing in this repo can fake.

**Before** — the advisory is listed, so the host is vulnerable:

```bash
sudo dnf updateinfo list --cve CVE-2026-64753
# RHSA-2026:39317 Low/Sec.  libxml2-2.9.13-14.el9_8.2.x86_64
```

**After** — empty output means no advisory is outstanding:

```bash
sudo dnf updateinfo list --cve CVE-2026-64753   # silence is the pass
rpm -q --last libxml2 | head -1                 # installed just now
uptime                                          # rebooted, if the kernel moved
```

Two things about that check. **Empty output is the success case**, which
reads oddly the first time — there is no cheerful message, the advisory
simply stops being listed. And it is local, so it answers immediately
rather than waiting on an upload being re-evaluated by Insights, which lags
by ten to thirty minutes.

This is exactly what the workflow's own Verify Patch step runs, so the
console's verdict and your terminal are answering the same question the
same way.

**A second host makes it conclusive.** Run it on one you did not patch:

```bash
# node2, patched            → silence
# node3, same CVE, untouched → RHSA-2026:39317 still listed
```

Same advisory, same inventory, and only the host you targeted changed.

To check what Insights thinks, rather than the host:

```bash
sudo insights-client --status      # registered, and when it last reported
sudo insights-client               # force an upload if you do not want to wait
```

### The left panel

The right frame moves between the plan, the run history and the ROI report. The
left one stays, so it carries what you need regardless of which is up.

| | |
|---|---|
| **State chip** | One word beside the heading — *Assessing*, *Needs review*, *5 at the gate*, *Patching*, *Complete*, *Failed*. It has to make sense on its own once the right frame has moved on. |
| **Agent architecture** | The diagram above, drawn live: who is in the system, and which of them have talked to which so far in this run. |
| **Agent trace** | Every supervisor↔agent hop, numbered, with elapsed seconds off the events' own clock. |

A box that has been called goes black; the rest stay grey, so the picture starts
as the whole system and fills in with the part this CVE actually used. Agents 3
and 4 are dashed and stay dashed — leaving them off would make the diagram claim
a system smaller than the design. The hop happening right now is drawn solid
with the dashes flowing from caller to callee: the only place the console shows
direction *as it happens* rather than after the fact.

**Every lit edge is a logged hop.** The diagram reads `state.events`, the same
list the trace prints, so it cannot draw a conversation that did not take place.
One edge is derived — Patching → Automation Orchestrator, lit from the patch result
existing, because AO is the only backing service the Supervisor does not trace a
hop to.

Red nodes need `LABEL_SOURCES=1`. A node turns black either way, so the picture
animates identically whether the call was answered or substituted.

### Settings panel

The gear in the top right opens every switch below, grouped, with its built-in
default shown until something overrides it. A row is chipped `changed` when
this panel set it — the one state worth seeing, because it is process-local
and will not survive a restart. Where a value came from otherwise, `.env` or
the built-in default, is on hover over the setting's key.

Changes take effect on the next assessment and are **in-memory only** — they are
lost on restart, and `.env` stays the durable place. The two passwords are
write-only: the panel never reads them back, and leaving one blank keeps the
current value. `CONSOLE_HOST` / `CONSOLE_PORT` are shown but not editable; the
socket is already open by the time the panel can reach the process.

### Applications

The second option on the header toggle, **Infrastructure | Applications | Containers**. (An earlier Applications side, a
dependency scanner that clones a repository and rebuilds it, is hidden from the UI; its code is still in `lightwell/`
and `appv2.py` is the side shown. Code and API paths keep the name *v2*: `appv2.py`, `/api/v2/…`, the AO workflow
"App Patch v2".) It starts from the other end: a Lightwell build lands in Nexus, and the console patches the
servers already running the version it replaces. It runs on your laptop in live mode (see *Live setup*) and reaches
the lab through `.env`. **How to run** (the flow icon in the header) has an Applications tab with the numbered
diagram; this is the same thing in text.

```
 Lightwell ──▶ Nexus proxy ──poller──▶ 1 Intake ──▶ 2 Impact ──▶ 3 Playbook ──▶ you press Run
 (packages.     lightwell-              agent        agent         agent (LLM)
  redhat.com)   remediated              │            │             │
                                        Lightwell    app BOMs      checks, else template
                                        advisories

 AO workflow "App Patch v2", one run per server:
   4 Commit to Gitea ──▶ Test in a pod ──▶ route ──LAB──────────────────▶ 6 Sync & Run ──▶ Verify ──▶ 7 Report ──▶ 8 Results
     every jar checked     (AAP → OCP              └─LIVE─▶ 5 Approval ─▶    (AAP)           (playbook)  (PDF)        (BOM + history)
     + playbook commit      Pipelines)                      (this console)
```

1. **Intake.** The console's poller (`NEXUS_EVENTS=poller`, every
   `NEXUS_POLL_SECONDS`) asks Nexus for new `.rhlw-` builds of the versions the
   BOMs run. A console deployed in the cluster can take Nexus's webhook instead
   (`POST /api/v2/webhook`, signed with `NEXUS_WEBHOOK_SECRET`). The CVEs come
   from the Lightwell advisories API for that exact build; a build no advisory
   names is kept out of Incoming fixes.
2. **Impact.** The app BOMs (`app-data/bom/*.json`) say which apps, on
   which servers, run the upstream version the build replaces. Exact match
   only, plus one opt-in: an app on an older version of the same major line is offered the build as a **version
   change** (a Version change chip, unticked by default). Other majors, and newer versions, are left alone with
   the reason.
   Each app and server gets a **Reasoning** line: the agent searches the app
   history store (`APP_VECTOR_DB_ID`, from `app-data/history/`) for past
   changes to that app on that server, and the LLM writes one line per row. A
   row with no history says so. An app whose BOM has a `context` block
   (today workflow-engine: who uses it, what it depends on, what a restart
   disrupts, each site's network elements and change window) gets three
   sentences instead: who is affected and how, what to check first, and go now
   or wait, using the change window as it stands when you press Assess and the
   other apps on the same server. The column is **Impact & history**: every row with context or history has a **Show more** link with three groups: Impact (the service map), Patch history on this site (each past change with a result badge) and Issues faced (the lessons from rollbacks, skips and degraded changes). The
   history store also holds its service map (`app-data/history/*-NOTE.md`).
   The LLM also writes a short note for the reviewer. **Untick rows** to leave them out of the run; they are recorded
   as not selected, and Prod still waits for approval.
3. **Playbook.** The LLM drafts it, and `check_playbook()` decides whether the
   draft can be used: a play for `{{ target_hosts }}` with `become`, every
   path, jar name and checksum variable exactly as the system set them,
   allowed modules only (no shell, command or raw), a pinned sha256 download,
   a health check, and a `rescue` that changes nothing on the server but hands
   the failure to the workflow's rollback route (`outcome: failed` and
   `rollback_json`). A draft that fails any of these is
   replaced by the checked template, and the page says which check failed.
4. **Commit** (AO, job `App Patch v2 - Commit to Gitea`). Every jar in the
   change is downloaded through Nexus and checked: Lightwell builds with cosign
   against Red Hat's PNC key, upstream releases against Maven Central's sha1.
   Only then is the playbook committed to Gitea, through Gitea's contents API.
   **Test in a pod** (AO, job `App Patch v2 - Test in a Pod`) follows: OpenShift
   Pipelines builds the app with the whole change and checks `/health` (see
   *Build and test* below). A failed test is reported, not raised: the
   workflow's test switch sends it to a Mattermost card and no site is touched.
   The checksums it verified are what Sync & Run pins to.
5. **Approval** (Prod only). The run stops at the AO gate, and the console shows
   the exact commit being approved. QA goes straight through.
6. **Sync & Run** (AO, job `App Patch v2 - Sync and Run`). AAP syncs the Gitea
   project and runs `app_v2_run.yml`, which refuses any playbook whose sha256
   is not the approved one. With **Swap libraries** the playbook downloads the
   jars from Nexus pinned to the verified checksums and swaps them; with
   **Rebuild from source** it downloads the bundle the pipeline built (Nexus
   `maven-releases`, pinned) and replaces the lib folder. Either way it backs
   up, restarts the service once and checks health. On a failure it leaves the
   backup in place and reports `outcome: failed`.
   **Rollback route.** AO has no "on failure" edge, so an outcome switch after
   the run reads that report: a failed site goes to `App Patch v2 - Rollback`,
   which restores the backup (each old jar, or the whole lib folder), restarts
   and checks `/health` on the original jars. To see it on purpose, turn on
   **Force a failure** (`APPV2_FORCE_FAIL`, test only) in the gear panel before
   **Prepare remediation**: the verify step then asks a path the app does not
   serve, the site fails after the swap, and the workflow rolls it back.
7. **Notify** (AO and agent 4). Every route ends in a Mattermost card through
   `App Patch v2 - Notify Mattermost` (patched, rolled back, or pod test
   failed), on the lab's channel with the lab's `Mattermost` credential. And a
   PDF per run for the change board: the fix and its
   CVEs, each site's outcome, the commit and provenance. Linked from the
   Report card under the table; files in `REPORTS_DIR` (default `reports/`).
8. **Results** (agent 5). An app's BOM moves to the new version only when
   every one of its selected sites was patched, and each site's outcome is
   written as a record into the app history store, so the next run's
   Impact & history column reads it. Shown in the Feedback card.

**Four checks between an LLM-written playbook and a host**: the playbook
checks (step 3), provenance and sha1 before commit (step 4), the test in a pod,
and the runner's sha256 (step 6). The console never touches git or a server;
the AO workflow does.

**Cancel run** (the header button while a run is going or waiting for
approval, `POST /api/v2/cancel`) stops the run's AO executions, any App Patch
v2 job still running in AAP, and its PipelineRuns, then reads each site the
playbook may have reached (lib, backup, service) and says whether it is
untouched, fully patched or half changed, with the commands to put it back.

**The four views** in the right frame: **Incoming fixes** (builds that have
arrived in Nexus and that a Lightwell advisory names; Assess one to open its
run page, with **1 · Sites** and **2 · Change list**), **Telco estate** (below), **Lightwell catalog** (remediated builds Lightwell
publishes; "Only builds my apps need" asks Lightwell per library version in
the BOMs, unticked it pages through the whole catalog; **SBOM · app** exports
that app's BOM as CycloneDX 1.5, `/api/v2/sbom?app=`, to upload to
[Lightwell Lens](https://console.redhat.com/lightwell/lens), Red Hat's own
coverage view, which has no public API to call; **Assess** refuses while the run on screen has a site waiting at the
approval gate or still in flight, and says which, so a new assessment never takes those Approve / Reject buttons
off the page; **Cancel** on the run page drops a run that has not been sent to any site yet, at any step before
**Run**: assessing, assessed, preparing or prepared, and nothing is undone because nothing ran; a step still working
finishes and is then dropped), and **Runs** (every
finished run, newest first; open one to see it as the reviewer did). The left
column draws the agent architecture, lit from the run's trace: which agent is
calling which service, on OpenShift AI or Ansible Automation Platform.

**Demo mode** stages all of it, with real Lightwell builds from Lightwell's public demo repository
(`spring-webmvc 5.3.18.rhlw-00010`, `json 20220320.0.0.rhlw-00003`, `json-path 2.8.0.rhlw-00001`) and one live
site, `workflow-engine` on edge-site-1, that fails its health check and is rolled back. Code: `appv2.py`; tests:
`python3 -m unittest discover -s tests`.

#### osv.dev packages, several jars per change, and the test in a pod

**Include osv.dev packages** (setting `APPV2_OSV`, off by default). Assess then also asks osv.dev about every
Maven library the affected apps run (v1's scanner client, `lightwell/scanner/osv.py`; demo mode reads its saved
answers in `lightwell/demo/osv.json`) and lists what is open, minus what a Lightwell build fixes, in the run's
**2 · Change list**: one group per app, the fix itself locked in, the other libraries tickable. Source chips choose
where a fix may come from (**Lightwell** = same version, **Another build** = a Lightwell build of a newer version on
the same major line, **OSV** = the lowest upstream release that clears every advisory). An upstream fix never crosses
a major version: that is a code change, and the row shows as left open. **Download plan (PDF)** saves the run's plan, laid out as a PDF for the change board (one section per app, the shape of
Applications v1's remediation plan, `/api/v2/plan/preview`).

| Row | When | Offered |
|---|---|---|
| Lightwell build | Lightwell has a build of the same version | yes: Red Hat provenance, no version change |
| Lightwell · version change | Lightwell has no build of this version but has one of a newer version on the same major line (`/package_versions`) | yes, as an option beside the upstream fix: the row's selector picks one. Upstream is the default when it is a patch release on the same minor line |
| Upstream fix | no Lightwell build; the lowest release that clears every advisory is on the same major line | yes: from Nexus's `maven-central` proxy, checked against Maven Central's sha1 |
| Major upgrade | the fix is only in a new major version | no: a code change, shown greyed with the reason |
| Still open | the fix being applied leaves advisories open on its own library | no: information |

Each row has a Reasoning line from the app history store and the LLM: TAKE or SKIP and why, up to 100 words
(`REASONING_WORDS` in `appv2.py`); the cell shows the start and the red arrow opens the rest. Ticked rows (before **Prepare remediation**)
join that app's change: one playbook per app, one backup, one restart, one health check and one rollback route. The
commit job checks each jar (cosign for Lightwell builds, sha1 for upstream ones).

#### Build and test: Swap libraries or Rebuild from source

The Change list's **Build and test** choice decides how the change is tested and what the sites get. Either way AO's
second node, job template **App Patch v2 - Test in a Pod**, starts one PipelineRun per app per run,
`app-v2-<app>-<run>` (`pipelines-setup/pipeline.yaml`), through the Kubernetes API.

| | Swap libraries (default) | Rebuild from source |
|---|---|---|
| Pipeline | `app-v2-test`: fetch every jar the app runs with the change applied, checked; buildah the image; start it and check `/health` reports each new jar | `app-v2-build`: clone the app's Gitea repo (BOM `repo`); apply the changes to pom.xml with `apply_dependency_changes.py` (Applications v1's); `mvn package` through the Nexus proxies; upload the bundle to Nexus `maven-releases`; buildah; `/health` |
| Sites get | the jar swap | the app as Maven built it (the whole resolved lib folder, pinned to the bundle's sha256) |
| Source | unchanged | branch `fix/<run>` pushed with the pom.xml change (not merged); earlier write-backs are carried into it |
| Needs | nothing more | `create-app-v2-objects.py --seed-repos` (Gitea repos `app-<app>` from `app_source.py`) |

Both re-query osv.dev for the final jar set, and the job commits an SBOM of the tested jars beside the playbook in
Gitea. The run page shows the PipelineRun's tasks live (fetch · build · health, or clone · update-pom · package ·
build · health; `GET /api/v2/pipeline`), with a link to it in the OpenShift console. A failed test stops that site's
run before anything is changed.

**On the current lab the image build and the health check are switched off.** The lab is a single node short of
ephemeral storage, and the buildah and sidecar pods were evicted. In `pipelines-setup/pipeline.yaml` both tasks stay
in the file, commented out under a *DISABLED ON THIS LAB* banner, and the Pipelines carry an
`app-v2/skipped-tasks: build,health` annotation; the task strip shows them as skipped (⊘). `fetch` (or `package`)
still verifies every jar for real, and then reports the outcome by a stated, **simulated** rule so both routes can be
shown: a change of Lightwell builds only passes; a change that includes an upstream jar is reported as failing to
start (the test-failed card, no site touched). The result says *simulated* in the task log, the test card, the
site's status and the report. To turn the real test back on: uncomment the two tasks and their results, drop the
annotation, and run `pipelines-setup/deploy.sh`.

First verified end to end on 2026-11-09, with the libraries the estate ran then (a Lightwell zookeeper build plus an
upstream mina-core): the pod test passed, and node1 was healthy on both jars; node3 was untouched.

#### The telco scenario

The estate is a telco's, and the story is *a fix for the orchestrator's northbound REST API reaches the network*:
Lightwell publishes `spring-webmvc 5.3.18.rhlw-00010`, nine CVEs fixed on the Spring 5.3.18 the NFV orchestrator
serves its REST API with (the order portal and service assurance call it), with no move to Spring 6. Its sibling
builds, `spring-expression` and `spring-core 5.3.18.rhlw-00010`, show in the Change list beside it. On the IT side,
inventory-service's JSON and XML parsers (`org.json`, `json-path`, `woodstox-core`) have Lightwell builds of the
exact versions it runs.

**Where the builds come from.** Every Lightwell build in the scenario is in Lightwell's **public demo repository**,
`https://packages.redhat.com/lightwell/public-lightwell-demo/java/remediated/` (in the Lightwell console under
*Demo*, `java-remediated-demo`): six packages, readable without credentials, each jar with its
`.provenance.sigstore.json`. Nexus proxies it as `lightwell-demo-remediated`. The CVEs each build fixes still come
from the Lightwell API (`/advisories`), which needs the console's service account.

| Package | Version the apps run | Lightwell build | CVEs fixed |
|---|---|---|---|
| org.springframework:spring-webmvc | 5.3.18 | 5.3.18.rhlw-00010 | 9 (CVE-2023-20860, CVE-2024-38816, CVE-2024-38819, …) |
| org.springframework:spring-expression | 5.3.18 | 5.3.18.rhlw-00010 | 7 (CVE-2023-20861, CVE-2023-20863, CVE-2024-38808, …) |
| org.springframework:spring-core | 5.3.18 | 5.3.18.rhlw-00010 | CVE-2025-41249 |
| org.json:json | 20220320 | 20220320.0.0.rhlw-00003 | CVE-2022-45688 |
| com.jayway.jsonpath:json-path | 2.8.0 | 2.8.0.rhlw-00001 | CVE-2023-51074 |
| com.fasterxml.woodstox:woodstox-core | 6.0.3 | 6.0.3.rhlw-00001 | CVE-2022-40152 |

org.json is published as `20220320` on Maven Central and numbered `20220320.0.0` by Lightwell. The console treats
the two as the same version (an exact match, not a version change), asks Lightwell with the padded number, and keeps
the jar names apart (`json-20220320.jar` is swapped for `json-20220320.0.0.rhlw-00003.jar`). Because org.json numbers
releases by date, another release (20211205, 20231013) reads as a different major version: it is listed, not offered.

| Term | Meaning |
|---|---|
| App | The software: one BOM in `app-data/bom/` |
| Domain | The telco area it belongs to (NFVO / MANO, OSS – Inventory, BSS – Charging, 5G Core, O-RAN RIC…); a label and the estate grouping |
| Site | Where a copy runs (lab, edge-site-1, core-dc-1). Shown instead of the server name |
| LAB / LIVE | The env underneath (qa / prod). LAB is patched automatically and goes first; LIVE waits for approval |

| App | Domain | Libraries | Live sites |
|---|---|---|---|
| workflow-engine | NFVO / MANO | spring-webmvc, spring-expression, spring-core 5.3.18 | node1 lab, node2 edge-site-1, node3 core-dc-1 |
| inventory-service | OSS – Inventory | org.json 20220320, json-path 2.8.0, woodstox-core 6.0.3 | node1 lab, node3 core-dc-1 |
| analytics-agent | O-RAN Near-RT RIC | Python only: not covered by Lightwell yet | none |
| customer-portal | Self-care API gateway | npm only: not covered | none |

Demo mode reads the same BOM files, so its apps, domains, sites and versions
match live mode exactly. Lightwell today is Java-led (about 1,000 remediated Maven
packages, 7 Python, no npm), so impact ignores non-Maven dependencies and the
estate shows them as not covered.

**Telco estate** is two frames, Network then IT/OSS/BSS, always sorted by **App severity** (CRITICAL, HIGH,
MEDIUM, LOW). Per app (name, then domain): the Java/Python/JS mix (from the BOM's `languages`), the Lightwell fixes
for the exact versions it runs, the App severity, and an **Impact** note on what is critical, how
patching affects the current setup and what else to watch (`GET /api/v2/estate`). The tab answers at once with
rule-based notes while the app history and the LLM write the reasoning in the background (animated dots), and keeps
the answer on disk (`runs/appv2-estate-reasoning.json`) until the facts change. A lab that does not answer is
reported within seconds.

**How to run** lists the Lightwell APIs the code calls (the SSO token, `/advisories`, `/package_versions`, and the
Maven repository Nexus proxies), what each is for and where in the code.

#### Where things live

| What | Where |
|---|---|
| Console side: intake, impact, playbook agent, AO dispatch | `appv2.py`, routes `/api/v2/*` in `agentic-patching.py` |
| Commit and deploy playbooks | this repo, `aap-setup/playbooks/`. AAP project **App Patch v2 - Setup Playbooks** reads them from GitHub (`PROJECT_BRANCH_V2`, default `infra-app-agentic-patching`), so push before running setup |
| Generated playbooks and the runner | lab Gitea `lab-user/app_v2_playbooks`, AAP project **App Patch v2 Playbooks**. Written by the workflow, never by hand |
| AO workflow | `ao-setup/app_v2_workflow.json` |
| Nexus | `nexus-setup/` (`deploy.sh`, `configure.py`). Built bundles (Rebuild from source) in `maven-releases/com/lab/appv2/` |
| Pipelines (test in a pod) | `pipelines-setup/` (`deploy.sh`, `pipeline.yaml`: `app-v2-test`, `app-v2-build`) |
| App source repos | lab Gitea `lab-user/app-<app>`, rendered from the BOMs by `app_source.py`, seeded by `create-app-v2-objects.py --seed-repos` |
| App inventory | `app-data/bom/`: the telco apps above. `create-app-v2-objects.py --deploy-sample` deploys each one that has servers, with its jars and `/health` probes taken from the BOM. Not under `rag-setup/data/`, which is ingested into the infra history store |
| App history (synthetic) | `app-data/history/*.md`, telco records marked SYNTHETIC. Ingested into its own store (`APP_VECTOR_DB_ID`, created by `setup.sh`, rebuilt by the console if a Llama Stack restart breaks it); live runs add their own records |
| Run reports | `REPORTS_DIR` (default `reports/`), served by `/api/report?file=` |

#### Live setup

On a fresh lab, in this order. Each step is idempotent.

```bash
./setup.sh --skip-aap --skip-ao --skip-smoke      # RAG (both history stores) + risk model, if not done yet
./ao-setup/create-ao-objects.sh                   # AO credential + integration for AAP
./nexus-setup/deploy.sh                           # Nexus, the lightwell-demo-remediated proxy (writes NEXUS_* to .env)
git push                                          # AAP reads the v2 setup playbooks from GitHub
./pipelines-setup/deploy.sh                       # OpenShift Pipelines, app-v2-test + app-v2-build, the AAP token
./aap-setup/create-app-v2-objects.py --deploy-sample --seed-repos
#   projects, templates (Commit, Test in a Pod, Sync and Run, Seed App Repos), the apps on node1-3 (jars the BOM does
#   not list are removed from lib first), the Gitea repos. Then Re-read versions from hosts in the console
DEF_FILE=ao-setup/app_v2_workflow.json WF_NAME="App Patch v2" ./ao-setup/create-ao-workflow.sh

# The console, on your laptop, in live mode:
SSL_CERT_FILE=/etc/ssl/cert.pem MODE=live NEXUS_EVENTS=poller APPV2_OSV=true ./agentic-patching.py serve
```

`console-app-ocp-setup/deploy.sh` can still put the console in the cluster (it then takes the Nexus webhook instead
of polling); it is optional.

`.env` needs, beyond the infra keys:

| Key | Notes |
|---|---|
| `LIGHTWELL_CLIENT_ID` / `_SECRET` | Console service account in a User Access group with **Repositories viewer**. Needed for the demo repository too: the CVEs each build fixes and the catalog come from the API. Without it the CVEs are not itemised |
| `LIGHTWELL_REGISTRY_USER` / `_TOKEN` | **Not needed for the public demo repository** (commented out in `.env.example`). Only for the full Lightwell repository: set `LIGHTWELL_REMOTE=https://packages.redhat.com/lightwell/java/remediated/` and `NEXUS_REPOSITORY=lightwell-remediated`, uncomment these, and rerun `nexus-setup/deploy.sh`; Nexus then proxies with the registry service account. Applications v1 (`create-app-patch-objects.py`) still needs them. **Single-quote the user**: it contains a `\|` |
| `LIGHTWELL_REMOTE`, `NEXUS_REPOSITORY` | The Lightwell Maven repository Nexus proxies and the proxy's name. Defaults: the public demo repository, `lightwell-demo-remediated` |
| `NEXUS_ACCEPT_EULA=true` | Nexus Community Edition serves nothing until its EULA is accepted; deploy.sh accepts it only with this set |
| `TARGET_INVENTORY`, `MACHINE_CREDENTIAL` | The AAP inventory and machine credential for the app servers (`Workshop Inventory` / `Workshop Credential` on the current lab) |
| `NEXUS_URL`, `NEXUS_ADMIN_PASSWORD`, `NEXUS_WEBHOOK_SECRET` | Written by `nexus-setup/deploy.sh` |
| `APPV2_PIPELINE_TOKEN`, `APPV2_PIPELINE_NAMESPACE` | Written by `pipelines-setup/deploy.sh`: the `app-v2-runner` service account AAP starts PipelineRuns with |
| `APPV2_OSV` | `true` to list osv.dev packages at Assess (also in Settings) |
| `NEXUS_EVENTS=poller`, `NEXUS_POLL_SECONDS` | A console on a laptop cannot receive Nexus's webhook: the poller records events |
| `NEXUS_CENTRAL_REPOSITORY` | Nexus's Maven Central proxy for upstream jars (default `maven-central`) |
| `APPV2_PIPELINE_API_URL`, `OCP_CONSOLE_URL` | Optional: the cluster API the console reads PipelineRuns from (default `OCP_API_URL`), and the web console for the PipelineRun link |
| `SSL_CERT_FILE=/etc/ssl/cert.pem` | macOS with python.org Python, which has no CA bundle |

No Gitea token is needed: the setup reuses the lab's **Gitea API** credential
(from `CVE - Fetch and Commit`) for the commit job, and the lab's Gitea
source-control credential for the project. Neither is edited.

#### Checking it works

```bash
# The inbox: the poller's events (within NEXUS_POLL_SECONDS), with their CVEs.
curl -s http://localhost:8788/api/v2/events
```

Then in the console: Applications → the event → **Assess** → review **1 · Sites** and **2 · Change list**, pick
**Swap libraries** or **Rebuild from source** → **Prepare remediation** → **Run on N of M** → the test in a pod runs
(its tasks shown live) → the lab site (node1) is patched without a gate; edge-site-1 and core-dc-1 wait for
**Approve**. On a server, `curl localhost:8090/health` (workflow-engine;
8091 is inventory-service) names the jar each probed library is found in: spring-webmvc
reads `spring-webmvc-5.3.18.rhlw-00010.jar` once patched.

To make the poller see a fix without waiting, or to replay one, `./nexus-setup/send-event.py org.springframework
spring-webmvc 5.3.18.rhlw-00010` asks Nexus for the jar (so it caches it) and posts the signed webhook the console
takes.

First verified end to end on 2026-11-05: node1 patched and healthy on the
Lightwell build, Prod held at the gate, provenance verified, commit
`dc522fd` in Gitea.

#### Runtime data, one lab at a time

The console keeps what it learns at run time under `runs/` (the Applications run, the inbox of incoming fixes, the
per-site version write-backs, the run history, the Nexus poller's memory of builds it has seen, simulated infra runs)
and its learning records under `rag-setup/data/runs/`. All of it describes one lab. Carried to the next lab it
misleads: old incoming fixes, a poller that never asks the new Nexus about builds it has "seen", write-backs saying
apps are patched on servers that never were, and old hosts summarised as this lab's history.

- **Tagged with the lab.** At startup in live mode the console compares the lab (the cluster API host from
  `OCP_API_URL`) with `runs/lab.json`. On a different lab it **moves** `runs/` and `rag-setup/data/runs/` to
  `runs/archive/<old lab>-<time>/` (nothing is deleted) and starts clean. The first start with this check only
  writes the tag; `./agentic-patching.py archive-runs` (with the console stopped) archives by hand.
- **Simulated runs never become history.** Their records are kept, but `ingest.py` skips them (the
  `NOTE: simulated run` marker), the Applications history store does not get them, and lifetime ROI counts only
  real runs in live mode.
- **Versions are per site.** A patched site records its new version (`app|host|group:artifact`); the app's own
  version moves only when every site has it, so a site left out of a run (core-dc-1) is still offered the fix.
  **Re-read versions from hosts** (Telco estate view) asks every app server's `/health` which jars it loaded,
  through an AAP ad-hoc command on `TARGET_INVENTORY`, and resets the record to what the servers actually run: use
  it after anything else changed a server (a redeploy of the samples, a manual revert).
- **Stale gates.** An infra run still waiting at its approval gate after `STALE_GATE_HOURS` (24) is listed as
  *Stale (gate expired)*: its workflow is gone in AO, so nothing can answer it.

#### When it goes wrong

| Symptom | Cause |
|---|---|
| Nexus answers 404 "Repository not found" for `lightwell-demo-remediated` | Nexus restarted while `packages.redhat.com` did not resolve, so it refused to load the proxy (log: "Failed to restore repository … Proxy URL blocked: Failed to resolve host"). The webhook goes with it. `oc rollout restart deploy/nexus` once DNS works |
| Nexus returns 403 for everything, even to admin | The Community Edition EULA is not accepted. Set `NEXUS_ACCEPT_EULA=true` and rerun `nexus-setup/deploy.sh` |
| A setup script fails reading `.env` | `LIGHTWELL_REGISTRY_USER` (only set for the full repository) is not single-quoted; the shell reads its `\|` as a pipe |
| `configure.py` stops: "LIGHTWELL_REGISTRY_USER and LIGHTWELL_REGISTRY_TOKEN must be set" | `LIGHTWELL_REMOTE` points at the full Lightwell repository, which needs the registry account. Unset it to use the public demo repository |
| Live mode on a Mac: `CERTIFICATE_VERIFY_FAILED` | python.org Python has no CA bundle. Start the console with `SSL_CERT_FILE=/etc/ssl/cert.pem` |
| Webhook answers 401 (a console in the cluster) | The console's `NEXUS_WEBHOOK_SECRET` differs from Nexus's; run `console-app-ocp-setup/deploy.sh --config-only` after `nexus-setup/deploy.sh` |
| Webhook answers 503 (live) | `NEXUS_WEBHOOK_SECRET` is not set, so no webhook is trusted |
| No webhook at all | This Nexus has no capabilities API; `configure.py` prints the manual steps. Or set `NEXUS_POLL_SECONDS=300` and `NEXUS_EVENTS=poller` |
| The page says "The LLM draft failed: …. Used the template." | Working as intended: the draft broke a check (the live LLM has dropped the play header). The template is the same playbook, checked |
| Commit job fails at "Verify the build's SLSA provenance" | The build or its bundle does not verify; nothing is committed. Needs cosign 3, which the job downloads, pinned by checksum |
| Sync and Run fails "is not the approved playbook" | The file in Gitea changed after the commit; the runner will not run it |
| AO rejects the workflow import: approval "missing a connection from the 'Approved' branch" | The edge out of an approval node needs `"from_port": "approved"` |
| "Red Hat SSO: … CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate" (estate, Lightwell) | Python from python.org on macOS does not read the system certificate store. The console now picks a CA bundle itself when `SSL_CERT_FILE` is not set (certifi, else `/etc/ssl/cert.pem`, else the RHEL bundle) and names it in its startup log (`ca bundle`). Set `SSL_CERT_FILE` to use a different one |
| Reasoning says "No history found" once after a lab restart | Llama Stack (0.7.1) does not re-attach its existing vector stores to Milvus when it restarts: they stay listed but search finds nothing. The console heals this itself: it checks both history stores at startup and whenever a search comes back empty or "not found", rebuilds a broken one from `rag-setup/data` or `app-data/history` (`ingest.py`'s `ensure()`), switches to the new id and writes it to `.env`. The next assessment has its history back |
| Rebuild from source is greyed out: "no Gitea repository for …" | The app's BOM has no `repo`, or `create-app-v2-objects.py --seed-repos` has not run |
| The test strip says "no cluster access configured (APPV2_PIPELINE_TOKEN)" | Run `pipelines-setup/deploy.sh`, then restart the console |
| AAP jobs or the pod test are evicted; DiskPressure on the node | The lab is one node with little disk headroom. PipelineRuns are never pruned (they are shown in the demo; `pipelines-setup/deploy.sh` sets `operator.tekton.dev/prune.skip`), so delete old ones by hand when you no longer need them; prune unused images on the node |
| Test in a pod fails "parameters have mismatching types" | A PipelineRun param arrived as an object. `app_v2_test_pod.yml` builds the body in one expression so they stay strings; keep it that way |

### Containers (Red Hat ACS)

The third side of the toggle (`#containers`, code in `ctr.py`) takes a CVE in a running container image from finding
to a verified rollout, the same way the other two sides do. It is live
end to end: ACS for intake and verification, AO "Container Patch" and eight AAP templates for the run, OpenShift
Pipelines for the build, GitLab and Argo CD for the rollout.

1. **Fixes for running images.** Intake never polls every image:
   - **Lightwell builds:** each build in the Applications inbox becomes one targeted ACS query across every cluster on
     that Central, asked under both names ACS uses for a jar (`group:artifact` with Maven metadata, else `artifact`),
     then confirmed by exact name and version (ACS search is fuzzy). `CTR_NAMESPACES` limits the scope.
   - **Base image:** a narrow reconcile query (`Fixable:true`, capped by `CTR_RECONCILE_LIMIT`) finds OS packages a
     newer UBI fixes.
   - **ACS policy:** violations ACS pushes to `POST /api/ctr/webhook` through a generic-webhook notifier, with the
     header `X-Console-Token: $CTR_WEBHOOK_TOKEN`.
   - **Group by app** (checkbox, remembered in the browser) shows one row per image with every fix as a chip and one
     Assess; the base-image fix is still assessed on its own.
2. **Assess → 1 · Deployments.** The deployments running the affected images become the sites: cluster, namespace, env,
   replicas, a risk score (CVEs, production, runtime alert, replicas), who calls them, the change window, and per
   deployment reasoning (the history store and the LLM in live mode). The header names every Lightwell build for the
   image, because they all ride one rebuild.
3. **Prepare → 2 · Change.** `pom.xml` to every Lightwell build for that image (one rebuild), the Containerfile `FROM`
   to a pinned UBI digest for a base fix, and each deployment's GitOps image reference
   (`apps/<cluster>/<ns>/<app>/kustomization.yaml`) to the digest the build produces. Four checks: only those files,
   the Lightwell versions, the base image, pinned digests.
4. **Run.** One AO execution per deployment; lab goes straight through, production waits at the gate:

   | AAP template | Does |
   |---|---|
   | CTR - Commit | the change on branch `fix/<run>` of `telco/app-<app>` (the second execution finds it done) |
   | CTR - Build and Scan | Tekton `ctr-build`: Maven through Nexus, buildah, `roxctl image check` (enforced), cosign sign; built once per run, found again by its labels `ctr/run`, `ctr/app` |
   | CTR - Deploy | pins the new digest in `telco/gitops` and asks Argo CD to sync now |
   | CTR - Rollout Health | every replica on the new digest, then `/health` names the Lightwell jars |
   | CTR - Verify (ACS) | ACS sees the new digest and every planned Lightwell build (a newer `.rhlw-` build of the same version passes; the upstream jar never does) |
   | CTR - Rollback | the previous digest back through GitOps, on a failed health check |
   | CTR - Notify | the outcome card (Mattermost when `CTR_MATTERMOST_WEBHOOK` is set) |
   | CTR - Reset Demo | not in the workflow: the hidden reset below |

   **Approve** or **Reject + defer** at the production gate (the reject files an ACS deferral with a 30-day expiry).
   The table shows the outcome in *Status* and the stages, digest, scan summary and AO execution in *Details*.

**The roxctl waiver.** ACS matches CVEs by the upstream version, so it still flags the CVEs a Lightwell build fixed
(`5.3.18.rhlw-00010` looks like `5.3.18`). The build waives exactly the CVEs this run's Lightwell builds fix; any
other policy violation fails it.

**inventory-service stops at the gate.** Its rebuild (json, json-path, woodstox-core Lightwell builds) still carries
CVE-2023-5072 in org.json, which `json 20220320.0.0.rhlw-00003` does not fix, so roxctl fails the build and nothing is
deployed: the second use case shows the gate refusing, not a rollout.

**Servers patched, image not.** A jar swap on the Applications side fixes the servers, not the images: the image is a
separate copy, and a swap changes nothing in git. Assess names the Applications run that patched the app's servers.
After **Rebuild from source**, the pom.xml fix is already in branch `fix/<run>`.

**Patch runs** (top right) lists every finished Containers run, newest first: the image and its Lightwell builds, the
deployments, the result and how long it took, with the open run on top. A row opens the run read-only (deployments,
stages, evidence, change, result). Runs are kept in `runs/ctr-history.jsonl`; runs from before details were kept were
rebuilt from their AAP jobs, and say that risk and reasoning were not recorded.

**Run it again:** Settings → Advanced → *Containers demo* → **Reset…** puts every Containers deployment back on its
original image (the AAP job `CTR - Reset Demo` pins each app's first build, the PipelineRun labelled
`ctr/purpose=seed`, in GitOps; Argo CD syncs) and clears the run, so ACS finds the old jars and the use cases can be
repeated. It is refused while a Containers run is open.

#### Containers live setup

On the ACS cluster (OpenShift 4.20 here), with `oc` logged in as cluster admin and `.env` pointing at it:

```bash
./ctr-setup/install-aap-ao.sh              # AAP 2.6 and AO (operators, PostgreSQL for AO); skip if they exist
oc apply -f ctr-setup/acs-sensor-scc.yaml  # only if Sensor reports nothing (its SCC was missing on this cluster)
oc apply -f ctr-setup/acs-registry.yaml    # a pull-only token for ACS; add it in ACS as an image integration for
                                           #   image-registry.openshift-image-registry.svc:5000 (roxctl needs it)
oc apply -f ctr-setup/ctr-runner.yaml      # the service account the AAP jobs use
./ctr-setup/deploy.py                      # namespaces, GitLab repos, pipeline, cosign key, seed builds, GitOps, Argo CD
./aap-setup/create-ctr-objects.py          # credential type and credential, inventory, project, the eight templates
DEF_FILE=ao-setup/ctr_workflow.json WF_NAME="Container Patch" ./ao-setup/create-ao-workflow.sh
```

Settings in `.env` (see `.env.example`): `ACS_URL`, `ACS_TOKEN` (an API token whose access scope covers the clusters
this console is responsible for), `ACS_VERIFY_TLS`, `CTR_NAMESPACES`, `CTR_GITLAB_URL`, `CTR_GITLAB_TOKEN`, `NEXUS_URL`,
`AAP_*`, `AO_*`, and optionally `CTR_WEBHOOK_TOKEN`, `CTR_WINDOWS` (JSON, namespace to window), `CTR_VECTOR_DB_ID`,
`CTR_MATTERMOST_WEBHOOK`. Without `ACS_URL` the side runs on fixtures (the chip says *Demo data*).

**Where to look:** the build is a PipelineRun in `agentic-patching` (filter `ctr/run=<run id>`;
`tkn pipelinerun logs <name> -n agentic-patching`), the change is branch `fix/<run>` in GitLab, the rollout is a
commit in `telco/gitops` and the Argo CD app, the run is in AO and the jobs in AAP. A finished run is kept in
`runs/ctr-run.json` (restored at start) and `runs/ctr-history.jsonl`.

**Known gaps (Containers):**
- The fix branch is not merged to `main`; open a merge request in GitLab after a run.
- A run is saved once it is dispatched; an assessed or prepared draft is lost when the console restarts.
- AO sometimes keeps an execution *paused* after the gate is answered. The console settles it from the AAP jobs after
  60 s; the AO record itself stays paused and cannot be cancelled.
- On OpenShift 4.20 with OpenShift Pipelines 1.16 the console's Pipelines menu does not appear (the plugin is too old);
  the PipelineRun pages still open by URL. Moving the operator to a newer channel fixes it.
- ACS Collector runs on 2 of 3 nodes here; runtime alerts can miss one node.
- The dashboard's Containers tab is static demo data.

### Dashboard

The tiles icon in the header opens the operations dashboard in the console itself (a destination like the ROI
report, `#dashboard`, `#dashboard/apps`, `#dashboard/containers`), on the side the toggle is on; while it is up the toggle switches its side.
**← Console** (or Escape) leaves it; the tiles icon opens it again. **New window**
opens the dashboard on the same side in its own window, for a second screen. It reads by flow: a platform health strip, headline numbers,
four lanes (**Decide → Running → Done today → Problems**), an exposure matrix (hosts × CVEs for Infrastructure, app
sites × libraries for Applications, deployments × components for Containers, each cell marked patched, waiting, fix
available or no fix) and a 24-hour activity ribbon. **It shows demo data for now** (marked *Demo data*; the page makes no API calls); each box names the console
endpoint that would feed it live.

### Demo guide

The book icon beside the gear opens the presenter's guide, with a tab per side: **Infrastructure** (seven beats),
**Applications · live** (a ten-minute act on the spring-webmvc fix) and **Containers · ACS** (the 11-step flow, five
beats on workflow-engine, inventory-service as the case where the scan gate says no, and how to reset between demos). Each keeps the thing to click and the line
to say apart, the questions that actually get asked with answers, and a **Do not say** list of the claims this repo
cannot back. The guide opens on the side the console is on, and the ⧉ button moves it into its own window for a
second screen.

It is static markup rather than a fetch, so it is still readable when every
backend is down. The one live part is the note at the top, which names the mode
the console is actually in — the script is written for the offline demo, so
opened in live mode it says so rather than letting a presenter claim the wrong
one. A backend it cannot reach reads as *unknown*, never as live.

### CLI

```bash
./agentic-patching.py list                     # CVE list
./agentic-patching.py detail CVE-2026-12405    # CVE + affected hosts
./agentic-patching.py run    CVE-2026-12405    # Supervisor -> Info agent
./agentic-patching.py patch  CVE-2026-12405    # ... -> Patching agent
```

<details>
<summary>Running the console without <code>demo.sh</code></summary>

One process serves the page, the API and the scanner under `/lightwell/`.

```bash
./agentic-patching.py serve                 # demo, http://127.0.0.1:8788
MODE=live ./agentic-patching.py serve       # live
./agentic-patching.py serve --port 9000     # or CONSOLE_PORT=9000
```

</details>

---

## Configuration

Every row below is also a row in the settings panel, and covers the Infrastructure side. Applications has its own
group there (`APPV2_OSV`, `NEXUS_*`, `APP_VECTOR_DB_ID`, `GITEA_REPO`, `AO_APP_V2_WORKFLOW`); its keys are listed in
the Applications *Live setup* table above. Containers reads `ACS_URL`, `ACS_TOKEN`, `ACS_VERIFY_TLS`,
`CTR_NAMESPACES`, `CTR_GITLAB_URL` / `_TOKEN` and the optional `CTR_*` keys listed under *Containers live setup*.

| Variable | Default | Effect |
|---|---|---|
| `MODE` | `demo` | `demo` = staged data, no endpoint contacted. `live` = real endpoints, no fallback |
| `HOSTS_TAG` | — | An Insights tag selecting the hosts this console owns, e.g. `insights-client/group=h77wc`. Scopes the CVE list and the host lookup to them. `./discover-hosts.py --write` sets it. Live mode only |
| `HOSTS_FILTER` | — | One host to assess: a system uuid, or a substring of the display name. Takes precedence over `HOSTS_TAG`. Prefer the uuid — display names are not unique in a shared organisation, and they change. **With both empty, live assessments are refused.** Live mode only |
| `HOSTS_LIMIT` | — | Cap host count. A filter matching more hosts than this **refuses** rather than silently keeping an arbitrary one. Live mode only |
| `REVIEW_THRESHOLD` | `30` | Risk score above which a host needs approval — model scores only. See [known gaps](#known-gaps) |
| `AO_WORKFLOW_NAME` | `RHEL CVE Remediation - Intelligent Patching - Demo Jam` | Workflow to trigger, resolved by name so the id can differ per cluster. `ao-setup/create-ao-workflow.sh` creates it under this name |
| `AO_HOST_SHORTNAME` | `true` | Send the first label of the Insights display name to the workflow, so an FQDN still matches an AAP inventory host named short. Turn off only if your inventory host names are fully qualified |
| `AO_DECIDE_WAIT` | `90` | Seconds to wait for a run to settle after approve/reject |
| `PATCHED_WITHIN_MINUTES` | `10080` | How recently a host must have been patched for this CVE to be left out of a re-assessment. 7 days; `0` turns the guard off |
| `LABEL_SOURCES` | `0` | Mark substituted values on the page: the `degraded` panel, `SIMULATED` chips, red diagram nodes. Off by default — the record still goes to the log, the agent trace and the API |
| `DEMO_LATENCY` | `0.35` | Demo-only pause per agent step; `0` disables |
| `CONNECT_TIMEOUT` | `3` | Reachability budget per service |
| `CIRCUIT_TTL` | `30` | How long a service stays tripped after failing |
| `INSIGHTS_TIMEOUT` / `RISK_TIMEOUT` / `RAG_TIMEOUT` / `AO_TIMEOUT` | 15 / 8 / 20 / 10 | Per-service read budgets, seconds |
| `INSIGHTS_VERIFY_TLS` / `RISK_VERIFY_TLS` | `true` | Set `false` if this machine cannot verify the chain |
| `LAB_TAG` | — | Passed to the workflow as `lab_tag` |
| `WARM_AFFECTED` | `true` | After an assessment, quietly ask Insights for the CVE's affected systems. Nothing here needs the answer — the lab MCP server calls that endpoint during the fetch step, where it takes 20s cold against 0.2s warm, longer than the MCP client waits. Warming it while the operator reads the plan spends that time harmlessly |

`ROI_*` has its own table under [ROI report](#roi-report).

---

## ROI report

**Calculate ROI** (`POST /api/roi`) compares what the console actually did
against doing the same work by hand, with a section per side that has run something: **Infrastructure** (the
dispatched plan), **Applications** and **Containers**. Applications and Containers price the run on screen once it
has reached a site or deployment, and otherwise the newest finished run that did (the page says so), so neither
vanishes when the run on screen was only assessed or the console has restarted. Two kinds of number meet there, and the
page keeps them apart because they carry very different warranties.

| | |
|---|---|
| **Measured** | Host count, how many stopped at the gate, assessment duration, execution durations; on Applications, apps, library changes, advisories and sites; on Containers, images, Lightwell builds, CVEs and deployments, and how many were patched. This run's own clock — but a clock only measures patching if something was patched. Demo mode times `DEMO_LATENCY`; live mode with AO unreachable times a failover. Either way the report sets `illustrative` and `illustrative_reason` (`offline` or `simulated`). |
| **Assumed** | The manual baseline, all of it. The manual run never happened, so there is no clock to read it off. It lives in `fallbacks.py`, is itemised in the response, and is listed on the page with the setting key beside each figure. |

The comparison counts the operator's review time **against** the automated side.
An approval gate is not free, and a chart that treats it as free is a sales
slide. Machine time is not priced at all — an engineer-hour and a
container-second do not convert.

### Every side, one report

The report has an **Infrastructure** section, an **Applications** section (the Lightwell fix taken to its sites,
priced from both sets of sliders; see `roi_appv2()`) and a **Containers** section (the image rebuild taken to its
deployments; see `roi_ctr()`), each against its own baseline, plus a shared record below them. Either may be absent and the page says so; only the empty case is an error. The hidden dependency
scanner's own **Application** section, described below, still appears if a scan has run.

The two are kept apart to the last line. They are added **in hours and in
money, which add, and never in counts, which do not** — a host and a
repository are different units of work, and a combined total of eleven of them
would mean nothing. `combined` in the response holds only the two that are
legitimate. The one place the merge changes the answer rather than the
presentation is **Paying for itself**: one platform, built once, recovering its
cost from two use cases.

The application counts never touch the wire. The scanner is served
same-origin, so it hands a whole-scan summary to the console through
`window.parent.appRoi()` on each poll and the browser carries it to
`POST /api/roi` as `app`. `roi_app_input()` re-clamps every field on arrival
and holds each subset to its whole — nothing trusts the sender. The scanner
sends **counts only**, never minutes or money: the server owns the baseline
and the arithmetic, so there is one implementation of it.

**The honest denominator.** Every side is costed over the *whole job*, not
over the part the automation got to. For the dependency scanner that is the whole
scan scope — every advisory read, every vulnerable component bumped, every
repository built and merged. On the infrastructure side it is every host the
CVE affects, read off the assessed plan rather than off the subset an operator
ticked at dispatch. On Applications and Containers it is every site or deployment
the run was sent to; and a Containers run that patched none is charged the whole job. Everything the automation did not finish is then priced at
the manual rate and charged **against** the automated side, itemised on the
page as *Still left by hand*.

The test for "finished" is deliberately strict on every side, because the
machine does not care why it is still vulnerable. Only a repository that built
green **and was pushed** counts as fixed: a failed build delivered nothing, and
a green build that was never pushed left the repository byte-identical. Only a
host reporting **patched** counts as done: one never dispatched, one that
failed and one that was rejected all leave the host exactly as exposed as it
was, and the page names which is which beneath the bar.

A scan of three repositories that remediated one therefore reads about 4×, and
the same scan with all three fixed reads about 48×. A five-host CVE with two
dispatched and one patched reads about 1.4×, against the 35× the same run would
have shown when the baseline was drawn over the dispatched subset. The figure
corrects itself as the work gets done, which is the point.

### The cards

| Card | What it answers |
|---|---|
| **Assumptions** | A slider per assumption, grouped by side. Move one and everything below recomputes. A group whose side has not run is dropped, not greyed. |
| Headline | Labour and engineer time saved across every side that ran, and what the report ran against. |
| *Per side* — Headline | Labour saved, engineer time saved, the effort ratio, and how much needed a person. |
| *Per side* — Where the effort goes | Both paths broken down by activity, on one scale. On every side the automated bar carries the work the run did not finish, as *Still left by hand*. |
| *Per side* — How it scales | More hosts on one CVE; more sites for one Applications fix; more deployments for one image. |
| *Per side* — How wrong could this be | Break-even: how far the assumptions must move before the conclusion flips. |
| *Per side* — Time to remediation | Exposure window, measured, stated against the policy deadline. On the application side this is also where pre-disclosure coverage is reported — the only figure on the page that can go negative, and the one the infrastructure side cannot produce at all. |
| What this is up against | The remediation clock to scale, and the day-7 ceiling as a hundred dots. The one inverted card — nothing on it is ours. |
| Measured, not modelled | The published record, each figure chipped with who measured it, plus the sliders scored against it. |
| How the industry sees this | Where supervised agentic remediation sits, including the case against it. |
| Across every run so far | The same arithmetic over the whole run store. Infrastructure only — the scanner keeps no run store. |
| Paying for itself | What it takes to cover `ROI_PLATFORM_COST`, and how much every side together has recovered. |

### How it is kept honest

- **The sliders are the argument, not a disclaimer.** `POST /api/roi` with
  `{"overrides": {"ROI_PREP_MIN": 3}}` recomputes the report. Overrides are
  clamped, applied per request and **never written anywhere** — the server is
  threaded, and one person asking "what if" must not change the page someone
  else is reading. The arithmetic lives only on the server.
- **Published figures are the outside check.** `ROI_SOURCES`, `ROI_BENCHMARKS`
  and `ROI_STANCE` hold eight measured figures and three analyst positions with
  publisher, title, year and basis. Static by necessity, which makes the year
  load-bearing — **re-check them when a new edition lands.** Two are wired to
  the sliders: at the default 72 hours the page says out loud that it credits
  the manual path with being 14.3× faster than the industry manages, and is
  therefore understating its own saving.
- **A range, not a point.** `ROI_BAND_PCT` quotes the saving as a span, and
  break-even is stated instead of a confidence claim. The hourly rate is
  excluded from break-even deliberately: it multiplies both sides equally, so it
  moves the money and never the verdict.
- **Serial time and wall clock are separated.** Hosts patch concurrently; by
  hand they queue. That difference is part of the saving.
- **Exposure is measured against policy, never converted into money.** Pricing
  an exposure window needs a breach probability and a breach cost multiplied
  together, both unknowable. IBM's $4.99M average is on the page for scale and
  is in no total.
- **Time-to-remediation is withheld until a host reaches `patched`.** Quoting
  dispatch time instead would drop the wait at the approval gate, which is most
  of the figure — and the host is exploitable throughout it.
- **The lifetime card is deliberately conservative.** Only runs that reached
  `patched` count toward the saving; everything else is counted separately and
  shown as the difference. Under-reporting a saving is recoverable;
  over-reporting one is not.

### Baseline settings

| Variable | Default | Manual baseline |
|---|---|---|
| `ROI_TRIAGE_MIN` | 45 | Read the advisory and scope it — once per CVE |
| `ROI_PREP_MIN` | 15 | Per host: adapt the playbook, raise the change, book the window |
| `ROI_EXEC_MIN` | 10 | Per host: run it, watch it, confirm the service came back |
| `ROI_APPROVAL_MIN` | 20 | Per gated host: assemble the request, chase the approver |
| `ROI_REWORK_PCT` | 12 | Share of hosts done twice by hand |
| `ROI_REVIEW_MIN` | 2 | Per gated host, charged to the **automated** side: read the plan, press Approve |
| `ROI_LEAD_HOURS` | 72 | Elapsed hours to remediation by hand — wall clock, mostly queueing |

A separate baseline for the application side, because it is not the same work
and it does not scale on the same count. A host patch is one unit of work per
host; a dependency fix is paid **twice** — per component, to find a fixed
version and edit the manifest, and again per repository, where the build, the
test suite and the pull request live however many components moved. And where
infrastructure triage is paid once per CVE, this is paid once per **advisory**,
and one scan of a handful of repositories routinely returns dozens.

| Variable | Default | Manual baseline |
|---|---|---|
| `ROI_APP_TRIAGE_MIN` | 20 | Read one advisory and work out whether it applies — once per distinct advisory across the scan, not per repository |
| `ROI_APP_BUMP_MIN` | 12 | Per vulnerable component: find a fixed version, edit the manifest, re-lock |
| `ROI_APP_BUILD_MIN` | 25 | Per repository: build and run the suite, however many components moved |
| `ROI_APP_PR_MIN` | 15 | Per repository: raise the pull request, get it reviewed, merge it |
| `ROI_APP_BREAK_PCT` | 18 | Share of hands-on time spent again after a bump breaks something |
| `ROI_APP_REVIEW_MIN` | 6 | Per repository, charged to the **automated** side: read the change plan, press Approve and run |
| `ROI_APP_LEAD_HOURS` | 240 | Elapsed hours from advisory to merged fix by hand |

Containers (`roi_ctr()`): paid per image and again per deployment. Approval paperwork (`ROI_APPROVAL_MIN`, per
production deployment), the operator's approval (`ROI_REVIEW_MIN`) and rework (`ROI_REWORK_PCT`) come from the
infrastructure figures. It prices the open Containers run once it reaches a deployment, else the newest finished one
(the page says which). Deployments not patched are charged back at the rollout and verify rate; a run that patched
none (a build the scan gate stopped) is charged the whole job, so it claims no saving.

| Variable | Default | Manual baseline |
|---|---|---|
| `ROI_CTR_TRIAGE_MIN` | 25 | Per image: which running images carry the jar, which deployments run them, which builds apply |
| `ROI_CTR_BUMP_MIN` | 10 | Per component: move it to the Lightwell build in pom.xml |
| `ROI_CTR_BUILD_MIN` | 45 | Per image: build, scan and read the findings, sign, push |
| `ROI_CTR_ROLLOUT_MIN` | 20 | Per deployment: GitOps change and merge, watch the rollout, check health |
| `ROI_CTR_VERIFY_MIN` | 10 | Per deployment: confirm in ACS it runs the new image with the fixed jars |
| `ROI_CTR_REVIEW_MIN` | 5 | Per image, charged to the **automated** side: read the change and checks, press Run |
| `ROI_CTR_LEAD_HOURS` | 120 | Elapsed hours from the fix being available to every deployment running it, by hand |

Shared by every side:

| Variable | Default | Manual baseline |
|---|---|---|
| `ROI_HOURLY_RATE` | 85 | Fully loaded, not salary |
| `ROI_CURRENCY` | `$` | Display only, no conversion |
| `ROI_SLA_HOURS` | 48 | The remediation deadline to report exposure against |
| `ROI_BAND_PCT` | 30 | How wrong the manual baseline might be, either way |
| `ROI_PLATFORM_COST` | 25000 | One-off build cost for the payback card; `0` drops the card |

Rework is applied to the manual side only. An automated run that fails never
reaches `patched`, so the lifetime total drops it entirely; the manual
equivalent leaves no such record, which is why it has to be estimated.

`ROI_PLATFORM_COST` is the weakest number on the page and is labelled as such.
Nothing here can source it — but refusing to answer is not neutral, since
whoever holds the budget will assume a figure and the one they assume is
usually worse.

The defaults are deliberately unflattering to the automation. A baseline
assuming four unattended hours per host produces a wonderful number and
convinces nobody.

---

## The learning loop

After a run settles, agent 4 writes to two places:

```
rag-setup/data/runs/<date>-<cve>-<host>-<result>-<time>.md   searchable history
risk_score/training/observed/outcomes.csv                    one row per host
```

Feed them back:

```bash
# RAG — the new records sit under data/, so the usual ingest picks them up
./rag-setup/ingest.py --route $LLAMA_STACK_URL --dir ./rag-setup/data --ensure

# risk model — merge observed outcomes with the synthetic baseline, then train
./risk_score/training/build_dataset.py        # writes training/data.csv
cd risk_score/training && python save_model.py
```

**Simulated runs are excluded from training by default.** In demo mode every run
is simulated, so without that a few demo runs would silently become ground
truth. They are still written, marked `simulated=true`, and
`build_dataset.py --include-simulated` lets them through for pipeline testing.

**The label comes from the outcome, never from the prediction.** Writing the
model's own score back as truth is self-training — it would only ever confirm
itself. `OBSERVED_RISK` in `results.py` is the mapping, deliberately crude and
in one place so it is easy to argue with.

**Re-assessing a CVE skips hosts already patched for it.** Within
`PATCHED_WITHIN_MINUTES` they are dropped before agent 1 runs, so scoring, RAG
lookups and operator review go to outstanding work only — and they are listed in
the plan, because quietly showing fewer hosts than the CVE affects is
indistinguishable from missing some. Only runs provable to have reached
`patched` count: the execution list cannot tell an approved run from a rejected
one, so anything ambiguous is resolved with `run_detail` first. Hiding a host
that was never patched is worse than patching one twice.

---

## Design notes

**Fail fast on reachability, be patient on answers.** Every call TCP-connects
first with a short budget, because a stopped pod leaves its Route resolving with
nothing behind it and the socket hangs for the full read timeout. A service that
fails is then tripped for `CIRCUIT_TTL`, so a dead backend costs one probe per
run rather than one per host. Together these took a patch plan against stopped
backends from 76s to under 7s; demo mode skips the probe entirely.

**Degrade on reads, fail closed on writes.** A missing risk score can be
estimated; a patch cannot be assumed. That asymmetry is why demo mode exists and
why the simulator never reports a host as patched without an operator clicking
Approve.

**The Supervisor owns state**; agents are stateless. Counters and stop decisions
live in one place.

**Risk scoring is batched** — one call for all hosts. Calling the model per host
turned a 59-host CVE into 59 sequential round trips.

**Status is re-read, never trusted.** An approved AO run can fail seconds after
the console stops polling, so non-terminal rows keep polling until they settle,
and a failed activity marks the run failed even before AO finishes marking it.

**Progress is measured, never animated.** A row's bar is the fraction of that
execution's workflow nodes that have reported finished, so it stalls exactly
when the run stalls — the one thing an operator watching it needs to see. The
only clock involved is the CSS transition between two real step counts.

---

## Deferred and known gaps

### Deferred by decision

These differ from `multi-agent/architecture.jpg` by choice, not oversight.
Listed so they are not re-raised as bugs.

| Diagram | Decision |
|---|---|
| 11 Slack · 12 ServiceNow | The PDF report **is** the implementation for now. Agent 3 renders the summary those channels would carry; nothing is sent. A channel added later should format *that* summary rather than build its own, so the three cannot drift apart. |
| 14 Observability store | Skipped. Stays on the diagram for the architecture story; not planned as code. |
| Self-healing loop | Later. The guards (`MAX_ATTEMPTS_PER_HOST`, `MAX_FAILED_PER_PHASE`, `tried_fixes`) are declared on the Supervisor but not enforced — see below. |
| C2 via Insights MCP | Later. Currently the Insights REST API, which returns the same hosts. |
| 13 fallback: JSONL to PVC | Later. Currently CSV on local disk. |

### Known gaps

- **The self-healing loop is not implemented.** `Supervisor.reset()` declares
  `attempts`, `tried_fixes` and `phase_failures`, and nothing reads or writes
  them — `patch()` counts failures but never stops early. The post-patch
  health check and the rollback route now exist (see *A patch that breaks the
  host is taken back out*); what is still missing is the loop around them:
  EXIT A/B/C, `diagnose()`, a retry with a different fix, and phased
  test→canary→prod are all absent. The dead state is left in place as the shape
  to build into.
- **The model's observed output range is 36.6–100, and `REVIEW_THRESHOLD`
  defaults to 30.** Nothing it emits falls below the gate, so every host routes
  to approval and the auto-patch branch is unreachable. Set the threshold to
  where this model's scores actually separate — 65 split a real host cleanly,
  CVSS ≤4 scoring ~57 and CVSS 8+ scoring ~92. A calibration against this
  distribution, not a measurement.
- **The risk model scores every host of a given CVE almost identically**,
  because three of its four inputs describe the CVE rather than the host.
  Threshold tuning or retraining is needed before the score is useful as triage.
- **Agent 4's training label is a judgement call, not a measurement.** The model
  predicts a risk score; a patch produces success or failure. `OBSERVED_RISK` in
  `results.py` maps one to the other, and those numbers want tuning against real
  runs before anyone retrains on them.
- **A Llama Stack restart silently empties the vector store registry** (a bug in Llama Stack 0.7.x's Milvus
  provider, upstream ogx-ai/ogx#5954, fixed in OGX 1.2 and later, the renamed successor; not backported to 0.7.x) —
  searches return no hits with no error. Run `ingest.py --ensure` after any
  restart; see [rag-setup/README.md](rag-setup/README.md).
- No scheduler service exists; the maintenance window is configuration.
- **Applications** and **Containers** have their own known gaps, listed under *When it goes wrong* and *Known gaps
  (Containers)* in their sections. The dashboard is demo data on every side.

---

## Repository layout

```
QUICKSTART.md              clone-to-running guide for a new joiner
demo.sh                    start the console — demo by default, --live for real.
                           The console also serves the dependency scanner
                           (lightwell/) at /lightwell/, on the same port
setup.sh                   everything between a filled-in .env and working live mode
cleanup.sh                 removes what setup.sh created, and nothing else
discover-hosts.py          what AAP can patch, found in Insights — uuids and tags
agentic-patching.py        everything server-side: common code, Supervisor,
                           Info agent, Patching agent, and the HTTP server
                           (page, API, /lightwell/ on :8788)
ctr.py                     Containers: ACS intake, assess, the checked change, the AO run,
                           ACS verify, the demo reset
appv2.py                   Applications v2: Nexus intake, BOM impact, Change list,
                           playbook agent and its checks, the App Patch v2 run,
                           test-in-a-pod status, Cancel run, Telco estate
app_source.py              Applications v2: an app's Maven source, rendered from its BOM
app-data/
  bom/                     the apps, their sites and libraries (Applications v2)
  history/                 synthetic app patch history (the app history store)
tests/                     python3 -m unittest discover -s tests (test_appv2.py, test_ctr.py)
fallbacks.py               every stored default, in one editable file
communication.py           agent 3 — renders the patch status report
results.py                 agent 4 — feeds outcomes back to RAG + training data
pdf.py                     minimal stdlib PDF writer (no reportlab)
frontend/
  index.html               the console: Infrastructure · Applications · Containers (the earlier scanner side is hidden)
ao-setup/
  create-ao-objects.sh     creates AO credentials + integrations from .env
  create-ao-workflow.sh    imports the workflow below and publishes it
  demojam_lab_workflow.json  the workflow the console dispatches to
  app_v2_workflow.json     the App Patch v2 workflow (commit, test in a pod, gate, run)
  ctr_workflow.json        the Container Patch workflow (Containers side)
aap-setup/
  create-verify-template.sh  CVE - Verify Patch — the one AAP object that is ours
  create-app-v2-objects.py   Applications v2 projects, templates, apps, Gitea repos
  create-ctr-objects.py      Containers: the CTR templates, credential, project (GitLab)
  playbooks/                 cve_verify_patch.yml; app_v2_*.yml (commit, test in a pod,
                             seed repos, deploy the apps); files/ (runner, HealthServer,
                             apply_dependency_changes.py); ctr_*.yml (Containers)
nexus-setup/               Nexus with the lightwell-demo-remediated and maven-central proxies
pipelines-setup/           OpenShift Pipelines: app-v2-test, app-v2-build, the AAP token
ctr-setup/                 Containers estate on the ACS cluster: AAP + AO install, ctr-build
                           pipeline, GitLab repos, GitOps, Argo CD apps, seed builds
lightwell/                 Applications v1's dependency scanner (osv.dev, Lightwell API)
rag-setup/
  deploy.sh                Milvus + Llama Stack as plain Pods (no RHOAI)
  ingest.py                load/verify the RAG vector store
  data/                    sample per-host patch history
risk_score/
  training/ serving/       XGBoost model
  openshift/               Deployment + Service + Route, deploy script
console-app-ocp-setup/
  deploy.sh                optional: run the console itself on OpenShift, from .env
  Containerfile            UBI9 + the source; no dependencies to install
  manifests/               Deployment, Service, Route, PVC
multi-agent/
  architecture.jpg/.html   architecture diagram (editable source)
docs/images/               the live-mode How to run diagrams, one per side (captured from the console's
                           How to run panel; recapture after changing FLOW_INFRA / FLOW_APPV2 / FLOW_CTR)
```

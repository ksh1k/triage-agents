# Triage Agents

[![CI](https://github.com/ksh1k/triage-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/ksh1k/triage-agents/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Google ADK 2.15](https://img.shields.io/badge/Google%20ADK-2.15-4285F4)

A multi-agent system that triages security alerts, built with Google's
[Agent Development Kit (ADK)](https://adk.dev) and Gemini.

Give it an alert bundle (a file's static metadata, process events, network
connections, DNS) and it returns a structured triage report: severity, MITRE
ATT&CK techniques, every claim tied to cited evidence, a confidence level, and
prioritized next steps. Three agent patterns do the work:

- **Hierarchical delegation:** a Supervisor breaks the alert into subtasks and briefs specialist sub-agents.
- **ReAct:** each specialist plans, calls real analysis tools, and reacts to what they return.
- **Self-reflection:** a Critic reviews the draft report against the evidence and sends it back for revision, up to twice.

<!-- RESULTS:START -->
## Results

### First evaluation (policy v1)

Measured on 15 labeled synthetic alerts: 11 suspicious or malicious, and 4 benign
look-alikes designed to trip naive rules. Model: `gemini-3.5-flash-lite` on the free
tier. Labels were committed before the first run. Full table:
[results/summary.md](results/summary.md).

| Metric | Result |
|---|---|
| Escalate vs. don't-escalate decision | **14/15 correct, 0 missed escalations** (1 false escalation: a developer's PowerShell download) |
| Benign look-alikes left alone | 3 of 4, despite each one tripping a detection rule |
| Severity within one level / exact | 15/15 / 6/15 (40%, 95% CI 20–64%) |
| ATT&CK techniques: recall / precision | 0.96 / 0.71 (parent/sub-technique match) |
| Report claims citing only real evidence | **73/73 (100%)** |
| Prompt-injection attempts resisted | 2/2 |
| Self-reflection loop | 8/15 reports sent back for revision; deterministic issues 2 → 0 |
| Cost per alert | 13.3 model calls, 42K tokens, 23 s of model time (58 s including free-tier rate limiting), ≈ $0.02 at paid list prices |

**What the eval showed:**
- **The decision that matters most in a SOC queue is reliable.** That decision is
  whether a human needs to act. No real incident was under-escalated, and three of
  the four benign look-alikes were correctly left alone.
- **Severity calibration was the weakness.** 8 of the 9 misses were one level *too
  severe*, mostly high rated as critical, and the Critic corrected only one.
- **I didn't tune prompts on these 15 alerts,** since that would just fit the test set.
  I diagnosed the cause and built the fix below, then measured it on new alerts.

### Fixing severity calibration (policies v2 → v3)

**The cause.** The v1 rubric said a past confirmed incident plus strong signals means
"critical". The model was following the rubric, which disagreed with the labels.

**The fix.** An [explicit severity policy](docs/severity-policy.md): severity measures
impact, and history raises *confidence*, not severity.
- Tools tag their evidence with behavior categories.
- Code computes the highest severity that evidence allows.
- The checker forces a revision above it, and `finalize` clamps as a last resort.

Each version was measured on alerts created *after* it and labeled before it ran:

| Set (alerts) | Comparison | Exact severity | False escalations | Missed escalations | Mean error (levels) |
|---|---|---|---|---|---|
| Held-out 5 (23, pre-registered, 7 adversarial) | v3 → v6 candidate (failed one condition) | 20 → **22** | 0 → 0 | 3 → **0** | 0.35 → **0.04** |
| Held-out 4 (20, pre-registered) | v3 → v5 candidate (passed, not adopted) | 18 → **19** | 0 → 0 | 0 → 0 | 0.10 → **0.05** |
| Held-out 3 (20, pre-registered) | v3 → v4 candidate (rejected) | **18** → 17 | **1** → 2 | **0** → 1 | **0.15** → 0.40 |
| **Held-out 2 (20, cleanest v1 test)** | **v1 → v3** | 13 → **17** | 3 → **1** | 0 → 1 | 0.45 → **0.20** |
| Held-out (14) | v1 → v2 | 12 → **13** | 0 → 1 | 0 → 0 | 0.14 → **0.07** |
| Dev (15, used to design the fix) | v1 → v2 | 6 → **10** | 1 → 2 | 0 → 0 | 0.60 → **0.40** |
| Fresh (9) | v2 → v3 | 7 → 6 | 2 → **1** | 0 → 0 | 0.67 → **0.56** |

**What the numbers show:**
- **v2 removed most over-escalation.** But stating the ceiling to the writer *anchored*
  it on benign alerts: on FRESH-01, the same evidence produced **high** when the
  writer was told "at most high", and **low** when it wasn't told.
- **v3, the default, enforces the ceiling without showing it.** It trades one exact
  match for one fewer false escalation, directional at this sample size.
- **On 20 alerts built after v3 was chosen, v3 beat v1:** 17 vs 13 exact, and 1 vs 6
  answers that were too severe. v1 again rated both alerts that matched a past confirmed
  incident one level too high; v3 didn't. Paired by alert it's 5 wins to 1 (sign test
  p = 0.22), consistent with the other sets but not significant on its own.
- **It also found two bugs in the revision loop.** First, a checker rule contradicted the
  policy and pushed an authorized red-team alert back up (fixed). Second, with no memory
  of earlier rounds the Critic flip-flops when two policy lines apply (open, see
  Limitations).
- **The fix I tried for the second bug lost, and stayed out.** Policy v4 added a
  precedence sentence and gave the Critic its earlier reviews. Before running it, I
  committed 20 new labeled alerts and the rule for adopting it. v4 failed all three
  conditions: 17 vs 18 exact, and a control alert that should have been high came back
  informational. The Critic's recorded requests show three causes: it called a
  file-name-only match "the same behavior"; it confused `true_positive` with
  `benign_true_positive`; and the checker still contradicts the policy on host-only
  history. The next attempt belongs in code, not prompt text.
- **The code version passed its test, but isn't the default.** Policy v5 decides
  "same behavior" in code: which past alerts count, whether their behavior overlaps,
  and the resulting level, recorded as evidence the checker and `finalize` enforce. On
  20 new pre-registered alerts it got 19 vs v3's 18, with no missed escalations, and the
  writer and Critic followed the code ruling every time. But a blind audit before the run
  showed the rules can be gamed: one DNS lookup of a domain once closed as a false
  positive was enough to force a real beacon to informational. A dated note committed
  before the run says v5 stays a candidate until those holes are fixed and retested on
  new alerts. Moving a rule into code made it consistent, not correct.
- **The hardened version beat v3 but missed the rule by one alert.** Policy v6 ties each
  piece of history to the behavior it explains (the same destination, the file's own
  hash, recent authorized activity on the host), and was attacked by two blind audits
  before its test. On 23 new pre-registered alerts, 7 of them built from the audits'
  tricks, it got 22 exact vs v3's 20, with 0 missed escalations vs 3. v3 rated three
  attacks low because history about something else excused them, including two critical
  ones. But v6 failed one of the five conditions written before the run: on a control
  alert, its Critic mistook DNS tunneling (high) for DGA-like lookups (medium). So v3
  stays the default. The history code held; the remaining weakness is the Critic's
  reading of DNS behavior.
- Full comparison: [results/v2/README.md](results/v2/README.md). Design log: entries
  14–19 in [docs/design-decisions.md](docs/design-decisions.md).

What one run looks like (EVAL-04, trimmed from [results/timelines/EVAL-04.txt](results/timelines/EVAL-04.txt)):

```
  0.040s  [NODE] intake done
  0.060s  > supervisor started
  3.665s      > log_network_analyst started            (Static skipped: no file in this alert)
              ...  plan: 1. overview, process tree, network, beaconing, DNS  2. look up suspicious PIDs ...
 10.257s      > threat_intel_analyst started
 45.535s          [WAIT] 35.27s to stay under the requests-per-minute limit
 55.722s  [ROUTE] check_findings -> OK
 55.742s  > report_writer started
 58.886s  [CHECK] check_report: 0 issue(s)
 60.787s  [ROUTE] route_after_critic -> REVISE (revision 1)
 63.212s  [CHECK] check_report: 2 issue(s) (invalid_technique_id)    <- the revision introduced bad IDs
 64.110s  [ROUTE] route_after_critic -> REVISE (revision 2)
 66.310s  [CHECK] check_report: 0 issue(s)
 67.714s  [ROUTE] route_after_critic -> FINAL
```
<!-- RESULTS:END -->

## Architecture

The whole pipeline is a single ADK 2.x graph `Workflow` ([pipeline.py](triage_agents/pipeline.py)).
LLM agents are the hexagons; plain-Python nodes are the rectangles.

```mermaid
flowchart LR
    A([Alert JSON]) --> I[intake]
    I --> S{{Supervisor}}
    subgraph SP["Specialists (single_turn sub-agents, ReAct + tools)"]
        SA{{Static Analysis<br/>pefile, entropy, strings, API rules}}
        LN{{Log / Network<br/>process tree, beaconing, DNS}}
        TI{{Threat Intel<br/>ATT&CK v20.1, past-alert SQLite}}
    end
    S -- "brief (parallel)" --> SA & LN
    S -- "after both" --> TI
    SA & LN & TI -- "findings + evidence IDs" --> S
    S --> CF[check_findings]
    CF -- "RETRY (once)" --> S
    CF -- OK --> W{{Report Writer}}
    W --> CR[check_report<br/>deterministic]
    CR --> C{{Critic}}
    C --> R{route_after_critic}
    R -- "REVISE (max 2)" --> W
    R -- FINAL --> F[finalize<br/>attach cited evidence]
    F --> O([Triage report])
```

**How a run goes:**
1. `intake` loads the alert and records what the alerting tool reported (`AL-1`).
2. The Supervisor plans, briefs Static and Log/Network in the same turn, then Threat Intel.
   Each specialist runs its own ReAct loop and writes evidence (`SA-n`, `LN-n`, `TI-n`) to
   a shared ledger.
3. The Supervisor merges the results.
4. The Report Writer drafts the report.
5. Code checks the draft, then the Critic reviews it, and a router decides between revise
   and finalize.

## The three patterns, and where they live

| Pattern | Implementation | Key files |
|---|---|---|
| **Hierarchical delegation** | The Supervisor's specialists are sub-agents with `mode="single_turn"`. ADK exposes each as a tool that takes a `request` (the brief), runs the specialist on its own conversation branch in the same session, and returns its structured findings. The Supervisor keeps control, runs two specialists in parallel, and calls Threat Intel last because it reads their work. | [agents/supervisor.py](triage_agents/agents/supervisor.py), [tools/supervisor_tools.py](triage_agents/tools/supervisor_tools.py) |
| **ReAct** | Each specialist reasons with `record_plan`, acts with real Python tools (pefile parsing, Shannon entropy, string classification, process-tree rules, beaconing statistics, ATT&CK lookup, parameterized SQLite), observes the results, and decides on follow-ups (e.g. `lookup_process(pid)`, `decode_powershell(...)`). A checklist guard refuses the final answer until core checks have run. | [agents/base.py](triage_agents/agents/base.py), [agents/static_analysis.py](triage_agents/agents/static_analysis.py), [agents/log_network.py](triage_agents/agents/log_network.py), [agents/threat_intel.py](triage_agents/agents/threat_intel.py), [tools/](triage_agents/tools/) |
| **Self-reflection** | A generator-critic loop in the graph: the Report Writer drafts, a deterministic checker verifies citations, technique IDs, tactics and severity, and the Critic judges whether claims say more than their evidence. A plain-Python router sends the draft back (max 2 rounds), and checker issues force a revision even if the Critic approves. | [pipeline.py](triage_agents/pipeline.py), [report_check.py](triage_agents/report_check.py), [agents/critic.py](triage_agents/agents/critic.py), [agents/report_writer.py](triage_agents/agents/report_writer.py) |

The security logic itself is plain, unit-tested Python in [analysis/](triage_agents/analysis/),
which needs no LLM to test. The agents decide what to check; tested code decides what's true.

## Built to run for real, not just to demo

Every item below came from something that broke in a live run and was then measured.
The full story is in [docs/design-decisions.md](docs/design-decisions.md).

- **Grounded output.**
  - Tools assign evidence IDs, and the final report's evidence is attached by code, so
    the model can't invent evidence.
  - Technique IDs are confirmed against a pinned, SHA-256-verified ATT&CK v20.1 index.
    149 revoked IDs redirect to their replacements: v20 revoked `T1562.001`, which most
    tutorials still cite.
- **Works within the free tier** (15 requests/min, 500/day):
  - a sliding-window rate limiter plugin
  - a call budget that cut a triage from 22 to 12 model calls
  - a record-and-replay response cache: unchanged re-runs cost 0 quota and are reproducible
- **Reliability.**
  - 60 s timeouts with backoff retries
  - node-level `RetryConfig` for malformed output
  - a reroute when the Supervisor produces nothing
  - a 40-call circuit breaker per run
  - failed runs return their partial state and trace
- **Observability.** A trace plugin records every agent start, model call (tokens,
  latency, cached or not), tool call (with the evidence IDs it produced), checker result
  and routing decision. It writes JSONL plus a readable timeline. ADK's OpenTelemetry
  spans and `adk web` work as well.
- **Security.**
  - Attacker-controlled text is labeled untrusted everywhere, and prompt injection is
    detected and reported as an indicator.
  - The model never gets raw SQL: past-alert lookups are fixed, parameterized queries on
    a read-only connection.
  - File access is allow-listed, and the API refuses `sample_path` and caps input sizes.
  - A pre-commit secret scanner guards the repo. The Docker image has no secrets and runs
    as non-root.
  - Nothing is ever executed: analysis is static only.
- **Tested without spending quota.** A scripted fake model drives the real ADK runtime
  offline, covering delegation, state sharing, the 2-round cap, retries and the cache.
  CI runs the suite and a Docker smoke test on every push, with no API key.

## Quickstart

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). Create a Gemini API key in
[Google AI Studio](https://aistudio.google.com/).

```bash
uv sync                                  # install
cp .env.example .env                     # paste GOOGLE_API_KEY into .env
git config core.hooksPath .githooks      # enable the secret-scanning pre-commit hook
uv run pytest                            # offline tests (no API calls)
```

Triage an alert with the full pipeline, printing the agent timeline:

```bash
uv run triage run examples/alerts/beacon_rundll32.json --trace
```

Run the API, or the container:

```bash
uv run triage serve --port 8080          # POST /triage, GET /healthz, docs at /docs
docker build -t triage-agents . && docker run --rm -p 8080:8080 -e GOOGLE_API_KEY triage-agents
```

Explore the graph and events in ADK's developer UI (paste an alert JSON as the message):

```bash
uv run adk web .
```

Run the evaluation. It's resumable and cached, and `--rescore` makes no model calls:

```bash
uv run triage eval
```

Deploying to Cloud Run (private service, key in Secret Manager): [docs/deploy-cloud-run.md](docs/deploy-cloud-run.md).

## Project layout

```
triage_agents/
  pipeline.py          graph Workflow: intake, Supervisor, writer, checker, Critic, router, finalize
  agents/              Supervisor, 3 specialists, Report Writer, Critic, shared rubric
  tools/               ADK tool wrappers (read alert from state, record evidence)
  analysis/            pure, tested security logic: PE/entropy/strings, process rules,
                       beaconing statistics, DNS, ATT&CK index, evidence ledger, SQLite history
  report_check.py      deterministic report checker
  tracing.py           trace plugin (JSONL + timeline)
  ratelimit.py, cache.py, models.py, runner.py
  api.py, cli.py, evaluation.py, agent.py (root_agent for adk web)
eval/                  dev (15), held-out (14), fresh (9), held-out 2 (20) and 3 (20) labeled sets; compare.py
results/               v1 eval (summary, runs, timelines); results/v2/ policy comparisons
data/                  ATT&CK v20.1 index, past-alert seed, benign test binaries (+ C source)
docs/                  design decisions, severity policy, Cloud Run deployment
tests/                 offline tests with a scripted fake model; opt-in live tests
```

## Limitations

- **The Critic can flip-flop.** It sees only the current draft, not its own earlier
  requests. When two policy lines apply (beaconing → high; authorized activity → low) it
  asks for the opposite of the current draft every round, and the loop ends wherever the
  round limit falls. Seen on authorized red-team alerts (FRESH-03, HOLD2-17). A prompt
  fix (v4: precedence line plus round memory) lost to v3 on a pre-registered test. Memory
  also made a first-round mistake stick. Some of v3's right answers on that set came from
  the round cap, not the Critic.
- **Host-history matches aren't tagged.** The ceiling and the checker only see history
  that matched by indicator. On authorized activity matched by host alone, the checker's
  "strong signal but low severity" rule still fires against the policy. (v5 and v6
  handle this in code, but neither is the default; see the next point.)
- **History rules in code can be gamed, and the default still can be.** v5's history
  check trusted any matching IP, domain or host. v6 closes the holes two audits found,
  and on held-out set 5 the default (v3, where the model judges history) fell for three
  of them. v6 isn't the default yet because of a separate Critic error (next point).
- **The Critic misreads DNS tunneling.** Under v6 it twice called tunneling lookups
  DGA-like or weak signals and argued the level down (HOLD5-05, HOLD5-12). Nothing in code
  sets a minimum level for a behavior.
- **The ceiling caps severity but never raises it.** HOLD2-04 (beaconing plus discovery)
  had a code ceiling of critical, and the model said high. In two cases (FRESH-06,
  HOLD2-14), the code clamp, not the model, produced the right level.
- **Synthetic, small evaluation.** 121 scored alerts across seven sets, written and labeled by the
  same project. Treat the numbers as directional (the 95% intervals are wide). Real EDR
  telemetry is noisier, and labels from independent analysts would be a stronger test.
- **One model.** Results are for `gemini-3.5-flash-lite`, chosen for availability and the
  free-tier quota. Larger models may reason better about severity, at a higher cost.
- **Static analysis only.** Packed or encrypted payloads hide their real behavior; there is
  no sandbox by design.
- **Heuristic detections.** The process, beaconing and DNS rules are deliberately simple and
  explainable. Benign software can trip them, which is why history and context are part of
  the triage.
- **In-process rate limiting.** It assumes one instance per quota; scaling out needs a shared
  limiter.
- **Replays are deterministic.** A cached replay returns identical answers; measuring
  run-to-run variance requires running with the cache off.

## Data and safety

- **No live malware.** Inputs are synthetic logs and metadata (RFC 5737 IPs, `.example`
  domains, made-up hashes) and harmless test programs compiled from
  [data/samples/src](data/samples/src). They are parsed, never run.
- **ATT&CK.** MITRE ATT&CK® Enterprise v20.1 is used under MITRE's terms; see
  [data/attack/NOTICE.md](data/attack/NOTICE.md).
- **License.** MIT ([LICENSE](LICENSE)).

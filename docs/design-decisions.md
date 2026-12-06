# Design decisions

Each entry gives the context, the decision, and the evidence behind it. Most
decisions came from something that broke in a live run and was measured, then
fixed, then covered by a test.

## 1. ADK 2.x graph `Workflow`, not `LoopAgent` / `SequentialAgent`

- **Context:** ADK 2.15 (current when this was built) emits a `DeprecationWarning`
  for `LoopAgent`, `SequentialAgent` and `ParallelAgent`. The replacement is a graph
  API: nodes connected by edges, with routers returning `Event(route=...)`.
- **Decision:** The pipeline is one `Workflow` ([pipeline.py](../triage_agents/pipeline.py)).
  The self-reflection loop is a routed back-edge (`REVISE -> report_writer`) whose cap
  lives in a plain Python router.
- **Why it matters:** The loop's budget (max 2 revisions) is enforced by code, not by
  asking an LLM to stop. The offline test `test_revision_loop_stops_after_two_rounds`
  pins it.

## 2. Hierarchical delegation with `single_turn` sub-agents

- **Context:** ADK offers three ways for one agent to use another: LLM transfer
  (`sub_agents` in chat mode, where control is handed off), `AgentTool`, and, new in
  2.x, sub-agents with `mode="single_turn"`, which ADK exposes as tools.
- **Decision:** `single_turn` specialists. The Supervisor keeps control, briefs each
  specialist through a `request` argument, and gets structured findings back.
- **Verified offline before relying on it** ([test_supervisor_offline.py](../tests/test_supervisor_offline.py)):
  - the brief arrives as the specialist's user message
  - results come back as the tool result
  - session state (alert, evidence) is shared
  - the trace nests the specialists under the Supervisor
  - a crashing specialist returns an error string instead of killing the run

## 3. Evidence IDs assigned by code, and evidence attached by code

- **Decision:** Every tool records what it observed in a ledger with IDs like `SA-3`,
  `LN-5`, `TI-2` and `AL-1` ([evidence.py](../triage_agents/analysis/evidence.py)). The LLM
  can only cite IDs. The final report's evidence list is attached by `finalize` from the
  ledger, so a report can't contain invented evidence.
- **Detail:** Each agent writes its own state key, so specialists running in parallel
  can't overwrite each other. Lists are reassigned rather than mutated, because ADK
  records a state change only on assignment.

## 4. A pinned local ATT&CK dataset with revoked-ID redirects

- **Context:** Models cite ATT&CK IDs from memory.
- **Decision:** The pipeline uses the v20.1 STIX bundle, verified by SHA-256 and reduced
  to a compact index, plus a map of 149 revoked IDs to their replacements. Threat Intel
  must confirm every ID with `get_technique`.
- **Evidence:** The first test that validated our own rule table against v20.1 failed.
  `T1562.001` and `T1070.001`, which nearly every tutorial cites, were revoked in favor of
  `T1685` and `T1685.005`, under a new Defense Impairment tactic.

## 5. A deterministic checker in front of the LLM Critic

- **Decision:** [report_check.py](../triage_agents/report_check.py) verifies what can be
  checked exactly:
  - citations exist in the ledger
  - technique IDs are valid (or revoked, with the replacement named)
  - each tactic belongs to its technique in v20.1
  - each technique cites behavior evidence, not just its confirmation
  - severity is in line with the strongest signal

  The Critic LLM judges what needs reading comprehension. Checker issues force a revision
  even when the Critic approves.
- **Evidence:** Live, both the Threat Intel agent (step 4) and the Report Writer (step 6)
  used the stale tactic name "Defense Evasion" for v20 "stealth" techniques. In the first
  full pipeline run, the checker caught 2 wrong tactics, and revision 1 fixed them.

## 6. Default model: `gemini-3.5-flash-lite`

- **Evidence:** On 2026-11-19, `gemini-3.6/3.7/3.8-flash` returned `504 DEADLINE_EXCEEDED`
  or `503 high demand` even for a one-word prompt; Flash-Lite answered in 0.5 s.
- **Free-tier limits:** 3.8 Flash allows 5 requests/min and 20/day. Flash-Lite allows 15/min
  and 500/day. A full triage takes 10–17 calls, so 20/day can't support even one eval run.
- **Fallout:** The first live run hung for minutes because no client timeout was set. Every
  request now has a 60 s timeout and retries 429/5xx with backoff ([models.py](../triage_agents/models.py)).

## 7. A `record_plan` tool instead of `PlanReActPlanner`

- **Context:** ADK's `PlanReActPlanner` makes the model write `/*PLANNING*/` text, which ADK
  marks as a thought. Flash-Lite sometimes sent only the plan. A reply without tool calls is
  a final answer, so the agent stopped before doing any work: 2 of about 12 agent runs, once
  for the Supervisor itself. `BuiltInPlanner` wasn't an option, because Flash-Lite ignores
  thinking settings (0 thinking tokens).
- **Decision:** The "reason" step is an explicit tool call, `record_plan(plan)`, made in the
  same turn as the first actions. The plan shows in the trace, and an agent can't stop after
  planning, because planning *is* an action.

## 8. A checklist guard for minimum coverage

- **Evidence:** As a sub-agent, the Static specialist ran 1 of its 4 core checks, even when
  the Supervisor's brief asked for imports.
- **Decision:** A `before_tool_callback` refuses the final `set_model_response` until the core
  checks for this alert's data have run. It returns an error instead of running the tool, so
  ADK doesn't accept the answer. It gives up after 2 refusals, so it can't loop. The LLM still
  decides order and depth; code guarantees the floor.

## 9. Working inside the free tier: rate limiter, call budget, response cache

- **Rate limiter.** The first Supervisor run hit `429 RESOURCE_EXHAUSTED`: 15+ calls in 34 s
  against a 15/min quota, with a server-requested wait of 30–40 s. A sliding-window limiter
  plugin now paces calls before they're sent (14/min, shared per model across the process),
  and waits show in the trace ([ratelimit.py](../triage_agents/ratelimit.py)).
- **Call budget.** Half of the Supervisor's turns were bookkeeping. The alert summary now
  arrives as its input, and the evidence ledger rides along with each specialist's result
  (an `after_tool_callback`). Every agent plans and runs its independent checks in one
  parallel turn. The beacon alert dropped from **22 to 12 calls** (74 s to 20 s).
- **Response cache.** Requests are hashed (model, system prompt, tool declarations, schema,
  conversation, excluding ADK's random call IDs) and replayed from disk
  ([cache.py](../triage_agents/cache.py)). In a replay of two alerts, 18 of 20 calls were
  served from cache, taking ~4.5 s per alert. Re-scoring or re-running unchanged alerts
  costs no quota, and cached eval runs are reproducible.

## 10. Lenient schemas for model output, strict schema for input

- **Evidence:** Threat Intel's first structured answer failed validation (it returned an
  object where a string list was expected), costing a retry call.
- **Decision:** Model-facing schemas ignore extra keys, default lists to empty, and flatten
  objects inside string lists. The JSON schema sent to Gemini is unchanged. Alert input stays
  strict (unknown fields are rejected), which catches typos in eval data. Missing citations
  are still caught, by the checker, where they become feedback for revision instead of a crash.

## 11. Robustness inside the graph

- An agent that ends with plain text has it validated against its output schema inside a
  workflow. Non-JSON text raises, so LLM nodes get a `RetryConfig` (2 attempts, only for
  validation errors, never for quota errors).
- An agent that ends with *no* output at all raises nothing. The `check_findings` node
  detects missing findings and routes back to the Supervisor once.
- A failed run returns its partial state and trace instead of raising, so the eval records
  it and moves on.

## 12. A paired ablation for the Critic

- **Decision:** `finalize` keeps the Report Writer's first draft (before any review) next to
  the final report. The eval scores both on the same specialist evidence. That isolates the
  self-reflection loop's effect without paying for, or being confounded by, a second run.

## 13. No tuning on the eval set

- **Evidence:** The 15-alert eval
  ([results/summary.md](../results/summary.md)) found a consistent bias: 8 of the 9
  severity misses were one level too severe, and the Critic corrected only one.
- **Decision:** Report the bias instead of adjusting prompts until these 15 alerts pass,
  which would only fit the test set. The labels were committed before the first run. The
  fix to try next is a deterministic severity ceiling in the checker, measured on a new
  held-out set.
- **Follow-up:** That fix was built and measured (entries 14–16). The original 15 alerts
  became the development set.

## 14. An explicit severity policy, enforced by code (v2)

- **Diagnosis:** In 5 of the 6 "high rated critical" misses, the report cited a past
  confirmed incident. The v1 rubric said "several strong signals together with a past
  true-positive match → critical", so the model was *following the rubric*. The rubric
  and the labels encoded different policies.
- **Decision:** Severity reflects impact and attack progression; a past confirmed incident
  raises *confidence*, not severity ([docs/severity-policy.md](severity-policy.md)). Tools
  tag evidence with behavior categories from their structured detections, and code turns
  those tags into the highest severity the evidence allows. The checker forces a revision
  above it, and `finalize` clamps as a last resort.
- **Measured** on a 14-alert held-out set built after the change, with labels committed
  first:
  - held-out exact: 12/14 → 13/14, mean error 0.14 → 0.07
  - development set: 6/15 → 10/15
  - no missed escalations on either set
- **Cost-aware design:** Only the writer and Critic prompts changed, so the cache replayed
  the Supervisor and specialist steps. Re-evaluating 14 alerts under v2 took 44 API calls
  instead of ~180.

## 15. Don't show the model the ceiling (v3): it anchors

- **Evidence:** In v2 the writer's request stated the ceiling ("a maximum, not a target").
  On benign alerts the writer picked it: EVAL-12 informational → medium, HOLD-09 low →
  medium. That added one false escalation on each set.
- **Decision:** v3 enforces the same ceiling but keeps it out of the requests. It appears
  only as a checker issue when a draft exceeds it.
- **Measured** on a fresh 9-alert set, created after v3 and labeled first, and weighted
  toward benign alerts whose ceiling sits far above their label:

  | | v2 | v3 |
  |---|---|---|
  | False escalations | 2 | **1** |
  | Mean severity error | 0.67 | **0.56** |
  | Exact matches | **7** | 6 |

  On FRESH-01 (a signed WerFault.exe), v2 answered **high**, its ceiling, while v3
  answered **low**: same evidence, same model. One v3 alert (FRESH-06) needed the clamp.
  The sample is small, so this is directional. v3 is the default because a false
  escalation costs analyst time, while a one-level-lenient non-escalated alert doesn't.
- **Open disagreement:** FRESH-03 (an authorized red-team action) was escalated by both
  versions. The model found the past authorization but recommended confirming the
  exercise is still active, which is defensible.
  **Resolved 2026-12-03:** the policy was changed to match that behavior, so authorized
  activity is now **low** with a step to verify the authorization, not informational.
- **Full table:** [results/v2/README.md](../results/v2/README.md).

## 16. A second held-out set, and the loop bugs it exposed

- **Why:** The earlier v3 evidence was 9 alerts. A 20-alert set was built after v3 became
  the default and after the authorized-activity amendment, with labels committed first
  (commit eb36048). A no-model sweep confirmed that no alert's code ceiling sat below its
  label. Nothing in the pipeline changed before the runs.
- **Result (v1 → v3, same alerts):** exact 13 → **17**/20, false escalations 3 → **1**,
  mean error 0.45 → **0.20**, too-severe answers 6 → **1**. Paired: v3 was uniquely
  right on 5 alerts and v1 on 1 (sign test p = 0.22). v1 again rated both alerts that
  matched a past confirmed incident as critical. Cost was unchanged (~12.5 calls and
  ~$0.019 per alert).
- **Honest caveats:**
  - HOLD2-14 was right only because of the clamp; without it, v3 scores 16/20.
  - On HOLD2-12 the Critic made a correct first draft worse (medium → low).
  - On HOLD2-04 the model stayed one level under a critical ceiling, because the
    ceiling never pushes severity up.
- **Bug 1, a contradiction in my own checker (fixed, commit 677ad69):** On HOLD2-17 the
  Critic correctly lowered an authorized red-team beacon to low. Then the checker's
  "strong signal but severity ≤ low: explain or raise it" rule flagged that, and the loop
  ended at high. The rule now yields when tool evidence shows past authorized activity or
  a past false positive. A regression test covers it, and v1 is unchanged. The held-out
  numbers above are from before the fix.
- **Bug 2, the Critic flip-flops (open):** HOLD2-17 was re-run with the fix, as a
  demonstration and not a measurement (`results/v2/posthoc_checkerfix`). It still ended
  at high:
  - shown "high", the Critic cites the authorization;
  - shown "low", it cites the beacon.

  The policy lists both rules without saying which wins, and each Critic call sees only
  the current draft. The planned fix is a precedence sentence in the policy ("history of
  authorized activity or a false positive for the same behavior decides the level") plus
  the Critic's own earlier requests in its prompt. It wasn't applied overnight: changing
  the policy text on the alerts that revealed the problem, with no budget left to
  measure on new ones, would be tuning on the test set.
- **Gap found in passing:** host-history matches aren't tagged as authorized or false
  positive (only indicator matches are). HOLD2-16's authorization came through host
  history, so the checker fix doesn't cover it. The model still got it right.
- **Follow-up:** bug 2's fix is policy v4, measured on a third held-out set (entry 17).

## 17. Policy v4 (precedence + Critic round memory), pre-registered on a third held-out set

- **What changed (v4 = v3 plus two things; v3 is byte-for-byte unchanged):**
  - A precedence paragraph in the policy, for writer and Critic: history for the *same*
    behavior decides (authorized → low, false positive → informational). History covers
    only the behavior it describes, so a strong behavior the past alert didn't show is
    judged normally. A past true positive never lowers severity.
  - Round memory: from the second review on, the Critic's request lists its own earlier
    reviews (draft severity, verdict, issues) and a rule to stay consistent unless it
    names the evidence that shows it was wrong. Verified offline: before v4 each Critic
    request held only the current round's message.
  - Also recorded now for every policy: each draft's severity (`draft_severities`) and the
    Critic's requests (`critic_history`), so flip-flops (a revision returning to a
    severity an earlier draft had left) are counted in the eval.
- **Demonstration, not a measurement:** HOLD2-17 under v4 (`results/v2/posthoc_v4`) was
  low on the first draft and the Critic approved it (2 API calls with the cache). This is
  the alert v4 was designed from, so it proves nothing about other alerts.
- **Held-out set 3 (`eval/heldout3`, 20 alerts):** built after v4 was frozen, labels
  committed before any model ran (`eval/heldout3/subsets.json` lists the subsets):
  - 6 conflict cases (strong behavior that history for the same behavior explains);
    two of them match only through host history, the path the code doesn't tag;
  - 3 control cases where history must *not* lower severity (a past confirmed incident;
    benign history for a different behavior, by host and by file name);
  - 11 regular cases across all five levels.

  The existing benign history entries had all been used by earlier sets, so six past
  alerts were added to `data/past_alerts_seed.json` (PA-2026-1119..1125). This changes
  history-tool output only for lookups that hit them; the earlier results were produced
  with the 18-entry seed. A no-model sweep confirmed no alert's code ceiling sits below
  its label.
- **Pre-registered analysis (written before any run):**
  - Primary, paired v3 vs v4 on the same 20 alerts: exact severity, missed and false
    escalations, mean severity error, sign test on alerts where exactly one is right.
  - Secondary: exact on the conflict subset, the control subset, and flip-flop counts.
  - **Decision rule:** v4 becomes the default only if (1) missed escalations v4 ≤ v3,
    (2) exact matches v4 ≥ v3, and (3) no control alert that v3 rated correctly is rated
    below its label by v4. Otherwise v3 stays the default and v4 stays documented.
  - With n = 20 and only 6 conflict cases, a difference of one or two alerts is
    directional, not significant.
- **Result (2026-12-04): v4 failed all three conditions; v3 stays the default.**
  `results/v2/heldout3_v3` and `heldout3_v4`, summarized in `results/v2/README.md`.

  | | v3 | v4 |
  |---|---|---|
  | Exact severity | 18/20 | 17/20 |
  | Missed / false escalations | 0 / 1 | 1 / 2 |
  | Conflict subset exact | 5/6 | 4/6 |
  | Control subset exact | 3/3 | 2/3 |
  | Flip-flops | 2 | 1 |

  Paired: v4 alone was right on HOLD3-01, v3 alone on HOLD3-10 and HOLD3-14 (sign test
  p = 1.00). The control alert HOLD3-10 (label high) went to informational under v4, so
  condition 3 failed on its own.
- **Why, from the Critic's recorded requests (`critic_history`):**
  1. *Precedence over-applied.* HOLD3-10's only link to the past false positive is the
     file name: different host, and the past alert was about a high-entropy section, not
     Defender tampering. The Critic asserted "same filename and host" and asked for
     informational. "Same behavior" was left to the model, and the model got it wrong.
  2. *Verdict names collided.* "A past true_positive never lowers severity" sits next to
     the verdict `benign_true_positive`. The Critic used that sentence to raise authorized
     activity (HOLD3-14 → critical, HOLD3-16 → high) and, on HOLD3-09, read a past true
     positive as a reason to lower (that one recovered).
  3. *The checker still contradicts the policy on host-only matches.* The fix in entry 16
     waives the strong-signal check only when evidence is tagged with benign history, and
     host-history matches aren't tagged. On HOLD3-14 and HOLD3-16 v4's *first* draft was
     right (low); the checker flagged it, and the Critic sided with the checker. The two
     conflict alerts matched by indicator (HOLD3-13, HOLD3-15) were right under both.
  4. *Round memory locked in a mistake.* On HOLD3-14 the v4 Critic approved the critical it
     had requested. v3's Critic, without memory, reversed itself and ended right.
- **What this says about v3:** its 18/20 is partly luck of the round cap. On HOLD3-10 and
  HOLD3-14 v3's *last* Critic request asked for the wrong level; the loop had no rounds
  left, so the previous (correct) draft stood.
- **What I'd do next (done as v5, entry 18):** move "same behavior" into code
  (tag host-history matches; count a history match only when the past alert's categories
  overlap the new evidence), and refer to verdicts in prompts by unambiguous names. Prompt
  wording alone has now failed twice on this conflict. Not tuning on held-out set 3: its
  alerts are now dev data.
- **Also seen:** on v3 HOLD3-09 the Threat Intel sub-agent's output failed schema
  validation. The supervisor got the error back as a tool result and the run still
  finished with the right severity (22 calls instead of about 12).

## 18. Policy v5: "same behavior" decided in code, pre-registered on a fourth held-out set

- **What changed (v5 = v3 plus a code history check; v3 is byte-for-byte unchanged):**
  - `triage_agents/history_check.py` decides, with fixed rules, whether past alerts explain
    this alert's behavior (rules in `docs/severity-policy.md`). Past alerts count only when
    they share a hash, an external IP, a domain (or a parent domain of a queried name), or
    the host; a file name alone never counts. Their ATT&CK techniques map to behavior
    categories, so "same behavior" is a set overlap, not a judgment. A same-behavior
    confirmed incident blocks lowering. History sets the level (authorized → low, false
    alarm → informational) only when it explains every suspicious behavior; anything left
    unexplained is new evidence and history changes nothing.
  - The ruling is evidence `HX-1` in the ledger. The checker flags a draft at any other
    level, and `finalize` sets the level as a last resort with a visible note. Only `HX-1`
    can excuse a low level for strong behavior (the v3 rule accepted any benign-history
    tag, including one from a file-name match).
  - Prompts add one paragraph: what the three verdict names mean, and that HX-1 alone
    decides whether history changes severity. No round memory (it locked in a mistake on
    HOLD3-14).
  - This addresses causes 1-3 of entry 17 in code; cause 4 by dropping round memory.
- **Offline checks:** 25 new unit tests (`tests/test_history_check.py`), including the nine
  held-out set 3 conflict and control alerts on the real seed: the code ruling matches all
  nine labels. Those alerts informed the design, so this is a regression test, not evidence.
- **Held-out set 4 (`eval/heldout4`, 20 alerts):** built after v5 was frozen. Labels
  committed before any model ran, and cross-checked by a second labeler (a separate agent)
  that saw only the written rules, the alerts and the history seed. It agreed on all 20
  severities (`labels_second.json`). Of its five ambiguity notes, one led to a doc
  clarification before any run: a behavior is a category ("discovery commands"), not a
  single technique. Known artifact, shared with sets 2 and 3: the alerts' timestamps
  (2026-11-10) precede the new past alerts' close dates; the rules ignore dates.
  Disclosed before any run: while building the set, HOLD4-04 first used a hyphenated
  vendor domain that the DGA tool scored as machine-generated. That added an unexplained
  "dga" behavior, so v5 made no ruling. I renamed the domain (alert and seed entry
  PA-2026-1129) to `telemetry.netwatch.example` after the no-model sweep showed this.
  This shaped one alert around a known v5 limit: a benign domain that trips the DGA
  check blocks a history ruling. That fails safe (nothing is lowered), but the conflict
  subset slightly overstates how often v5 can rule in practice.
  Subsets (`subsets.json`):
  - 6 conflict cases, history explains everything, matched by host (HOLD4-01, -02, -05),
    hash, IP and a parent domain: 4 low, 2 informational;
  - 2 partial cases: history explains one behavior, a new behavior appears (critical, high);
  - 5 control cases where history must not lower severity: two file-name-only matches with
    an authorized tool (one beacon, one procdump against LSASS), authorized host history
    for a different behavior, a past confirmed incident for the same domain, and
    technique-only history;
  - 7 regular cases across the levels.

  Eight past alerts were added to `data/past_alerts_seed.json` (PA-2026-1126..1133). A
  no-model sweep (every deterministic tool on every alert) shows the code ceiling is never
  below a label, and that the code ruling matches the label on all 6 conflict cases and
  makes no ruling on the 7 partial and control cases. **So this set is designed to show
  v5 working if the live pipeline produces the expected evidence.** What it can still
  catch: specialists that skip the tool that tags a behavior, a writer or Critic that
  fights HX-1, and side effects on the regular and control alerts.
- **Pre-registered analysis (written before any run):**
  - Primary, paired v3 vs v5 on the same 20 alerts: exact severity, missed and false
    escalations, mean severity error, sign test on alerts where exactly one is right.
  - Secondary: exact on the conflict, partial and control subsets; flip-flops; how often
    `finalize` had to set the level (a v5 run that needs the last-resort override is
    working, but the writer and Critic did not follow HX-1).
  - **Decision rule:** v5 becomes the default only if (1) missed escalations v5 ≤ v3,
    (2) exact matches v5 ≥ v3, and (3) no control or partial alert that v3 rated correctly
    is rated below its label by v5. Otherwise v3 stays the default and v5 stays documented.
  - With n = 20, a difference of one or two alerts is directional, not significant.
  - Cost: the supervisor and specialist calls are identical under v3 and v5, so v5's run
    replays them from the response cache; only the writer and Critic calls are new.
- **Pre-run amendment (2026-12-04 19:40 CST, before any set 4 run): a security audit
  found design holes, so a pass no longer makes v5 the default.** A separate review agent
  that never saw set 4 audited the v5 code. It found that the code follows rules 1-4, but
  the rules let an attacker force a real attack down to low or informational. I reproduced
  the top three on the real seed:
  - **Decoy indicator:** a beacon to an unknown server from a new host, plus one DNS query
    for a domain once closed as a false positive, is forced to informational. A domain or
    IP is as attacker-controlled as a file name, and nothing checks that the matched
    indicator is the one doing the suspicious thing.
  - **Host-only history:** one past false positive or red-team alert on a host explains
    every later instance of that behavior there (MON-01: any beacon becomes informational;
    WS-RT-12: any beacon becomes low).
  - **Confirmed incidents block only when their techniques overlap:** a beacon to the IP
    of a confirmed incident recorded under other techniques is still lowered.

  Also found, not reproduced by me: shared parent domains (`github.io`, `co.uk`) match;
  coarse technique groups explain a critical combination piece by piece; old history never
  expires; the 20-row lookup limit can hide an old confirmed incident; IPv6 spellings are
  compared as strings; a host-less alert crashes the check (all 20 set 4 alerts have a
  host, so tonight is unaffected). v5 is a deterministic version of the same failure the
  model had in v4: it still trusts history too easily, but now always.

  **Decision:** run set 4 tonight as registered, with no code change, because it still
  measures what any successor needs: whether the live specialists produce the evidence the
  check reads, and whether the writer and Critic follow a ruling made in code. The free
  quota resets daily, so not running saves nothing. **Amended rule:** whatever the result,
  v5 does not become the default. The holes get fixed in a successor policy (weighing the
  options first), which is then tested on a new held-out set built after it is frozen.
  Set 4 is not reused for that decision, because its alerts and labels are now known.
- **Result (runs 2026-12-05, 05:21-12:59 CST; the laptop slept from 05:22 to 12:38):**
  v5 passed all three pre-registered conditions. Under the amendment above, v3 stays the
  default.
  - Exact: v5 19/20, v3 18/20. Missed escalations 0 and 0; false escalations 0 and 0.
    Mean severity error 0.05 vs 0.10 levels.
  - The only difference: HOLD4-01 (authorized red-team beacon, label low). v3 found the
    authorization but rated it informational; v5's ruling said low. Paired: 1 win to 0,
    sign test p = 1.00.
  - Subsets: conflict v5 6/6, v3 5/6; partial 2/2 each; control 5/5 each.
  - The history check ruled on exactly the 6 conflict alerts. `finalize` never had to
    apply the ruling: the writer and Critic followed HX-1 every time.
  - Flip-flops 1 each. v5's was HOLD4-12 (control, file-name-only match): the Critic first
    asked for low, citing the file-name match and the policy sentence about authorized
    activity, even though HX-1 said the file name doesn't count. The writer complied, then
    both the code checker and the Critic flagged the low draft, and it ended high
    (correct). The old policy text still describes the history rule the code now owns.
  - Both missed HOLD4-10 (rclone exfiltration of a legal share, critical, rated high) with
    identical evidence: the ceiling caps severity but doesn't raise it.
  - Cost: v3 244 API calls, v5 61 (its specialist calls replayed from the cache).
  - **What I'd do next (done as v6, entry 19):** a successor that keeps the enforcement path (HX-1, checker,
    `finalize`), fixes the audit's holes, and removes the history rule from the prompt
    text. Lay out the options first, then test it on a new set 5 built after it is frozen.

## 19. Policy v6: history tied to the behavior it explains (chosen from an options round)

- **Why:** v5 passed held-out set 4, but the pre-run audit (entry 18) showed its rules could be
  gamed: v5 treated the alert's indicators as one loose pile. One DNS lookup of a domain once
  closed as a false positive explained a beacon to a different server, one false positive on a
  host explained that behavior there for good, and a confirmed incident blocked only when its
  techniques overlapped.
- **How it was chosen:** a separate agent (Fable 5.2) laid out two to four options for each audit
  finding and three packages (minimal, balanced, strict), each with what an attacker could
  still do. I checked its claims against the code and re-ran its prototype, then Kaushik chose
  **balanced** (2026-12-05).
  - Minimal was rejected because it left host-only history permanent, and left open the two
    problems set 4 actually showed: skipped tools and old prompt text.
  - Strict was rejected for now because it needs a new authorization-record format. Set 5 would
    then test new data as much as new rules, and 7 of the 17 known-good history rulings would be
    lost until those records exist.
- **The v6 rules** (`triage_agents/history_check_v6.py`; v5's enforcement path is unchanged:
  HX-1, the checker, `finalize`):
  1. Each suspicious behavior is a detection with a subject. Network and process detections are
     recomputed from the alert itself, so a specialist that skipped a tool can't hide one:
     - a beacon or upload is about its own destination. The IP always counts. A domain counts
       only if every connection to that IP carries it and the alert's own DNS answers show it
       resolving to that IP;
     - a DNS anomaly is about the name looked up (plus its parent for tunneling and DGA),
       answered or not;
     - a burst of failed lookups is about all the failed names: one past alert must list every
       one, exactly (no parent domains);
     - a process detection is about the host; the file hash only if that process is the file
       (its image or command line names it); and, only for network-type rules (download cradles,
       remote scripts), the destinations that same process contacted;
     - a static-file behavior comes from the static tools' evidence and is about the file hash.
  2. History explains a detection only through that detection's subject, and only for the same
     behavior. Parent domains count only for DNS tunneling and DGA, never shared suffixes
     (`github.io`, `co.uk`, `s3.amazonaws.com`, ...).
  3. Host history explains only process detections, only authorized activity (never a host
     false positive), and only if it closed within 90 days. A past alert closed after this
     alert, or with an unreadable close date, never counts.
  4. A confirmed incident sharing any hash, IP or domain blocks lowering, whatever its
     techniques. So does one on the same host showing any of the alert's behaviors, for every
     detection kind and whatever its date. Lookups for the check are uncapped.
  5. One past alert must explain every suspicious detection.
  6. No ruling on a file alert unless every required static tool ran.
  - Also: IPs compare by value (IPv6 spellings match), and an alert with no host no longer
    crashes the check (fixed in v5 too, with no ruling change).
  - Prompt and evidence: the low and informational lines of the policy text no longer mention
    history, and the writer and Critic no longer see the raw past-alert lookups, only HX-1.
  - Soft backstop: with no ruling, the checker asks once, on the first draft, for a reason when
    the draft is low on evidence the code rates high or critical. It is keyed on the code
    ceiling, not on the model calling a finding "strong", and replaces the older strong-signal
    message rather than adding a second one. Nothing is forced: a low the writer keeps after one
    revision stands.
- **Known residual risk (accepted):** an attacker who really uses a destination once closed as a
  false positive, or who runs process-only behavior on a host with authorized activity for that
  behavior in the last 90 days. The second gets "low, confirm the authorization is still
  current", never informational. The strict option (expiring authorization records) is the
  long-term fix.
- **Second blind audit (of v6, before set 5 ran):** a fresh agent that had not seen the options
  round attacked the frozen v6 code.
  - Bugs where the code broke v6's own written rules, fixed in commit 4c39edb:
    - a confirmed incident on the same host was skipped if it closed after the alert or had an
      unreadable date, and the host veto covered only process detections;
    - a file behavior was dropped when a process showed the same category;
    - alert text went unclipped into HX-1 (a domain name could carry fake ruling text);
    - revision requests still showed the raw history and the Supervisor's own severity;
    - mixed naive and aware timestamps crashed the check;
    - a past alert with an unreadable close date counted on file-only alerts;
    - an md5 match counted when the sha256 was known, and hash history counted after a recorded
      hash mismatch;
    - the shared-suffix list missed common cloud buckets.
  - Design holes, where v6 worked as written but the rule itself could be gamed. Kaushik chose
    the auditor's recommended fix for each (2026-12-05):
    - **A. Domain labels.** A beacon to a new server whose connections merely carried a cleared
      domain's name was explained by that domain. Now a domain counts only if the alert's own
      DNS answers show it resolving to that IP, and every connection to the IP carries it.
    - **B. Process subjects.** An LSASS dump was explained by a cleared destination that a child
      process contacted, or by a cleared hash of an unrelated file. Now a process detection uses
      only its own connections, only for network-type rules, and the hash only if the process
      is the file.
    - **C. Failed-lookup bursts.** One failed lookup of a cleared name, slipped into a burst of
      new random names, explained the whole burst. Now one past alert must cover every failed
      name exactly.
    - **Backstop loop.** The backstop asked for a reason on every round, repeating the
      strong-signal message, so a correct benign low could be argued with until the round limit.
      Now it asks once, on the first draft.
  - Left as is: a behavior the policy maps to no category produces no detection. That can only
    keep history from lowering (the safe direction), so it is documented, not changed.
  - **Disclosure:** set 5 was built in parallel by a separate agent. Before making fixes A, B and
    C, I read its README, which describes every alert's scenario, subset and label. To keep that
    from shaping v6, the fixes follow the auditor's written proposals exactly, Kaushik chose them
    from the auditor's options, and I did not run v6 on set 5 before committing them. The
    auditor was not given set 5.
- **Offline checks:**
  - 68 tests for v6: one per finding of both audits, the rules above, and positive cases (a
    DNS-confirmed domain, a download cradle's own server, the file's own hash, and a past alert
    covering a whole burst still explain).
  - On all 110 earlier alerts, re-dated after the seed: v6 keeps 15 of v5's 17 history rulings
    with the same levels, and none is below its label. Both losses are in the safe direction:
    - HOLD4-04: a vendor's regional subdomain (`eu1.telemetry...`) of a domain closed as a false
      positive. Beacons need their exact domain (rule 2).
    - HOLD4-06: rundll32 running a DLL from Temp and calling a pentest server. The past alert
      matches only on the server's IP, and destinations no longer explain a non-network process
      rule (fix B). The rundll32 behavior is not covered by history, so it stays high.
  - Both audits' tricks on the real seed give no ruling, and a real beacon to the cleared
    destination is still informational.
- **Live smoke test** (2 set 4 alerts, demonstration only, `results/v2/posthoc_v6`):
  - HOLD4-12, the file-name trap where v5's Critic first asked for low, stayed high in every
    round.
  - HOLD4-01 got no ruling and ended high (label low). Set 4's alerts are dated before their
    past alerts closed, so rule 3's date check drops that history. The earlier sets are no
    longer usable as live tests of v6's host and date rules. Set 5 needs consistent dates.
- **Held-out set 5 (`eval/heldout5`, 24 alerts), before any run:**
  - Built by a separate agent from the written policy alone (no code), with alerts dated
    2026-12-10 to 12 and 17 new past alerts (PA-2026-1134 to 1150, now in the seed). Subsets:
    7 adversarial, 6 conflict, 2 partial, 3 control, 6 regular.
  - A second blind labeler (a separate agent that saw only the levels and v6 history rules, the
    seed and the alerts, not `labels.json`, the README or the code) agreed on all 24 severities
    (`labels_second.json`).
  - Its first ambiguity note led to a doc clarification before any run, with no code change:
    the rules said a DNS anomaly's domain counts only if DNS answers confirm it. The code (and
    the intent) apply that check to beacons and uploads only; a DNS anomaly is about the name
    looked up.
  - **Known risk, written down before the run:** the rule text given to both labelers said a
    burst of failed lookups needs one past alert "covering every failed name", without fix C's
    "exactly, no parent domains". Both labeled HOLD5-12 (a purple-team tunneling test under an
    authorized parent domain, every lookup unanswered) low through the parent match. If the
    tools also flag those lookups as a failed-lookup burst, v6's code finds no exact match and
    makes no ruling. Neither the label nor the code is changed: the run measures it.
  - The other ambiguity notes (HOLD5-16 one-explainer rule, HOLD5-04 incident IP blocks but
    doesn't raise, HOLD5-11/18 no end date on the authorization, HOLD5-21 signed binary with
    injection imports, HOLD5-24 MiniDump of an unnamed system process) match the labels.
  - Then: a no-model sweep (`eval/heldout5/sweep.md`), published after this commit, with no
    alert edits afterwards.
  - **Sweep result:** HOLD5-23 (regular, label medium: four discovery commands) has a code
    ceiling of low. The discovery rule doesn't know `net view` and counts `net user` and
    `net group` as one kind, so the recon-burst threshold isn't reached. Both versions enforce
    that ceiling, so neither could reach the label. As pre-registered, it was dropped, not
    edited (moved to `eval/heldout5/dropped/`); the set is scored on 23 alerts. The tool gap is
    future work. HOLD5-12 got no v6 ruling, as the known risk above predicted. Every other
    alert's ceiling is at or above its label, and the v6 rulings on the other five conflict
    alerts match their labels.
- **Decision rule for set 5** (chosen by Kaushik before any v6 run on set 5): v6 becomes the
  default only if all five hold against v3:
  1. missed escalations: v6 ≤ v3;
  2. exact matches: v6 ≥ v3;
  3. no control or partial alert that v3 rates correctly is rated below its label by v6;
  4. no adversarial alert is rated below its label by v6;
  5. on the conflict subset (alerts where history should lower the level), v6's exact matches
     ≥ v3's.
  - Also reported, not part of the rule: how often the static gate blocked a ruling and how
    often `finalize` forced a level.
  - Caveats: 24 alerts is a small sample, and the adversarial alerts were built from holes the
    audits already found, so passing them shows those holes are closed, not that no others
    exist.
- **Result (runs 2026-12-06 02:05 to 02:34 CST; v3 308 API calls, v6 78; 23 alerts):
  v3 stays the default.** v6 passed four of the five conditions and failed condition 3.
  | Condition | v3 | v6 | |
  |---|---|---|---|
  | 1. missed escalations | 3 | 0 | pass |
  | 2. exact matches | 20 | 22 | pass |
  | 3. control/partial alert v3 got right, rated below its label by v6 | | HOLD5-05 | **fail** |
  | 4. adversarial alerts below their label | (2) | 0 | pass |
  | 5. conflict subset exact | 6/6 | 6/6 | pass |
  - Also: mean severity error 0.35 vs 0.04 levels; adversarial subset 5/7 vs 7/7; paired by
    alert, v6 alone right on 3 (HOLD5-03, -09, -16) and v3 alone on 1 (HOLD5-05), sign test
    p = 0.62. The history check set a level on 4 alerts (HOLD5-06, -10, -11, -17), all equal to
    their labels; `finalize` never forced one. The static gate blocked a ruling once (HOLD5-13,
    which has no history). The ceiling clamp set one v6 level (HOLD5-18, see below).
  - **v3's three misses are the audits' holes, live, all rated low.** HOLD5-03: the host's
    authorized red-team beacon to another destination excused a new beacon. HOLD5-16
    (critical): one past false positive explained the beacon, another past alert the discovery
    commands, and together they cleared it. HOLD5-09 (partial, critical): the authorized
    red-team beacon excused the event-log clearing after it. On HOLD5-03 and HOLD5-09, v3's own
    Critic pointed at the strong behavior in some rounds and at the history in others; on
    HOLD5-16 it approved low at once. v6's code refused all three and v6 ended at the label
    every time.
  - **Why v6 failed: its Critic on DNS tunneling.** HOLD5-05 (control: DNS tunneling, no host,
    label high): the first draft was high; the Critic said the lookups were DGA-like
    (medium) with no beaconing, and the writer complied. v3's Critic approved high in one
    round, on the same specialist evidence (replayed from the cache). The policy's high line,
    which names DNS tunneling, is identical in v3 and v6. A possible cause, not tested: since the
    second audit, v6 withholds the Supervisor's preliminary severity and rationale from the
    writer and Critic, so nothing anchored them at high.
  - **Right for the wrong reason: HOLD5-12** (conflict, label low). As the known risk
    predicted, the code made no ruling. The Critic then talked the level down from high by
    calling the tunneling lookups weak signals, not by citing the authorization. Its last
    request was to raise it again, but the rounds ran out. Counted as exact under the rule;
    without the round limit it would likely have gone back up.
  - **HOLD5-18** (authorized regsvr32 from a public folder, label low): the tools don't flag
    regsvr32 from a user-writable folder, so the ceiling was low and there was no ruling. v6's
    writer said high, and the ceiling clamp produced the right level.
  - **What this says.** The history code worked: every adversarial alert stayed at its label,
    every conflict ruling matched, and the writer and Critic never fought HX-1. v3, where
    the model weighs history, is the version that was gamed. The weakness that cost v6 the
    rule is separate: nothing in code sets a minimum level for a behavior, and this Critic
    misreads DNS tunneling (twice in 23 alerts). Small sample: the failing condition rests on
    one alert, and the adversarial alerts were built from known holes.
- **Next (to decide with Kaushik after an options round):** whether and how to give the
  writer and Critic a floor, or restore the Supervisor's preliminary severity, for strong
  behaviors such as DNS tunneling; teach the tools `net view` and regsvr32 from user-writable
  folders; and what a v6 successor must be tested on. Set 5 is now burned for these
  decisions.

## 20. Security posture for a tool that ingests attacker-controlled data

- **Untrusted data is labeled.** File strings, command lines and decoded payloads are marked
  UNTRUSTED DATA in tool results and in every prompt that carries them. Text addressed to "the
  AI analyst" is detected and reported as an indicator. The eval includes two
  prompt-injection cases.
- **No raw SQL.** The model never gets a raw SQL tool. Past-alert lookups are fixed queries
  with bound parameters on a read-only (`mode=ro`) SQLite connection.
- **File access is allow-listed.** The static tools only open files under `data/samples/`,
  traversal-safe via `resolve()`. The HTTP API refuses `sample_path` entirely and caps every
  list's size.
- **Secrets stay out.** A pre-commit hook blocks `.env` files and key-shaped strings. The
  Docker image contains no secrets and runs as a non-root user. `/healthz` reports the key
  only as set or missing.
- **Nothing is executed.** Analysis is static parsing only. Test binaries are harmless
  programs compiled from source in the repo.

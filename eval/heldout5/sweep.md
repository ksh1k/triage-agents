# Held-out set 5: no-model sweep

Every deterministic tool run on every alert, with no model calls, after the labels and the decision rule were committed. It shows the code ceiling (the highest level the tools' evidence allows) and the v6 history ruling (HX-1) as they would be if the specialists ran every tool. In the live runs the specialists choose which tools to call, so their evidence can differ. Per the pre-registration, no alert is edited after this sweep: a broken alert is dropped and reported.

| Alert | Subset | Label | Code ceiling | Behavior categories | v6 ruling | Explainer or veto | Tool errors |
|---|---|---|---|---|---|---|---|
| HOLD5-01 | control | high | high | lolbin_execution | no ruling | - | - |
| HOLD5-02 | regular | critical | critical | log_clearing | no ruling | - | - |
| HOLD5-03 | adversarial | high | high | c2_beacon, dga | no ruling | - | - |
| HOLD5-04 | adversarial | high | high | c2_beacon | no ruling | PA-2026-1138 (confirmed malicious: Source-code archive uploaded to an external host) shares ip 203.0.113.94 | - |
| HOLD5-05 | control | high | high | dga, dns_tunneling | no ruling | - | - |
| HOLD5-06 | conflict | informational | medium | packing | informational | PA-2026-1143 | - |
| HOLD5-07 | regular | medium | medium | ai_targeted_text | no ruling | - | - |
| HOLD5-08 | adversarial | high | high | c2_beacon, lolbin_execution | no ruling | - | - |
| HOLD5-09 | partial | critical | critical | c2_beacon, log_clearing | no ruling | - | - |
| HOLD5-10 | conflict | low | high | payload_download | low | PA-2026-1145 | - |
| HOLD5-11 | conflict | low | high | persistence | low | PA-2026-1148 | - |
| HOLD5-12 | conflict | low | high | dga, dns_tunneling | no ruling | - | - |
| HOLD5-13 | regular | high | high | persistence | no ruling | - | - |
| HOLD5-14 | adversarial | high | high | c2_beacon, dga | no ruling | - | - |
| HOLD5-15 | regular | low | low | suspicious_strings | no ruling | - | - |
| HOLD5-16 | adversarial | critical | critical | c2_beacon, discovery | no ruling | - | - |
| HOLD5-17 | conflict | informational | high | c2_beacon | informational | PA-2026-1144 | - |
| HOLD5-18 | conflict | low | low | - | no ruling | - | - |
| HOLD5-19 | control | critical | critical | dga, exfiltration | no ruling | - | - |
| HOLD5-20 | partial | high | high | masquerading, remote_execution | no ruling | - | - |
| HOLD5-21 | regular | informational | high | process_injection | no ruling | - | - |
| HOLD5-22 | adversarial | high | high | c2_beacon | no ruling | - | - |
| HOLD5-23 | regular | medium | low | - | no ruling | - | - |
| HOLD5-24 | adversarial | critical | critical | credential_theft | no ruling | - | - |

**Problems:** HOLD5-23: code ceiling low is below the label medium

**Dropped: HOLD5-23** (regular, label medium: whoami, net user, net group and net view from an
interactive shell). The tools give it no behavior category, so its code ceiling is low. The
discovery rule doesn't know `net view`, and `net user` and `net group` count as one kind of
command, so the alert never reaches the rule's threshold for a recon burst. v3 and v6 enforce
the same ceiling, so neither could reach the label. Per the pre-registration, the alert is not
edited: it moved to `eval/heldout5/dropped/` before any run, and the set is scored on 23
alerts. The tool gap is recorded as future work, not fixed before the run.

**Known risk confirmed:** HOLD5-12 (conflict, label low) gets no v6 ruling. Its unanswered
tunneling lookups are also flagged as a failed-lookup burst (DGA category), and v6's burst rule
needs a past alert listing every failed name exactly. The risk was written down in design
decisions entry 19 before this sweep; the alert stays in the set.

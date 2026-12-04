"""Evidence ledger: every fact a tool observes gets a stable ID the report can cite.

IDs look like "SA-3" (Static Analysis), "LN-1" (Log/Network), "TI-2"
(Threat Intel). They are assigned by code, not by the LLM, so a report claim
can only cite evidence that a tool actually produced. The deterministic
report checker (step 6) rejects citations that aren't in the ledger.

Storage: the ledger lives in a dict-like `state`. That's a plain dict in tests
and ADK session state in the app. Each agent writes only its own key
(evidence_SA, evidence_LN, ...), so specialists running in parallel never
overwrite each other's entries.
"""

from __future__ import annotations

from typing import Any, Protocol

AGENT_PREFIXES: dict[str, str] = {
    "alert_intake": "AL",  # the alert itself, as reported by the source tool (not verified)
    "static_analyst": "SA",
    "log_network_analyst": "LN",
    "threat_intel_analyst": "TI",
    "history_check": "HX",  # policy v5: the code history check (history_check.py)
}
KEY_PREFIX = "evidence_"
MAX_SUMMARY_CHARS = 500


class StateLike(Protocol):
    def get(self, key: str, default: Any = None) -> Any: ...
    def __setitem__(self, key: str, value: Any) -> None: ...


class EvidenceLedger:
    def __init__(self, state: StateLike):
        self.state = state

    @staticmethod
    def _key(prefix: str) -> str:
        return f"{KEY_PREFIX}{prefix}"

    def add(self, agent: str, tool: str, summary: str, tags: list[str] | None = None) -> str:
        """Record one observation and return its new ID.

        `tags` are behavior categories from the tool's structured detections (see
        severity_policy.py). They drive the severity ceiling and never go to the LLM.
        """
        prefix = AGENT_PREFIXES.get(agent)
        if prefix is None:
            raise ValueError(f"unknown agent {agent!r}; expected one of {sorted(AGENT_PREFIXES)}")
        key = self._key(prefix)
        # Copy, append, then assign the whole list back. ADK records state
        # changes when a key is *assigned*, so mutating the list in place
        # would be silently lost.
        items = list(self.state.get(key, []) or [])
        evidence_id = f"{prefix}-{len(items) + 1}"
        item = {"id": evidence_id, "source_agent": agent, "tool": tool, "summary": summary[:MAX_SUMMARY_CHARS]}
        if tags:
            item["tags"] = sorted({t for t in tags if t})
        items.append(item)
        self.state[key] = items
        return evidence_id

    def all(self) -> list[dict]:
        """All evidence, grouped by agent in a fixed order."""
        return [item for prefix in AGENT_PREFIXES.values()
                for item in (self.state.get(self._key(prefix), []) or [])]

    def get(self, evidence_id: str) -> dict | None:
        return next((e for e in self.all() if e["id"] == evidence_id), None)

    def ids(self) -> set[str]:
        return {e["id"] for e in self.all()}

    def exists(self, evidence_id: str) -> bool:
        return evidence_id in self.ids()

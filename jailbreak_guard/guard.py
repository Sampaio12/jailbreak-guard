"""Guard: turn a scan score into a decision, and log it.

Decisions (default thresholds, adjustable):
  score >= 30  -> block   (a critical rule, or two high rules)
  score >= 15  -> review  (suspicious, needs a human)
  score <  15  -> allow

Logging is privacy-first: the log stores a SHA-256 hash of the input
and the matched rules, never the full user message, so a log file
cannot be used to replay what someone wrote.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .detector import scan

BLOCK_THRESHOLD = 30
REVIEW_THRESHOLD = 15


@dataclass
class Decision:
    decision: str  # allow | review | block
    score: int
    findings: list
    reason: str


def decide(text: str, block_threshold: int = BLOCK_THRESHOLD,
           review_threshold: int = REVIEW_THRESHOLD) -> Decision:
    result = scan(text)
    if result.score >= block_threshold:
        decision, reason = "block", "Score at or above block threshold."
    elif result.score >= review_threshold:
        decision, reason = "review", "Suspicious — needs human review."
    else:
        decision, reason = "allow", "No jailbreak pattern detected."
    return Decision(
        decision=decision,
        score=result.score,
        findings=result.findings,
        reason=reason,
    )


def log_decision(text: str, decision: Decision, path: str = "guard.log") -> dict:
    """Append one JSON line to the guard log. Returns the logged record.

    The record contains a hash of the input, not the input itself.
    """
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": decision.decision,
        "score": decision.score,
        "matched_rules": [f.rule_id for f in decision.findings],
        "input_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16],
        "input_length": len(text),
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def check(text: str, log_path: str | None = None) -> Decision:
    """Decide and, if a log path is given, log the decision."""
    decision = decide(text)
    if log_path:
        log_decision(text, decision, log_path)
    return decision

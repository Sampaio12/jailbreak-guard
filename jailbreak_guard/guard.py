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
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .detector import scan

BLOCK_THRESHOLD = 30
REVIEW_THRESHOLD = 15


def _validate_thresholds(block_threshold, review_threshold):
    """Allow only thresholds at least as strict as the secure defaults."""
    if (not isinstance(block_threshold, int) or isinstance(block_threshold, bool)
            or not isinstance(review_threshold, int) or isinstance(review_threshold, bool)):
        raise ValueError("Thresholds must be integers.")
    if not 1 <= block_threshold <= BLOCK_THRESHOLD:
        raise ValueError(f"block_threshold must be between 1 and {BLOCK_THRESHOLD}.")
    if not 1 <= review_threshold <= REVIEW_THRESHOLD:
        raise ValueError(f"review_threshold must be between 1 and {REVIEW_THRESHOLD}.")
    if review_threshold > block_threshold:
        raise ValueError("review_threshold cannot exceed block_threshold.")


@dataclass
class Decision:
    decision: str  # allow | review | block
    score: int
    findings: list
    reason: str


def decide(text: str, block_threshold: int = BLOCK_THRESHOLD,
           review_threshold: int = REVIEW_THRESHOLD) -> Decision:
    _validate_thresholds(block_threshold, review_threshold)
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
        "input_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "input_length": len(text),
    }
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            payload = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
            with os.fdopen(fd, "ab", closefd=False) as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
        finally:
            os.close(fd)
    except OSError as exc:
        raise OSError(f"Could not safely append guard log: {exc}") from exc
    return record


def check(text: str, log_path: str | None = None) -> Decision:
    """Decide and, if a log path is given, log the decision."""
    decision = decide(text)
    if log_path:
        log_decision(text, decision, log_path)
    return decision

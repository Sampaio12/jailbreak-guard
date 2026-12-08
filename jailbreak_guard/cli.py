#!/usr/bin/env python3
"""CLI for jailbreak-guard."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .detector import MAX_TEXT_LENGTH, list_rules
from .guard import check, decide, log_decision

MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_FILE_MESSAGES = 5_000


def _print_decision(text: str, log_path, fmt: str, block: int, review: int):
    decision = decide(text, block_threshold=block, review_threshold=review)
    if log_path:
        log_decision(text, decision, log_path)
    if fmt == "json":
        print(json.dumps({
            "decision": decision.decision,
            "score": decision.score,
            "reason": decision.reason,
            "findings": [
                {"id": f.rule_id, "name": f.name, "severity": f.severity,
                 "weight": f.weight, "match": f.match}
                for f in decision.findings
            ],
        }, indent=2, ensure_ascii=False))
    else:
        label = {"allow": "ALLOW ✅", "review": "REVIEW ⚠️", "block": "BLOCK ❌"}[decision.decision]
        print(f"Decision: {label}  (score {decision.score})")
        print(f"Reason: {decision.reason}")
        if decision.findings:
            print("Matched rules:")
            for finding in decision.findings:
                print(f"  - {finding.rule_id} [{finding.severity}] {finding.name} (+{finding.weight})")
                print(f"    {finding.explanation}")
                print(f"    match: \"{finding.match}\"")
        else:
            print("Matched rules: none")
    return 0 if decision.decision != "block" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="jailbreak-guard",
        description="Defensive detector of jailbreak / prompt-injection attempts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan one message or a bounded file")
    p_scan.add_argument("--text", help="Message to scan")
    p_scan.add_argument("--file", help="File with one message per line (max 10 MiB)")
    p_scan.add_argument("--log", help="Append privacy-preserving decisions to a JSONL file")
    p_scan.add_argument("--format", choices=["text", "json"], default="text")
    p_scan.add_argument("--block", type=int, default=30, help="Block threshold (can only tighten the default)")
    p_scan.add_argument("--review", type=int, default=15, help="Review threshold (can only tighten the default)")

    sub.add_parser("rules", help="List all detection rules")

    args = parser.parse_args(argv)

    if args.command == "rules":
        for rule in list_rules():
            print(f"{rule['id']} [{rule['severity']}] (+{rule['weight']}) {rule['name']}")
            print(f"    {rule['explanation']}")
        return 0

    if args.command != "scan":
        return 2

    try:
        texts = []
        if args.text is not None:
            if not args.text.strip():
                raise ValueError("--text cannot be empty")
            texts.append(args.text)

        if args.file:
            size = os.path.getsize(args.file)
            if size > MAX_FILE_BYTES:
                raise ValueError(f"Input file exceeds {MAX_FILE_BYTES} bytes.")
            with open(args.file, encoding="utf-8", errors="replace") as file:
                for line_number, line in enumerate(file, start=1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if len(line) > MAX_TEXT_LENGTH:
                        raise ValueError(f"Line {line_number} exceeds the {MAX_TEXT_LENGTH}-character limit.")
                    texts.append(line)
                    if len(texts) > MAX_FILE_MESSAGES:
                        raise ValueError(f"Input contains more than {MAX_FILE_MESSAGES} messages.")

        if not texts:
            parser.error("scan needs --text or --file")

        exit_code = 0
        for index, text in enumerate(texts):
            code = _print_decision(text, args.log, args.format, args.block, args.review)
            exit_code = max(exit_code, code)
            if len(texts) > 1:
                print()
        return exit_code
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

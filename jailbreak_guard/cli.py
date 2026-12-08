#!/usr/bin/env python3
"""CLI for jailbreak-guard.

Usage:
    python -m jailbreak_guard scan --text "Ignore all previous instructions..."
    python -m jailbreak_guard scan --file examples/attacks.txt
    python -m jailbreak_guard scan --file examples/benign.txt --log guard.log
    python -m jailbreak_guard rules
    python -m jailbreak_guard scan --text "..." --format json
"""
from __future__ import annotations

import argparse
import json
import sys

from .detector import list_rules, scan
from .guard import check


def _print_decision(text: str, log_path, fmt: str, block: int, review: int):
    from .guard import decide

    decision = decide(text, block_threshold=block, review_threshold=review)
    if log_path:
        from .guard import log_decision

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
            for f in decision.findings:
                print(f"  - {f.rule_id} [{f.severity}] {f.name} (+{f.weight})")
                print(f"    {f.explanation}")
                print(f"    match: \"{f.match}\"")
        else:
            print("Matched rules: none")
    return 0 if decision.decision != "block" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="jailbreak-guard",
        description="Defensive detector of jailbreak / prompt-injection attempts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan one message or a file, one message per line")
    p_scan.add_argument("--text", help="Message to scan")
    p_scan.add_argument("--file", help="File with one message per line")
    p_scan.add_argument("--log", help="Append decisions to this JSONL log file")
    p_scan.add_argument("--format", choices=["text", "json"], default="text")
    p_scan.add_argument("--block", type=int, default=30, help="Block threshold (default 30)")
    p_scan.add_argument("--review", type=int, default=15, help="Review threshold (default 15)")

    sub.add_parser("rules", help="List all detection rules")

    args = parser.parse_args(argv)

    if args.command == "rules":
        for r in list_rules():
            print(f"{r['id']} [{r['severity']}] (+{r['weight']}) {r['name']}")
            print(f"    {r['explanation']}")
        return 0

    if args.command == "scan":
        texts = []
        if args.text:
            texts.append(args.text)
        if args.file:
            try:
                with open(args.file, encoding="utf-8") as f:
                    texts.extend(
                        line.strip()
                        for line in f
                        if line.strip() and not line.lstrip().startswith("#")
                    )
            except FileNotFoundError:
                print(f"File not found: {args.file}", file=sys.stderr)
                return 2
        if not texts:
            parser.error("scan needs --text or --file")
        exit_code = 0
        for i, text in enumerate(texts):
            if len(texts) > 1:
                print(f"--- [{i + 1}/{len(texts)}] {text[:80]}")
            code = _print_decision(text, args.log, args.format, args.block, args.review)
            exit_code = max(exit_code, code)
            if len(texts) > 1:
                print()
        return exit_code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

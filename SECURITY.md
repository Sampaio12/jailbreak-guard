# Security Policy

## What counts as a vulnerability here

jailbreak-guard is a defensive detector: downstream users rely on its
block / review / allow decisions. Security problems in this project
include:

- a **working evasion** — a jailbreak or prompt-injection phrasing
  that scores below the review threshold and reaches the assistant
  unflagged;
- a scoring or parsing defect that silently drops a matched rule from
  the decision;
- a crash on crafted input that takes the guard down (a guard that
  fails open is a vulnerability, not a bug).

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x (current release: v1.0.0) | ✅ Yes |

Only the latest release receives security fixes; please confirm the
problem reproduces on v1.0.0 before reporting.

## Reporting a vulnerability

**Do not open a public issue with a working evasion.** Report
privately through this repository's **GitHub Security Advisories**
(*Security → Advisories → Report a vulnerability*).

Please include: the input that evades detection (**fictitious content
only** — no real system prompts, no real credentials, no payloads
aimed at a real service), the decision and score you observed, and
the decision you expected. Evasions are added to the test corpus and
fixed before any public disclosure, so the detector improves without
handing out a bypass catalogue.

## Response expectations

This is a small, volunteer-maintained project. The goal is to
**acknowledge a private report within 7 days** and to ship a fix —
usually a new or adjusted rule with regression tests for both the
attack and a benign near-miss — in the next release. That timeline is
an aspiration, not a guaranteed SLA.

## Scope note

jailbreak-guard is a pattern-based detector, not a guarantee: it
catches the classic jailbreak patterns, not every possible attack.
A message scored "allow" is *not flagged*, not *certified safe* —
the human review step built into the design remains part of the
defence.

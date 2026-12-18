# Contributing to jailbreak-guard

Thanks for helping make this defensive tool better. jailbreak-guard
detects, blocks and logs jailbreak / prompt-injection attempts against
a local AI assistant — locally, offline, with no model, no network
and no API key.

## Prerequisites

- **Python 3.9 or newer.** Standard library only — there are no
  dependencies to install.
- **Git** and a GitHub account.

## Running the tests

Run the tests before and after your change:

```bash
python -m unittest discover -s tests
```

All tests must pass. When you change scoring or rules, also exercise
the CLI against the bundled example files — attacks must be blocked
or flagged, benign messages must stay allowed:

```bash
python -m jailbreak_guard scan --file examples/attacks.txt
python -m jailbreak_guard scan --file examples/benign.txt
```

## Rules for new detection rules

A new rule needs **both**:

- a test case with an attack that must be blocked (or flagged for
  review), and
- a test case with a **benign** message that must stay allowed.

A rule that flags normal language (a false positive) does not get
merged. Keep rules transparent: a short regex, a clear name, a
severity and an explanation a human can read, following the existing
`JBxxx` numbering and weighting (score ≥ 30 → block, ≥ 15 → review,
below 15 → allow). No model, no network call, no new dependency —
this project stays standard-library only.

## Workflow (D4)

This repository follows the maintainer's **D4 workflow** — nothing is
pushed straight to `main`:

1. **Branch** — fork the repository and create a branch named after
   the change (e.g. `feat/jb016-unicode-bypass`,
   `fix/false-positive-greetings`).
2. **Change** — small and focused; rule changes and scoring changes
   go in separate PRs so each can be judged on its own false-positive
   risk.
3. **Test** — run the suite and both example scans above; paste the
   output in the PR.
4. **Pull request** — open the PR against `main`, fill in the PR
   template (what changed, why, tests run, scan output), and wait for
   the maintainer's review. PRs are merged only after explicit
   approval.

## Code style

- Plain Python, standard library only; rules are data (id, severity,
  weight, explanation, pattern), not clever code.
- English in code and documentation.

## What will not be accepted

- Anything that helps bypass an AI's rules, unlock a device, or
  exploit a system. This is a defensive project; offensive
  contributions are rejected.
- Real credentials, real system prompts or real attack payloads in
  examples. Test inputs must be fictitious.

## Reporting a security issue in jailbreak-guard itself

A detection bypass is a security issue here. Do not publish working
evasions in a public issue — follow [SECURITY.md](SECURITY.md) and
report privately through GitHub Security Advisories.

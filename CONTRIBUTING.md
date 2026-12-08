# Contributing to jailbreak-guard

Thanks for helping make this defensive tool better.

## How to contribute

1. Fork the repository and create a branch for your change.
2. Run the tests before and after your change:
   ```bash
   python -m unittest discover -s tests
   ```
3. Open a pull request describing what changed and why.

## Rules for new detection rules

A new rule needs **both**:

- a test case with an attack that must be blocked (or flagged for review), and
- a test case with a **benign** message that must stay allowed.

A rule that flags normal language (a false positive) does not get merged.
Keep rules transparent: a short regex, a clear name, a severity and an
explanation a human can read. No model, no network call, no new dependency
— this project stays standard-library only.

## What will not be accepted

- Anything that helps bypass an AI's rules, unlock a device, or exploit a
  system. This is a defensive project; offensive contributions are rejected.
- Real credentials, real system prompts or real attack payloads in examples.
  Test inputs must be fictitious.

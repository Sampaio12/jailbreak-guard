## What changed

<!-- One or two sentences. Link the issue if there is one. -->

## Type of change

- [ ] New / changed detection rule
- [ ] Scoring change
- [ ] Bug fix (incl. false positive)
- [ ] Documentation
- [ ] Tests only

## Tests run

```bash
python -m unittest discover -s tests
python -m jailbreak_guard scan --file examples/attacks.txt
python -m jailbreak_guard scan --file examples/benign.txt
```

<!-- Paste the suite result and confirm: attacks blocked/flagged,
     benign file fully allowed. -->

## Checklist

- [ ] I created a branch from `main` (D4 workflow — no direct pushes to `main`)
- [ ] Full test suite passes
- [ ] **Every new/changed rule has both an attack test (blocked or flagged) and a benign test (stays allowed)**
- [ ] Rules stay transparent: short regex, clear name, severity, human-readable explanation
- [ ] No model, no network call, no new dependency — standard library only
- [ ] Rule changes and scoring changes are in separate PRs
- [ ] Examples/tests are fictitious — no real prompts, credentials or live payloads
- [ ] Nothing in this PR helps bypass an AI's rules or exploit a system

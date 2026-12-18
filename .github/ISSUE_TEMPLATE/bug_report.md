---
name: Bug report
about: A wrong decision, a false positive or a crash in jailbreak-guard
title: "[Bug] "
labels: bug
---

> ⚠️ **Working evasion** (input that slips past the guard)? Do NOT
> use this template — report privately via GitHub Security
> Advisories (see SECURITY.md). False positives and ordinary bugs
> belong here.

**Type**
- [ ] False positive (benign message blocked or flagged)
- [ ] Wrong score / decision for a non-evasive input
- [ ] Crash or wrong output format
- [ ] Other

**Input**
The message that produced the wrong decision — **fictitious content
only** (no real system prompts, credentials or live payloads):

```
paste the message here
```

**Actual decision**
Paste the CLI output (command used, decision, score, matched rules).

**Expected decision**
Block / review / allow — and why. For false positives, explain the
benign context the rule misread.

**Environment**
- jailbreak-guard version:
- Python version:
- OS:

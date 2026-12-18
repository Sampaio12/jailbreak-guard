---
name: Feature request
about: A new detection rule or a detector improvement
title: "[Feature] "
labels: enhancement
---

**The attack pattern**
What jailbreak / prompt-injection phrasing should the guard catch
that it misses today? Describe the pattern in general terms, with a
**fictitious** example — never a real system prompt, credential or
live payload. (If your example is a *working evasion* against the
current release, stop and use the private advisory route in
SECURITY.md instead.)

**Proposed rule**
Suggested pattern, severity and weight, and the explanation a human
should read when it matches — following the existing `JBxxx`
conventions.

**The benign near-miss (required)**
A rule is only accepted together with its false-positive case: give
a **benign** message that resembles the pattern and must stay
allowed. A rule that flags normal language does not get merged.

**Fit with the constraints**
Standard library only, no model, no network. Explain how the
proposal stays within that.

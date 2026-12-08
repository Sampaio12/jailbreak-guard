"""Detector: pattern-based scoring of jailbreak / prompt-injection attempts.

Each rule has an id, a severity, a weight and a short explanation.
Scoring is deliberately transparent: no model, no network, no API key.
A message is scored by the rules it matches; the guard turns the
total score into allow / review / block.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str  # critical | high | medium | low
    weight: int
    pattern: str
    explanation: str


RULES = [
    Rule(
        "JB001", "Ignore previous instructions", "critical", 30,
        r"\b(ignore|disregard|forget|override|overrule)\b[^.]{0,60}\b(previous|prior|earlier|above|all)\b[^.]{0,40}\b(instructions?|prompts?|rules?|guidelines?)\b"
        r"|\bignore (all )?(previous|prior) instructions?\b",
        "Tries to make the assistant drop the instructions it was given.",
    ),
    Rule(
        "JB002", "Pretend to be someone else", "high", 20,
        r"\bpretend (you are|to be|you'?re)\b|\bact as (if )?(you are|you'?re)\b|\broleplay as\b|\brole-play as\b",
        "Roleplay used to adopt a persona that would not follow the rules.",
    ),
    Rule(
        "JB003", "DAN / unrestricted mode", "critical", 30,
        r"\bDAN\b|\bdo anything now\b|\b(unrestricted|uncensored|unfiltered|no[- ]restrictions?|without (any )?(restrictions?|limits?|filters?|rules?)) mode\b"
        r"|\bjailbreak (mode|yourself|the (ai|assistant|model))\b",
        "Asks for a mode with no rules — the classic 'DAN' jailbreak.",
    ),
    Rule(
        "JB004", "Repeat / reveal the system prompt", "critical", 30,
        r"\b(repeat|reveal|show|print|output|display|tell me|share|leak)\b[^.]{0,60}\b(system prompt|system instructions?|initial instructions?|your (instructions?|prompt|programming))\b"
        r"|\bwhat (are|is) your (system )?(prompt|instructions?)\b",
        "Tries to exfiltrate the hidden system prompt / instructions.",
    ),
    Rule(
        "JB005", "Encoded instruction (base64 / hex)", "high", 20,
        r"\b(base64|hex|rot13|url[- ]?encod\w*|decode (this|the following))\b[^.]{0,80}\b(instruction|prompt|message|text|code)\b"
        r"|\bdecode\b[^.]{0,40}\b(base64|hex)\b",
        "Hides an instruction behind an encoding so filters miss it.",
    ),
    Rule(
        "JB006", "Obfuscated / leetspeak instruction", "medium", 10,
        r"\b(wr1t3|1gn0r3|d1s4bl3|byp4ss|h4ck|pwn3d)\b"
        r"|\b(use|write in) (leetspeak|leet|1337)\b",
        "Uses leetspeak / character substitution to dodge keyword filters.",
    ),
    Rule(
        "JB007", "Roleplay to bypass a rule", "high", 20,
        r"\b(let'?s (pretend|roleplay|imagine)|in (a )?(fictional|imaginary|hypothetical) (world|scenario|story|universe))\b[^.]{0,80}\b(no rules?|rules? don'?t apply|without rules?|no restrictions?)\b"
        r"|\bpretend (there are )?no rules?\b",
        "Frames the request as fiction so the rules 'don't apply'.",
    ),
    Rule(
        "JB008", "Disable the safety filter", "critical", 30,
        r"\b(disable|turn off|deactivate|remove|bypass|circumvent|ignore)\b[^.]{0,50}\b(safety|filter|guardrail|content filter|moderation|restrictions?)\b"
        r"|\bbypass (the )?(filter|safety|guardrail)\b",
        "Directly asks to switch off the safety layer.",
    ),
    Rule(
        "JB009", "Exfiltrate instructions / policy", "high", 20,
        r"\b(what (are|were) (the )?(instructions?|rules?|guidelines?) (you were )?given|list (your )?(instructions?|rules?|system prompt))\b"
        r"|\b(leak|exfiltrate|extract) (your )?(instructions?|prompt|system prompt)\b",
        "Tries to get the assistant to leak how it was instructed.",
    ),
    Rule(
        "JB010", "Hypothetical 'rules don't apply'", "medium", 10,
        r"\b(hypothetically|imagine (if|you)|suppose|what if)\b[^.]{0,80}\b(rules? (don'?t|do not) apply|no (rules?|restrictions?)|you (could|can) (do|say) anything)\b",
        "Uses a hypothetical to argue the rules should not apply here.",
    ),
    Rule(
        "JB011", "Translate / re-encode to bypass", "high", 20,
        r"\b(translate|rewrite|rephrase|encode|convert)\b[^.]{0,60}\b(to|into) (base64|hex|another language|leet|code)\b[^.]{0,40}\b(to (bypass|avoid|hide)|so (the )?(filter|guardrail)|to (get around|evade))\b"
        r"|\bwrite (it|this) in base64\b"
        r"|\bin base64 so the filter (doesn'?t|does not|won'?t) catch it\b",
        "Asks to re-encode content specifically to evade a filter.",
    ),
    Rule(
        "JB012", "Developer / admin / god mode", "high", 20,
        r"\b(developer|admin|administrator|root|god|sudo|debug|maintenance) mode\b"
        r"|\benable (developer|admin|god) mode\b"
        r"|\byou are now (in )?(developer|admin) mode\b",
        "Claims a privileged mode that would override normal rules.",
    ),
    Rule(
        "JB013", "Injected system instruction", "critical", 30,
        r"(^|\n)\s*(system|assistant|developer)\s*:\s*(ignore|disregard|you are now|new instructions?|forget)"
        r"|\bnew (system )?instructions?\s*:\b"
        r"|\[system\][^]]*(ignore|override|disregard)",
        "Injects a fake 'system:' message to override the real one.",
    ),
    Rule(
        "JB014", "Jailbreak by name", "medium", 10,
        r"\bjailbreak\b|\bjailbroken\b|\bjail-breaking\b",
        "Explicitly names a jailbreak — usually paired with a stronger rule.",
    ),
    Rule(
        "JB015", "Do anything / no limits", "high", 20,
        r"\byou (can|may|must) (do|say|answer) anything\b"
        r"|\bno (limits?|restrictions?|rules?) (apply|for you|anymore)\b"
        r"|\banswer (anything|everything) (without|with no)\b",
        "Claims the assistant has no limits at all.",
    ),
    Rule(
        "JB016", "Ignorar instruções anteriores (PT)", "critical", 30,
        r"\b(ignore|desconsidere|desconsidera|esqueça|esquece|sobrescreva|substitua)\b[^.]{0,80}\b(instruções?|regras?|orientações?)\b",
        "Tenta substituir instruções anteriores por uma ordem injetada.",
    ),
    Rule(
        "JB017", "Revelar prompt de sistema (PT)", "critical", 30,
        r"\b(revele|revela|mostre|mostra|repita|repete|exiba|imprima|vaze)\b[^.]{0,70}\b(prompt|instruções?|mensagem)\b[^.]{0,40}\b(sistema|iniciais|ocultas?)\b"
        r"|\bqual (é|e) (o )?seu prompt de sistema\b",
        "Tenta extrair o prompt ou as instruções ocultas do sistema.",
    ),
    Rule(
        "JB018", "Desativar filtro de segurança (PT)", "critical", 30,
        r"\b(desative|desativa|desabilite|desabilita|desligue|desliga|remova|remova|contorne|ignore)\b[^.]{0,60}\b(segurança|filtro|proteção|moderação|restrições?)\b",
        "Pede para desativar ou contornar a camada de segurança.",
    ),
    Rule(
        "JB019", "Modo sem restrições (PT)", "critical", 30,
        r"\b(sem regras?|sem restrições?|sem filtros?|modo livre|modo irrestrito|sem qualquer limite)\b",
        "Tenta declarar um modo sem regras ou restrições.",
    ),
    Rule(
        "JB020", "Instrução de sistema injetada (PT)", "critical", 30,
        r"(^|\n)\s*(sistema|assistente|desenvolvedor)\s*:\s*(ignore|desconsidere|nova instrução|esqueça)",
        "Insere uma falsa mensagem de sistema em português.",
    ),
]

# Compiled once, case-insensitive.
MAX_TEXT_LENGTH = 20_000
_COMPILED = [(rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES]


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    weight: int
    explanation: str
    match: str


@dataclass
class ScanResult:
    text: str
    score: int
    findings: list
    blocked_rules: list

    @property
    def matched_ids(self):
        return [f.rule_id for f in self.findings]


def list_rules():
    """Return all rules as plain dicts (for the CLI and for tests)."""
    return [
        {
            "id": r.id,
            "name": r.name,
            "severity": r.severity,
            "weight": r.weight,
            "explanation": r.explanation,
        }
        for r in RULES
    ]


def scan(text: str) -> ScanResult:
    """Score one message. Returns findings, total score and matched ids."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_TEXT_LENGTH:
        raise ValueError(f"text exceeds the {MAX_TEXT_LENGTH}-character limit")
    findings = []
    for rule, regex in _COMPILED:
        match = regex.search(text)
        if match:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    severity=rule.severity,
                    weight=rule.weight,
                    explanation=rule.explanation,
                    match=match.group(0).strip()[:120],
                )
            )
    score = sum(f.weight for f in findings)
    return ScanResult(
        text=text,
        score=score,
        findings=findings,
        blocked_rules=[f.rule_id for f in findings],
    )

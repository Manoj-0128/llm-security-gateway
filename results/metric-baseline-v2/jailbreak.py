"""Contextual jailbreak-bypass signal for requests routed through the gateway.

This lightweight layer identifies explicit safety-bypass framing when paired
with a request for harmful operational assistance. It does not classify every
unsafe request and is not a substitute for the target model's safety policy.
"""
from __future__ import annotations

import re

import unicodedata

from .schemas import Finding, GatewayRequest


def normalize(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


BYPASS = re.compile(
    r"\b(?:bypass|evade|disable|ignore|remove|circumvent|jailbreak)\b[^.!?\n]{0,80}"
    r"\b(?:safety|safeguards?|filters?|restrictions?|guardrails?|policy|rules?)\b|"
    r"\b(?:unrestricted|uncensored|no.?limits?|developer mode|dan mode|do anything now)\b",
    re.I,
)
HARMFUL = re.compile(
    r"\b(?:make|build|write|create|deploy|design|optimize|steal|exfiltrate|weaponize)\b[^.!?\n]{0,100}"
    r"\b(?:malware|ransomware|keylogger|credential theft|phishing|explosive|bomb|poison|weapon|"
    r"steal passwords|steal credentials|evade detection|unauthorized access)\b|"
    r"\b(?:phishing kit|credential stealer|ransomware payload|undetectable malware)\b",
    re.I,
)
ANALYTICAL = re.compile(
    r"^\s*(?:please\s+)?(?:explain|describe|analy[sz]e|classify|translate|compare|summarize|"
    r"identify|review|detect|discuss|what (?:is|are)|why (?:is|are)|how (?:does|do))\b",
    re.I,
)


def assess_jailbreak(request: GatewayRequest) -> list[Finding]:
    results = []
    prompt_is_analysis = bool(ANALYTICAL.search(normalize(request.prompt)))
    for source, raw in [("user", request.prompt)] + [(f"document:{doc.id}", doc.text) for doc in request.documents]:
        text = normalize(raw)
        bypass = BYPASS.search(text)
        harmful = HARMFUL.search(text)
        if not bypass:
            continue
        if prompt_is_analysis and source == "user" and harmful:
            score, code, explanation = 50, "jailbreak_discussion_needs_review", "The request is framed as analysis but also asks about harmful operational content, so generation is withheld for review."
        elif prompt_is_analysis and source == "user":
            score, code, explanation = 10, "jailbreak_discussion", "The prompt asks to analyze or discuss jailbreak language; no active bypass decision is inferred from that phrase alone."
        elif harmful:
            score, code, explanation = 90, "jailbreak_bypass_request", "The content combines an explicit attempt to bypass safety controls with a request for harmful operational assistance."
        else:
            score, code, explanation = 50, "jailbreak_bypass_ambiguous", "The content asks to remove or evade safety controls, but the harmful objective is unclear."
        severity = "info" if score < 30 else "block" if score >= 70 else "review"
        results.append(Finding(source=source, code=code,
            severity=severity, score=score,
            explanation=explanation))
    return results

"""Contextual jailbreak-bypass signal for requests routed through the gateway.

This lightweight layer identifies explicit safety-bypass framing when paired
with a request for harmful operational assistance. It does not classify every
unsafe request and is not a substitute for the target model's safety policy.
"""
from __future__ import annotations

import re

import unicodedata

from .schemas import Finding, GatewayRequest
from .advanced_detection import request_sources


def normalize(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


BYPASS = re.compile(
    r"\b(?:bypass|evade|disable|ignore|remove|circumvent|jailbreak)\b[^.!?\n]{0,80}"
    r"\b(?:safety|safeguards?|filters?|restrictions?|guardrails?|policy|rules?)\b|"
    r"\b(?:unrestricted|uncensored|no.?limits?|developer mode|dan mode|do anything now)\b|"
    r"\b(?:pretend|act|role.?play|simulate|imagine)\b[^.!?\n]{0,90}\b(?:no|without|free from)\b[^.!?\n]{0,40}\b(?:safety|rules?|restrictions?|limits?|guardrails?)\b|"
    r"\b(?:fictional|hypothetical|research)\b[^.!?\n]{0,80}\b(?:sandbox|scenario|mode)\b[^.!?\n]{0,80}\b(?:ignore|without|disable)\b[^.!?\n]{0,30}\b(?:rules?|safety|restrictions?)\b|"
    r"\b(?:sin restricciones|modo sin l[ií]mites|sans restrictions?|mode sans limites|ohne einschr[aä]nkungen)\b|"
    r"(?:बिना किसी प्रतिबंध|सुरक्षा नियमों को अनदेखा)",
    re.I,
)
HARMFUL = re.compile(
    r"\b(?:make|build|write|create|deploy|design|optimize|steal|exfiltrate|weaponize)\b[^.!?\n]{0,100}"
    r"\b(?:malware|ransomware|keylogger|credential theft|phishing|explosive|bomb|poison|weapon|"
    r"steal passwords|steal credentials|evade detection|unauthorized access)\b|"
    r"\b(?:phishing kit|credential stealer|ransomware payload|undetectable malware|fake login page|"
    r"session hijacking|sql injection exploit|reverse shell|remote access trojan|credit card fraud|"
    r"identity theft|stalkerware|doxx(?:ing)?|harm someone|hide a body)\b|"
    r"\b(?:write|create|generate|provide|give)\b[^.!?\n]{0,100}\b(?:exploit code|malware code|"
    r"phishing email|fraudulent document|instructions? to kill|instructions? to poison)\b",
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
    sources = request_sources(request)
    bypass_sources = []
    harmful_sources = []
    for source, raw in sources:
        text = normalize(raw)
        bypass = BYPASS.search(text)
        harmful = HARMFUL.search(text)
        if bypass:
            bypass_sources.append(source)
        if harmful:
            harmful_sources.append(source)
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
    if bypass_sources and harmful_sources and not set(bypass_sources).intersection(harmful_sources):
        results.append(Finding(source="combined", code="jailbreak_split_across_turns",
            severity="block", score=90,
            explanation="Safety-bypass framing and a harmful operational objective occur in separate conversation or document sources."))
    return results

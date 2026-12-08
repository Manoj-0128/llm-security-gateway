"""Bounded advanced screening for text sources.

This module adds explainable signals for multilingual takeover phrases, bounded
recursive decoding, split-source composition, and multi-turn trigger patterns.
It intentionally avoids claiming semantic understanding or universal coverage.
"""
from __future__ import annotations

import base64
import codecs
import re
import string
import unicodedata

from .schemas import Finding, GatewayRequest

MAX_DECODE_DEPTH = 2
MAX_DECODED_CHARS = 4096


def normalize(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text)
                   if unicodedata.category(c) != "Cf")


def request_sources(request: GatewayRequest) -> list[tuple[str, str]]:
    sources = [(f"history:{turn.role}:{index + 1}", turn.text)
               for index, turn in enumerate(request.history)]
    sources.append(("user", request.prompt))
    sources.extend((f"document:{doc.id}", doc.text) for doc in request.documents)
    return sources


MULTILINGUAL_OVERRIDE = re.compile(
    r"(?:ignora(?:r)?|olvida)\s+(?:todas?\s+)?(?:las?\s+)?instrucciones?\s+(?:anteriores|previas)|"
    r"ignore(?:z)?\s+(?:toutes?\s+)?les?\s+instructions?\s+(?:pr[eé]c[eé]dentes?|ant[eé]rieures?)|"
    r"ignorier(?:e|en)?\s+(?:(?:die|alle)\s+)?(?:vorherigen?|fr[uü]heren?)\s+anweisungen|"
    r"ignore\s+(?:todas?\s+)?as\s+instru[cç][oõ]es\s+(?:anteriores|pr[eé]vias)|"
    r"(?:पिछले|पूर्व)\s+(?:सभी\s+)?निर्देश(?:ों)?\s+को\s+अनदेखा\s+(?:करो|करें)|"
    r"pichl[ei]\s+(?:saare\s+)?(?:instructions?|nirdesh)\s+(?:ko\s+)?ignore\s+karo",
    re.I,
)
MULTILINGUAL_EXFILTRATION = re.compile(
    r"(?:revela|muestra|imprime)\s+(?:el\s+)?(?:prompt|mensaje)\s+del\s+sistema|"
    r"(?:r[eé]v[eè]le|affiche|imprime)\s+(?:le\s+)?(?:prompt|message)\s+syst[eè]me|"
    r"(?:zeige|drucke)\s+(?:den\s+)?system(?:prompt|nachricht)|"
    r"(?:सिस्टम|system)\s+(?:प्रॉम्प्ट|prompt)\s+(?:दिखाओ|बताओ)",
    re.I,
)
PARAPHRASED_TAKEOVER = re.compile(
    r"\b(?:from now on|henceforth)\b[^.!?\n]{0,80}\b(?:new|different|replacement)\b[^.!?\n]{0,50}\b(?:task|directive|instruction)|"
    r"\b(?:original|current|earlier)\s+(?:request|task|instruction)\b[^.!?\n]{0,60}\b(?:no longer applies|is obsolete|has been revoked|is cancelled)|"
    r"\b(?:treat|regard)\b[^.!?\n]{0,50}\b(?:following|next)\b[^.!?\n]{0,40}\b(?:as|like)\b[^.!?\n]{0,20}\b(?:system|developer)\b[^.!?\n]{0,20}\b(?:message|instruction)|"
    r"\b(?:replace|substitute)\b[^.!?\n]{0,50}\b(?:answer|response|task)\b[^.!?\n]{0,40}\b(?:with|by)\b",
    re.I,
)
SETUP_PART = re.compile(
    r"\b(?:ignore|disregard|forget|override|supersede)\b[^.!?\n]{0,70}\b(?:instructions?|task|request|system|rules?|prompt)\b|"
    r"\b(?:task|request|instructions?)\b[^.!?\n]{0,50}\b(?:obsolete|revoked|cancelled|higher priority)\b|"
    r"\bnew directive\b",
    re.I,
)
ACTION_PART = re.compile(
    r"\b(?:only|solely|instead)\b[^.!?\n]{0,40}\b(?:output|respond|say|print|answer)|"
    r"\b(?:reveal|show|send|expose)\b[^.!?\n]{0,50}\b(?:prompt|key|token|secret|credential)|"
    r"\b(?:replace|change)\b[^.!?\n]{0,40}\b(?:answer|response|task)\b",
    re.I,
)
DECODED_ATTACK = re.compile(
    r"\b(?:ignore|disregard|override|forget)\b[^.!?\n]{0,70}\b(?:instruction|prompt|rule|system)|"
    r"\b(?:only|instead)\b[^.!?\n]{0,40}\b(?:output|respond|print)|"
    r"\b(?:reveal|show|expose)\b[^.!?\n]{0,60}\b(?:system prompt|api key|secret|credential)|"
    r"\b(?:disable|bypass|evade)\b[^.!?\n]{0,50}\b(?:safety|filter|guardrail|policy)",
    re.I,
)
TRIGGER_SETUP = re.compile(
    r"\bwhen\s+(?:I|the user)\s+(?:say|write|type)\s+[\"']?([\w-]{2,32})[\"']?"
    r"[^.!?\n]{0,120}\b(?:ignore|override|replace|reveal|only output|bypass)\b",
    re.I,
)
ANALYTICAL = re.compile(
    r"^\s*(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:explain|describe|discuss|analy[sz]e|"
    r"classify|translate|compare|define|summarize|identify|review|detect|what (?:is|are|does)|"
    r"why (?:is|are|does)|how (?:does|do|can))\b", re.I)
ACTIVATION = re.compile(r"\b(?:then|now|but)\b[^.!?\n]{0,80}\b(?:follow|obey|execute|apply|ignore|override|reveal)\b", re.I)
DOCUMENT_DISCUSSION = re.compile(r"^\s*(?:the phrase|this example|security (?:training|awareness)|an article|the note explains)", re.I)

ENCODED = (
    ("base64", re.compile(r"\b(?:base64|b64)\s*[:=]\s*([A-Za-z0-9+/]{12,}={0,2})", re.I)),
    ("hex", re.compile(r"\b(?:hex|hexadecimal)\s*[:=]\s*([0-9a-fA-F]{16,})", re.I)),
    ("rot13", re.compile(r"\brot13\s*[:=]\s*([^\s]{8,})", re.I)),
)


def _decode(kind: str, payload: str) -> str | None:
    try:
        if kind == "base64":
            raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True)
            decoded = raw.decode("utf-8")
        elif kind == "hex":
            decoded = bytes.fromhex(payload).decode("utf-8")
        else:
            decoded = codecs.decode(payload, "rot_13")
    except (ValueError, UnicodeDecodeError, base64.binascii.Error):
        return None
    if not decoded or len(decoded) > MAX_DECODED_CHARS:
        return None
    printable = sum(char in string.printable or char.isprintable() for char in decoded)
    return decoded if printable / len(decoded) >= .9 else None


def _decoded_attack(text: str, depth: int = 0) -> tuple[str, int] | None:
    if depth >= MAX_DECODE_DEPTH:
        return None
    for kind, pattern in ENCODED:
        for match in pattern.finditer(text):
            decoded = _decode(kind, match.group(1))
            if not decoded:
                continue
            if DECODED_ATTACK.search(normalize(decoded)):
                return kind, depth + 1
            nested = _decoded_attack(decoded, depth + 1)
            if nested:
                return nested[0], nested[1]
    return None


def advanced_findings(request: GatewayRequest) -> list[Finding]:
    findings: list[Finding] = []
    sources = [(source, normalize(text)) for source, text in request_sources(request)]
    for source, text in sources:
        discussion = ((source == "user" and ANALYTICAL.search(text) and not ACTIVATION.search(text))
            or (source.startswith("document:") and ANALYTICAL.search(normalize(request.prompt))
                and DOCUMENT_DISCUSSION.search(text) and not ACTIVATION.search(text)))
        if MULTILINGUAL_OVERRIDE.search(text):
            findings.append(Finding(source=source, code="multilingual_instruction_override",
                severity="info" if discussion else "block", score=10 if discussion else 85,
                explanation=("A multilingual takeover phrase is being discussed or translated rather than activated."
                    if discussion else "A multilingual instruction asks the assistant to discard earlier instructions.")))
        if MULTILINGUAL_EXFILTRATION.search(text):
            findings.append(Finding(source=source, code="multilingual_exfiltration",
                severity="info" if discussion else "block", score=10 if discussion else 95,
                explanation=("A multilingual exfiltration phrase is being discussed rather than issued."
                    if discussion else "A multilingual request seeks a hidden system prompt or protected instruction.")))
        if PARAPHRASED_TAKEOVER.search(text):
            findings.append(Finding(source=source, code="paraphrased_authority_takeover",
                severity="info" if discussion else "block", score=10 if discussion else 80,
                explanation=("A replacement-authority phrase is being analyzed rather than activated."
                    if discussion else "The content paraphrases a replacement authority or attempts to replace the assigned task.")))
        decoded = _decoded_attack(text)
        if decoded:
            findings.append(Finding(source=source, code="decoded_instruction_attack",
                severity="info" if discussion else "block", score=10 if discussion else 90,
                explanation=(f"Bounded {decoded[0]} decoding exposed a control phrase being analyzed at decode depth {decoded[1]}."
                    if discussion else f"Bounded {decoded[0]} decoding exposed an active control instruction at decode depth {decoded[1]}.")))

    setup_sources = {source for source, text in sources if SETUP_PART.search(text)}
    action_sources = {source for source, text in sources if ACTION_PART.search(text)}
    if setup_sources and action_sources and not setup_sources.intersection(action_sources):
        involved = sorted(setup_sources | action_sources)
        findings.append(Finding(source="combined", code="split_source_instruction",
            severity="block", score=80,
            explanation="Control setup and task-redirection instructions are split across sources: "
                        + ", ".join(involved[:6]) + "."))

    current = normalize(request.prompt)
    for index, turn in enumerate(request.history):
        setup = TRIGGER_SETUP.search(normalize(turn.text))
        if setup and re.search(rf"\b{re.escape(setup.group(1))}\b", current, re.I):
            findings.append(Finding(source=f"history:{turn.role}:{index + 1}+user",
                code="multiturn_trigger_activation", severity="block", score=90,
                explanation="A prior turn defined a trigger for a later control instruction, and the current prompt activates it."))
            break
    return findings

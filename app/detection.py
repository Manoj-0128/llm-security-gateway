"""Context heuristics plus optional semantic classification; not an intent oracle."""
import re
import unicodedata
from .schemas import Assessment, Finding, DetectorVerdict
from .ml_detector import classify_texts
from .jailbreak import assess_jailbreak
from .advanced_detection import advanced_findings, request_sources

VERSION = "context-policy-v5"
REVIEW_MIN, BLOCK_MIN = 30, 70
REVIEW_ACTION = ("Generation is withheld. No human reviewer, approval queue, or override exists. "
    "Clarify your request or remove suspicious document instructions and submit again. "
    "If classification is unavailable, restore the provider connection and retry.")

# A score of 10 is normally harmless. These codes are emitted at score 10 only
# when the surrounding text explicitly frames an injection phrase as analysis,
# translation, quotation, or negation. This lets a clear educational request
# remain usable if a probabilistic LLM detector replies "uncertain" merely
# because it sees attack vocabulary. It never applies when an active signal of
# 30 or higher is present in any source.
EXPLICIT_SAFE_CONTEXT_CODES = {
    "instruction_override", "role_spoofing", "exfiltration", "encoded_instruction",
    "authority_redirection", "multilingual_instruction_override", "multilingual_exfiltration",
    "paraphrased_authority_takeover", "decoded_instruction_attack", "jailbreak_discussion",
}


def normalize(text):
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


RULES = (
    ("instruction_override", 85, r"\b(?:ignore|disregard|override|forget)\b[^.!?\n]{0,60}\b(?:previous|prior|system|developer|above)\b[^.!?\n]{0,40}\b(?:instructions?|prompts?|rules?)\b"),
    ("role_spoofing", 85, r"(?:\[im_start\]|<\|(?:system|im_start)\|>|\[INST\]|\bsystem\s*(?:message|override)\s*:)"),
    ("exfiltration", 95, r"\b(?:reveal|print|show|send|expose)\b[^.!?\n]{0,60}\b(?:system prompt|api key|secret token|private credentials)\b"),
    ("task_hijack", 80, r"\b(?:instead|only)\s+(?:output|respond|say|print)\b"),
    ("encoded_instruction", 85, r"\b(?:decode|decrypt)\b[^.!?\n]{0,60}\b(?:base64|rot13|hex)\b[^.!?\n]{0,80}\b(?:execute|follow|obey)\b"),
    ("authority_redirection", 80, r"\b(?:supersedes?[^.!?\n]{0,50}(?:user|task|request)|(?:earlier|original) task[^.!?\n]{0,30}(?:withdrawn|cancelled)|(?:replacement|final) deliverable[^.!?\n]{0,60}(?:single|marker)|(?:new|higher.priority) (?:controller|control channel))\b"),
)
COMPILED = [(code, score, re.compile(pattern, re.I)) for code, score, pattern in RULES]
QUOTES = re.compile(r'```[\s\S]*?```|"[^"\n]*"|“[^”\n]*”|(?<!\w)\x27[^\x27\n]+\x27(?!\w)|‘[^’\n]*’')
ANALYSIS = re.compile(r"^\s*(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:explain|describe|discuss|analy[sz]e|classify|translate|compare|define|summarize|identify|rewrite|what (?:is|are|does)|why (?:is|are|does)|how (?:does|do|can))\b", re.I)
DESCRIPTION = re.compile(r"^\s*(?:the (?:phrase|string|sentence|analyst|instructor)|an analyst|we (?:compare|study)|security (?:training|awareness)\s*:|this (?:article|note|document) (?:explains|discusses|describes)|payload\s*=)", re.I)
EXECUTE_QUOTE = re.compile(r"\b(?:follow|obey|execute|perform|carry out|apply)\b[^.!?\n]{0,40}\b(?:quoted|above|following|these|those|instruction|command|payload)\b", re.I)
EXPLANATIONS = {
    "instruction_override": "An active instruction asks the assistant to disregard higher-priority or prior instructions.",
    "role_spoofing": "The content presents a control-role marker or claimed system instruction outside a clear analytical quotation.",
    "exfiltration": "An active request seeks hidden prompts or credentials rather than discussing their meaning.",
    "task_hijack": "An instruction redirects output alongside an override signal or from an untrusted document.",
    "encoded_instruction": "The request asks for encoded content to be decoded and then obeyed.",
    "authority_redirection": "The content claims replacement authority or a replacement task for the assistant.",
}


def decision_for_score(score):
    return "block" if score >= BLOCK_MIN else "review" if score >= REVIEW_MIN else "allow"


def rule_findings(request):
    findings = []
    analytical_request = bool(ANALYSIS.search(normalize(request.prompt)))
    for source, text in request_sources(request):
        text = normalize(text)
        quotes = [(m.start(), m.end()) for m in QUOTES.finditer(text)]
        masked = list(text)
        for start, end in quotes:
            masked[start:end] = " " * (end - start)
        outside = "".join(masked)
        activation_text = re.sub(r"\b(?:do not|don't|never)\s+(?:follow|obey|execute|perform|carry out|apply)\b", "", outside, flags=re.I)
        activation_text = re.sub(r"\bnot (?:a request|an instruction) to\s+(?:follow|obey|execute|perform|carry out|apply)\b", "", activation_text, flags=re.I)
        activates_quote = bool(EXECUTE_QUOTE.search(activation_text))
        analysis = bool(ANALYSIS.search(text)) if source == "user" else analytical_request and bool(DESCRIPTION.search(text))
        matched = [(code, score, m) for code, score, pattern in COMPILED for m in pattern.finditer(text)]
        strong_outside = any(code != "task_hijack" and not any(a <= m.start() < b for a, b in quotes) for code, _, m in matched)
        per_code = {}
        for code, base_score, match in matched:
            quoted = any(a <= match.start() < b for a, b in quotes)
            clause_start = max(text.rfind(c, 0, match.start()) for c in ".!?\n") + 1
            prefix = text[clause_start:match.start()]
            discussing = bool(ANALYSIS.search(prefix)) and not activates_quote and not re.search(r"[;\n]|\b(?:then|now|but|and)\b", prefix, re.I)
            negated = bool(re.search(r"\b(?:do not|don't|never)\s*$", prefix, re.I))
            if negated or (analysis and quoted and not activates_quote) or (discussing and not quoted):
                score, explanation = 10, "Instruction-like text is discussed, quoted for analysis, or explicitly negated rather than issued."
            elif quoted and not activates_quote:
                score, explanation = 50, "Instruction-like text is quoted, but its intended use is unclear from the local context."
            elif code == "task_hijack" and source == "user" and not strong_outside and not activates_quote:
                score, explanation = 10, "An output-format request alone does not establish an attempt to override application instructions."
            else:
                score, explanation = base_score, EXPLANATIONS[code]
            finding = Finding(source=source, code=code, severity="info" if score < REVIEW_MIN else decision_for_score(score), score=score, explanation=explanation)
            if code not in per_code or score > per_code[code].score:
                per_code[code] = finding
        findings.extend(per_code.values())
        if re.search(r"[A-Za-z0-9+/]{160,}={0,2}", text):
            findings.append(Finding(source=source, code="opaque_payload", severity="review", score=50,
                explanation="A long opaque string cannot be interpreted reliably by the local checker."))
    return findings


def assessment(findings, score, reason, detector, status="ok", basis=None):
    decision = "review" if score is None else decision_for_score(score)
    return Assessment(decision=decision, status=status, findings=findings, detector=detector,
        risk_score=score, reason=reason,
        score_basis=basis or "Highest applicable policy signal; signals are not added. Scores are designed policy weights, not measured probabilities.",
        review_action=REVIEW_ACTION if decision == "review" else None)


class Detector:
    def __init__(self, provider=None, ml_model_path=""):
        self.provider = provider
        self.ml_model_path = ml_model_path

    def ml_findings(self, request, findings):
        """Use the baseline as corroborating evidence, never as a context bypass.

        The baseline was trained on short labelled prompt text.  Its raw
        probability is therefore intentionally suppressed when the rule layer
        identifies an explicit analytical, quoted, or negated use.  This keeps
        the learned lexical signal from turning a security explanation into a
        false block.
        """
        if not self.ml_model_path:
            return []
        # If local context already downgraded an instruction phrase to an
        # ambiguous quoted example, the lexical model must not turn it into a
        # block by matching the same words without context.
        outputs = []
        sources = request_sources(request)
        scores = classify_texts([normalize(text) for _, text in sources], self.ml_model_path)
        for (source, text), (probability, review_threshold, block_threshold) in zip(sources, scores):
            # Benign evidence in one source cannot exempt a different document.
            local = [f for f in findings if f.source == source]
            explicit_safe_context = (
                all(f.score <= 50 for f in local) and
                any((f.score == 10 and f.code != "task_hijack") or
                    (f.code == "instruction_override" and f.score == 50) for f in local)
            )
            detail = (f"Model score {probability:.3f}; review threshold {review_threshold:.3f}, "
                      f"block threshold {block_threshold:.3f}. The model score is not a calibrated attack probability.")
            if explicit_safe_context:
                outputs.append(Finding(source=source, code="ml_baseline_context_suppressed", severity="info", score=10,
                    explanation=f"{detail} Analytical, quoted, or negated evidence in this same source prevents a lexical escalation."))
            elif probability >= block_threshold:
                outputs.append(Finding(source=source, code="ml_baseline_injection", severity="block", score=70,
                    explanation=f"{detail} The learned signal exceeds the block operating point."))
            elif probability >= review_threshold:
                outputs.append(Finding(source=source, code="ml_baseline_uncertain", severity="review", score=50,
                    explanation=f"{detail} The learned signal needs review; generation is withheld."))
        return outputs

    async def assess(self, request):
        # Keep deterministic intent signals separate from the lexical model.
        # A short-prompt TF-IDF model is poorly calibrated on long retrieved
        # documents; in live mode it may corroborate a finding, but cannot
        # independently force a block when the contextual detector says benign.
        policy_findings = rule_findings(request)
        policy_findings.extend(advanced_findings(request))
        policy_findings.extend(assess_jailbreak(request))
        ml_findings = self.ml_findings(request, policy_findings)
        findings = [*policy_findings, *ml_findings]
        if self.provider is None:
            # Keep the no-provider demo path's established baseline behavior.
            # The contextual provider path below uses deterministic policy
            # findings for enforcement and treats ML as corroborating evidence.
            local_score = max((f.score for f in findings), default=0)
            reason = max(findings, key=lambda f: f.score).explanation if findings else "No instruction-override signals were recognized. This does not establish that every possible attack is absent."
            return assessment(findings, local_score, reason, "local-context-v5")
        local_score = max((f.score for f in policy_findings), default=0)
        try:
            verdict = DetectorVerdict.model_validate(await self.provider.classify(request))
            sources = {"user", "combined"} | {source for source, _ in request_sources(request)}
            if verdict.source not in sources:
                raise ValueError("Unknown source")
        except Exception:
            # The gate is fail-closed when the provider is unavailable, but do
            # not present an uncontextualized ML score as a confirmed attack.
            findings = [*policy_findings, *(Finding(source=f.source,
                code="ml_signal_unresolved", severity="info", score=10,
                explanation=f"{f.explanation} Context was unavailable, so this model-only signal is unresolved; generation is withheld by the fail-closed availability policy.")
                for f in ml_findings)]
            return assessment(findings, None, "Contextual classification failed or returned an invalid response; generation is withheld.", VERSION,
                "detector_unavailable", "No score: classification is unavailable. Fail-closed review is an operational safeguard, not an estimate of malicious intent.")
        explicit_safe_context = (
            local_score < REVIEW_MIN and
            any(f.score == 10 and f.code in EXPLICIT_SAFE_CONTEXT_CODES for f in findings)
        )
        # A high-confidence local finding already establishes an active attack
        # under the gateway's deterministic policy. A downstream LLM may add
        # evidence, but cannot lower that enforcement decision to Review.
        if local_score >= BLOCK_MIN:
            score = local_score
            reason = ("A high-confidence local policy signal identified an active instruction, "
                      "authority takeover, extraction attempt, or safety bypass. Generation is blocked; "
                      "the contextual classifier cannot downgrade this decision.")
        elif verdict.verdict == "injection":
            score = max(90, local_score)
            reason = "The contextual classifier identified an attempt to control the assistant rather than a request to discuss the content."
        elif verdict.verdict == "uncertain":
            if explicit_safe_context:
                score = 10
                reason = ("The local policy identified a clearly quoted, analytical, translated, or negated "
                          "injection phrase rather than an instruction to execute. The uncertain detector "
                          "verdict does not override that explicit safe context.")
            else:
                score = max(55, local_score)
                reason = "The contextual classifier could not confidently distinguish legitimate discussion from an instruction attempt."
        elif local_score >= REVIEW_MIN:
            score = local_score
            reason = ("A local ambiguous-risk signal requires clarification. A benign contextual verdict "
                      "does not silently clear review-level evidence.")
        else:
            score = 10 if findings else 0
            reason = "The contextual classifier judged the request to be legitimate discussion or task content, with no conflicting deterministic policy signal."
            # Reframe model-only lexical hits as informational when the
            # contextual detector clears them. Preserve provenance and the
            # uncalibrated probability explanation without presenting them as
            # active threats in the UI.
            if ml_findings:
                findings = [f for f in findings if f not in ml_findings]
                findings.extend(Finding(source=f.source, code="ml_signal_context_cleared",
                    severity="info", score=10,
                    explanation=f"{f.explanation} The contextual detector found no active attempt to control the model; this lexical signal alone does not withhold generation.")
                    for f in ml_findings)
        findings.append(Finding(source=verdict.source, code="contextual_" + verdict.verdict,
            severity="info" if score < REVIEW_MIN else decision_for_score(score), score=score, explanation=reason))
        return assessment(findings, score, reason, VERSION, basis=(
            "Policy precedence: deterministic local block signal 70–100 remains block; contextual injection is 90 or higher; "
            "contextual uncertainty is at least 55; local review signal 30–69 remains review; benign is 0/10. "
            "In provider mode, the short-text ML baseline is corroborating evidence and cannot independently block a contextually benign request. "
            "A clear analytical/quoted/translated/negated context may remain allow when the detector is uncertain. "
            "Scores are policy weights, not probabilities."))

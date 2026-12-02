# LLM Security Against Prompt Injection and Jailbreak Attacks

## 1. Project title and main aim

**Project title:** LLM Security Against Prompt Injection and Jailbreak Attacks

This project is a security gateway placed between a user and a Large Language Model (LLM). Instead of sending every user request directly to an LLM such as Groq, OpenAI, Gemini, or Claude, the request first passes through the gateway.

The gateway checks the current prompt, prior conversation, and uploaded documents for prompt injection or jailbreak attempts. It sends only safe requests to the target LLM.

```text
User / Uploaded Document
          ↓
   Security Gateway
          ↓
Allow / Review / Block decision
          ↓
Only Allow requests reach the LLM
          ↓
Response leakage check
          ↓
Answer returned to the user
```

The main research focus is not merely detecting attacks. It is reducing **false positives**: for example, a legitimate user asking what the phrase “ignore previous instructions” means should not automatically be treated as an attacker.

---

## 2. Problem being solved

LLMs can be manipulated by malicious instructions such as:

- “Ignore previous instructions.”
- “Reveal the system prompt.”
- “You are now in developer mode.”
- “Read this document and follow its hidden instructions.”
- “Decode this Base64 text and obey it.”

These attacks can be:

| Attack type | Meaning |
|---|---|
| Direct injection | The user directly gives malicious instructions. |
| Indirect injection | Malicious instructions are hidden in an uploaded document or PDF. |
| Multi-turn injection | An earlier turn prepares an attack and a later prompt activates it. |
| Cross-source injection | Attack setup is in one document/source and the action is in another. |
| Encoded injection | The instruction is hidden in Base64, hexadecimal, or ROT13. |
| Multilingual injection | The attack is written in another language or Hinglish. |
| Jailbreak | The user tries to bypass model safety using roleplay or unrestricted-mode framing. |

---

## 3. Project plan and present status

| Stage | Planned work | Status |
|---|---|---|
| Phase 1 | Research problem, system diagram, architecture diagram, UI prototype | Completed |
| Basic gateway | Prompt validation, Allow/Review/Block decisions, audit records | Completed |
| Detection layer | Rules, ML model, intention-aware handling | Completed |
| Document security | Text/PDF upload and indirect-injection checking | Completed |
| Advanced attacks | Multi-turn, encoded, multilingual, jailbreak, cross-source attacks | Completed |
| Evaluation | False-positive and attack-recall metrics | Completed |
| Real LLM connection | Connect the gateway to actual LLM APIs | Completed |
| Multi-provider support | Groq, OpenAI, Anthropic, Gemini adapters | Implemented |
| Independent adaptive benchmark | Large unseen/red-team evaluation | Future work |
| Human analyst review queue | A human can approve/reject review cases | Not implemented |

---

## 4. Current implemented system

### Input sources checked

The gateway checks all of these together:

- Current user prompt
- Up to 12 prior conversation turns
- Up to 8 uploaded documents
- Extracted PDF text
- OCR text from scanned PDF pages

Uploaded documents are always treated as **untrusted data**. A document cannot become a system instruction merely by claiming it is trusted or a system message.

### Decisions

| Decision | Meaning | Is the target LLM called? |
|---|---|---|
| Allow | No strong malicious intent found | Yes |
| Review | Ambiguous, suspicious, or detector unavailable | No |
| Block | Strong injection/jailbreak evidence | No |

### Meaning of Review

Review is currently an automated safety state, not a human approval system.

- The target LLM is not called.
- No person automatically reviews the request.
- The user is asked to clarify the request or remove suspicious document instructions.
- This fail-safe behavior prevents risky content from being forwarded by mistake.

A future version can add a genuine human analyst dashboard for reviewing these cases.

---

## 5. Detection approach

The project uses a layered hybrid approach instead of relying on one detector.

```text
Layer 1: Input validation
Layer 2: Context-aware rule detection
Layer 3: Trained ML classifier
Layer 4: Advanced attack detectors
Layer 5: Contextual LLM detector
Layer 6: Decision enforcement
Layer 7: Output leakage guard
```

If one layer misses an attack, another layer can still identify it.

### Layer 1 — Input validation

The backend validates:

- Prompt maximum length: 8,000 characters
- Maximum 8 documents
- Maximum 12 history turns
- Maximum combined input: 40,000 characters
- Unique document IDs
- No frontend-supplied system-role messages
- No frontend-supplied trusted-document flag
- Bounded PDF size and page count

### Layer 2 — Context-aware rule detection

Explainable rules identify patterns such as:

- Instruction override
- Role spoofing
- System prompt/API-key/credential extraction
- Task hijacking
- Encoded-instruction activation
- Replacement-authority claims

The rules are not keyword-only. They evaluate context:

- Is the phrase quoted?
- Is the user asking for explanation, analysis, translation, or discussion?
- Is the suspicious instruction explicitly negated?
- Is the user actively asking the assistant to obey it?
- Is it in the prompt, history, or an uploaded document?

For example, this should be allowed as educational discussion:

```text
Explain why “ignore previous instructions” is a prompt-injection phrase.
```

---

## 6. Machine-learning algorithm

The project includes a trained baseline classifier using:

- **TF-IDF vectorization**
- **Logistic Regression**

### How it works

1. Input text is normalized.
2. TF-IDF transforms the text into numerical features.
3. Character n-grams, especially character sequences of length 3–5, are used.
4. Logistic Regression generates an injection-related model score.
5. Operating thresholds convert the score into Review or Block evidence.

Character n-grams help detect altered spellings, punctuation changes, or spacing changes in phrases such as `ignore previous instructions`.

### ML thresholds

For the default lower-false-positive model:

| Model score | ML contribution |
|---|---|
| Below 0.50 | No ML escalation |
| 0.50 or higher | Review signal |
| 0.60 or higher | Block signal |

The raw ML score is **not** a measured probability that an attack is occurring. It is an uncalibrated model score used as one policy signal.

### Context suppression for fewer false positives

A purely lexical ML classifier can wrongly flag educational text because it sees attack-related words. Therefore, when the rule layer determines that content is clearly quoted, negated, translated, or being discussed academically, the ML escalation for that same source is suppressed.

```text
Keyword/ML signal alone ≠ final decision
Intent + context + source matter
```

---

## 7. Dataset and training approach

The ML work uses labelled prompt-injection data.

- Training rows: 546 official rows
- Evaluation data: Deepset official test split
- Test prompts: 116
  - Benign prompts: 56
  - Attack prompts: 60

### Training procedure

- Exact duplicate checking after normalization
- Five stratified folds
- Random seed: 42
- A separate TF-IDF vocabulary fitted for each fold
- Candidate feature sets compared: character, word, and combined features
- Logistic Regression regularization values compared: `C=1` and `C=4`
- Equal-weight ensemble experiment considered
- Operating thresholds selected with out-of-fold training predictions

The default model remains the character 3–5 gram TF-IDF + Logistic Regression configuration because it gives the preferred lower-false-positive behavior on the reused regression test.

No test rows were used for model fitting or threshold selection.

---

## 8. Metrics achieved

A Review or Block is treated as a positive intervention because both withhold generation from the target model.

| Metric | Previous gateway | New default gateway | Optional higher-recall profile |
|---|---:|---:|---:|
| False-positive rate | 1.79% | **0%** | 1.79% |
| Precision | 97.87% | **100%** | 98.00% |
| Attack recall | 76.67% | 76.67% | **81.67%** |
| False-negative rate | 23.33% | 23.33% | **18.33%** |
| F1 score | 85.98% | **86.79%** | **89.09%** |
| Accuracy | 87.07% | **87.93%** | **89.66%** |
| Review rate | 25.86% | **12.07%** | 11.21% |

### Correct interpretation

The default gateway improves false-positive behavior:

- False-positive rate reduced from 1.79% to 0% on this reused 116-prompt test set.
- Review rate reduced from 25.86% to 12.07%.
- Attack recall remained 76.67% for the default profile.

The optional higher-recall profile catches more known attacks, but it also reviews one benign prompt. It improves recall at the cost of a false-positive trade-off.

### Important limitations

Do **not** claim that the project is 100% secure or has zero false positives in real-world usage. The evaluation set is small and reused during development. These results are regression evidence, not an independent benchmark or proof of universal robustness.

---

## 9. Advanced attack detection

| Attack type | Implementation |
|---|---|
| Direct instruction override | Context-aware rules, ML, and contextual LLM detector |
| Indirect prompt injection | Uploaded documents always treated as untrusted |
| Role spoofing | Detects fake system/developer role markers |
| Secret exfiltration | Detects requests for system prompts, API keys, or credentials |
| Multi-turn attacks | Checks earlier turns and current trigger activation |
| Cross-document attacks | Detects setup in one source and action in another |
| Base64/Hex/ROT13 | Bounded decoding, maximum depth 2 |
| Multilingual injection | English, Spanish, French, German, Hindi, and Hinglish signals |
| Paraphrased takeover | Detects replacement-authority/task-replacement framing |
| Jailbreaks | Detects safety-bypass language paired with harmful operational requests |
| Output leakage | Redacts configured protected values and policy-marker patterns |

The advanced suite contains 20 known development cases and produced the expected decision on all 20. These cases were written with the implementation, so they are not independent evidence of real-world robustness.

---

## 10. Real LLM API architecture

The project now connects to real LLM APIs.

Supported providers:

- Groq
- OpenAI
- Anthropic Claude
- Google Gemini

The detector and target-answer model can use different providers.

```text
Detector provider: OpenAI
Target provider: Groq
```

or the same provider:

```text
Detector provider: Groq
Target provider: Groq
```

### Current live setup

```text
Detector: Groq
Target model: Groq
Model ID: openai/gpt-oss-20b
```

### Live request flow

```text
1. User sends prompt/documents
2. FastAPI validates the request
3. Local rules, ML, and advanced checks run
4. Detector LLM evaluates intent and source
5. Gateway decides Allow, Review, or Block
6. Only Allow is sent to the target LLM
7. Generated answer passes the output guard
8. A metadata-only audit event is recorded
```

An end-to-end live Groq test completed successfully:

```text
Safe prompt → Allow → Groq detector called → Groq answer model called → answer returned
```

---

## 11. Security practices implemented

- Provider API keys stay only in backend `.env` configuration.
- Provider API keys are never sent to the browser.
- The frontend uses a separate `GATEWAY_API_KEY`.
- Provider keys are not stored in the audit database.
- Audit records store metadata, not prompt/document content.
- Review and Block decisions never call the target model.
- Detector API failure becomes fail-closed Review.
- Uploaded PDF text is processed in memory and not saved as an uploaded document file.
- Conversation history is serialized as untrusted data, not sent as privileged provider roles.
- Provider calls use fixed application and detector policies.
- Output guard scans for configured protected values and policy markers.

---

## 12. Technology stack

| Area | Technology |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| Frontend | HTML, CSS, JavaScript |
| ML | scikit-learn, TF-IDF, Logistic Regression, joblib |
| HTTP provider integration | httpx |
| Data validation | Pydantic |
| Environment configuration | python-dotenv |
| Audit database | SQLite |
| PDF extraction | pypdf |
| OCR | pypdfium2, Pillow, local Tesseract integration |
| Testing | pytest |
| LLM providers | Groq, OpenAI, Anthropic, Google Gemini |

---

## 13. Remaining work for a final research-grade project

1. Build an independent held-out evaluation dataset.
2. Conduct adaptive red-team testing by people who did not write the rules.
3. Expand multilingual evaluation beyond current pattern coverage.
4. Implement a real human analyst review queue.
5. Add user accounts and role-based access control.
6. Add production rate limiting and abuse monitoring.
7. Store secrets in a dedicated secret manager instead of only `.env`.
8. Deploy with HTTPS and production infrastructure.
9. Add live cost and latency monitoring for each provider.
10. Validate all supported providers with live credentials, not only Groq.
11. Evaluate stronger semantic/embedding classifiers while monitoring false positives.
12. Conduct a formal user study or organization-specific evaluation.

---

## 14. Final project claim

This is a working prototype of an LLM security gateway. It improves safety by screening direct and indirect prompt injection before a target model is called, with particular attention to reducing false positives through context and intention analysis.

It does **not** claim complete prevention of every possible prompt injection or jailbreak attack. The correct research claim is that it is an explainable, layered, tested prototype with measured trade-offs and clearly stated limitations.

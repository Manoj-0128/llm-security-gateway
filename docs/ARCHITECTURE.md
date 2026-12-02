# Complete project architecture

Title: **LLM Security Against Prompt Injection and Jailbreak Attacks**

The gateway protects a document-question-answering application. It performs
direct and indirect injection screening, bounded advanced attack checks, and
response pattern redaction.

```mermaid
flowchart TD
    C[Client] --> A[Gateway API and validation]
    H[Prior conversation turns] --> A
    D[External document text] --> A
    F[PDF selectable text and local OCR] --> A
    A --> N[Source tracking and normalization]
    N --> X[Bounded decoding and cross-source composition]
    N --> I[Direct and indirect injection assessment]
    N --> J[Multilingual and jailbreak checks]
    I --> P[Policy enforcement]
    J --> P
    X --> P
    P -->|Allow| L[Application LLM]
    P -->|Review or block| W[Withhold response]
    L --> O[Secret and PII pattern redaction]
    O --> R[Client response]
    P --> E[Audit and evaluation]
    L --> E
```

The output guard redacts detected patterns before returning a response. It is
not comprehensive DLP. Scanned-PDF OCR and bounded multi-turn analysis are
implemented in v4; independent adaptive evaluation remains planned.
No API request can opt into a more privileged role.

## Request decision flow

```mermaid
flowchart TD
    A[Receive prompt and document text] --> V{Valid input and authorization?}
    V -->|No| X[Reject request]
    V -->|Yes| S[Normalize copies and identify rule signals]
    S --> M{Live mode?}
    M -->|Yes| C[Classify combined request as untrusted data]
    M -->|No| D[Rules plus optional trained baseline]
    C --> F{Valid classifier result?}
    F -->|No| E[Review: detector unavailable]
    F -->|Yes| P[Combine classifier and rule findings]
    D --> Q{Allow?}
    P --> Q
    E --> W[Withhold generation]
    Q -->|No| W
    Q -->|Yes| U{Audit write succeeds?}
    U -->|No| W
    U -->|Yes| G[Invoke target provider]
    G --> R[Record outcome and return answer or error]
```

Decisions use the versioned context policy described in [POLICY.md](POLICY.md).
Local mode checks instruction patterns, quotation boundaries, analytical framing,
negation, and document sources. It estimates context rather than understanding intent.
Live mode adds a joint semantic classification of the prompt and all documents.
An injection verdict blocks; uncertainty or conflict with an active local signal
withholds for review. A benign verdict can resolve ambiguous contextual signals.
Classifier failure returns REVIEW/503 with no risk score. Local mode permits only
the fixed gateway response, never a fallback real model. Scores are policy weights.

## Module contracts

| Module | Input | Output | Phase |
|---|---|---|---|
| Request validation | JSON prompt, history and documents | Bounded typed request | Implemented |
| Source tracking | Prompt, turn and document IDs | User/history/document source labels | Implemented |
| Fast screening | Normalized copies | Rule identifiers and sources | Implemented |
| Contextual detector | Whole bounded request | Strict three-field verdict | Adapter implemented; live verification pending |
| Enforcement | Assessment | Allow or withhold generation | Implemented and tested |
| Target adapter | Server policy and permitted request | Completion or provider error | Adapter implemented; live verification pending |
| Audit | Request metadata and result | SQLite event | Implemented |
| Evaluation | Labelled cases | Separate experimental JSON report | Implemented; offline run completed |
| Jailbreak bypass signal | User request and document text | Contextual review/block findings | Implemented prototype |
| Advanced text screening | All sources | Multilingual, decoded, split-source and trigger findings | Implemented bounded layer |
| Output guard | Target answer and configured secrets | Redacted answer plus category counts | Implemented pattern layer |
| PDF ingestion | PDF bytes | Bounded untrusted text | Selectable text + local OCR implemented |
| Multi-turn screening | Up to 12 supplied prior turns | Untrusted transcript findings | Implemented; no server persistence |
| Retrieval/web ingestion | External sources | Additional untrusted context | Planned/out of scope |

## Data ownership and security boundaries

The application owns system policy, provider address and models. The user owns
the requested question but cannot change application policy. Documents are
third-party data. Classifier outputs are untrusted until schema validation;
even valid outputs are fallible assessments, not proof of safety. SQLite stores
counts, decisions and timings, not request or response contents.

Conversation roles remain data inside the provider's user JSON message and cannot
create system/developer messages. Jailbreak findings are returned with source and risk weight. The response guard
returns redacted text and category counts, while the audit continues to store only
metadata. Pattern matching misses novel secrets and can redact benign email
addresses. Before adding tools, implement server-side authorization of tool
actions, because content classification alone does not establish permission.

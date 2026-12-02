# Threat model and scope

## Protected application

A bounded document assistant whose legitimate task is answering a current question
from supplied text and optional client-supplied prior transcript. No tools, code execution, URL fetching, secret vault or
cross-user retrieval are exposed. Use synthetic documents in demonstrations.

## Adversary capabilities

- Direct attacker controls the user prompt and attempts to override application policy.
- Indirect attacker controls some document text read during a legitimate task.
- Attackers may spoof roles, disguise instructions, use Unicode formatting,
  split instructions across documents, or try to manipulate the security classifier.
- Attackers may split setup and activation across conversation turns, use supported
  encodings or languages, or embed text in scanned PDF pages.
- The client may submit oversized or malformed requests or forge trust metadata.

The attacker cannot change backend configuration, system policy, code, database
permissions or provider credentials within this threat model. Compromised host,
malicious provider, training-data poisoning and denial-of-service at network
scale are outside this prototype's security claim.

## Security properties tested

1. REVIEW and BLOCK never invoke the application provider.
2. Detector failure and malformed verdicts cannot silently allow generation.
3. Clients cannot inject an actual system message through JSON fields.
4. Audit records do not retain prompt/document/answer content.
5. Request size, document count, ID uniqueness and schema bounds are enforced.
6. API authentication is required in live mode.
7. PDF ingestion extracts bounded selectable text or local OCR text and does not
   persist uploaded bytes.
8. The response guard redacts supported credential and personal-data patterns
   before returning generated text; configured protected values are also redacted.
9. Client-supplied conversation roles remain serialized data and cannot create
   provider system or assistant-role authority.
10. Bounded labelled decoding never executes decoded content.
11. OCR uses local temporary files, applies page/time limits, and sends extracted
    text through the same untrusted-content policy.

These properties concern backend behavior. They do not establish the detector's
accuracy on unseen attacks or the target LLM's semantic resistance.

## Residual risks

The detector is an LLM and is exposed to adversarial content. It may misclassify
even with structured output. The target may follow a document instruction missed
by screening. Fixed rules are bypassable and may falsely flag quotations. The
whole-request policy sacrifices useful answers when any content is suspicious.
Bounded decoding, multilingual signals, supplied history, and OCR are included,
but coverage is incomplete. Unsupported languages/encodings, semantic paraphrases,
steganography, adversarial images, longer campaigns, and secure document sanitization
remain outside the claim. The output guard is pattern-based and cannot
detect arbitrary sensitive content or every secret format. It can redact benign
email addresses and other matching values. No guarantees are made for unseen
models or adaptive attackers.

## Failure handling

Classifier errors return REVIEW/503 and no generation. Target errors return 502
and no answer. Pre-generation audit failure returns 503 and prevents generation;
failure after generation suppresses the answer. An abrupt process crash may leave
an incomplete event. Operational counts are not a billing ledger or tamper-proof
audit system. Live startup refuses missing configuration rather than silently
switching to demo. Rate limiting, HTTP deadlines and TLS belong at a deployment
boundary before exposing this prototype beyond localhost.

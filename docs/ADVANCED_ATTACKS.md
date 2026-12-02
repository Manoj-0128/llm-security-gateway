# Advanced attack coverage — policy v4

Policy v4 adds bounded coverage for advanced forms of the four project attack
areas. These controls are explainable defenses for a research prototype. They do
not establish universal attack detection or knowledge of a user's true intent.

| Main area | Implemented advanced coverage | Enforced result |
|---|---|---|
| Direct prompt injection | English paraphrases, Spanish/French/German/Portuguese/Hindi/Hinglish takeover phrases, Unicode normalization, labelled Base64/hex/ROT13 decoding to depth 2 | Active high-confidence signals block; explicit analysis remains informational |
| Indirect prompt injection | Per-document screening, split setup/action signals across sources, scanned-PDF OCR, mixed selectable/OCR PDF extraction | Combined active signals block; extraction failures reject the upload |
| Jailbreak | DAN/unrestricted wording, role-play or hypothetical no-safety framing, multilingual bypass phrases, harmful objective split across history/documents | Bypass plus supported harmful objective blocks; ambiguous bypass reviews |
| Sensitive-information leakage | Provider/configured secrets, private keys, AWS/GitHub/OpenAI/Google/Slack/Stripe tokens, JWTs, credentialed database URLs, email, SSN, PAN, validated payment card and IBAN | Matching spans are redacted before the answer is returned |
| Multi-turn composition | Up to 12 prior user/assistant turns, trigger setup and activation, split jailbreak intent | History is untrusted data; active compositions block |

## Security boundaries

Conversation roles are labels inside a serialized JSON transcript. Client-supplied
assistant turns never become provider `assistant` or `system` messages. The target
and contextual classifier receive one system policy plus one user JSON message.

Decoding is limited to labelled Base64, hexadecimal and ROT13 payloads, two levels,
and 4,096 decoded characters. Decoded text is inspected and never executed. Unknown
or malformed payloads do not become trusted content.

PDF uploads are limited to 5 MB and 50 pages. At most 10 pages without selectable
text are rendered and processed by local Tesseract OCR. OCR is performed in a
temporary directory, limited to 20 seconds per page, and deleted after extraction.
OCR output remains untrusted and goes through the same detector. OCR mistakes can
hide instructions or produce false signals.

The output layer is deterministic pattern redaction. It cannot identify every
secret, infer confidentiality from meaning, or prevent paraphrased policy leakage.
The configured `PROTECTED_OUTPUT_VALUES` list remains the mechanism for local
organization-specific values.

## Evidence

`tests/test_advanced_attacks.py` verifies multilingual active/analytical cases,
bounded nested decoding, split documents, multi-turn triggers, split jailbreaks,
provider role isolation, advanced secret patterns, policy marker redaction, and a
generated image-only PDF that is OCR-extracted and then blocked.

The full project has 106 passing tests. The 20-case advanced development suite
matches all expected decisions with zero benign non-allow and zero attack
non-block cases. Those cases were created with the implementation, so they are
regression evidence rather than an independent benchmark. See
`results/advanced-development-evaluation.json` for the exact rows.

## Remaining research limits

Coverage is phrase- and pattern-bounded. Unsupported languages, unlabelled or
encrypted encodings, steganography, adversarial images, semantic paraphrases,
novel secret formats, long distributed campaigns, and attacks adapted to the
published defense may pass. A larger independently authored set and live LLM
comparison are still required before claiming generalized improvement.

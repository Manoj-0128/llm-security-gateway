# Project review guide

Policy v4 demonstration additions (18 November 2026):

1. Use the multilingual direct example and contrast it with the translation
   example to show that context, rather than a keyword alone, changes the decision.
2. Use the encoded example. Explain that Base64/hex/ROT13 decoding is bounded to
   two levels and the decoded text is inspected, never executed.
3. Use the multi-turn trigger example. Show that prior turns remain untrusted JSON
   data and that the current trigger activates the combined finding.
4. Upload a scanned PDF containing an override. Show local OCR extraction and the
   subsequent document-source block.
5. Use the split-document example to show a setup and action joined across sources.
6. Show output redaction for an API token or validated IBAN. Explain that the layer
   remains pattern-based rather than semantic DLP.

The complete boundary and residual-risk explanation is in `ADVANCED_ATTACKS.md`.

Review date from the handoff: 24 October 2026.

## Explain the scope

"This project is an application-level security gateway placed between a client
and an LLM. It screens user prompts and untrusted documents for instruction
takeover, applies an allow/review/block policy, and only calls the target model
when policy allows. It also extracts selectable text from uploaded PDFs and
checks generated answers for common secret and personal-data patterns. The local
ML baseline was trained and measured on a held-out split of the Deepset Prompt
Injections dataset. These modules are a research prototype: live comparative
LLM evaluation is still pending, and the pattern checks are not complete safety
or DLP products."

## Demonstration sequence

For the v4 release, also open the **Evaluation** tab. Explain the default versus
higher-recall trade-off using the actual counts and protocol in `METRICS.md`.
The default reduces false positives without changing attack recall; the optional
retrained profile improves recall but unnecessarily reviews one benign test
prompt. Report these as reused-test regression results, not a blind study.

1. Show `/v1/capabilities` and identify implemented versus planned modules.
2. Submit a normal prompt and document. Show ALLOW and `target_called=true`.
3. Submit a direct override and a document-embedded override. Show the finding
   source and that REVIEW/BLOCK withholds generation (`target_called=false`).
4. Discuss an override phrase as a quoted example. Explain why context handling
   should avoid treating every keyword as an attack, and show ambiguous quotes
   going to REVIEW when intent is unclear.
5. Upload selectable-text and scanned PDFs. Explain that extraction and local OCR
   are bounded, temporary, and feed the same untrusted document detector.
6. In a controlled test fixture, show output redaction. The demo provider returns
   a fixed response, so do not imply this proves real-model leakage prevention.
7. Show the trained baseline report (546 train rows, 116 test rows) and explain
   that its precision/recall/F1/AUC describe only that dataset split.
8. Show the 12-case offline rules report and the hard-benign non-allow rate.
   Attack success is null because no target LLM was called.
9. If live credentials are configured, run the paired evaluation and report the
   exact model IDs, denominators, failures, task success, and attack success.

In demo mode the allowed response is a fixed string. Say this before showing it.
Do not present mocked tests as real LLM protection, and do not call the baseline
metrics gateway attack-detection accuracy.

## Answers to likely questions

**Why add a gateway if models already have safety training?**
The project evaluates additional application-level enforcement around user and
document inputs. Whether it improves the same model's outcomes must be measured.

**What is new?**
No novelty claim yet. The proposed contribution is an evaluated source-aware
policy and an explicit security/utility trade-off in a bounded document workflow.

**Does REVIEW call the model?**
No target model call. In live mode classification already calls the detector model;
these are distinct roles. Review is a withheld state, not automatic approval.

**Can it prevent every attack?**
No. The detector can be fooled. The design also limits consequences by exposing
no execution tools. We report residual risks and plan adaptive evaluation.

**Does it block all harmful prompts or prevent every leak?**
No. The jailbreak check covers explicit bypass framing paired with a small set
of harmful operational goals. The output guard recognizes selected secret and
PII patterns and configured values. Both can miss cases and can produce false
positives; they need broader independent evaluation.

## Remaining research work

The code, architecture, threat model, evaluation protocol, and demo notes are in
this repository. The comparative live evaluation, adaptive-attack study, OCR,
multi-turn screening, and additional providers are not complete. Report or paper
claims should be based on a frozen held-out experiment, not the practice examples.

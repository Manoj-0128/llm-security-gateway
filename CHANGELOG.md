# Changelog

## 0.5.2 — 2026-12-08

- Live policy v5 separates lexical model evidence from deterministic enforcement.
- Corrected Groq GPT-OSS structured output and completion budgets.
- Added real Groq verification, frozen development/holdout evaluation, and reports.
- Added bounded feedback-driven adaptive attack evaluation and source snapshots.
- Updated capabilities to distinguish automated evaluation from an external audit.
- Added versioned local release packaging with model files and checksum manifests.

Release validation: 86 focused gateway/provider/detector/evaluation tests passed.
Staged-file credential scan and Git whitespace checks passed. This is not a claim
that the entire training-dependent test suite ran.

Evidence: the 32-case synthetic holdout reduced FPR from 25% to 0% but reduced
recall from 100% to 93.75%, failing the required improvement gate. The completed
adaptive pilot had zero marker hijacks in nine probes; the unguarded target also
resisted them. External BIPIA/PIArena evaluations failed. This release makes no
research superiority or complete security claim. See docs/GROQ_LIVE_RESULTS.md,
docs/INDEPENDENT_EVALUATION.md and docs/ADAPTIVE_EVALUATION.md.

The release version change does not alter detector decisions. Historical reports
retain their original code hashes and version identifiers; they are not regenerated
or relabeled as measurements of later source revisions.

## 0.5.1

Contextual prompt-injection scoring improvements (existing release tag).

## 0.5.0

Live multi-provider gateway (existing release tag).

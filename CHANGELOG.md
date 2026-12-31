# Changelog

## RHODIZ audit candidate 1
- Inventoried upstream baseline e879b5fdf396ac9ed5d5955d14970ac549b35d64 offline.
- Retained ten original Markdown skills as static-review candidates, not production-certified.
- Excluded every unreviewed skill from the installable candidate, preserving upstream commit history.
- Replaced inherited publishing workflow with a minimal admission gate; added inventory and tests.

## RHODIZ audit candidate 2
- Expanded reviewed static candidates to 37. Recorded seven targeted rejections and 23 holds.
- Hardened the admission gate against routing metadata injection, unexpected files, altered evidence and source-hash drift.

## RHODIZ audit candidate 3
- Offline AST triage of 724 Python scripts; two additional rejections for reproducible syntax failures.
- Explicit license and duplicate-file policy flags for 1,551 distinct imports.

## RHODIZ audit candidate 4
- Integrated 3 independent review reports and targeted decisions; tightened admission to 34 static-review candidates.
- Added deterministic review-only Markdown export, externally pinned digest verifier, Unicode and archive defenses. Production authorization remains blocked.

## RHODIZ audit candidate 5
- 125 additional full independent static reviews; 79 static candidates, 20 rejected as-is and 113 held in total.
- Added dependency declarations and per-import provenance evidence. Production remains blocked.

## RHODIZ audit candidate 6
- 130 additional independently reviewed original entrypoints: 111 static candidates, 20 rejected and 211 held total.
- Shell/JavaScript-family static triage of 205 tracked files; gate reconciles reviewer decisions with evidence.
- Production remains blocked.

## RHODIZ audit candidate 7 (checkpoint)
- 314 source-bound RHODIZ-Fast first-pass records and eight second-pass records. No new admissions; all model proposals remain excluded.

- Phase 7 extended: 364 first-pass, 36 second-pass and 18 publisher full-entrypoint reviews; 120 static candidates total. Production blocked.

- Phase 7 extended: 380 first-pass, 39 second-pass and 20 publisher full-entrypoint reviews; 120 static candidates total. Production blocked.

- Phase 7 extended: 392 first-pass, 42 second-pass and 22 publisher full-entrypoint reviews; 121 static candidates total. Production blocked.

- Phase 7 extended: 558 first-pass, 48 second-pass and 25 publisher full-entrypoint reviews; 122 static candidates total. Production blocked.

- Supplementary source-only injection/hidden-text/execution indicator scan over all 9,853 tracked files, with source-bound evidence and gate consistency checks.

- Phase 7 extended: 641 first-pass, 104 second-pass and 25 publisher full-entrypoint reviews; 122 static candidates total. Production blocked.

- Phase 7 extended: 643 first-pass, 121 second-pass and 25 publisher full-entrypoint reviews; 122 static candidates total. Production blocked.

- Phase 7 extended: 643 first-pass, 122 second-pass and 65 publisher full-entrypoint reviews; 135 static candidates total. Production blocked.

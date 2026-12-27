# Phase 1 — baseline and static admission review (historical snapshot)

Date: 2026-12-27. Source commit: `e879b5fdf396ac9ed5d5955d14970ac549b35d64`.

## Scope and evidence

- Scanned all 9,853 Git-tracked files (97,723,451 bytes), checking Git blob identity before analysis and calculating SHA-256.
- 9,834 decoded as UTF-8 without NUL, 19 non-UTF-8 or binary. No upstream scripts, packages, or code were executed. Archives were not unpacked.
- 3,485 indexed skills: 950 original and 2,535 imported. One extra import metadata directory was not an indexed skill. The full tree inventory includes non-skill files.
- 1,538 imported entries have no license field value in the index. This is missing metadata, not proof of absence of license. 115 duplicate imported name entries beyond their first occurrence; 396 skills across both indexes participate in a same-name collision; 59 share an entrypoint hash with another skill.
- File-level heuristic hits (overlapping; not malware verdicts): 940 code files, 261 executable modes, 222 dynamic execution, 58 outbound transfer, 52 destructive/insecure operations, 29 credential material, 21 instruction overrides, 12 remote-shell pipeline patterns, four malware-related indicators, two archives.
- Full content of ten selected original skills was read and adjudicated as static-review candidates. Skill-curator's patterns are defensive examples; the remainder of that batch showed no configured heuristic hits. No imported skill was fully individually adjudicated in this phase.
- Remaining 3,475 indexed skills are quarantined by exclusion from this candidate tree; no malware assertions are made about them. They are recoverable from the unchanged source snapshot. No history rewrite.
- Source provenance and MIT license for the ten originals are based on the root license and original index; no independent author-chain verification completed.

## Reproduction and limits

From a clean checkout of the baseline (not this candidate), run the current candidate's `audit/scan_baseline.py BASELINE_CHECKOUT OUTPUT_JSON`. The scanner validates Git blob identity; rules are explainable heuristic signals, not comprehensive detectors, and false positives and negatives are expected. It records first matching line per rule/file without copying secret-like content. No binary unpacking, malware-signature scan, dependency advisory scan, dynamic execution, semantic review of every excluded entry or independent review has been completed. Git history is not scanned; no assertion of zero malware.

The candidate intentionally removes the inherited website/publishing stack and bundles to avoid a second unaudited catalog and dependency surface; rebuilding that functionality is outside this phase. The original history remains accessible. No rollout to RHODIZ IA authorized or performed.

## Promotion status

NOT CERTIFIED. Before promotion: complete independent review requirements under applicable RHODIZ policy, adjudicate the remaining inventory in batches, verify runtime authorization controls and establish required branch checks. The admission gate establishes exact membership and hashes, not certification.

Local checks: `python3 audit/gate.py`, `python3 -B -m unittest discover -s audit -p 'test_*.py' -v`.


## Phase 2 — semantic review and gate hardening

- 27 additional original entrypoints fully read; total 37 static-review candidates. Nine more original entrypoints fully read but held for privacy, dependency verification, redundancy, accuracy or safety issues.
- 21 imported skill findings adjudicated at the evidence-line/context level, not a complete imported-skill audit. Seven rejected as-is for documented unsafe behavior (remote installer pipelines or persistence instructions); the others remain held. No malicious intent or malware is asserted. The original texts and hashes remain in the baseline snapshot.
- Current mutually exclusive dispositions: 37 static-review candidates, seven rejected as-is, 23 explicit holds, 3,418 not yet individually adjudicated. Total: 3,485. The original inventory shards retain the phase-1 status for provenance; current decision overlays are admitted.json and risk-decisions.json.
- Hardened the gate against unreviewed routing metadata, duplicate JSON keys, altered baseline evidence, altered source hashes, added scripts/workflows, unexpected directories and symbolic links. Index descriptions and categories now must also match the hash-bound entrypoint; modifying both the index and metadata hash does not bypass this check.
- All accepted skill contents remain byte-identical to their baseline MIT originals. Candidate remains NOT CERTIFIED; no dynamic or independent audit is claimed.

## Phase 3 — supplementary static analysis

- Parsed 724 Python helper files with Python 3.12 AST only, without importing or executing modules. 722 parsed; two reproducible syntax failures (brenda-database and ui-design-system) rejected as-is. Stored SHA-256 from baseline and line-level heuristic signals in python-ast shards.
- Signals: 83 files with process-execution calls, 59 with network API calls, 44 filesystem deletion, 41 environment access, 11 dynamic code/import, six decode/encode, two explicit shell=True. 15 files exhibit network and environment/sensitive-path co-occurrence; this is not proof of data flow or exfiltration.
- License and duplication policy triage: 1,538 imports have neither a declared index license nor a license/notice-like file in their local skill directory; upstream/shared licensing remains unadjudicated. 12 entries declare proprietary/use-only/noncommercial terms outside the current admission policy. 11 groups have exactly identical relative file paths, SHA-256 content and Git file modes; 20 duplicate copies flagged, with a candidate representative per group, not approved. Flags overlap: 1,551 distinct paths. These are policy/identity findings, not semantic certification.
- Current exclusive dispositions: 37 static-review candidates, nine rejected as-is, 23 explicit holds, 3,416 not individually adjudicated. Policy flags are supplementary and do not imply review of the entire text. The initial baseline and phase-2 historical counts are unchanged as historical evidence.
- AST scanner is heuristic: no cross-file data-flow, alias reassignment, binary analysis or dependency advisory scan; unknown code remains excluded. Other languages still need equivalent analysis. No third-party code executed.

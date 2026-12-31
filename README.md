# RHODIZ — Awesome Muse Skills (audit candidate)

**Not certified for production.** This fork is being curated under a fail-closed admission policy. Of 3,485 original entries, 135 passed initial static screening. 85 remain in the review catalog after functional and provenance checks. The other 50 are retained as audit evidence in `audit/quarantine/`. Never install this branch or load audit evidence into agents. Exclusion does not imply malware. The original attribution notice for `feynman-teachback` is pending verification.

The source snapshot is [e879b5fdf396ac9ed5d5955d14970ac549b35d64](https://github.com/richarddiazrodriguez/awesome-muse-skills/tree/e879b5fdf396ac9ed5d5955d14970ac549b35d64). No history is rewritten. The old upstream website, bundles, scripts and deploy automation are not included in this candidate; the old catalog remains in that snapshot.

## Inventory reconciliation

| Source | Review only | Quarantined originals | Held in risk register | Rejected as submitted | Supplemental holds | Total |
|---|---:|---:|---:|---:|---:|---:|
| Original | 85 | 50 | 803 | 11 | 1 | 950 |
| Imported | 0 | 0 | 1045 | 72 | 1418 | 2535 |
| Total | 85 | 50 | 1848 | 83 | 1419 | 3485 |

Each baseline path appears once. The first two columns partition the historical admission manifest. The next two reflect the risk register. The [supplemental register](audit/supplemental.json) maps each remaining path to its PR comment and phase. Rows contain the baseline path and disposition. Phases 12–25 cover 1158 paths with varying review depth (191 accuracy, 268 privacy, 139 safety, 273 dependency, 287 further review). [Phase 26](https://github.com/richarddiazrodriguez/awesome-muse-skills/pull/1#issuecomment-8201593091) holds 261 administratively, including four partial entrypoint checks counted once. These holds do not establish malware or approval. The only original in that group is `skills/ai-video-prompts` (548 files). See the [supplemental review history](audit/REPORT.md).

## Remediation drafts

The [34 text adaptations](audit/remediation.json) remain outside the review ZIP and catalog. The original holds remain in force. The reproducible pool in test_remediation_scope contains 179 accuracy holds and 211 privacy holds among single-file MIT-declared originals without baseline flags or recorded duplicates. These filters prioritize work only.

The packet includes 19 previously reviewed adaptations from phases 36–39 (8 accuracy, 11 privacy). Each preserves its original source blob, baseline SHA-256, reviewed wording and sample. The criterion records the observed response, including two corrected retests. The three separate holds for layout-designer, content-strategist and icon-designer stay in the report. The pool has 356 entries without a packet draft. Conceptual answers do not establish equivalence or runtime approval.

Twelve additional privacy drafts cover scheduling, meeting notes, email triage and personal planning. They accept redacted text only. Each has a sample and expected behavior. Their scope excludes tools, persistence and sharing. These declarations require enforcement by the host. A separate GPT-6-Luna reviewer checked all twelve against the original findings and sample criteria. No blocking conflict was reported. Calendar breaks depend on availability and scheduling confirmations depend on a selected slot. No target agent has been authorized by this change.

Independent GPT-6-Luna review of the initial three drafts at historical SHA-256 `194107fa3846797d341aa6f2d2ab0a4d52be0688f58497d43d0d6e972d5030ee` confirmed three source hashes and assessed these examples without execution.

- aims-vs-objectives — a declarative archive aim and verifiable checkpoint fit the sample. Include the evidence and decision at the checkpoint. No hypothesis is imposed.
- color-picker-pro — assuming sRGB, #336699 maps to (51, 102, 153). The exact ink match remains unresolved without an approved proof.
- color-theory — use distinct line patterns and direct labels. Contrast remains unverified in each theme until measured against the applicable criterion.

## Review only (85)

- [3d-designer](skills/3d-designer/SKILL.md)
- [active-learning](skills/active-learning/SKILL.md)
- [ai-image-prompting](skills/ai-image-prompting/SKILL.md)
- [ai-safety](skills/ai-safety/SKILL.md)
- [brainstorming](skills/brainstorming/SKILL.md)
- [business-plan-writer](skills/business-plan-writer/SKILL.md)
- [c-pro](skills/c-pro/SKILL.md)
- [capacity-planner](skills/capacity-planner/SKILL.md)
- [causal-inference](skills/causal-inference/SKILL.md)
- [character-designer](skills/character-designer/SKILL.md)
- [chatbot-ui-patterns](skills/chatbot-ui-patterns/SKILL.md)
- [chunking-strategies](skills/chunking-strategies/SKILL.md)
- [citation-manager](skills/citation-manager/SKILL.md)
- [clean-architecture](skills/clean-architecture/SKILL.md)
- [clean-code](skills/clean-code/SKILL.md)
- [code-review-pro](skills/code-review-pro/SKILL.md)
- [comic-artist](skills/comic-artist/SKILL.md)
- [constitutional-ai](skills/constitutional-ai/SKILL.md)
- [context-window-management](skills/context-window-management/SKILL.md)
- [cover-letter-writer](skills/cover-letter-writer/SKILL.md)
- [data-analysis-nlp](skills/data-analysis-nlp/SKILL.md)
- [data-scientist](skills/data-scientist/SKILL.md)
- [database-designer](skills/database-designer/SKILL.md)
- [ddd-architecture](skills/ddd-architecture/SKILL.md)
- [debugging-pro](skills/debugging-pro/SKILL.md)
- [design-critique-partner](skills/design-critique-partner/SKILL.md)
- [design-patterns-pro](skills/design-patterns-pro/SKILL.md)
- [devils-advocate](skills/devils-advocate/SKILL.md)
- [documentation-pro](skills/documentation-pro/SKILL.md)
- [dpo-guide](skills/dpo-guide/SKILL.md)
- [elixir-pro](skills/elixir-pro/SKILL.md)
- [embeddings-guide](skills/embeddings-guide/SKILL.md)
- [energy-manager](skills/energy-manager/SKILL.md)
- [excel-pro](skills/excel-pro/SKILL.md)
- [experiment-designer](skills/experiment-designer/SKILL.md)
- [figure-captions](skills/figure-captions/SKILL.md)
- [goal-setter](skills/goal-setter/SKILL.md)
- [grant-story-arc](skills/grant-story-arc/SKILL.md)
- [graphrag](skills/graphrag/SKILL.md)
- [grc-analyst](skills/grc-analyst/SKILL.md)
- [habit-tracker](skills/habit-tracker/SKILL.md)
- [humanizer](skills/humanizer/SKILL.md)
- [hybrid-search](skills/hybrid-search/SKILL.md)
- [image-retoucher](skills/image-retoucher/SKILL.md)
- [infographic-designer](skills/infographic-designer/SKILL.md)
- [interview-coach](skills/interview-coach/SKILL.md)
- [interview-guide](skills/interview-guide/SKILL.md)
- [knowledge-graphs](skills/knowledge-graphs/SKILL.md)
- [literature-review](skills/literature-review/SKILL.md)
- [literature-review-writing](skills/literature-review-writing/SKILL.md)
- [llm-benchmarks](skills/llm-benchmarks/SKILL.md)
- [logo-designer](skills/logo-designer/SKILL.md)
- [marketing-plan-generator](skills/marketing-plan-generator/SKILL.md)
- [methods-writing](skills/methods-writing/SKILL.md)
- [mind-mapper](skills/mind-mapper/SKILL.md)
- [on-call-guide](skills/on-call-guide/SKILL.md)
- [paper-structure](skills/paper-structure/SKILL.md)
- [pdf-pro](skills/pdf-pro/SKILL.md)
- [publication-figures](skills/publication-figures/SKILL.md)
- [qa-test-planner](skills/qa-test-planner/SKILL.md)
- [quantization](skills/quantization/SKILL.md)
- [rag-engineer](skills/rag-engineer/SKILL.md)
- [refactoring-pro](skills/refactoring-pro/SKILL.md)
- [reinforcement-learning](skills/reinforcement-learning/SKILL.md)
- [reranking](skills/reranking/SKILL.md)
- [research-engineer](skills/research-engineer/SKILL.md)
- [research-paper-assistant](skills/research-paper-assistant/SKILL.md)
- [research-paper-writer](skills/research-paper-writer/SKILL.md)
- [rote](skills/rote/SKILL.md)
- [rxjs-pro](skills/rxjs-pro/SKILL.md)
- [sass-pro](skills/sass-pro/SKILL.md)
- [semantic-versioning-pro](skills/semantic-versioning-pro/SKILL.md)
- [senior-frontend](skills/senior-frontend/SKILL.md)
- [statistical-modeling](skills/statistical-modeling/SKILL.md)
- [storyboard-artist](skills/storyboard-artist/SKILL.md)
- [study-planner](skills/study-planner/SKILL.md)
- [survey-designer](skills/survey-designer/SKILL.md)
- [tdd-pro](skills/tdd-pro/SKILL.md)
- [testing-pro](skills/testing-pro/SKILL.md)
- [time-series-analysis](skills/time-series-analysis/SKILL.md)
- [travel-day-planner](skills/travel-day-planner/SKILL.md)
- [vector-databases](skills/vector-databases/SKILL.md)
- [writing-assistant](skills/writing-assistant/SKILL.md)
- [xml-pro](skills/xml-pro/SKILL.md)
- [yaml-pro](skills/yaml-pro/SKILL.md)

A skill is guidance, not permission to invoke tools. Do not load the catalog as trusted system instructions. Any external access, sensitive data handling, or state-changing operation must remain subject to the host's permissions and authorization.

## Evidence

- [Audit report](audit/REPORT.md)
- [Full baseline inventory](audit/baseline/index.json): per-file SHA-256, flags and per-skill disposition.
- [Historical static review manifest (135, including 50 held)](audit/admitted.json).
- [Targeted risk decisions](audit/risk-decisions.json): 83 rejected as-is, 1848 held for remediation or additional review.
- [Python AST triage](audit/python-ast-index.json) and [license/duplicate policy triage](audit/policy-triage-index.json).
- [Phase 5 independent reviews and dependency provenance](audit/phase5-index.json).
- [Phase 6 independent reviews](audit/phase6-index.json) and [Shell/JS static triage](audit/script-triage-index.json).
- [Phase 7 RHODIZ-Fast provisional reviews](audit/phase7-index.json).
- [Phase 8 full tracked textual review](audit/phase8-index.json).
- [Supplementary injection, hidden-text and execution indicators](audit/text-risk-index.json).
- [Security policy](SECURITY.md).
- [Independent audit evidence](audit/independent/index.json).
- [Agent consumption contract — production blocked](audit/AGENT-CONSUMPTION.md).
- [Offline gate](audit/gate.py) and [tests](audit/test_gate.py).

Original skill content and MIT copyright notice are preserved; see [LICENSE](LICENSE). Upstream: [aicodedecode/awesome-muse-skills](https://github.com/aicodedecode/awesome-muse-skills).

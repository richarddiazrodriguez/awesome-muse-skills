# RHODIZ — Awesome Muse Skills (audit candidate)

**Not certified for production.** This fork is being curated under a fail-closed admission policy. 79 original Markdown skills are retained as static-review candidates. All other upstream skills are excluded from this candidate's installable catalog pending individual review. Exclusion does not imply malware.

The source snapshot is [e879b5fdf396ac9ed5d5955d14970ac549b35d64](https://github.com/richarddiazrodriguez/awesome-muse-skills/tree/e879b5fdf396ac9ed5d5955d14970ac549b35d64). No history is rewritten. The old upstream website, bundles, scripts and deploy automation are not included in this candidate; the old catalog remains in that snapshot.

## Admitted candidates (79)

- [active-learning](skills/active-learning/SKILL.md)
- [agent-evaluation](skills/agent-evaluation/SKILL.md)
- [agent-management](skills/agent-management/SKILL.md)
- [agent-memory-architectures](skills/agent-memory-architectures/SKILL.md)
- [agent-messaging](skills/agent-messaging/SKILL.md)
- [agent-orchestration](skills/agent-orchestration/SKILL.md)
- [ai-safety](skills/ai-safety/SKILL.md)
- [autonomous-agent-patterns](skills/autonomous-agent-patterns/SKILL.md)
- [brainstorming](skills/brainstorming/SKILL.md)
- [capacity-planner](skills/capacity-planner/SKILL.md)
- [causal-inference](skills/causal-inference/SKILL.md)
- [chunking-strategies](skills/chunking-strategies/SKILL.md)
- [citation-manager](skills/citation-manager/SKILL.md)
- [clean-architecture](skills/clean-architecture/SKILL.md)
- [clean-code](skills/clean-code/SKILL.md)
- [code-review-pro](skills/code-review-pro/SKILL.md)
- [constitutional-ai](skills/constitutional-ai/SKILL.md)
- [container-security](skills/container-security/SKILL.md)
- [context-window-management](skills/context-window-management/SKILL.md)
- [conversation-memory](skills/conversation-memory/SKILL.md)
- [css-pro](skills/css-pro/SKILL.md)
- [data-analysis-nlp](skills/data-analysis-nlp/SKILL.md)
- [database-designer](skills/database-designer/SKILL.md)
- [ddd-architecture](skills/ddd-architecture/SKILL.md)
- [debugging-pro](skills/debugging-pro/SKILL.md)
- [dependency-scanner](skills/dependency-scanner/SKILL.md)
- [design-patterns-pro](skills/design-patterns-pro/SKILL.md)
- [devsecops-pro](skills/devsecops-pro/SKILL.md)
- [documentation-pro](skills/documentation-pro/SKILL.md)
- [dpo-guide](skills/dpo-guide/SKILL.md)
- [embeddings-guide](skills/embeddings-guide/SKILL.md)
- [excel-pro](skills/excel-pro/SKILL.md)
- [experiment-designer](skills/experiment-designer/SKILL.md)
- [graphrag](skills/graphrag/SKILL.md)
- [hybrid-search](skills/hybrid-search/SKILL.md)
- [jailbreak-analysis](skills/jailbreak-analysis/SKILL.md)
- [knowledge-graphs](skills/knowledge-graphs/SKILL.md)
- [literature-review](skills/literature-review/SKILL.md)
- [llm-benchmarks](skills/llm-benchmarks/SKILL.md)
- [mfa-rollout](skills/mfa-rollout/SKILL.md)
- [mind-mapper](skills/mind-mapper/SKILL.md)
- [model-context-protocol](skills/model-context-protocol/SKILL.md)
- [multi-agent-architect](skills/multi-agent-architect/SKILL.md)
- [oauth-oidc-pro](skills/oauth-oidc-pro/SKILL.md)
- [on-call-guide](skills/on-call-guide/SKILL.md)
- [planning](skills/planning/SKILL.md)
- [planning-with-files](skills/planning-with-files/SKILL.md)
- [prompt-injection-defense](skills/prompt-injection-defense/SKILL.md)
- [qa-test-planner](skills/qa-test-planner/SKILL.md)
- [quantization](skills/quantization/SKILL.md)
- [rag-engineer](skills/rag-engineer/SKILL.md)
- [rbac-designer](skills/rbac-designer/SKILL.md)
- [red-teamer](skills/red-teamer/SKILL.md)
- [refactoring-pro](skills/refactoring-pro/SKILL.md)
- [reinforcement-learning](skills/reinforcement-learning/SKILL.md)
- [reranking](skills/reranking/SKILL.md)
- [research-engineer](skills/research-engineer/SKILL.md)
- [research-paper-assistant](skills/research-paper-assistant/SKILL.md)
- [research-paper-writer](skills/research-paper-writer/SKILL.md)
- [runbook-writer](skills/runbook-writer/SKILL.md)
- [rxjs-pro](skills/rxjs-pro/SKILL.md)
- [sass-pro](skills/sass-pro/SKILL.md)
- [scheduled-approval-gate](skills/scheduled-approval-gate/SKILL.md)
- [security-auditor](skills/security-auditor/SKILL.md)
- [semantic-versioning-pro](skills/semantic-versioning-pro/SKILL.md)
- [sre-pro](skills/sre-pro/SKILL.md)
- [statistical-modeling](skills/statistical-modeling/SKILL.md)
- [study-planner](skills/study-planner/SKILL.md)
- [survey-designer](skills/survey-designer/SKILL.md)
- [tdd-pro](skills/tdd-pro/SKILL.md)
- [testing-pro](skills/testing-pro/SKILL.md)
- [threat-modeler](skills/threat-modeler/SKILL.md)
- [time-series-analysis](skills/time-series-analysis/SKILL.md)
- [vector-databases](skills/vector-databases/SKILL.md)
- [vulnerability-management](skills/vulnerability-management/SKILL.md)
- [writing-assistant](skills/writing-assistant/SKILL.md)
- [xml-pro](skills/xml-pro/SKILL.md)
- [yaml-pro](skills/yaml-pro/SKILL.md)
- [zero-trust-architect](skills/zero-trust-architect/SKILL.md)

A skill is guidance, not permission to invoke tools. Do not load the catalog as trusted system instructions. Any external access, sensitive data handling, or state-changing operation must remain subject to the host's permissions and authorization.

## Evidence

- [Audit report](audit/REPORT.md)
- [Full baseline inventory](audit/baseline/index.json): per-file SHA-256, flags and per-skill disposition.
- [Hash-bound candidate list](audit/admitted.json).
- [Targeted risk decisions](audit/risk-decisions.json): 20 rejected as-is, 113 held for remediation or additional review.
- [Python AST triage](audit/python-ast-index.json) and [license/duplicate policy triage](audit/policy-triage-index.json).
- [Phase 5 independent reviews and dependency provenance](audit/phase5-index.json).
- [Security policy](SECURITY.md).
- [Independent audit evidence](audit/independent/index.json).
- [Agent consumption contract — production blocked](audit/AGENT-CONSUMPTION.md).
- [Offline gate](audit/gate.py) and [tests](audit/test_gate.py).

Original skill content and MIT copyright notice are preserved; see [LICENSE](LICENSE). Upstream: [aicodedecode/awesome-muse-skills](https://github.com/aicodedecode/awesome-muse-skills).

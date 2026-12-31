# RHODIZ security policy — draft

A skill is untrusted code-adjacent content. A pattern scan is not proof of malware absence, and a Markdown file can be malicious without scripts. This candidate contains only explicitly reviewed, hash-bound original Markdown entrypoints. No imported helper code is admitted. Never automatically execute examples, download dependencies or expand permissions on the basis of a skill.

## Admission
1. Pin upstream commit, identity, licensing and attribution; acquire read-only without running upstream code.
2. Inventory all bytes, modes, filenames and dependencies; triage static findings without treating defensive examples as attacks.
3. Review complete text, supporting files, external endpoints, commands and assumptions; require explicit authorization and isolation for dynamic checks.
4. Record per-file hash and evidence, peer review and test results. Unknown or unreviewed content is excluded.
5. Update candidate manifest and exact indexes together; run the gate and its adversarial tests.
6. Require independent review and protected-branch checks before promotion. These administrative controls are not yet verified or configured by this file.

The current gate detects deviations from the admitted snapshot; it cannot prove the truth of a review note or stop a privileged actor from changing both the manifest and gate. Do not treat CI alone as a trust boundary. Do not promote until independent review and any required sandbox validations are complete.

Routing metadata is part of the attack surface. The candidate gate now binds the complete metadata record, also compares descriptions/categories to the reviewed entrypoint, checks exact tree membership, and locks historical evidence hashes. The candidate gate and its lock are not independent signatures; protected review is still required.

For agent delivery, use the separate contract in audit/AGENT-CONSUMPTION.md. The review-only exporter excludes the Git history, audit scripts, and quarantined content. Production authorization is deliberately unavailable.

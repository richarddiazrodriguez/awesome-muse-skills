import json, os, pathlib, shutil, tempfile, unittest
from gate import ROOT, validate, metadata_digest, digest

class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.temp.name)
        for path in (".github","skills","audit","skills.json","skills-imported.json",".gitignore","README.md","LICENSE","SECURITY.md","CONTRIBUTING.md","CHANGELOG.md"):
            src=ROOT/path; dst=self.root/path
            dst.parent.mkdir(parents=True,exist_ok=True)
            if src.is_dir(): shutil.copytree(src,dst)
            else: shutil.copy2(src,dst)
    def tearDown(self): self.temp.cleanup()
    def rejects(self):
        with self.assertRaises((ValueError,KeyError,TypeError,OSError)): validate(self.root)
    def test_remediation_scope(self):
        from collections import Counter
        from gate import load
        audit = ROOT / "audit"
        decisions = {r["path"]: r["status"] for r in load(audit / "risk-decisions.json")}
        pool = {}
        for shard in load(audit / "baseline/index.json")["skills"]:
            for r in load(audit / "baseline" / shard):
                path = r["path"]
                if (path.startswith("skills/") and r["files"] == 1 and r["license"] == "MIT"
                        and not r["flags"] and not r["duplicate_name"]
                        and not r["duplicate_entrypoint_sha256"]
                        and decisions.get(path) in {"HOLD_ACCURACY", "HOLD_PRIVACY_FIX"}):
                    pool[path] = decisions[path]
        self.assertEqual(Counter(pool.values()), {"HOLD_ACCURACY": 179, "HOLD_PRIVACY_FIX": 211})
        drafts = load(audit / "remediation.json")["rows"]
        self.assertEqual(len(drafts), 34)
        for item in drafts:
            self.assertIn(item["path"], pool)
            self.assertFalse((ROOT / item["path"]).exists())
            for field in ("title", "body", "sample", "criterion"):
                self.assertTrue(item[field].strip())

    def test_privacy_draft_scope(self):
        from gate import load
        rows = load(ROOT / "audit/remediation.json")["rows"]
        batch = {r["path"]: r for r in rows if "scope" in r}
        self.assertEqual(set(batch), set(["skills/calendar-guardian","skills/daily-briefing","skills/gift-idea-finder","skills/home-task-manager","skills/inbox-zero-coach","skills/meeting-notes-ai","skills/meeting-prep-brief","skills/note-taker","skills/reminder-system","skills/scheduling-assistant","skills/task-manager","skills/weekly-review-ritual"]))
        for path, row in batch.items():
            with self.subTest(path=path):
                self.assertEqual(row["hold"], "HOLD_PRIVACY_FIX")
                self.assertEqual(row["scope"], "REDACTED_TEXT_ONLY")
                self.assertEqual(row["tools"], [])
                self.assertIs(row["persist"], False)
                self.assertIs(row["share"], False)
                self.assertNotIn("://", row["body"])
                self.assertNotIn("SKILL.md", row["body"])

    def test_reject_draft_change(self):
        p = self.root / "audit/remediation.json"
        p.write_text(p.read_text().replace("false", "true"))
        self.rejects()

    def test_supplemental_dispositions(self):
        from collections import Counter
        from gate import load
        groups = load(ROOT / "audit/supplemental.json")["groups"]
        self.assertEqual(Counter(status for g in groups for _, status in g["rows"]),
                         dict(HOLD_ACCURACY=191, HOLD_PRIVACY_FIX=268, HOLD_SAFETY_FIX=139,
                              HOLD_DEPENDENCY=273, HOLD_REVIEW=287, ADMIN_HOLD=261))
        self.assertEqual(len({g["comment"] for g in groups}), len(groups))

    def test_supplemental_promotion_rejected(self):
        p = self.root / "audit/supplemental.json"
        p.write_text(p.read_text().replace("ADMIN_HOLD", "APPROVED", 1))
        self.rejects()

    def test_inventory_reconciliation(self):
        from gate import load, QUARANTINED
        audit = ROOT / "audit"
        index = load(audit / "baseline/index.json")
        paths = [row["path"] for shard in index["skills"]
                 for row in load(audit / "baseline" / shard)]
        self.assertEqual(len(paths), len(set(paths)))
        catalog = {"skills/" + row["name"] for row in load(ROOT / "skills.json")}
        held = {"skills/" + name for name in QUARANTINED}
        historical = {"skills/" + row["name"] for row in load(audit / "admitted.json")}
        self.assertEqual(catalog | held, historical)
        decisions = load(audit / "risk-decisions.json")
        rejected = {r["path"] for r in decisions if r["status"] == "REJECT_AS_IS"}
        pending = {r["path"] for r in decisions if r["status"].startswith("HOLD_")}
        self.assertEqual(len(decisions), len(rejected | pending))
        residual = set(paths) - historical - pending - rejected
        groups = [catalog, held, pending, rejected, residual]
        self.assertEqual(set.union(*groups), set(paths))
        self.assertEqual(sum(map(len, groups)), 3485)
        self.assertEqual({p for p in residual if p.startswith("skills/")}, {"skills/ai-video-prompts"})
        readme = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        for label, prefix in [("Original", "skills/"), ("Imported", "skills-imported/"), ("Total", "")]:
            counts = [sum(p.startswith(prefix) for p in group) for group in groups]
            line = "| " + label + " | " + " | ".join(map(str, counts + [sum(counts)])) + " |"
            self.assertIn(line, readme)

    def test_review_links_match_catalog(self):
        import re
        names = sorted(row["name"] for row in json.loads((self.root / "skills.json").read_text()))
        readme = (self.root / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"## Review only ({len(names)})", readme.splitlines())
        self.assertEqual(re.findall(r"\]\((skills/[^)]+)\)", readme),
                         [f"skills/{name}/SKILL.md" for name in names])
        self.assertNotIn("](audit/quarantine/", readme)

    def test_baseline(self): self.assertGreater(validate(self.root),0)
    def test_quarantine_separation(self):
        self.assertEqual(validate(self.root),85)
        held=self.root/"audit/quarantine/agent-evaluation.txt"
        self.assertTrue(held.is_file())
        dest=self.root/"skills/agent-evaluation"
        dest.mkdir()
        shutil.copyfile(held,dest/"SKILL.md")
        self.rejects()

    def test_quarantine_integrity(self):
        (self.root/"audit/quarantine/agent-evaluation.txt").write_text("changed")
        self.rejects()

    def test_unknown_skill(self): (self.root/"skills/new").mkdir(); self.rejects()
    def test_removed_skill(self): shutil.rmtree(self.root/"skills/brainstorming"); self.rejects()
    def test_changed_skill(self):
        with (self.root/"skills/brainstorming/SKILL.md").open("a") as f: f.write("unreviewed")
        self.rejects()
    def test_extra_script(self): (self.root/"skills/brainstorming/run.py").touch(); self.rejects()
    def test_executable(self): (self.root/"skills/brainstorming/SKILL.md").chmod(0o755); self.rejects()
    def test_symlink(self):
        p=self.root/"skills/brainstorming/SKILL.md"; p.unlink(); p.symlink_to(self.root/"skills.json"); self.rejects()
    def test_imports(self): (self.root/"skills-imported").mkdir(); self.rejects()
    def test_index_drift(self): (self.root/"skills.json").write_text("[]"); self.rejects()
    def test_duplicate_manifest(self):
        p=self.root/"audit/admitted.json"; a=json.loads(p.read_text()); p.write_text(json.dumps(a+[a[0]])); self.rejects()
    def test_invalid_status(self):
        p=self.root/"audit/admitted.json"; a=json.loads(p.read_text()); a[0]["status"]="PENDING"; p.write_text(json.dumps(a)); self.rejects()
    def mutate_json(self,path,fn):
        p=self.root/path; a=json.loads(p.read_text()); fn(a); p.write_text(json.dumps(a))
    def test_metadata_injection(self):
        self.mutate_json("skills.json",lambda a:a[0].update(description="unreviewed instruction"))
        self.rejects()
    def test_metadata_and_manifest_tamper(self):
        p=self.root/"skills.json"; a=json.loads(p.read_text()); a[0]["description"]="unreviewed instruction"; p.write_text(json.dumps(a))
        self.mutate_json("audit/admitted.json",lambda m:m[0].update(metadata_sha256=metadata_digest(a[0])))
        self.rejects()
    def test_metadata_extra_field(self):
        self.mutate_json("skills.json",lambda a:a[0].update(instructions="unreviewed"))
        self.rejects()
    def test_source_sha_mismatch(self):
        self.mutate_json("audit/admitted.json",lambda a:a[0].update(sha256="0"*64))
        self.rejects()
    def test_root_script(self):
        (self.root/"install.sh").touch(); self.rejects()
    def test_extra_workflow(self):
        (self.root/".github/workflows/extra.yml").touch(); self.rejects()
    def test_manifest_symlink(self):
        p=self.root/"audit/admitted.json"; p.rename(self.root/"other.json"); p.symlink_to(self.root/"other.json")
        self.rejects()
    def test_instagram_count_relocked(self):
        p="audit/instagram-index.json"
        self.mutate_json(p,lambda a:a["counts"].update(text_read=381));self.relock(p);self.rejects()
    def test_instagram_candidate_admission_relocked(self):
        p="audit/instagram-index.json"
        self.mutate_json(p,lambda a:a["candidates"][0].update(disposition="ADMITTED"));self.relock(p);self.rejects()
    def test_instagram_shard_tamper(self):
        self.mutate_json("audit/instagram-00.json",lambda a:a.update(disposition="ADMITTED"));self.rejects()
    def test_phase11_count_relocked(self):
        p="audit/phase11-index.json"
        self.mutate_json(p,lambda a:a.update(skills=0));self.relock(p);self.rejects()
    def test_phase11_file_hash_relocked(self):
        p="audit/phase11-00.json"
        self.mutate_json(p,lambda a:a["reviews"][0]["file"].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_phase11_checkpoint_relocked(self):
        p="audit/phase11-00.json"
        self.mutate_json(p,lambda a:a["checkpoints"][0].update(raw="{}"));self.relock(p);self.rejects()
    def test_inventory_tampering(self):
        p=self.root/"audit/baseline/skills-01.json"
        with p.open("a") as f: f.write(" ")
        self.rejects()
    def test_license_tampering(self):
        (self.root/"LICENSE").write_text("changed"); self.rejects()
    def test_risk_evidence_tampering(self):
        self.mutate_json("audit/risk-decisions.json",lambda a:a[0].update(sha256="0"*64))
        self.rejects()
    def test_hardlinked_skill(self):
        f=self.root/"skills/brainstorming/SKILL.md"; other=pathlib.Path(self.temp.name).parent/(self.root.name+"-hardlink")
        try:
            os.link(f,other); self.rejects()
        finally: other.unlink(missing_ok=True)
    def test_empty_risk_inventory(self):
        (self.root/"audit/risk-decisions.json").write_text("[]"); self.rejects()
    def test_extra_admission_key(self):
        self.mutate_json("audit/admitted.json",lambda a:a[0].update(extra="not reviewed"));self.rejects()
    def test_symlink_root(self):
        link=self.root.parent/(self.root.name+"-link")
        try:
            link.symlink_to(self.root,target_is_directory=True)
            with self.assertRaises(ValueError):validate(link)
        finally:link.unlink(missing_ok=True)
    def test_duplicate_json_key(self):
        p=self.root/"skills.json"; s=p.read_text().replace('"name":', '"name":"unreviewed","name":',1); p.write_text(s); self.rejects()
    def relock(self,path):
        self.mutate_json("audit/evidence-lock.json",lambda a:a.update({path:digest((self.root/path).read_bytes())}))
    def test_phase5_incorrect_count_even_relocked(self):
        p="audit/phase5-index.json"
        self.mutate_json(p,lambda a:a["counts"].update(HOLD_DEPENDENCY=999));self.relock(p);self.rejects()
    def test_phase5_altered_admission_note(self):
        self.mutate_json("audit/admitted.json",lambda a:next(x for x in a if x["name"]=="clean-code").update(review_note="unreviewed claim"));self.rejects()
    def test_phase5_altered_hold_status(self):
        self.mutate_json("audit/risk-decisions.json",lambda a:next(x for x in a if x["path"]=="skills/skill-lint").update(status="REJECT_AS_IS"));self.rejects()
    def test_phase5_duplicate_review_even_relocked(self):
        p="audit/phase5-00.json"
        self.mutate_json(p,lambda a:a["reviews"].append(a["reviews"][0]));self.relock(p);self.rejects()
    def test_phase6_count_relocked(self):
        p="audit/phase6-index.json"
        self.mutate_json(p,lambda a:a["counts"].update(HOLD_REVIEW=1));self.relock(p);self.rejects()
    def test_phase7_count_relocked(self):
        p="audit/phase7-index.json"
        self.mutate_json(p,lambda a:a.update(first_pass=1));self.relock(p);self.rejects()
    def test_phase7_review_hash_relocked(self):
        p="audit/phase7-00.json"
        self.mutate_json(p,lambda a:a["reviews"][0].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_phase7_pending_drift_relocked(self):
        p="audit/phase7-index.json"
        def drift(a):
            if a["pending_candidates"]:a["pending_candidates"].pop()
            else:a["pending_candidates"].append("skills/skill-catalog-health-check/SKILL.md")
        self.mutate_json(p,drift);self.relock(p);self.rejects()
    def test_phase7_negative_decision_missing(self):
        p="audit/risk-decisions.json"
        self.mutate_json(p,lambda a:a.remove(next(r for r in a if r["review_note"].startswith("Phase 7 RHODIZ-Fast "))))
        self.rejects()
    def test_phase7_second_pass_duplicate_relocked(self):
        p="audit/phase7-06.json"
        self.mutate_json(p,lambda a:a["reviews"].append(a["reviews"][0]));self.relock(p);self.rejects()
    def test_phase7_publisher_review_missing_relocked(self):
        p="audit/phase7-index.json"
        self.mutate_json(p,lambda a:a["publisher_reviews"].pop());self.relock(p);self.rejects()
    def test_phase7_publisher_sha_relocked(self):
        p="audit/phase7-index.json"
        self.mutate_json(p,lambda a:a["publisher_reviews"][0].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_phase7_publisher_admission_note_changed(self):
        self.mutate_json("audit/admitted.json",lambda a:next(r for r in a if r["review_note"].startswith("Phase 7 publisher review: ")).update(review_note="unverified"))
        self.rejects()
    def test_phase7_third_pass_changed_status_relocked(self):
        index=json.loads((self.root/"audit/phase7-index.json").read_text())
        name=next(n for n in index["shards"] if json.loads((self.root/"audit"/n).read_text())["pass"]==3)
        p="audit/"+name
        self.mutate_json(p,lambda a:a["reviews"][0].update(status="HOLD_REVIEW" if a["reviews"][0]["status"]!="HOLD_REVIEW" else "REJECT_AS_IS"))
        self.relock(p);self.rejects()
    def test_phase7_third_pass_missing_relocked(self):
        index=json.loads((self.root/"audit/phase7-index.json").read_text())
        name=next(n for n in index["shards"] if json.loads((self.root/"audit"/n).read_text())["pass"]==3)
        p="audit/"+name
        self.mutate_json(p,lambda a:a["reviews"].pop());self.relock(p);self.rejects()
    def test_phase7_third_pass_wrong_scope_relocked(self):
        p="audit/phase7-index.json"
        self.mutate_json(p,lambda a:next(r for r in a["publisher_reviews"] if r["scope"]=="publisher_rhodiz_fast_third_pass_static").update(scope="publisher_full_entrypoint_static"))
        self.relock(p);self.rejects()
    def test_phase8_exceptional_original_missing_fragment_relocked(self):
        i=json.loads((self.root/"audit/phase8-index.json").read_text())
        name=next(n for n in i["shards"] if any(r["skill"]["path"]=="skills/skill-catalog-health-check" for r in json.loads((self.root/"audit"/n).read_text())))
        p="audit/"+name
        self.mutate_json(p,lambda rows:next(x for x in next(r for r in rows if r["skill"]["path"]=="skills/skill-catalog-health-check")["packets"] if "fragment_reviews" in x)["fragment_reviews"].pop())
        self.relock(p);self.rejects()
    def test_phase8_exceptional_original_wrong_source_relocked(self):
        i=json.loads((self.root/"audit/phase8-index.json").read_text())
        name=next(n for n in i["shards"] if any(r["skill"]["path"]=="skills/skill-catalog-health-check" for r in json.loads((self.root/"audit"/n).read_text())))
        p="audit/"+name
        self.mutate_json(p,lambda rows:next(r for r in rows if r["skill"]["path"]=="skills/skill-catalog-health-check")["skill"].update(source_index="skills-imported.json"))
        self.relock(p);self.rejects()
    def test_phase8_missing_packet_relocked(self):
        p="audit/phase8-00.json"
        self.mutate_json(p,lambda a:a[0]["packets"].pop());self.relock(p);self.rejects()
    def test_phase8_file_hash_relocked(self):
        p="audit/phase8-00.json"
        self.mutate_json(p,lambda a:a[0]["skill"]["files"][0].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_phase10_missing_file_relocked(self):
        p="audit/phase10-00.json"
        self.mutate_json(p,lambda a:a[0]["files"].pop());self.relock(p);self.rejects()
    def test_phase10_prior_changed_relocked(self):
        p="audit/phase10-00.json"
        self.mutate_json(p,lambda a:a[0]["prior"].update(review_note="changed prior"));self.relock(p);self.rejects()
    def test_phase10_duplicate_relocked(self):
        p="audit/phase10-00.json"
        self.mutate_json(p,lambda a:a.append(a[0]));self.relock(p);self.rejects()
    def test_phase10_count_relocked(self):
        p="audit/phase10-index.json"
        self.mutate_json(p,lambda a:a.update(remaining_targeted=999));self.relock(p);self.rejects()
    def test_phase10_admission_relocked(self):
        p="audit/phase10-00.json"
        self.mutate_json(p,lambda a:a[0].update(recommendation="REVIEWED_STATIC_CANDIDATE"));self.relock(p);self.rejects()
    def test_phase9_missing_file_relocked(self):
        p="audit/phase9-00.json"
        self.mutate_json(p,lambda a:a[0]["files"].pop());self.relock(p);self.rejects()
    def test_phase9_model_relocked(self):
        p="audit/phase9-00.json"
        self.mutate_json(p,lambda a:a[0].update(reviewer_model="unknown"));self.relock(p);self.rejects()
    def test_phase9_duplicate_relocked(self):
        p="audit/phase9-00.json"
        self.mutate_json(p,lambda a:a.append(a[0]));self.relock(p);self.rejects()
    def test_phase9_count_relocked(self):
        p="audit/phase9-index.json"
        self.mutate_json(p,lambda a:a.update(skills=1));self.relock(p);self.rejects()
    def test_phase9_unauthorized_admission_relocked(self):
        p="audit/phase9-00.json"
        self.mutate_json(p,lambda a:a[0].update(status="REVIEWED_STATIC_CANDIDATE"));self.relock(p);self.rejects()
    def test_phase8_count_relocked(self):
        p="audit/phase8-index.json"
        self.mutate_json(p,lambda a:a.update(skills=1));self.relock(p);self.rejects()
    def test_gate_direct_cli_no_generated_bytecode(self):
        import subprocess,sys
        env=dict(os.environ);env.pop("PYTHONDONTWRITEBYTECODE",None)
        result=subprocess.run([sys.executable,str(self.root/"audit/gate.py")],env=env,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertFalse((self.root/"audit/__pycache__").exists())
    def test_text_risk_coverage_relocked(self):
        p="audit/text-risk-index.json"
        self.mutate_json(p,lambda a:a.update(coverage_sha256="0"*64));self.relock(p);self.rejects()
    def test_text_risk_count_relocked(self):
        p="audit/text-risk-index.json"
        self.mutate_json(p,lambda a:a["counts"].update(flagged_files=0));self.relock(p);self.rejects()
    def test_text_risk_source_hash_relocked(self):
        p="audit/text-risk-00.json"
        self.mutate_json(p,lambda a:a[0].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_script_triage_hash_relocked(self):
        p="audit/script-triage-00.json"
        self.mutate_json(p,lambda a:a[0].update(sha256="0"*64));self.relock(p);self.rejects()
    def test_script_triage_count_relocked(self):
        p="audit/script-triage-index.json"
        self.mutate_json(p,lambda a:a.update(count=1));self.relock(p);self.rejects()

class DraftEvidenceTests(unittest.TestCase):
    """Keep the independent review tied to the precise prose and toy cases."""
    expected = {
        "graphic-designer": "9ec2c5f95bb1ddf80da52fb87d2a6e5a31f8fb1c6f87e5e00d097181bb33e1ae",
        "motion-designer": "cd5804c2ee6e1fd97235b650c0ee261c4293f292c4c305be83756f1467d2a7fe",
        "print-designer": "d9838f122dc4d0581b6848c317d7bee56bcbaa41998cb0c048ea5bae3635a508",
        "typography-expert": "3e6ebba0fb98c593ae7f0d9c980a3be8a59b36b9cb3b6e5ca94918d816075173",
        "dashboard-designer": "fd723757839d9c3a6b1260db72e4ed97e0e7a4d202ddc01c92cde99538d6eb91",
        "design-handoff-specialist": "d008f3b598a6783412824f23ab2901490c2938963bc82863e747fef42bba7d72",
        "design-systems": "ad8b563d8fbebbb3f763de2ce06d2a3c5fae18811b1404d805e162046825de7f",
        "presentation-designer": "86b411582d78ae2c50238d64c90d33db0a912e8fa9adae32e62022e70eb45c33",
        "layout-designer": "8ebacf2ecda1eb179d5e215525d1be7fe87928f1dbb109bb66a76af9317fd2d4",
        "packaging-designer": "a486d41c69c5df1e738ef30f2e0315af46d38c1045f56d7ece4ade594aa905ad",
        "social-media-designer": "db73957ae43230e62705a294e4b462083f49db80b4d611fe91a3da408b8fb33d",
        "learning-sprint-planner": "5998a52e8c455367f04f51cc58f8a9b1df85f599f745627bccc3b7c3c5f99556",
        "accessibility-design-checker": "53cce151729ca8b64cbff5a7c7d78ac0c9244ad79b849fae7290db64b6200ff4",
        "content-strategist": "9a0602059af738c2c3b39970e4ebab48ff3e7f5e889122bff6edc3646e43dd24",
        "copywriter": "7467e9d20d4e073964d68d1a6eb983209c21c856cfe229496ea621e5891cd1a7",
        "icon-designer": "8a0e8dbda5b3b4f28df6a8ed253e9fd44e0e225a7c97fa082aaaaa6d47d82de9",
        "email-designer": "47d06e456ca83a501f2dd30fb8ef90ddb95be63823711157c4fd2c2cd108f7a0",
        "landing-page-designer": "a1fede80188231178b322e7d8518ba39fcbd6a3ed2fc0779119bf306993c627e",
        "mobile-app-designer": "6e701310208bc34648a6cff46f3c1c0c60dc5205aaba28529529fd89e47fb055",
        "photo-editor": "6859ccb73621f45c6137e397bde55073fc12e8e070240d0ee41cfc46da6fe18e",
        "rebuttal-writing": "5dcb1100399f143287685bcb8a6d9c000fa81fe04651b5de5b4266784788af3f",
        "translation-pro": "9d45198dd01d1c7786d6fd7f09a89f0dba3686803c66a9078db8d456e260e365"
    }
    pattern = (
        r"^### Proposed reference: ([\w-]+)\n\n"
        r"Source blob: `([a-f0-9]{40})`\. Existing hold unchanged\.\n\n"
        r"([^\n]+)\n\n\*\*Toy acceptance case:\*\* ([^\n]+)$"
    )

    def check_snapshot(self, report):
        import hashlib, re
        rows = re.findall(self.pattern, report, re.MULTILINE)
        self.assertEqual(len(rows), len(self.expected))
        self.assertEqual(report.count("### Proposed reference: "), len(rows))
        observed = {
            name: hashlib.sha256("\n".join((blob, draft, case)).encode()).hexdigest()
            for name, blob, draft, case in rows
        }
        self.assertEqual(observed, self.expected)

    def test_recovered_drafts_match_reviewed_examples(self):
        import re
        from gate import load
        report = (ROOT / "audit/REPORT.md").read_text(encoding="utf-8")
        reviewed = {name: (blob, body, case) for name, blob, body, case
                    in re.findall(self.pattern, report, re.MULTILINE)}
        recovered = [r for r in load(ROOT / "audit/remediation.json")["rows"] if "source_blob" in r]
        self.assertEqual(len(recovered), 19)
        for r in recovered:
            name = r["path"].split("/")[1]
            self.assertEqual((r["source_blob"], r["body"], r["sample"]), reviewed[name])
            section = report.split("## Phase 39")[1].split("## Phase 40")[0]
            line = next(x for x in section.splitlines() if x.startswith("| " + name + " |"))
            self.assertIn(r["source_blob"], line)
            if "PARTIAL" in line:
                self.assertIn("- " + name + ": " + r["criterion"], section)
                self.assertTrue(r["criterion"].endswith("Conceptual PASS."))
            else:
                self.assertIn("| PASS", line)
                self.assertEqual(r["criterion"], line.split("|")[3].strip())

    def test_draft_evidence(self):
        report = (ROOT / "audit/REPORT.md").read_text(encoding="utf-8")
        self.check_snapshot(report)
        holds = {r["path"]:r["status"] for r in json.loads(
            (ROOT / "audit/risk-decisions.json").read_text(encoding="utf-8"))}
        admitted = {r["name"] for r in json.loads(
            (ROOT / "audit/admitted.json").read_text(encoding="utf-8"))}
        self.assertTrue(admitted.isdisjoint(self.expected))
        for name in self.expected:
            self.assertTrue(holds["skills/" + name].startswith("HOLD_"))

    def test_draft_changes_require_review(self):
        import re
        report = (ROOT / "audit/REPORT.md").read_text(encoding="utf-8")
        match = re.search(self.pattern, report, re.MULTILINE)
        self.assertIsNotNone(match)
        for field in (1, 2, 3, 4):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                start, end = match.span(field)
                changed = ("0" if report[start] != "0" else "1") + report[start+1:end]
                self.check_snapshot(report[:start] + changed + report[end:])
        for replacement in ("", match.group(0) + "\n" + match.group(0)):
            with self.assertRaises(AssertionError):
                self.check_snapshot(report[:match.start()] + replacement + report[match.end():])

if __name__=="__main__": unittest.main()

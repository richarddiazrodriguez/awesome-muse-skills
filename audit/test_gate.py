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
    def test_baseline(self): self.assertGreater(validate(self.root),0)
    def test_unknown_skill(self): (self.root/"skills/new").mkdir(); self.rejects()
    def test_removed_skill(self): shutil.rmtree(self.root/"skills/agent-evaluation"); self.rejects()
    def test_changed_skill(self):
        with (self.root/"skills/agent-evaluation/SKILL.md").open("a") as f: f.write("unreviewed")
        self.rejects()
    def test_extra_script(self): (self.root/"skills/agent-evaluation/run.py").touch(); self.rejects()
    def test_executable(self): (self.root/"skills/agent-evaluation/SKILL.md").chmod(0o755); self.rejects()
    def test_symlink(self):
        p=self.root/"skills/agent-evaluation/SKILL.md"; p.unlink(); p.symlink_to(self.root/"skills.json"); self.rejects()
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
        f=self.root/"skills/agent-evaluation/SKILL.md"; other=pathlib.Path(self.temp.name).parent/(self.root.name+"-hardlink")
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
if __name__=="__main__": unittest.main()

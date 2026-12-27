import json, pathlib, shutil, tempfile, unittest
from gate import ROOT, validate

class GateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.temp.name)
        for path in ("skills","audit/admitted.json","skills.json","skills-imported.json"):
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
if __name__=="__main__": unittest.main()

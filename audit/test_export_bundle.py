import io,json,pathlib,stat,unittest,zipfile
from export_bundle import ROOT,MANIFEST,STATUS,archive,build,canonical,sha,verify

def bundle(entries):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z:
        for name,data,mode in entries:
            i=zipfile.ZipInfo(name);i.create_system=3;i.external_attr=mode<<16
            z.writestr(i,data)
    return out.getvalue()

class BundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.raw,cls.manifest=build(ROOT)
    def test_review_delivery_cli(self):
        import subprocess, sys, tempfile
        # A regression fixture only. Release trust must come from outside this repo.
        pin = "7ab874b16eda9899700170452fde8988c530d6583801f13084ca007de9626490"

        def invoke(*args, expected=0):
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "audit/export_bundle.py"), *args],
                capture_output=True, text=True, timeout=60, cwd=ROOT,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            return result.stderr if expected else json.loads(result.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "candidate.zip"
            built = invoke("build-review-candidate", target)
            self.assertEqual(built["sha256"], pin)
            self.assertEqual(sha(target.read_bytes()), pin)
            self.assertEqual(built["skills"], 85)
            args = ("verify-review-candidate", target, "--expected-sha256", pin)
            verified = invoke(*args)
            self.assertEqual(verified, {"verified": True, "skills": 85, "status": STATUS})
            invoke("build-review-candidate", target, expected=1)
            self.assertEqual(sha(target.read_bytes()), pin)
            target.write_bytes(target.read_bytes() + b"!")
            self.assertIn("FAIL:", invoke(*args, expected=1))
            self.assertIn("BLOCKED:", invoke("authorize-production", expected=1))

    def test_signed_review_cli(self):
        import subprocess, sys, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            def openssl(*args):
                subprocess.run(["/usr/bin/openssl", *args], cwd=root, check=True,
                               capture_output=True, timeout=15)
            (root / "review.zip").write_bytes(self.raw)
            openssl("genpkey", "-algorithm", "ED25519", "-out", "test.key")
            openssl("pkey", "-in", "test.key", "-pubout", "-outform", "DER", "-out", "key.der")
            openssl("pkeyutl", "-sign", "-rawin", "-inkey", "test.key", "-in", "review.zip",
                    "-out", "sig")
            (root / "test.key").unlink()
            pin = sha((root / "key.der").read_bytes())
            def check(code, key=pin, digest=sha(self.raw)):
                r = subprocess.run([sys.executable, "-B", str(ROOT / "audit/export_bundle.py"),
                    "verify-signed-review", "review.zip", "--expected-sha256", digest,
                    "--public-key", "key.der", "--key-sha256", key, "--signature", "sig"],
                    cwd=root, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, code, r.stderr)
                if code:
                    self.assertFalse(r.stdout)
                    return r.stderr
                return json.loads(r.stdout)
            self.assertEqual(check(0), {"signature_verified":True, "runtime_authorized":False,
                                        "skills":85, "status":STATUS})
            self.assertIn("pin mismatch", check(1, key="0"*64))
            self.assertIn("digest mismatch", check(1, digest="0"*64))
            changed = self.raw + b"!"
            (root / "review.zip").write_bytes(changed)
            self.assertIn("signature verification failed", check(1, digest=sha(changed)))
            (root / "review.zip").write_bytes(self.raw)
            (root / "sig").write_bytes(bytes(64))
            self.assertIn("signature verification failed", check(1))
            (root / "sig").write_bytes(bytes(63))
            self.assertIn("64-byte", check(1))
            (root / "sig").unlink()
            (root / "sig").symlink_to("key.der")
            self.assertIn("FAIL:", check(1))

    def test_valid(self):
        m=verify(self.raw,sha(self.raw));self.assertEqual(m["status"],STATUS);self.assertFalse(m["runtime_authorized"])
    def test_reproducible(self):self.assertEqual(build(ROOT)[0],self.raw)
    def test_no_scripts_and_no_git(self):
        with zipfile.ZipFile(io.BytesIO(self.raw)) as z:
            self.assertTrue(all(n in ("LICENSE",MANIFEST) or n.endswith("/SKILL.md") for n in z.namelist()))
    def test_variation_selector(self):
        self.assertIn("skills/runbook-writer/SKILL.md",[x["path"] for x in self.manifest["excluded"]])
    def test_archive_digest(self):
        with self.assertRaises(ValueError):verify(self.raw,"0"*64)
    def test_path_traversal(self):
        raw=bundle([("LICENSE",b"x",0o100644),(MANIFEST,b"{}",0o100644),("../x",b"x",0o100644)])
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_exec(self):
        raw=bundle([("LICENSE",b"x",0o100644),(MANIFEST,b"{}",0o100644),("skills/test/SKILL.md",b"x",0o100755)])
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_symlink(self):
        raw=bundle([("LICENSE",b"x",0o100644),(MANIFEST,b"{}",0o100644),("skills/test/SKILL.md",b"../x",0o120777)])
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_unknown_member(self):
        raw=bundle([("LICENSE",b"x",0o100644),(MANIFEST,b"{}",0o100644),("run.py",b"x",0o100644)])
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_manipulated_manifest(self):
        with zipfile.ZipFile(io.BytesIO(self.raw)) as z:
            entries=[(i,z.read(i),0o100644) for i in z.namelist() if i!=MANIFEST]
        m=dict(self.manifest);m["runtime_authorized"]=True
        entries.append((MANIFEST,canonical(m),0o100644));raw=bundle(entries)
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def self_pinned(self, mutator):
        with zipfile.ZipFile(io.BytesIO(self.raw)) as z: contents={n:z.read(n) for n in z.namelist()}
        m=json.loads(contents[MANIFEST]);mutator(m,contents);contents[MANIFEST]=canonical(m)
        return archive(contents)
    def test_self_pinned_trailing_bytes(self):
        raw=self.raw+b"benign-trailer"
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_self_pinned_leading_bytes(self):
        raw=b"benign-header"+self.raw
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_bool_schema(self):
        raw=self.self_pinned(lambda m,c:m.update(schema=True))
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_duplicate_exclusion(self):
        raw=self.self_pinned(lambda m,c:m["excluded"].append(dict(m["excluded"][0])))
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_self_pinned_no_frontmatter(self):
        def mutate(m,c):
            row=next(r for r in m["entries"] if r["path"].startswith("skills/"))
            b=b"not a skill";c[row["path"]]=b;row.update(sha256=sha(b),bytes=len(b))
        raw=self.self_pinned(mutate)
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_invisible_content(self):
        raw=bundle([("LICENSE",b"x",0o100644),(MANIFEST,canonical({"schema":1,"status":STATUS,"runtime_authorized":False,"entries":[{"path":"LICENSE","sha256":sha(b"x"),"bytes":1},{"path":"skills/test/SKILL.md","sha256":sha("\u200b".encode()),"bytes":3}],"excluded":[]}),0o100644),("skills/test/SKILL.md","\u200b".encode(),0o100644)])
        with self.assertRaises(ValueError):verify(raw,sha(raw))
    def test_review_shortlist(self):
        from export_bundle import REVIEW_PINS
        self.assertEqual(len(REVIEW_PINS),85)
        rows={r["path"]:r["sha256"] for r in self.manifest["entries"] if r["path"]!="LICENSE"}
        excluded={r["path"] for r in self.manifest["excluded"]}
        admitted=json.loads((ROOT/"audit/admitted.json").read_text(encoding="utf-8"))
        self.assertEqual(set(rows)|excluded,{"skills/"+r["name"]+"/SKILL.md" for r in admitted})
        self.assertEqual(rows,{"skills/"+n+"/SKILL.md":h for n,h in REVIEW_PINS.items()})
        for name in ("feynman-teachback","css-pro","career-coach","zettelkasten","planning","runbook-writer"):
            self.assertNotIn(name,REVIEW_PINS)
            self.assertIn("skills/"+name+"/SKILL.md",excluded)

    def test_unlisted_document_cannot_enter_review(self):
        def add(m,c):
            path="skills/example-unlisted/SKILL.md"
            data=b"---\nname: example-unlisted\ndescription: Sample\ncategory: design\n---\nExample text.\n"
            c[path]=data
            m["entries"].append({"path":path,"sha256":sha(data),"bytes":len(data)})
        raw=self.self_pinned(add)
        with self.assertRaisesRegex(ValueError,"outside pinned review shortlist"):
            verify(raw,sha(raw))

    def test_revised_document_requires_new_review(self):
        def revise(m,c):
            row=next(r for r in m["entries"] if r["path"].startswith("skills/"))
            data=c[row["path"]]+b"\nChanged wording.\n"
            c[row["path"]]=data
            row.update(sha256=sha(data),bytes=len(data))
        raw=self.self_pinned(revise)
        with self.assertRaisesRegex(ValueError,"outside pinned review shortlist"):
            verify(raw,sha(raw))

    def test_complete_review_snapshot(self):
        def omit_document(m,c):
            row=next(r for r in m["entries"] if r["path"]!="LICENSE")
            m["entries"].remove(row)
            del c[row["path"]]

        def change_license(m,c):
            c["LICENSE"]+=b"\nDifferent notice.\n"
            row=next(r for r in m["entries"] if r["path"]=="LICENSE")
            row.update(sha256=sha(c["LICENSE"]),bytes=len(c["LICENSE"]))

        def omit_exclusion(m,c):
            m["excluded"].pop()

        def change_reason(m,c):
            m["excluded"][0]["reason"]="different disposition"

        for change in (omit_document,change_license,omit_exclusion,change_reason):
            with self.subTest(change=change.__name__):
                raw=self.self_pinned(change)
                with self.assertRaisesRegex(ValueError,"review snapshot mismatch"):
                    verify(raw,sha(raw))

if __name__=="__main__":unittest.main()

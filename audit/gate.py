"""Fail closed on unreviewed skill content, routing metadata, and unexpected files."""
import hashlib, json, pathlib, re, stat, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
HEX = re.compile(r"[0-9a-f]{64}")
BASE = "e879b5fdf396ac9ed5d5955d14970ac549b35d64"
META_KEYS = {"name","description","category","path","github_url","author","license"}
STATIC_FILES = {".gitignore","README.md","LICENSE","SECURITY.md","CONTRIBUTING.md","CHANGELOG.md",
                ".github/workflows/admission.yml","audit/REPORT.md","audit/admitted.json","audit/gate.py",
                "audit/test_gate.py","audit/scan_baseline.py","audit/baseline/index.json","audit/risk-decisions.json",
                "audit/evidence-lock.json","audit/scan_python.py","audit/test_scan_python.py","audit/export_bundle.py","audit/test_export_bundle.py","audit/AGENT-CONSUMPTION.md","skills.json","skills-imported.json"}

def digest(data): return hashlib.sha256(data).hexdigest()

def metadata_digest(row):
    return digest(json.dumps(row,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8"))

def require_file(path):
    info=path.lstat();mode=info.st_mode
    if not stat.S_ISREG(mode) or mode & 0o111 or info.st_nlink!=1: raise ValueError("unsafe file: "+str(path))

def load(path):
    require_file(path)
    def unique(pairs):
        o={}
        for k,v in pairs:
            if k in o: raise ValueError("duplicate JSON key: "+k)
            o[k]=v
        return o
    return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique)

def check_layout(root, expected):
    expected_dirs={str(x) for p in expected for x in pathlib.PurePosixPath(p).parents if str(x)!="."}
    found=set()
    def walk(directory):
        for p in directory.iterdir():
            name=p.relative_to(root).as_posix()
            if name==".git": continue # Git's own metadata is not distributed skill content.
            mode=p.lstat().st_mode
            if stat.S_ISDIR(mode):
                if name not in expected_dirs: raise ValueError("unexpected directory: "+name)
                walk(p)
            else:
                require_file(p)
                if name not in expected: raise ValueError("unexpected file: "+name)
                found.add(name)
    walk(root)
    if found!=expected: raise ValueError("missing files: "+str(sorted(expected-found)))

def validate(root):
    if not stat.S_ISDIR(root.lstat().st_mode):raise ValueError("unsafe root")
    # Verify notice, inventory shards and all baseline evidence against a separate lock.
    for directory in (root/"audit",root/"audit/baseline",root/"audit/independent"):
        if not stat.S_ISDIR(directory.lstat().st_mode): raise ValueError("unsafe evidence directory")
    lock=load(root/"audit/evidence-lock.json")
    index=load(root/"audit/baseline/index.json")
    if index["baseline"]!=BASE: raise ValueError("baseline identity mismatch")
    names=index["skills"]+index["files"]
    if len(names)!=len(set(names)) or not all(re.fullmatch(r"(skills|files)-[0-9]{2}\.json",n) for n in names): raise ValueError("invalid inventory shards")
    locked={"audit/baseline/index.json","LICENSE"}|{"audit/baseline/"+n for n in names}
    for stem in ("policy-triage","python-ast","phase5"):
        path="audit/"+stem+"-index.json"; extra=load(root/path)
        shards=extra["shards"]
        if extra["baseline"]!=BASE or len(shards)!=len(set(shards)) or not all(re.fullmatch(re.escape(stem)+r"-[0-9]{2}\.json",n) for n in shards): raise ValueError("invalid supplementary evidence")
        locked.add(path); locked.update("audit/"+n for n in shards)
    independent=load(root/"audit/independent/index.json")
    if independent["source_baseline"]!=BASE: raise ValueError("independent evidence baseline mismatch")
    locked.add("audit/independent/index.json")
    for report in independent["reports"]:
        names=[]
        for part in report["parts"]:
            n=part["path"]
            if not re.fullmatch(r"(originals|imports|gate)-[0-9]{2}\.txt",n) or n in names:raise ValueError("invalid independent part")
            names.append(n); locked.add("audit/independent/"+n)
        for n in names:require_file(root/"audit/independent"/n)
        fragments=[(root/"audit/independent"/n).read_bytes() for n in names]
        for data,part in zip(fragments,report["parts"]):
            if digest(data)!=part["sha256"] or len(data)!=part["bytes"]:raise ValueError("independent evidence mismatch")
        raw=b"".join(fragments)
        if digest(raw)!=report["sha256"] or len(raw)!=report["bytes"]:raise ValueError("independent report mismatch")
    if len(independent["reports"])!=3 or {r["reviewer"] for r in independent["reports"]}!={"originals","imports","gate"}:raise ValueError("missing independent report")
    for part in independent["support"]:
        n=part["path"]
        if n not in {"scanner-originals.txt","semantic-originals.txt","scanner-imports.txt","gate-probes.txt","gate-recheck.txt"}:raise ValueError("invalid independent support")
        fp=root/"audit/independent"/n;require_file(fp)
        data=fp.read_bytes()
        if digest(data)!=part["sha256"] or len(data)!=part["bytes"]:raise ValueError("independent support mismatch")
        locked.add("audit/independent/"+n)
    if set(lock)!=locked: raise ValueError("evidence lock missing or extra path")
    for path,sha in lock.items():
        f=root/path; require_file(f)
        if not HEX.fullmatch(sha) or digest(f.read_bytes())!=sha: raise ValueError("evidence drift: "+path)
    source={}
    for p in index["skills"]:
        for row in load(root/"audit/baseline"/p):
            key=row["path"]
            if key in source: raise ValueError("duplicate baseline skill "+key)
            source[key]=row
    if len(source)!=3485: raise ValueError("baseline inventory count mismatch")
    manifest=load(root/"audit/admitted.json")
    if not isinstance(manifest,list) or not manifest: raise ValueError("empty admission list")
    expected={}
    for row in manifest:
        n=row["name"]
        if set(row)!={"name","sha256","license","status","review_note","source_commit","metadata_sha256"}:raise ValueError("unexpected admission metadata")
        if not NAME.fullmatch(n) or n in expected: raise ValueError("invalid/duplicate skill "+n)
        if row["status"]!="REVIEWED_STATIC_CANDIDATE" or row["license"]!="MIT" or not HEX.fullmatch(row["sha256"]) or not HEX.fullmatch(row["metadata_sha256"]) or not row["review_note"].strip() or row["source_commit"]!=BASE: raise ValueError("invalid admission "+n)
        origin=source["skills/"+n]
        entry="skills/"+n+"/SKILL.md"
        if origin["name"]!=n or origin["license"]!="MIT" or origin["files"]!=1 or origin["file_hashes"]!={entry:row["sha256"]}: raise ValueError("admission is not the exact reviewed baseline original "+n)
        expected[n]=row
    # Negative decisions are explicit and source-bound; no admitted overlap.
    decided=set()
    for row in load(root/"audit/risk-decisions.json"):
        if set(row)!={"path","status","review_note","evidence_path","line","sha256","scope"}:raise ValueError("unexpected risk metadata")
        path=row["path"]; origin=source[path]; ev=row["evidence_path"]
        if path in decided or path=="skills/"+origin["name"] and origin["name"] in expected or row["status"] not in {"REJECT_AS_IS","HOLD_PRIVACY_FIX","HOLD_DEPENDENCY","HOLD_REDUNDANT","HOLD_ACCURACY","HOLD_SAFETY_FIX","HOLD_ARTIFACT","HOLD_REVIEW"} or not row["review_note"].strip() or origin["file_hashes"].get(ev)!=row["sha256"]:raise ValueError("invalid risk decision: "+path)
        decided.add(path)
    if not decided:raise ValueError("missing negative decision inventory")
    check_layout(root,STATIC_FILES|locked|{"skills/"+n+"/SKILL.md" for n in expected})
    if load(root/"skills-imported.json")!=[]: raise ValueError("import index must be empty")
    frontmatter={}
    for n,row in expected.items():
        f=root/"skills"/n/"SKILL.md"; blob=f.read_bytes()
        if digest(blob)!=row["sha256"]: raise ValueError("unreviewed modification "+n)
        s=blob.decode("utf-8")
        if "\0" in s or not s.startswith("---\n") or "\n---\n" not in s[4:]: raise ValueError("invalid entrypoint "+n)
        front=s[4:].split("\n---\n",1)[0]
        if not re.search(r"^name: "+re.escape(n)+r"$",front,re.M) or not re.search(r"^description: \S",front,re.M): raise ValueError("invalid metadata "+n)
        desc=re.findall(r"^description: (.+)$",front,re.M)
        category=re.findall(r"^category: (.+)$",front,re.M)
        if len(desc)!=1 or len(category)!=1: raise ValueError("ambiguous routing metadata "+n)
        d=desc[0]
        if d.startswith(('"',"'")) and d[-1]==d[0]: d=d[1:-1]
        frontmatter[n]=(d,category[0])
    seen=set()
    for row in load(root/"skills.json"):
        n=row["name"]
        if set(row)!=META_KEYS or n not in expected or n in seen or row["path"]!="skills/"+n or row["license"]!="MIT" or row["github_url"]!="https://github.com/richarddiazrodriguez/awesome-muse-skills/tree/main/skills/"+n or row["author"]!="awesome-muse-skills" or (row["description"],row["category"])!=frontmatter[n] or metadata_digest(row)!=expected[n]["metadata_sha256"]: raise ValueError("index drift "+n)
        seen.add(n)
    if seen!=set(expected): raise ValueError("index missing skill")
    return len(expected)

if __name__=="__main__":
    try: print("PASS: admitted static candidates:",validate(ROOT))
    except (ValueError,KeyError,TypeError,OSError) as e:
        print("FAIL:",e,file=sys.stderr); sys.exit(1)

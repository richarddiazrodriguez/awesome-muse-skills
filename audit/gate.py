"""Validate admitted content against explicit, hash-bound review decisions."""
import hashlib, json, pathlib, re, stat, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")

def load(path):
    def unique(pairs):
        o={}
        for k,v in pairs:
            if k in o: raise ValueError("duplicate JSON key: "+k)
            o[k]=v
        return o
    return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique)

def validate(root):
    manifest=load(root/"audit/admitted.json")
    if not isinstance(manifest,list) or not manifest: raise ValueError("empty admission list")
    expected={}
    for row in manifest:
        n=row["name"]
        if not NAME.fullmatch(n) or n in expected: raise ValueError("invalid/duplicate skill "+n)
        if row["status"]!="REVIEWED_STATIC_CANDIDATE" or row["license"]!="MIT" or not re.fullmatch(r"[0-9a-f]{64}",row["sha256"]) or not row["review_note"].strip(): raise ValueError("invalid admission "+n)
        expected[n]=row
    directory=root/"skills"
    if directory.is_symlink() or not directory.is_dir(): raise ValueError("unsafe skills directory")
    if set(p.name for p in directory.iterdir())!=set(expected): raise ValueError("skill directory differs from allowlist")
    if (root/"skills-imported").exists() or (root/"skills-imported").is_symlink(): raise ValueError("imports are not admitted in this phase")
    if load(root/"skills-imported.json")!=[]: raise ValueError("import index must be empty")
    seen=set()
    for n,row in expected.items():
        p=directory/n
        if p.is_symlink() or not p.is_dir() or {f.name for f in p.iterdir()}!={"SKILL.md"}: raise ValueError("unexpected content "+n)
        f=p/"SKILL.md"
        if f.is_symlink() or not f.is_file() or f.stat().st_mode & (stat.S_IXUSR|stat.S_IXGRP|stat.S_IXOTH): raise ValueError("unsafe entrypoint "+n)
        blob=f.read_bytes()
        if hashlib.sha256(blob).hexdigest()!=row["sha256"]: raise ValueError("unreviewed modification "+n)
        s=blob.decode("utf-8")
        if "\0" in s or not s.startswith("---\n") or "\n---\n" not in s[4:]: raise ValueError("invalid entrypoint "+n)
        front=s[4:].split("\n---\n",1)[0]
        if not re.search(r"^name: "+re.escape(n)+r"$",front,re.M) or not re.search(r"^description: \S",front,re.M): raise ValueError("invalid metadata "+n)
    for row in load(root/"skills.json"):
        n=row["name"]
        if n not in expected or n in seen or row["path"]!="skills/"+n or row["license"]!="MIT" or row["github_url"]!="https://github.com/richarddiazrodriguez/awesome-muse-skills/tree/main/skills/"+n: raise ValueError("index drift "+n)
        seen.add(n)
    if seen!=set(expected): raise ValueError("index missing skill")
    return len(expected)

if __name__=="__main__":
    try: print("PASS: admitted static candidates:",validate(ROOT))
    except (ValueError,KeyError,TypeError,OSError) as e:
        print("FAIL:",e,file=sys.stderr); sys.exit(1)

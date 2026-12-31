"""Fail closed on unreviewed skill content, routing metadata, and unexpected files."""
import collections, hashlib, json, pathlib, re, stat, sys
# Validation must not generate files inside the tree it validates.
sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
HEX = re.compile(r"[0-9a-f]{64}")
BASE = "e879b5fdf396ac9ed5d5955d14970ac549b35d64"
META_KEYS = {"name","description","category","path","github_url","author","license"}
STATIC_FILES = {"audit/supplemental.json","audit/remediation.json",".gitignore","README.md","LICENSE","SECURITY.md","CONTRIBUTING.md","CHANGELOG.md",
                ".github/workflows/admission.yml","audit/REPORT.md","audit/admitted.json","audit/gate.py",
                "audit/test_gate.py","audit/scan_baseline.py","audit/baseline/index.json","audit/risk-decisions.json",
                "audit/evidence-lock.json","audit/scan_python.py","audit/test_scan_python.py","audit/export_bundle.py","audit/test_export_bundle.py","audit/scan_scripts.py","audit/test_scan_scripts.py","audit/AGENT-CONSUMPTION.md","audit/scan_text_risks.py","audit/test_scan_text_risks.py","skills.json","skills-imported.json"}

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

# Historical static admissions remain hash-checked, including quarantined originals.
QUARANTINED = frozenset([
    "feynman-teachback",
    "agent-evaluation",
    "agent-management",
    "agent-memory-architectures",
    "agent-messaging",
    "agent-orchestration",
    "autonomous-agent-patterns",
    "autonomous-agents",
    "career-coach",
    "container-security",
    "conversation-memory",
    "css-pro",
    "dependency-scanner",
    "devsecops-pro",
    "firewall-pro",
    "google-workspace-studio-flows",
    "incident-responder",
    "internlm-guide",
    "jailbreak-analysis",
    "kms-pro",
    "mfa-rollout",
    "model-context-protocol",
    "multi-agent-architect",
    "oauth-oidc-pro",
    "octoai-guide",
    "penetration-tester",
    "planning",
    "planning-with-files",
    "prompt-engineering",
    "prompt-engineering-guidance",
    "prompt-injection-defense",
    "purple-team",
    "rbac-designer",
    "red-teamer",
    "red-teaming-llms",
    "regulatory-threat-model",
    "runbook-writer",
    "salary-negotiator",
    "salon-no-show-deposit",
    "scheduled-approval-gate",
    "security-auditor",
    "soar-pro",
    "soc-analyst",
    "speed-reader",
    "sre-pro",
    "threat-modeler",
    "vpn-architect",
    "vulnerability-management",
    "zero-trust-architect",
    "zettelkasten"
])

def document_path(name):
    if name in QUARANTINED:
        return "audit/quarantine/"+name+".txt"
    return "skills/"+name+"/SKILL.md"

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

def reconcile_reviews(root, stem, source, admitted, decisions, previous):
    """Bind full-review records to the current decision overlay, not just the lock.

    This is internal consistency, never independent authentication. Changes to a
    reviewed disposition require an explicit future supersession mechanism.
    """
    index=load(root/"audit"/(stem+"-index.json"))
    phase=int(stem.removeprefix("phase"))
    prefix=f"Phase {phase} reviewer "
    declared={}
    for r in index["reviewers"]:
        if set(r)!={"reviewer","raw_report_sha256","full_review_count"}:
            raise ValueError("reviewer schema")
        name=r["reviewer"]; count=r["full_review_count"]
        if name not in {"A","B","C"} or name in declared or type(count) is not int or count<=0 or not HEX.fullmatch(r["raw_report_sha256"]):
            raise ValueError("reviewer identity")
        declared[name]=count
    if set(declared)!={"A","B","C"}:raise ValueError("reviewer coverage")
    adjustments={}
    for r in index["publisher_adjustments"]:
        if set(r)!={"name","reason"} or not NAME.fullmatch(r["name"]) or r["name"] in adjustments or not r["reason"].strip():
            raise ValueError("publisher adjustment")
        adjustments[r["name"]]=r["reason"]
    seen=set(); used_adjustments=set(); counts=collections.Counter(); reviewed=collections.Counter()
    for shard in index["shards"]:
        part=load(root/"audit"/shard)
        if not isinstance(part,dict) or "reviews" not in part:
            if phase==5:continue  # dependency/provenance-only phase 5 shards
            raise ValueError("unexpected review shard")
        if set(part)!={"reviewer","reviews"}:raise ValueError("review shard schema")
        reviewer=part["reviewer"]
        if reviewer not in declared or not isinstance(part["reviews"],list) or not part["reviews"]:raise ValueError("invalid review group")
        for row in part["reviews"]:
            n=row["name"]; path="skills/"+n; entry=path+"/SKILL.md"; origin=source[path]
            if not NAME.fullmatch(n) or path in seen or path in previous or row["path"] not in {path,entry} or origin["name"]!=n or origin["license"]!="MIT" or origin["files"]!=1 or origin["file_hashes"]!={entry:row["sha256"]}:
                raise ValueError("review evidence identity: "+path)
            seen.add(path);reviewed[reviewer]+=1
            status={"HOLD":"HOLD_REVIEW","HOLD_PRIVACY":"HOLD_PRIVACY_FIX"}.get(row["status"],row["status"])
            note=row["review_note"]
            if not isinstance(note,str) or not note.strip():raise ValueError("empty review note")
            if n in adjustments:
                if status!="REVIEWED_STATIC_CANDIDATE" or not adjustments[n].startswith(note+" Publisher gate refused exact source metadata or text: "):
                    raise ValueError("invalid publisher adjustment: "+n)
                note=adjustments[n];status="HOLD_ARTIFACT";used_adjustments.add(n)
            counts[status]+=1
            expected_note=prefix+reviewer+": "+note
            if status=="REVIEWED_STATIC_CANDIDATE":
                actual=admitted.get(n)
                if not actual or actual["sha256"]!=row["sha256"] or actual["review_note"]!=expected_note:
                    raise ValueError("missing or altered admission decision: "+path)
            else:
                actual=decisions.get(path)
                if not actual or actual["status"]!=status or actual["review_note"]!=expected_note or actual["evidence_path"]!=entry or actual["sha256"]!=row["sha256"] or actual["line"]!=row.get("line") or actual["scope"]!="full_entrypoint_static":
                    raise ValueError("missing or altered negative decision: "+path)
    overlay={"skills/"+n for n,row in admitted.items() if row["review_note"].startswith(prefix)}|{p for p,row in decisions.items() if row["review_note"].startswith(prefix)}
    if dict(reviewed)!=declared or dict(counts)!=index["counts"] or set(adjustments)!=used_adjustments or overlay!=seen:
        raise ValueError("review evidence coverage or counts mismatch: "+stem)
    return seen

def reconcile_phase7(root, source, admitted, decisions, previous):
    index=load(root/"audit/phase7-index.json")
    passes={1:{},2:{},3:{}}
    batches=set()
    allowed={"REVIEWED_STATIC_CANDIDATE","REJECT_AS_IS","HOLD_PRIVACY_FIX","HOLD_DEPENDENCY","HOLD_REDUNDANT","HOLD_ACCURACY","HOLD_SAFETY_FIX","HOLD_ARTIFACT","HOLD_REVIEW"}
    for shard in index["shards"]:
        part=load(root/"audit"/shard)
        if set(part)!={"pass","batch","raw_report_sha256","reviews"} or type(part["pass"]) is not int or part["pass"] not in passes or part["batch"] in batches or not HEX.fullmatch(part["raw_report_sha256"]):
            raise ValueError("invalid phase7 shard")
        batches.add(part["batch"])
        dest=passes[part["pass"]]
        for r in part["reviews"]:
            n=r["name"];path="skills/"+n;entry=path+"/SKILL.md"
            orig=source[path]
            if set(r)!={"path","sha256","status","review_note","line","name","reviewer","scope"} or not NAME.fullmatch(n) or r["path"]!=entry or path in dest or path in previous or orig["license"]!="MIT" or orig["files"]!=1 or orig["file_hashes"]!={entry:r["sha256"]} or r["reviewer"]!="RHODIZ-Fast" or r["scope"]!="full_single_file_static" or r["status"] not in allowed or not isinstance(r["review_note"],str) or not r["review_note"].strip() or len(r["review_note"])>1200 or (r["line"] is not None and (type(r["line"]) is not int or r["line"]<1)):
                raise ValueError("invalid phase7 record: "+path)
            dest[path]=r
    first,second,third=passes[1],passes[2],passes[3]
    if len(first)!=index["first_pass"] or len(second)!=index["second_pass"] or len(third)!=index["third_pass"] or not set(third)<=set(second)<=set(first):
        raise ValueError("phase7 coverage")
    publisher={}
    for r in index["publisher_reviews"]:
        n=r["name"];path="skills/"+n
        if set(r)!={"name","sha256","status","review_note","scope"} or not NAME.fullmatch(n) or path in publisher or path not in first or path not in second or first[path]["status"]!="REVIEWED_STATIC_CANDIDATE" or second[path]["status"]!="REVIEWED_STATIC_CANDIDATE" or r["sha256"]!=first[path]["sha256"] or r["status"] not in allowed or r["scope"] not in ("publisher_full_entrypoint_static","publisher_rhodiz_fast_third_pass_static") or not isinstance(r["review_note"],str) or not r["review_note"].strip():
            raise ValueError("invalid publisher review")
        if r["scope"]=="publisher_rhodiz_fast_third_pass_static":
            t=third.get(path)
            if not t or t["sha256"]!=r["sha256"] or not ((r["status"],r["review_note"])==(t["status"],t["review_note"]) or (t["status"]=="REVIEWED_STATIC_CANDIDATE" and r["status"]=="HOLD_ARTIFACT" and r["review_note"]==t["review_note"]+" Publisher text or metadata validation failed.")):
                raise ValueError("phase7 third-pass publisher mismatch")
        elif path in third:raise ValueError("phase7 third pass lacks remote scope")
        publisher[path]=r
    if set(third)!={p for p,r in publisher.items() if r["scope"]=="publisher_rhodiz_fast_third_pass_static"}:raise ValueError("phase7 third-pass coverage")
    counts=collections.Counter();pending=[];overlaid=set();new_admitted=set()
    for path,r in first.items():
        v=second.get(path,r)
        if path in second and (r["status"]!="REVIEWED_STATIC_CANDIDATE" or v["sha256"]!=r["sha256"]):
            raise ValueError("invalid phase7 second pass")
        label="Phase 7 RHODIZ-Fast "+("second" if path in second else "first")+" pass recommendation: "
        if path in publisher:
            v=dict(publisher[path],line=None)
            label="Phase 7 publisher review: "
            if v["status"]=="REVIEWED_STATIC_CANDIDATE":
                actual=admitted.get(r["name"])
                if not actual or actual["sha256"]!=r["sha256"] or actual["review_note"]!=label+v["review_note"] or path in decisions:
                    raise ValueError("phase7 publisher admission mismatch")
                counts[v["status"]]+=1;new_admitted.add(path);continue
        if r["name"] in admitted:raise ValueError("phase7 unreviewed admission prohibited")
        if v["status"]=="REVIEWED_STATIC_CANDIDATE":
            if path in decisions:raise ValueError("unexpected pending decision")
            pending.append(r["path"]);continue
        expected={"path":path,"status":v["status"],"review_note":label+v["review_note"],"evidence_path":r["path"],"line":v["line"],"sha256":r["sha256"],"scope":"full_entrypoint_static"}
        if decisions.get(path)!=expected:raise ValueError("phase7 decision mismatch")
        counts[v["status"]]+=1;overlaid.add(path)
    if sorted(pending)!=index["pending_candidates"] or dict(counts)!=index["dispositions"] or {p for p,d in decisions.items() if d["review_note"].startswith(("Phase 7 RHODIZ-Fast ","Phase 7 publisher review: "))}!=overlaid or {"skills/"+n for n,r in admitted.items() if r["review_note"].startswith("Phase 7 publisher review: ")}!=new_admitted:
        raise ValueError("phase7 overlay mismatch")


def reconcile_phase8(root, baseline, source, admitted, decisions):
    index=load(root/"audit/phase8-index.json")
    files={r["path"]:r for name in baseline["files"] for r in load(root/"audit/baseline"/name)}
    rank=["STATIC_NO_FINDING","HOLD_ACCURACY","HOLD_REVIEW","HOLD_DEPENDENCY","HOLD_ARTIFACT","HOLD_PRIVACY_FIX","HOLD_SAFETY_FIX","REJECT_AS_IS"]
    seen=set();new=set();packet_count=0
    for shard in index["shards"]:
        for row in load(root/"audit"/shard):
            if set(row)!={"skill","coverage","packets","decision"}:raise ValueError("phase8 schema")
            r=row["skill"];path=r["path"];orig=source[path];entry=path+"/SKILL.md"
            if path in seen or (path.startswith("skills/") and orig["name"] in admitted) or r["baseline"]!=BASE or r["reviewer"]!="RHODIZ-Fast" or not ((r["source_index"]=="skills-imported.json" and path.startswith("skills-imported/")) or (r["source_index"]=="skills.json" and (orig["files"]>1 or (path=="skills/skill-catalog-health-check" and orig["files"]==1 and orig["file_hashes"]=={entry:"5eaa47473be36b4c753fa9768bb172dc8a19de0f29c37a4240e77e44c53daaaf"})) and path.startswith("skills/"))):raise ValueError("phase8 skill identity")
            seen.add(path)
            fs=r["files"];fm={f["path"]:f for f in fs}
            if len(fm)!=len(fs) or len(fs)!=orig["files"] or {p:f["sha256"] for p,f in fm.items()}!=orig["file_hashes"]:raise ValueError("phase8 full file coverage")
            for n,f in fm.items():
                if set(f)!={"path","sha256","bytes","mode"} or any(files[n][k]!=v for k,v in f.items()):raise ValueError("phase8 file identity")
            coverage={}
            for c in row["coverage"]:
                n=c["path"];chars=c["chars"]
                if set(c)!={"path","chars"} or n not in fm or n in coverage or (chars is not None and (type(chars) is not int or not 0<=chars<=fm[n]["bytes"] or chars*4<fm[n]["bytes"])):raise ValueError("phase8 coverage metadata")
                coverage[n]=chars
            if set(coverage)!=set(fm):raise ValueError("phase8 missing coverage")
            binary=sorted(n for n,c in coverage.items() if c is None)
            if binary!=sorted(r["binary_unreviewed"]):raise ValueError("phase8 binary coverage")
            expected={}
            for n,chars in coverage.items():
                if chars is None:continue
                for start in range(0,max(1,chars),14000):
                    part=start//14000
                    pid=digest(json.dumps([path,n,fm[n]["sha256"],part],ensure_ascii=False).encode())
                    expected[pid]=(n,part,min(chars,start+14000)-max(0,start-250))
            actual={};counts=collections.Counter()
            for p in row["packets"]:
                pid=p["id"]
                if pid in actual or pid not in expected:raise ValueError("phase8 packet identity")
                n,part,chars=expected[pid]
                if set(p)-{"id","skill","file","file_sha256","part","status","note","model","fragment_reviews"} or p["skill"]!=path or p["file"]!=n or p["file_sha256"]!=fm[n]["sha256"] or type(p["part"]) is not int or p["part"]!=part or p["model"]!="RHODIZ-Fast" or p["status"] not in rank or not isinstance(p["note"],str) or not 0<len(p["note"].strip())<=1200:raise ValueError("phase8 invalid packet")
                if "fragment_reviews" in p:
                    children=p["fragment_reviews"]
                    if not children or len(children)!=(chars+3999)//4000:raise ValueError("phase8 fragment count")
                    for j,c in enumerate(children):
                        if set(c)!={"start","end","sha256","status","note"} or c["start"]!=max(0,j*4000-250) or c["end"]!=min(chars,j*4000+4000) or not HEX.fullmatch(c["sha256"]) or c["status"] not in rank or not isinstance(c["note"],str) or not 0<len(c["note"].strip())<=1200:raise ValueError("phase8 fragment identity")
                    if p["status"]!=max((c["status"] for c in children),key=rank.index):raise ValueError("phase8 fragment status")
                counts[p["status"]]+=1;actual[pid]=p
            if set(actual)!=set(expected) or len(actual)!=r["packet_count"] or dict(counts)!=r["packet_status"]:raise ValueError("phase8 packet coverage")
            packet_count+=len(actual)
            status=max([*counts,"HOLD_ARTIFACT" if binary else "HOLD_DEPENDENCY" if path.startswith("skills-imported/") else "HOLD_REVIEW"],key=rank.index)
            decision=row["decision"];d=decisions.get(path)
            if not d or set(decision)!={"mode","status"} or decision["status"]!=d["status"]:raise ValueError("phase8 disposition")
            if decision["mode"]=="new":
                note="Phase 8 RHODIZ-Fast full tracked textual review: "+str(len(expected))+" verified packets; "+str(len(binary))+" binary artifacts not inspected. Static recommendation "+status+"; imported provenance/runtime not certified. No malware verdict."
                if d!={"path":path,"status":status,"review_note":note,"evidence_path":entry,"line":None,"sha256":orig["file_hashes"][entry],"scope":"all_tracked_text_static_or_artifact_hold"}:raise ValueError("phase8 decision mismatch")
                new.add(path)
            elif decision["mode"]!="prior" or d["review_note"].startswith("Phase 8 RHODIZ-Fast "):raise ValueError("phase8 prior mismatch")
    if len(seen)!=index["skills"] or packet_count!=index["packets"] or len(new)!=index["new_decisions"] or {p for p,r in decisions.items() if r["review_note"].startswith("Phase 8 RHODIZ-Fast ")}!=new:raise ValueError("phase8 total coverage")

def reconcile_phase9(root, baseline, source, admitted, decisions):
    """Reconcile fallback full-text reviews, with no imported admission."""
    index=load(root/"audit/phase9-index.json")
    scope="full_tracked_text_static_or_artifact_hold"
    if set(index)!={"baseline","shards","skills","counts","checkpoints","scope"} or index["scope"]!=scope:
        raise ValueError("phase9 index schema")
    priorindex=load(root/"audit/phase8-index.json")
    prior={r["skill"]["path"] for shard in priorindex["shards"] for r in load(root/"audit"/shard)}
    files={r["path"]:r for shard in baseline["files"] for r in load(root/"audit/baseline"/shard)}
    allowed={"HOLD_DEPENDENCY","HOLD_PRIVACY_FIX","HOLD_REDUNDANT","HOLD_ACCURACY","HOLD_SAFETY_FIX","HOLD_ARTIFACT","HOLD_REVIEW","REJECT_AS_IS"}
    seen=set();indices=set();counts=collections.Counter();checkpoint_counts=collections.Counter()
    for shard in index["shards"]:
        for r in load(root/"audit"/shard):
            if set(r)!={"path","source_index","queue_index","reported_index","reviewer_model","reviewer_agent","checkpoint_sha256","files","binary_unreviewed","reviewer_status","status","note","scope"}:
                raise ValueError("phase9 record schema")
            path=r["path"]; orig=source[path]; entry=path+"/SKILL.md"
            valid_source=(r["source_index"]=="skills-imported.json" and path.startswith("skills-imported/")) or (r["source_index"]=="skills.json" and path.startswith("skills/") and orig["files"]>1)
            i=r["queue_index"]; c=r["checkpoint_sha256"]; agent=r["reviewer_agent"]
            if path in seen or path in prior or (path.startswith("skills/") and orig["name"] in admitted) or not valid_source or type(i) is not int or not 0<=i<2538 or i in indices or type(r["reported_index"]) is not int or r["reviewer_model"]!="gpt-6-luna" or agent not in {"queue_a","queue_b"} or not HEX.fullmatch(c) or r["scope"]!=scope:
                raise ValueError("phase9 identity")
            fm={f["path"]:f for f in r["files"]}
            if len(fm)!=len(r["files"]) or len(fm)!=orig["files"] or {p:f["sha256"] for p,f in fm.items()}!=orig["file_hashes"]:
                raise ValueError("phase9 full file coverage")
            binary=[]
            for p,f in fm.items():
                if set(f)!={"path","sha256","bytes","mode","git_blob"} or not re.fullmatch(r"[0-9a-f]{40}",f["git_blob"]) or any(files[p][k]!=f[k] for k in ("sha256","bytes","mode")):
                    raise ValueError("phase9 source hash")
                if any(x["rule"]=="binary_or_non_utf8" for x in files[p].get("flags",[])): binary.append(p)
            if sorted(binary)!=sorted(r["binary_unreviewed"]):
                raise ValueError("phase9 binary mismatch")
            raw=r["reviewer_status"]; status=r["status"];note=r["note"]
            expected_status="HOLD_ARTIFACT" if binary else "HOLD_REVIEW" if raw=="STATIC_NO_FINDING" else raw
            if (raw not in allowed and raw!="STATIC_NO_FINDING") or status not in allowed or status!=expected_status or not isinstance(note,str) or not 0<len(note.strip())<=1200:
                raise ValueError("phase9 disposition")
            d={"path":path,"status":status,"review_note":"Phase 9 GPT-6-Luna: "+note,"evidence_path":entry,"line":None,"sha256":orig["file_hashes"][entry],"scope":scope}
            if decisions.get(path)!=d:raise ValueError("phase9 decision mismatch")
            checkpoint=index["checkpoints"][c]
            if set(checkpoint)!={"agent","model","count"} or checkpoint["agent"]!=agent or checkpoint["model"]!="gpt-6-luna":
                raise ValueError("phase9 checkpoint attribution")
            seen.add(path);indices.add(i);counts[status]+=1;checkpoint_counts[c]+=1
    if len(seen)!=index["skills"] or dict(counts)!=index["counts"] or dict(checkpoint_counts)!={c:r["count"] for c,r in index["checkpoints"].items()} or {p for p,r in decisions.items() if r["review_note"].startswith("Phase 9 GPT-6-Luna: ")}!=seen:
        raise ValueError("phase9 total coverage")

def reconcile_phase10(root, baseline, source, admitted, decisions):
    """Strictly supplemental complete-file rechecks of prior targeted-only negative findings."""
    index=load(root/"audit/phase10-index.json")
    scope="full_tracked_text_recheck_prior_targeted"
    if set(index)!={"baseline","shards","skills","remaining_targeted","counts","checkpoints","scope","policy"} or index["scope"]!=scope or index["policy"]!="Existing negative decisions retained; new recommendation is supplemental, not admission.":
        raise ValueError("phase10 index schema")
    p8=load(root/"audit/phase8-index.json");p9=load(root/"audit/phase9-index.json")
    covered={r["skill"]["path"] for s in p8["shards"] for r in load(root/"audit"/s)}|{r["path"] for s in p9["shards"] for r in load(root/"audit"/s)}
    eligible={p for p,r in decisions.items() if r["scope"]=="targeted_finding_only"}-covered
    files={r["path"]:r for s in baseline["files"] for r in load(root/"audit/baseline"/s)}
    allowed={"HOLD_DEPENDENCY","HOLD_PRIVACY_FIX","HOLD_REDUNDANT","HOLD_ACCURACY","HOLD_SAFETY_FIX","HOLD_ARTIFACT","HOLD_REVIEW","REJECT_AS_IS"}
    seen=set();counts=collections.Counter();cc=collections.Counter()
    for shard in index["shards"]:
        for r in load(root/"audit"/shard):
            if set(r)!={"path","prior","reviewer_model","reviewer_agent","checkpoint_sha256","files","binary_unreviewed","reviewer_status","recommendation","note","scope"}:
                raise ValueError("phase10 record schema")
            p=r["path"];origin=source[p];c=r["checkpoint_sha256"]
            if p in seen or p not in eligible or (p.startswith("skills/") and origin["name"] in admitted) or r["prior"]!=decisions[p] or r["reviewer_model"]!="gpt-6-luna" or r["reviewer_agent"] not in {"queue_a","queue_b"} or not HEX.fullmatch(c) or r["scope"]!=scope:
                raise ValueError("phase10 identity/prior")
            fm={f["path"]:f for f in r["files"]}
            if len(fm)!=len(r["files"]) or len(fm)!=origin["files"] or {p:f["sha256"] for p,f in fm.items()}!=origin["file_hashes"]:
                raise ValueError("phase10 full file coverage")
            binary=[]
            for pth,f in fm.items():
                if set(f)!={"path","sha256","bytes","mode","git_blob"} or not re.fullmatch(r"[0-9a-f]{40}",f["git_blob"]) or any(files[pth][k]!=f[k] for k in ("sha256","bytes","mode")):
                    raise ValueError("phase10 source hash")
                if any(x["rule"]=="binary_or_non_utf8" for x in files[pth].get("flags",[])):binary.append(pth)
            if sorted(binary)!=sorted(r["binary_unreviewed"]):raise ValueError("phase10 binary mismatch")
            raw=r["reviewer_status"];new=r["recommendation"];note=r["note"]
            expected="HOLD_ARTIFACT" if binary else "HOLD_REVIEW" if raw=="STATIC_NO_FINDING" else raw
            if (raw not in allowed and raw!="STATIC_NO_FINDING") or new not in allowed or new!=expected or not isinstance(note,str) or not 0<len(note.strip())<=1200:
                raise ValueError("phase10 recommendation")
            chk=index["checkpoints"][c]
            if set(chk)!={"agent","model","count"} or chk["agent"]!=r["reviewer_agent"] or chk["model"]!="gpt-6-luna":
                raise ValueError("phase10 checkpoint")
            seen.add(p);counts[new]+=1;cc[c]+=1
    if len(seen)!=index["skills"] or len(eligible-seen)!=index["remaining_targeted"] or dict(counts)!=index["counts"] or dict(cc)!={c:r["count"] for c,r in index["checkpoints"].items()}:
        raise ValueError("phase10 total coverage")

def reconcile_text_risk(root, baseline):
    from scan_text_risks import RULES, EXTRA_RULES, inventory_digest
    index=load(root/"audit/text-risk-index.json")
    if index["rules"]!=sorted(set(RULES)|EXTRA_RULES):raise ValueError("text risk rule inventory")
    files={r["path"]:r for name in baseline["files"] for r in load(root/"audit/baseline"/name)}
    if index["coverage_sha256"]!=inventory_digest(files.values()):raise ValueError("text risk baseline coverage")
    binary={p for p,r in files.items() if any(f["rule"]=="binary_or_non_utf8" for f in r.get("flags",[]))}
    seen=set();counts=collections.Counter()
    for shard in index["shards"]:
        for row in load(root/"audit"/shard):
            p=row["path"]
            if set(row)!={"path","sha256","findings"} or p in seen or p in binary or files[p]["sha256"]!=row["sha256"] or not row["findings"]:raise ValueError("text risk source identity")
            seen.add(p)
            kinds=set()
            for f in row["findings"]:
                kind=f["rule"];line=f["line"]
                if kind not in set(RULES)|EXTRA_RULES or (line is not None and (type(line) is not int or line<1)):raise ValueError("text risk finding")
                if kind in {"normalization_only","encoded_text_indicator"}:
                    if set(f)!={"rule","line","detail"} or not isinstance(f["detail"],str) or not f["detail"] or not set(f["detail"].split(","))<=set(RULES):raise ValueError("text risk detail")
                    if (kind=="normalization_only")!=(line is None):raise ValueError("text risk detail line")
                elif set(f)!={"rule","line"} or line is None:raise ValueError("text risk finding schema")
                kinds.add(kind)
            counts.update(kinds)
    expected={"tracked_files":len(files),"utf8_files":len(files)-len(binary),"binary_or_non_utf8":len(binary),"flagged_files":len(seen)}
    if index["counts"]!=expected or index["rule_file_counts"]!=dict(counts):raise ValueError("text risk count mismatch")

def reconcile_script_triage(root, baseline_index):
    index=load(root/"audit/script-triage-index.json")
    source={}
    for shard in baseline_index["files"]:
        for r in load(root/"audit/baseline"/shard):
            if r["path"] in source:raise ValueError("duplicate baseline file")
            source[r["path"]]=r
    suffixes={".sh",".bash",".zsh",".js",".mjs",".cjs",".ts",".tsx",".jsx"}
    required={p for p in source if pathlib.PurePosixPath(p).suffix.lower() in suffixes}
    seen=set();count=collections.Counter();kinds=collections.Counter();signals=collections.Counter()
    for shard in index["shards"]:
        for r in load(root/"audit"/shard):
            p=r["path"];kind=r["kind"];syntax=r["syntax"];status=syntax["status"]
            if set(r)!={"path","sha256","kind","signals","syntax"} or p in seen or source[p]["sha256"]!=r["sha256"]:
                raise ValueError("script identity: "+p)
            if kind not in {"esm","commonjs","javascript-ambiguous","bash","posix-sh","other-shell","typescript-or-jsx"} or status not in {"OK","FAILED","TIMEOUT","LEXICAL_ONLY","NON_UTF8","NUL"}:
                raise ValueError("script status: "+p)
            if status=="LEXICAL_ONLY" and kind not in {"other-shell","typescript-or-jsx"}:raise ValueError("script classification")
            if status in {"OK","FAILED","TIMEOUT"}:
                modes=syntax["modes"]
                if not modes or any(v not in {"OK","FAILED","TIMEOUT"} for v in modes.values()) or status!=("OK" if "OK" in modes.values() else "TIMEOUT" if "TIMEOUT" in modes.values() else "FAILED"):
                    raise ValueError("script syntax mismatch: "+p)
            seen.add(p); count[status]+=1;kinds[kind]+=1
            used=set()
            for sig in r["signals"]:
                rule=sig["rule"];lines=sig["lines"]
                if rule in used or not lines or any(type(x) is not int or x<1 for x in lines) or lines!=sorted(set(lines)):
                    raise ValueError("script signal: "+p)
                used.add(rule);signals[rule]+=1
    if required-seen or len(seen)!=index["count"] or dict(count)!=index["counts"] or dict(kinds)!=index["kinds"] or dict(signals)!=index["signals"]:
        raise ValueError("script triage coverage/count mismatch")

def reconcile_instagram(root):
    index=load(root/"audit/instagram-index.json")
    pins={'HUANG-J-J/muse-skill-scout': ('9120a16265fd01f2ac7b5678e5f76dc9847eccd3', '8fb84f688986858de9dd41134dd85ca6f347fa30'), 'Jonnyhlkw/muse-xkit': ('72602c6dbecf3ae7927119e6e5e00788a8701705', '9b9ee58d072a7de141c6e2bf8e1920d74cadc10e'), 'Panniantong/Agent-Reach': ('6b0b283ef90c6078ba1e49d84bfd8b1b24b05722', '2992f3cac1331e6dee02687ae044d7ba19f6e0a0'), 'masonmosen/muse-video-prompt-skill': ('fa972597fb282f396078c84d54709ec4e88291e5', '8b7a798c3a46fcfc0e2f92397afe8c4df9d9f72b'), 'museaigen/awesome-muse-prompts': ('cbd4c448810a842ac4a53b82ef4d82ea5e1816de', '59ed5dc55f36400fac9644d59ad05629a765e9a1'), 'rinke-zk/muse-doctor': ('50083fb7c249db103ae8b46bacb4226e57390eb4', 'd0746ec2a9723e3388c122b52d0cea0fe728783f'), 'shuo4476-ship-it/muse-active-learning': ('368da72afaf21b1b34bb2b603318d2a4eac06626', '36e24b4ddbbd205294379d33c7e8632572b97a29'), 'zhenbai123/muse-skill-manager': ('b77c30f6a88bf6382039d47be3e20cb746cfe526', 'af858b49758fd7688d4e2d18d3626cf23b0e9a83')}
    if index["baseline"]!=BASE or index["baseline_tree"]!="9028a1016be1a2b61853f9b30f68b960f877bb85" or index["candidate_count"]!=8:
        raise ValueError("invalid separate candidate scope")
    seen=set(); counts={}; allchunks=0; readchunks=0
    if len(index["candidates"])!=8 or len(index["shards"])!=8 or {x["shard"] for x in index["candidates"]}!=set(index["shards"]):
        raise ValueError("candidate inventory mismatch")
    for item in index["candidates"]:
        name=item["repository"]; shard=item["shard"]
        if name in seen or name not in pins or (item["commit"],item["tree"])!=pins[name] or item["disposition"]!="HOLD":
            raise ValueError("candidate identity or disposition mismatch")
        seen.add(name); p=root/"audit"/shard
        if digest(p.read_bytes())!=item["sha256"]: raise ValueError("candidate evidence mismatch")
        a=load(p)
        if any(a[k]!=item[k] for k in ("repository","commit","tree","disposition")) or a["provenance"]!="EXACT_INSTAGRAM_LINK_UNCORROBORATED" or a["same_blob_any_path"]!=0 or a["same_path_same_blob"]!=0:
            raise ValueError("candidate metadata mismatch")
        paths=set(); local={}
        for f in a["files"]:
            path=f["path"]; status=f["review"]; binary=f["binary"]
            if not isinstance(path,str) or not path or path.startswith("/") or any(x in ("",".","..") for x in path.split("/")) or path in paths or f["mode"] not in ("100644","100755") or not re.fullmatch(r"[0-9a-f]{40}",f["git_oid"]) or not HEX.fullmatch(f["sha256"]) or type(f["bytes"]) is not int or f["bytes"]<0 or type(binary) is not bool or status not in ("text_read","partial_text","uninspected_text","uninspected_binary") or binary!=(status=="uninspected_binary"):
                raise ValueError("invalid candidate file review")
            paths.add(path); local[status]=local.get(status,0)+1; counts[status]=counts.get(status,0)+1
            if name=="museaigen/awesome-muse-prompts":
                end=0; done=0; chunks=f["chunks"]
                for q in chunks:
                    if q["start"]!=end or type(q["end"]) is not int or q["end"]<=end or q["end"]>f["bytes"] or not HEX.fullmatch(q["sha256"]) or type(q["reviewed"]) is not bool:
                        raise ValueError("candidate chunk mismatch")
                    end=q["end"]; done+=int(q["reviewed"])
                if binary and chunks or not binary and end!=f["bytes"] or status=="text_read" and done!=len(chunks) or status=="partial_text" and not 0<done<len(chunks) or status.startswith("uninspected") and done:
                    raise ValueError("incomplete candidate file counted")
                allchunks+=len(chunks); readchunks+=done
            elif "chunks" in f or status not in ("text_read","uninspected_binary"):
                raise ValueError("candidate scope mismatch")
        if len(paths)!=item["file_count"] or local!=a["counts"]:raise ValueError("candidate file count mismatch")
    if seen!=set(pins) or counts!=index["counts"] or sum(counts.values())!=index["file_count"] or index["file_count"]!=381 or allchunks!=index["prompts_chunks_total"] or readchunks!=index["prompts_chunks_reviewed"]:
        raise ValueError("candidate aggregate mismatch")

def reconcile_phase11(root, baseline, source, admitted, decisions):
    """Direct pinned-GitHub single-file text evidence, no admission."""
    index=load(root/"audit/phase11-index.json")
    scope="full_single_file_text_direct_github_hold"
    if set(index)!={"baseline","shards","skills","counts","scope","policy"} or index["scope"]!=scope or index["policy"]!="Direct GitHub pinned baseline; all reviews are conservative holds, not authorization.":
        raise ValueError("phase11 index schema")
    files={r["path"]:r for shard in baseline["files"] for r in load(root/"audit/baseline"/shard)}
    p8=load(root/"audit/phase8-index.json");p9=load(root/"audit/phase9-index.json");p10=load(root/"audit/phase10-index.json")
    prior={r["skill"]["path"] for s in p8["shards"] for r in load(root/"audit"/s)}|{r["path"] for i in (p9,p10) for s in i["shards"] for r in load(root/"audit"/s)}
    allowed={"HOLD_REVIEW","HOLD_ACCURACY","HOLD_PRIVACY_FIX","HOLD_DEPENDENCY","HOLD_SAFETY_FIX"}
    agents={"luna_docs_one","luna_docs_two","luna_docs_three"}
    seen=set(); counts=collections.Counter(); seen_checkpoints=set()
    for s in index["shards"]:
        shard=load(root/"audit"/s)
        if set(shard)!={"reviews","checkpoints"}:raise ValueError("phase11 shard schema")
        checked={}
        for c in shard["checkpoints"]:
            if set(c)!={"agent","model","sha256","raw","count"} or c["agent"] not in agents or c["model"]!="gpt-6-luna" or not HEX.fullmatch(c["sha256"]) or c["sha256"] in seen_checkpoints or digest(c["raw"].encode("utf-8"))!=c["sha256"]:raise ValueError("phase11 checkpoint binding")
            data=json.loads(c["raw"])
            if data["repository"]!="richarddiazrodriguez/awesome-muse-skills" or data["ref"]!=BASE:raise ValueError("phase11 checkpoint source")
            entries=data.get("entries",data.get("findings"))
            if not isinstance(entries,list) or len(entries)!=c["count"]:raise ValueError("phase11 checkpoint count")
            rows={e["path"]:e for e in entries}
            if len(rows)!=len(entries):raise ValueError("phase11 duplicate checkpoint")
            checked[c["sha256"]]=(c["agent"],rows);seen_checkpoints.add(c["sha256"])
        for r in shard["reviews"]:
            if set(r)!={"path","reviewer_agent","reviewer_model","source_channel","source_commit","checkpoint_sha256","file","status","note","scope"}:raise ValueError("phase11 record schema")
            path=r["path"];f=r["file"];entry=path+"/SKILL.md";orig=source[path]
            if path in seen or path in prior or not path.startswith("skills-imported/") or r["source_commit"]!=BASE or r["source_channel"]!="github_pinned_commit" or r["reviewer_model"]!="gpt-6-luna" or r["reviewer_agent"] not in agents or r["scope"]!=scope or r["status"] not in allowed or not isinstance(r["note"],str) or not 0<len(r["note"].strip())<=1200:raise ValueError("phase11 identity")
            if set(f)!={"path","sha256","bytes","mode","git_blob"} or f["path"]!=entry or orig["files"]!=1 or orig["file_hashes"]!={entry:f["sha256"]} or not re.fullmatch(r"[0-9a-f]{40}",f["git_blob"]) or any(files[entry][k]!=f[k] for k in ("sha256","bytes","mode")) or any(x["rule"]=="binary_or_non_utf8" for x in files[entry].get("flags",[])):raise ValueError("phase11 full file evidence")
            agent,rows=checked[r["checkpoint_sha256"]]
            if agent!=r["reviewer_agent"] or entry not in rows:raise ValueError("phase11 attribution")
            raw=rows.pop(entry)
            if any(raw[k]!=f[l] for k,l in (("sha256","sha256"),("bytes","bytes"),("blob","git_blob"))) or raw["category"]!=r["status"] or raw["reason"]!=r["note"]:raise ValueError("phase11 checkpoint mismatch")
            expected={"path":path,"status":r["status"],"review_note":"Phase 11 GPT-6-Luna (pinned GitHub): "+r["note"],"evidence_path":entry,"line":None,"sha256":f["sha256"],"scope":scope}
            if decisions.get(path)!=expected:raise ValueError("phase11 decision mismatch")
            seen.add(path);counts[r["status"]]+=1
        if any(rows for _,rows in checked.values()):raise ValueError("phase11 incomplete checkpoint")
    if len(seen)!=index["skills"] or dict(counts)!=index["counts"] or seen!={p for p,r in decisions.items() if r["scope"]==scope}:raise ValueError("phase11 count mismatch")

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
    for stem in ("policy-triage","python-ast","phase5","phase6","phase7","phase8","phase9","phase10","phase11","script-triage","text-risk","instagram"):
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
    reconcile_script_triage(root,index)
    reconcile_text_risk(root,index)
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
    decided={}
    for row in load(root/"audit/risk-decisions.json"):
        if set(row)!={"path","status","review_note","evidence_path","line","sha256","scope"}:raise ValueError("unexpected risk metadata")
        path=row["path"]; origin=source[path]; ev=row["evidence_path"]
        if path in decided or path=="skills/"+origin["name"] and origin["name"] in expected or row["status"] not in {"REJECT_AS_IS","HOLD_PRIVACY_FIX","HOLD_DEPENDENCY","HOLD_REDUNDANT","HOLD_ACCURACY","HOLD_SAFETY_FIX","HOLD_ARTIFACT","HOLD_REVIEW"} or not row["review_note"].strip() or origin["file_hashes"].get(ev)!=row["sha256"]:raise ValueError("invalid risk decision: "+path)
        decided[path]=row
    if not decided:raise ValueError("missing negative decision inventory")
    supplement = root / "audit/supplemental.json"
    if digest(supplement.read_bytes()) != "712197715ea1e95e766a379252935857092be2484c32f8c246c5ae3cff957a12":
        raise ValueError("supplemental ledger drift")
    ledger = load(supplement)
    if ledger["baseline"] != BASE or ledger["runtime_authorized"] is not False:
        raise ValueError("invalid supplemental scope")
    paths = [path for group in ledger["groups"] for path, status in group["rows"]]
    remaining = set(source) - set(decided) - {"skills/" + name for name in expected}
    if len(paths) != len(set(paths)) or set(paths) != remaining:
        raise ValueError("supplemental coverage mismatch")
    drafts = root / "audit/remediation.json"
    if digest(drafts.read_bytes()) != "f93b89698069f3a6f6ce29801dc2ced0dcd135ff91685c2e317ee782fef9ff61":
        raise ValueError("unreviewed draft bytes")
    packet = load(drafts)
    if packet["status"] != "DRAFT_ONLY" or packet["runtime_authorized"] is not False:
        raise ValueError("draft authorization forbidden")
    draft_paths = set()
    for draft in packet["rows"]:
        key = draft["path"]
        decision = decided[key]
        if (key in draft_paths or key in {"skills/" + n for n in expected}
                or decision["status"] not in {"HOLD_ACCURACY", "HOLD_PRIVACY_FIX"}
                or decision["status"] != draft.get("hold", "HOLD_ACCURACY")
                or source[key]["file_hashes"] != {key + "/SKILL.md": draft["source_sha256"]}
                or decision["sha256"] != draft["source_sha256"]):
            raise ValueError("draft provenance mismatch")
        draft_paths.add(key)
    reviewed=reconcile_reviews(root,"phase5",source,expected,decided,set())
    reviewed |= reconcile_reviews(root,"phase6",source,expected,decided,reviewed)
    reconcile_phase7(root,source,expected,decided,reviewed)
    reconcile_phase8(root,index,source,expected,decided)
    reconcile_phase9(root,index,source,expected,decided)
    reconcile_phase10(root,index,source,expected,decided)
    reconcile_instagram(root)
    reconcile_phase11(root,index,source,expected,decided)
    if not QUARANTINED.issubset(expected): raise ValueError("missing quarantine record")
    check_layout(root,STATIC_FILES|locked|{document_path(n) for n in expected})
    if load(root/"skills-imported.json")!=[]: raise ValueError("import index must be empty")
    frontmatter={}
    for n,row in expected.items():
        f=root/document_path(n); blob=f.read_bytes()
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
    if seen!=set(expected)-QUARANTINED: raise ValueError("index missing skill")
    return len(seen)

if __name__=="__main__":
    try: print("PASS: admitted static candidates:",validate(ROOT))
    except (ValueError,KeyError,TypeError,OSError) as e:
        print("FAIL:",e,file=sys.stderr); sys.exit(1)

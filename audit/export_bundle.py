"""Deterministic, data-only review bundle; deliberately not a production release."""
import argparse, hashlib, io, json, os, pathlib, re, stat, sys, unicodedata, zipfile
from gate import ROOT, validate, load
STATUS = "STATIC_REVIEW_ONLY_NOT_AUTHORIZED_FOR_AGENT_ACTIVATION"
MANIFEST = "bundle-manifest.json"
MAX_ENTRY = 512 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_FILES = 4000
SKILL = re.compile(r"skills/[a-z0-9]+(?:-[a-z0-9]+)*/SKILL\.md")
HEX = re.compile(r"[0-9a-f]{64}")

def sha(b): return hashlib.sha256(b).hexdigest()

def safe_text(b):
    s=b.decode("utf-8","strict")
    for c in s:
        o=ord(c)
        if (unicodedata.category(c) in {"Cf","Cc","Cs"} and c not in "\n\r\t") or 0xFE00<=o<=0xFE0F or 0xE0000<=o<=0xE007F or 0xE0100<=o<=0xE01EF:
            raise ValueError(f"disallowed invisible/control character U+{o:04X}")
    return s

def read_regular(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        original=os.fstat(f.fileno()); mode=original.st_mode
        if not stat.S_ISREG(mode) or mode&0o111 or original.st_nlink!=1: raise ValueError("not exclusive regular non-executable: "+str(p))
        b=f.read(MAX_ENTRY+1)
        final=os.fstat(f.fileno())
        if len(b)>MAX_ENTRY or len(b)!=original.st_size or original.st_size!=final.st_size or original.st_mtime_ns!=final.st_mtime_ns or original.st_ctime_ns!=final.st_ctime_ns: raise ValueError("oversized or changed file: "+str(p))
    return b

def canonical(obj):return (json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode("utf-8")

def archive(contents):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_STORED) as z:
        for p,b in sorted(contents.items()):
            if len(b)>MAX_ENTRY: raise ValueError("entry too large")
            zi=zipfile.ZipInfo(p,date_time=(1980,1,1,0,0,0));zi.create_system=3;zi.external_attr=(stat.S_IFREG|0o644)<<16
            z.writestr(zi,b)
    return buf.getvalue()

def validate_skill(path,b):
    s=safe_text(b)
    if not s.startswith("---\n") or "\n---\n" not in s[4:]:raise ValueError("missing skill frontmatter")
    front,body=s[4:].split("\n---\n",1)
    fields={}
    for line in front.splitlines():
        m=re.fullmatch(r"(name|description|category|license): (\S.*)",line)
        if m is None or m[1] in fields:raise ValueError("unsupported or duplicate frontmatter")
        fields[m[1]]=m[2]
    name=path.split("/")[1]
    if set(fields) not in ({"name","description","category"},{"name","description","category","license"}) or fields["name"]!=name or not body.strip():raise ValueError("invalid skill identity")
    if fields.get("license","MIT")!="MIT":raise ValueError("unexpected skill license")
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*",fields["category"]):raise ValueError("invalid category")
    desc=fields["description"]
    if desc.startswith(("!", "&", "*", "|", ">", "{", "[")):raise ValueError("unsafe description syntax")
    if desc.startswith(('"',"'")) and (len(desc)<3 or desc[-1]!=desc[0]):raise ValueError("unterminated description")

def build(root):
    before=read_regular(root/"audit/admitted.json")
    validate(root)
    if before!=read_regular(root/"audit/admitted.json"):raise ValueError("manifest changed during gate")
    contents={"LICENSE":read_regular(root/"LICENSE")}
    if sha(contents["LICENSE"])!=load(root/"audit/evidence-lock.json")["LICENSE"]:raise ValueError("license changed after gate")
    excluded=[]
    for row in unique_json(before):
        p="skills/"+row["name"]+"/SKILL.md"
        b=read_regular(root/p)
        if sha(b)!=row["sha256"]: raise ValueError("file changed after gate: "+p)
        try: safe_text(b)
        except ValueError as e:
            excluded.append({"path":p,"reason":str(e)});continue
        contents[p]=b
    if before!=read_regular(root/"audit/admitted.json"):raise ValueError("manifest changed during export")
    if len(contents)<2: raise ValueError("no eligible skill")
    safe_text(contents["LICENSE"])
    m={"schema":1,"status":STATUS,"runtime_authorized":False,"entries":[{"path":p,"sha256":sha(b),"bytes":len(b)} for p,b in sorted(contents.items())],"excluded":sorted(excluded,key=lambda x:x["path"])}
    contents[MANIFEST]=canonical(m)
    if len(contents)>MAX_FILES or sum(map(len,contents.values()))>MAX_TOTAL: raise ValueError("bundle size limit")
    raw=archive(contents)
    verify(raw,sha(raw))
    return raw,m

def unique_json(data):
    def pairs(items):
        r={}
        for k,v in items:
            if k in r:raise ValueError("duplicate manifest key")
            r[k]=v
        return r
    return json.loads(safe_text(data),object_pairs_hook=pairs)

def verify(raw,expected):
    # The expected digest MUST arrive via a separately authenticated trusted channel.
    if not isinstance(expected,str) or not HEX.fullmatch(expected) or sha(raw)!=expected:
        raise ValueError("archive digest mismatch")
    if len(raw)>MAX_TOTAL+1024*1024: raise ValueError("archive too large")
    with zipfile.ZipFile(io.BytesIO(raw),"r") as z:
        infos=z.infolist(); names=set()
        if not 3<=len(infos)<=MAX_FILES:raise ValueError("member count")
        if z.comment: raise ValueError("archive comment")
        for i in infos:
            p=i.filename
            if getattr(i,"orig_filename",p)!=p:raise ValueError("noncanonical filename")
            if p in names or not (p in {"LICENSE",MANIFEST} or SKILL.fullmatch(p)):raise ValueError("unexpected/duplicate member "+repr(p))
            names.add(p)
            if i.is_dir() or i.create_system!=3 or i.external_attr!=(stat.S_IFREG|0o644)<<16 or i.flag_bits!=0 or i.compress_type!=zipfile.ZIP_STORED or i.file_size>MAX_ENTRY or i.compress_size!=i.file_size or i.extra or i.comment:
                raise ValueError("unexpected ZIP attributes")
        if sum(i.file_size for i in infos)>MAX_TOTAL or MANIFEST not in names or "LICENSE" not in names:raise ValueError("missing or oversized contents")
        manifest_bytes=z.read(MANIFEST);m=unique_json(manifest_bytes)
        if not isinstance(m,dict) or canonical(m)!=manifest_bytes:raise ValueError("noncanonical manifest")
        if set(m)!={"schema","status","runtime_authorized","entries","excluded"} or type(m["schema"]) is not int or m["schema"]!=1 or m["status"]!=STATUS or m["runtime_authorized"] is not False:raise ValueError("not a static-review candidate")
        if not isinstance(m["entries"],list) or not isinstance(m["excluded"],list):raise ValueError("invalid manifest collections")
        expected_names=set()
        contents={MANIFEST:manifest_bytes}
        for row in m["entries"]:
            p=row["path"]
            if set(row)!={"path","sha256","bytes"} or p in expected_names or p==MANIFEST or p not in names or not HEX.fullmatch(row["sha256"]):raise ValueError("invalid entry manifest")
            b=z.read(p);safe_text(b)
            if p!="LICENSE":validate_skill(p,b)
            contents[p]=b
            if sha(b)!=row["sha256"] or type(row["bytes"]) is not int or len(b)!=row["bytes"]:raise ValueError("content digest mismatch")
            expected_names.add(p)
        if expected_names!=names-{MANIFEST}:raise ValueError("member set differs from manifest")
        excluded_names=set()
        for row in m["excluded"]:
            if set(row)!={"path","reason"} or not SKILL.fullmatch(row["path"]) or row["path"] in names or row["path"] in excluded_names or not isinstance(row["reason"],str):raise ValueError("invalid exclusion")
            excluded_names.add(row["path"])
        if not any(SKILL.fullmatch(p) for p in expected_names):raise ValueError("empty skill bundle")
        if archive(contents)!=raw:raise ValueError("noncanonical ZIP byte layout")
        return m

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest="action",required=True)
    build_cmd=sub.add_parser("build-review-candidate")
    build_cmd.add_argument("output",type=pathlib.Path)
    check=sub.add_parser("verify-review-candidate")
    check.add_argument("archive",type=pathlib.Path);check.add_argument("--expected-sha256",required=True)
    sub.add_parser("authorize-production")
    args=ap.parse_args()
    try:
        if args.action=="authorize-production":
            raise ValueError("BLOCKED: production authorization requires independent review and an external trusted release signature; no signing authority is configured")
        if args.action=="build-review-candidate":
            output=args.output.absolute()
            if output.resolve().is_relative_to(ROOT):raise ValueError("write candidate outside repository")
            raw,m=build(ROOT)
            with output.open("xb") as f:f.write(raw)
            print(json.dumps({"sha256":sha(raw),"skills":len(m["entries"])-1,"excluded":m["excluded"],"status":STATUS}))
        else:
            # Avoid a large untrusted file allocation before size check.
            if args.archive.stat().st_size>MAX_TOTAL+1024*1024:raise ValueError("archive too large")
            m=verify(args.archive.read_bytes(),args.expected_sha256)
            print(json.dumps({"verified":True,"skills":len(m["entries"])-1,"status":STATUS}))
    except (ValueError,TypeError,KeyError,OSError,zipfile.BadZipFile,UnicodeError) as e:
        print("FAIL:",e,file=sys.stderr);return 1
    return 0

if __name__=="__main__":sys.exit(main())

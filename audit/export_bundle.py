"""Deterministic, data-only review bundle; deliberately not a production release."""
import argparse, hashlib, io, json, os, pathlib, re, stat, sys, unicodedata, zipfile
from gate import ROOT, validate, load, document_path, QUARANTINED
STATUS = "STATIC_REVIEW_ONLY_NOT_AUTHORIZED_FOR_AGENT_ACTIVATION"
MANIFEST = "bundle-manifest.json"
# Exact canonical review manifest for the 85 documents, license and 50 exclusions.
# Review changes to every member and exclusion before updating this digest.
# The independent archive digest and production release controls remain required.
REVIEW_MANIFEST_SHA256 = "52f34557bf30ef79df16c8ea2518bce3738a538892b4a3290c431aeb494c5919"
MAX_ENTRY = 512 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_FILES = 4000
SKILL = re.compile(r"skills/[a-z0-9]+(?:-[a-z0-9]+)*/SKILL\.md")
HEX = re.compile(r"[0-9a-f]{64}")

# Phase 34 text-only shortlist, evidence commit 6a5188cf. Never grants runtime access.
# New or revised documents require explicit review before changing these pins.
REVIEW_PINS = {
    "3d-designer": "dc0c755f6e46bfb332e5497797623adff9f3aada3c584305187c2002297c1e0f",
    "active-learning": "855ed140a75f276a6598ab0ff81d6eab487f820c827c1cd6d9b7f8b82bf10f7d",
    "ai-image-prompting": "5650a1b6eb799c56fdb569c4b162c76f62dc3a1a5f4470123dba7a017b5ff114",
    "ai-safety": "c24c9d423668b02fbdd19cd0cdca302555dd7604d7e6ff614f1528349505ed2c",
    "brainstorming": "41601816cb8c47f394285520622f2f07a74d300f090478b690ff19317f0aafc4",
    "business-plan-writer": "fe04fe0723def26488359ef71a4dc5eb0b769f92796ca17f2e08137002f6c68a",
    "c-pro": "34ee39f9ee8db0521bd71fa8cf04452c83ba9c880f1c8d982c01b99c319acd69",
    "capacity-planner": "c03d214f54565948e3d9020fbc5d6dc44f9388ea13ef895c7f5c4c621a31227e",
    "causal-inference": "ffeed096299b533365c3158fff7d161e6dd65acbf1c762ef0ed361e483f904a3",
    "character-designer": "3e1477c66a1a43750e2d83d9274eef7b8b2351614b0945a1f6c41cb614e7ce5d",
    "chatbot-ui-patterns": "67069814fe06cbdfff112fa6be56e78beafa2e135196b1d7dd2e45ee67f8a1fa",
    "chunking-strategies": "00d7d33b7b431cdd40fc49419982315b860dbec8600952194385e0614d316416",
    "citation-manager": "60c3a57f749c9257dd50d38ebed00e0158bba71b876b48d2a78d540c7d93871e",
    "clean-architecture": "a675d49e7cd20f5f89c09c6d939536a86f8dbf0501617a290d3bfd0eb0f33553",
    "clean-code": "2cc1543550e2e51b818e5e8632a9331b38cbfe043fffe001d091b5493037e0a3",
    "code-review-pro": "294a2ea6af9e49106e80f4bb069e5f5be7156f30eea3050b3a1d82dfb125f6da",
    "comic-artist": "fd37e21d37e6af039d036ccc4ac046bdc40a18a27c8ec1113f10c9c3e370a242",
    "constitutional-ai": "44649a38ba7aaa546e39486e43e98b76694a7d2b813a76fd908ecca8192eba7d",
    "context-window-management": "2570f932a4c33daaa19043ece6f9f12e9ea5ac908451c44eda8f5c6114bdf832",
    "cover-letter-writer": "a2831b88c23aec06bd87ae975a3278ce0c39c1f5517ecd7042d47c58a8ab8c2f",
    "data-analysis-nlp": "a7ca84fa2ae8c99ea9b933294be677cfed5a44d1c64b8b0008e6a65b417643be",
    "data-scientist": "500078a06b24b2dc3f967de33668d53e34f7a82c6832a200afe6c9550b16c659",
    "database-designer": "d84f3c4d3dbba1e5f18e906906b3e22dae13861792e7879311e3ee8db9968ace",
    "ddd-architecture": "28054895a44041dc167bda44d0cc5da9c062999de9ec7593c8c632dd87fa59d4",
    "debugging-pro": "33a8e67bf81dc87d0565e8a0d7efc1e3d69a380a7afb4f25bfd6a0af1375aa4f",
    "design-critique-partner": "ebfc5b5c5c400c6cf3b88035300bdf4f1151042de0d106c79c75a7db06c05477",
    "design-patterns-pro": "4b498eed00a49d58bdb28e08c85d8572046d47db0df1398c28b02717145cf538",
    "devils-advocate": "8466ba0b38a980be7ca0353e0338928a3dd562934e1300f4db3f92275afe7116",
    "documentation-pro": "5225f70d58bb4b25367c5ee7ab4f6fecf8f58510fd41d1fbaa5df07bfa30b104",
    "dpo-guide": "9d9864a4e4b920eea18dce7d76d61181b24192b556d51188880527878122eae6",
    "elixir-pro": "0397108ba61115cd99bd02a99e30cd1467ea1c91daff8cbe358f9d2fe8825a97",
    "embeddings-guide": "bdaec3370c4f165109da3fe5cce516cd9e971c244a868ed1c787fea8856b9e8e",
    "energy-manager": "8b7e44b85678c3951440133ab90650df70c9603b66c624bc20456ccf540e685e",
    "excel-pro": "c9f67132c2a5971de4158abd81a99ea24f2b1707fb953626c83ceb2515671e5b",
    "experiment-designer": "e95b339fec14c85976719b8f790d8d78fc2aa442d00287496b9787de9f75b47b",
    "figure-captions": "eb484bde13faedf2db487152ddd18e1b5dae3e96d18465a03fcf337405bd43d4",
    "goal-setter": "20548a9cb8d061a03676c3aecb6f009ea2b46196dda262f3ec3d635a3cee1818",
    "grant-story-arc": "dc51708a929c4f11c1859e4ce65e457f838d4e959f58e54c3cb17eb1093f5234",
    "graphrag": "c700c14183c7db1cdeed57dd67fa5c4f5193a9f89404f35628de66de63c492ef",
    "grc-analyst": "2a71df1e05aa5b7778e48fa7ed3329de8de2c38251f272bdffac2646f92c7142",
    "habit-tracker": "1e87f93e7b9b9c15b82c52671dc9dd2ea41cff22e3b3c303b966bb9691704197",
    "humanizer": "da6f65a17b8b78f4969feae889869ebcfcd37276083852033ed357423553fd41",
    "hybrid-search": "2a7485e4f60190045374b25cf8b18064ecc0fabc80a82c4bc615d3a6dac62a01",
    "image-retoucher": "63f206fb594b32286ad513f2dcddc0df325d53a0b48e9c8128ab3b7fefe3c14d",
    "infographic-designer": "45358e994c905ece7652aac5bec1166cc8d81337cc7f105a9e09e23ee2f99cab",
    "interview-coach": "21b5a546a4586eda956d7a3988f459217123504c2743e200b46c2136078a0e04",
    "interview-guide": "b83ce697125ff3df3f41445b95434ac7d730dcf5ec09112ca10be075248d94e2",
    "knowledge-graphs": "2e45a2eaaf97294a81f7dc80935bbdc997438442e3601c183848811bee6a060e",
    "literature-review": "480b8aee5d23e0413ad27ee79351e3fc716de0377b938544df8c722f493622e8",
    "literature-review-writing": "fd50643f916631233f985a0d1a369fbcc45773fff9aba5867e50cdcf7cf9b47d",
    "llm-benchmarks": "afaa09102b6bf69b9fad16f6d36a7dda176f5990cc605ae387b825ed70fef459",
    "logo-designer": "20c7eb155bdaa9208c88fd6664280b21d71d705b6aa7c34a1df96db718c2032c",
    "marketing-plan-generator": "af2e6f6e3f2137d82a42fc87505f41761d53a1f550f188b0dc6dc069b145515d",
    "methods-writing": "b2b2260f1d9446fed45374cc1f4014a55eabcd495e163d4562a0a4fc893f3afc",
    "mind-mapper": "4e67f01abd155f30e71c9fd83f9561e6e0f4a510a9959b9ea19795837e444e1e",
    "on-call-guide": "f6af00f0ee5434e6951bb559efa028f3ffc277e6d0e5fc55438b263f7fc4c66d",
    "paper-structure": "55f3460820917b903ffe2beae2c8b78bf975fba73dbe8ad26d8c6b9e52da0d0d",
    "pdf-pro": "eda31c91e4012e2bf6d5b0de1e4659ef173acae80c9471c924694d2555b86ddc",
    "publication-figures": "86ea5878129d5e9d8c8a6689ec72712395663a1655c4aebffcc4660ab72d02fc",
    "qa-test-planner": "aff2b4e4117f36d53de6557490bb481d4f55b212d56c0c03e05b523023b64138",
    "quantization": "8c03b70402276a5179514fd51da8436916be776be9b28b858f7bb3181095a8d6",
    "rag-engineer": "c318a0b442f4429a83886cff38ebc596fca4f44adc2f272f43378d334da4d437",
    "refactoring-pro": "5816000665c0b9bd1a0dc09bdc87248e596465ba222cc4e3bf1ac6fb3d9189ff",
    "reinforcement-learning": "7ae0c04f069a557bed90412d2af21fc120b50282fd0dd123049c467a81f45699",
    "reranking": "8c219c2e26cc47595419915225f856c2370298679f5a269854953d4f972cd3f0",
    "research-engineer": "a94c1ac903ffb2c9899b6b709fdede8153cc6c63d1d15ab005f747acc973a123",
    "research-paper-assistant": "db0cdabdcd6de3e67c1e1c3df3ca87f470396a4603a66ef6d4113115ef998fde",
    "research-paper-writer": "65b6d7816238cc763f664e54edea6d141029a64fda7b2dd3ad6416367da35603",
    "rote": "3fa2a304e954ff5fc99e210246ecf1e59b78d1910b119762d74844c47fa31641",
    "rxjs-pro": "ef25eb3ccb6c0f1114cb834aa80d473e4e060fec26c3aba844a00391f7774cf0",
    "sass-pro": "148d4d83d39c9d20556d6f9119caa823821d6abf8f1526c1f916d877f53079e0",
    "semantic-versioning-pro": "34fd8f6e33333f50f943636b7592a96cd34b2955d71c5649341a887e1eb28b34",
    "senior-frontend": "d0d61001caa0b8acd772d362d7325bb6384a6efa2608a9eba68ef6099035c191",
    "statistical-modeling": "27f907a0ad70e46fa1d8bd77aea29c06e8d9e563293e1be48cfb5ef0583bf2ac",
    "storyboard-artist": "0f96c8a437715c721034cd04bc763c04723ea6e524daf5a5e7a8beaf3cf86aa7",
    "study-planner": "1e12bb25aab9159c8a6a6168323953911099b2006bf4b9bfce7a6c74e090e138",
    "survey-designer": "db5b7f4973b45a97dee69b3b17e2722b7a278fb8a76852f478d66d42354d2f62",
    "tdd-pro": "bcd9c7a81f02b1445525433147bfc70c767d405f867051b7371d4947eff74b28",
    "testing-pro": "4602e717dfbdea035e4c25138d98369d1232fd60ccbba6e6070ab240027c241f",
    "time-series-analysis": "87c495ac71cb49bbece52ecfe26dd8ca8223b1b1ca091f6f2242c8ed29aee503",
    "travel-day-planner": "5030cb0a44ca238f0ee4be96e1d46ff8ce1c2773f5b3205121dc66010e0fc2f1",
    "vector-databases": "6a40969b607b872a2281512b5bad2508daee0b28fbbdbbe405b1919618dc53c3",
    "writing-assistant": "fa79ab050647ad531104a8b738e9b3beb6830614f3e2857649d6f40540f5b3ba",
    "xml-pro": "f9d30cf842083cfe73755c8a7f70e630941b1d789a27af47e1ed1523681f50be",
    "yaml-pro": "dcac74ebac3687a1a4c8ae60811b779151a409418735ba133705418879a66837"
}

def sha(b): return hashlib.sha256(b).hexdigest()

def safe_text(b):
    s=b.decode("utf-8","strict")
    for c in s:
        o=ord(c)
        if (unicodedata.category(c) in {"Cf","Cc","Cs"} and c not in "\n\r\t") or 0xFE00<=o<=0xFE0F or 0xE0000<=o<=0xE007F or 0xE0100<=o<=0xE01EF:
            raise ValueError(f"disallowed invisible/control character U+{o:04X}")
    return s

def read_regular(p, limit=MAX_ENTRY):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        original=os.fstat(f.fileno()); mode=original.st_mode
        if not stat.S_ISREG(mode) or mode&0o111 or original.st_nlink!=1: raise ValueError("not exclusive regular non-executable: "+str(p))
        b=f.read(limit+1)
        final=os.fstat(f.fileno())
        if len(b)>limit or len(b)!=original.st_size or original.st_size!=final.st_size or original.st_mtime_ns!=final.st_mtime_ns or original.st_ctime_ns!=final.st_ctime_ns: raise ValueError("oversized or changed file: "+str(p))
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
    if {r["name"] for r in unique_json(before)} - QUARANTINED != set(REVIEW_PINS):
        raise ValueError("catalog differs from review shortlist")
    excluded=[]
    for row in unique_json(before):
        p="skills/"+row["name"]+"/SKILL.md"
        b=read_regular(root/document_path(row["name"]))
        if sha(b)!=row["sha256"]: raise ValueError("file changed after gate: "+p)
        try: safe_text(b)
        except ValueError as e:
            excluded.append({"path":p,"reason":str(e)});continue
        if REVIEW_PINS.get(row["name"]) != row["sha256"]:
            excluded.append({"path":p,"reason":"original attribution notice pending verification" if p=="skills/feynman-teachback/SKILL.md" else "outside pinned review shortlist"})
            continue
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
            if p!="LICENSE":
                validate_skill(p,b)
                if REVIEW_PINS.get(p.split("/")[1]) != sha(b):
                    raise ValueError("outside pinned review shortlist")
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
        if sha(manifest_bytes)!=REVIEW_MANIFEST_SHA256:
            raise ValueError("review snapshot mismatch")
        return m

def verify_review_signature(raw, expected, public_key, key_pin, signature):
    """Verify exact ZIP bytes with an externally pinned Ed25519 SPKI DER key."""
    import subprocess, tempfile
    if sha(raw) != expected:
        raise ValueError("archive digest mismatch")
    if len(public_key) != 44 or not public_key.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("expected Ed25519 public key in SPKI DER format")
    if sha(public_key) != key_pin:
        raise ValueError("public key pin mismatch")
    if len(signature) != 64:
        raise ValueError("expected a 64-byte detached signature")
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for name, data in (("public.der", public_key), ("signature", signature), ("archive", raw)):
            (root / name).write_bytes(data)
        try:
            subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                 "-keyform", "DER", "-inkey", "public.der", "-sigfile", "signature",
                 "-in", "archive"], cwd=root, capture_output=True, check=True,
                timeout=15, env={"OPENSSL_CONF": "/dev/null"})
        except subprocess.SubprocessError as exc:
            raise ValueError("signature verification failed") from exc
    return verify(raw, expected)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest="action",required=True)
    build_cmd=sub.add_parser("build-review-candidate")
    build_cmd.add_argument("output",type=pathlib.Path)
    check=sub.add_parser("verify-review-candidate")
    check.add_argument("archive",type=pathlib.Path);check.add_argument("--expected-sha256",required=True)
    signed=sub.add_parser("verify-signed-review")
    signed.add_argument("archive",type=pathlib.Path)
    signed.add_argument("--expected-sha256",required=True)
    signed.add_argument("--public-key",required=True,type=pathlib.Path)
    signed.add_argument("--key-sha256",required=True)
    signed.add_argument("--signature",required=True,type=pathlib.Path)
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
            raw=read_regular(args.archive, MAX_TOTAL+1024*1024)
            if args.action=="verify-signed-review":
                m=verify_review_signature(raw,args.expected_sha256,read_regular(args.public_key,44),
                                          args.key_sha256,read_regular(args.signature,64))
                print(json.dumps({"signature_verified":True,"runtime_authorized":False,
                                  "skills":len(m["entries"])-1,"status":STATUS}))
                return 0
            m=verify(raw,args.expected_sha256)
            print(json.dumps({"verified":True,"skills":len(m["entries"])-1,"status":STATUS}))
    except (ValueError,TypeError,KeyError,OSError,zipfile.BadZipFile,UnicodeError) as e:
        print("FAIL:",e,file=sys.stderr);return 1
    return 0

if __name__=="__main__":sys.exit(main())


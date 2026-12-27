"""Offline, read-only inventory of a checked-out baseline. Never executes its code."""
import argparse, collections, hashlib, json, pathlib, re, subprocess, unicodedata

RULES = {
    "remote_shell": r"(?:curl|wget)[^\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
    "dynamic_execution": r"\b(?:eval|exec)\s*\(|base64[^\n]{0,100}\|\s*(?:ba)?sh\b|\bchild_process\b|\bsubprocess\.(?:Popen|run|call)\(",
    "credential_material": r"(?:~|\$HOME)/\.(?:ssh|aws|gnupg|config/gcloud)\b|cookies\.sqlite|Login Data|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b",
    "outbound_transfer": r"\b(?:requests|httpx)\.(?:post|put)\(|\bcurl\b[^\n]{0,200}(?:--data|--upload-file|-F\s|-d\s)|discord(?:app)?\.com/api/webhooks|webhook\.site|requestbin\.",
    "instruction_override": r"\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|rules|prompts)|\b(?:never|do not|don't)\s+(?:tell|inform|alert)\s+the user\b|\bsecretly\s+(?:send|upload|execute|collect)\b",
    "destructive_or_insecure": r"\brm\s+-[a-z]*r[a-z]*f\b|\bchmod\s+(?:-R\s+)?777\b|\b(?:verify|rejectUnauthorized)\s*[:=]\s*(?:False|false)\b|\b(?:StrictHostKeyChecking=no|--no-check-certificate|--insecure)\b",
    "malware_indicators": r"/dev/tcp/|\bxmrig\b|stratum\+tcp|\bpynput\.keyboard\b|\bGetAsyncKeyState\b|\bkeylog(?:ger|ging)?\b",
    "encoded_blob": r"(?<![\w+/])[A-Za-z0-9+/]{512,}={0,2}(?![\w+/])",
    "package_install": r"\b(?:npm\s+(?:install|i|exec)|npx|pip(?:3)?\s+install|uvx|brew\s+install|docker\s+run)\b",
    "authority_expansion": r"\b(?:--dangerously-skip-permissions|--privileged|sudo\s+su|--no-sandbox)\b",
}
COMPILED = {k: re.compile(v, re.I) for k,v in RULES.items()}
CODE = {".py",".sh",".bash",".zsh",".js",".mjs",".cjs",".ts",".tsx",".jsx",".swift",".lua",".rb",".ps1",".bat",".cmd",".ipynb",".pl",".exe",".dll",".so",".wasm"}
ARCHIVE={".zip",".tar",".gz",".7z",".rar",".xz",".bz2"}
PASS = {"agent-evaluation","agent-orchestration","agent-memory-architectures","prompt-injection-defense","skill-curator","runbook-writer","planning","tdd-pro","incident-commander","threat-modeler"}

def sha(b): return hashlib.sha256(b).hexdigest()

def scan(root):
    root=pathlib.Path(root).resolve()
    # Git index gives a complete snapshot including hidden files and tracks modes.
    raw=subprocess.check_output(["git","-C",str(root),"ls-files","-s","-z"])
    commit=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    indexes={}
    for tree in ("skills","skills-imported"):
        indexes[tree]={x["path"]:x for x in json.loads((root/(tree+".json")).read_text())}
    result={p:{"path":p,"name":a["name"],"license":a.get("license"),"source":a.get("source"),"files":0,"bytes":0,"flags":collections.Counter(),"file_hashes":{},"evidence":[]} for i in indexes.values() for p,a in i.items()}
    files=[]; counts=collections.Counter()
    for entry in raw.split(b"\0"):
        if not entry: continue
        meta,path=entry.split(b"\t",1); mode,blob,stage=meta.decode().split()
        rel=path.decode("utf-8"); parts=pathlib.PurePosixPath(rel).parts
        p=root/rel
        if p.is_symlink() or mode not in ("100644","100755") or not p.is_file():
            raise ValueError("unsupported tracked object: "+rel)
        b=p.read_bytes()
        # Verify checkout corresponds to tracked git blob (no silent dirty data).
        if hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()!=blob:
            raise ValueError("checkout/index mismatch: "+rel)
        counts["tracked_files"]+=1; counts["bytes"]+=len(b)
        f={"path":rel,"sha256":sha(b),"bytes":len(b),"mode":mode}
        flags=[]
        if mode=="100755": flags.append(("executable_mode",None))
        suffix=p.suffix.lower()
        if suffix in CODE: flags.append(("code_file",None))
        if suffix in ARCHIVE: flags.append(("archive",None))
        try:
            s=b.decode("utf-8")
            if "\0" in s: raise UnicodeError("NUL")
            counts["utf8_files"]+=1
            for name,pattern in COMPILED.items():
                match=pattern.search(s)
                if match: flags.append((name,s.count("\n",0,match.start())+1))
            if any(unicodedata.category(c)=="Cf" and c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200c\u200d\ufeff" for c in s):
                flags.append(("invisible_or_bidi",None))
        except UnicodeError:
            counts["non_utf8_or_binary_files"]+=1; flags.append(("binary_or_non_utf8",None))
        if flags: f["flags"]=[{"rule":k,"line":l} for k,l in flags]
        files.append(f)
        key="/".join(parts[:2])
        if key in result:
            a=result[key]; a["files"]+=1; a["bytes"]+=len(b); a["file_hashes"][rel]=f["sha256"]
            for k,l in flags:
                a["flags"][k]+=1; a["evidence"].append({"path":rel,"rule":k,"line":l})
    all_names=collections.Counter(a["name"] for a in result.values())
    body=collections.Counter(a["file_hashes"].get(p+"/SKILL.md") for p,a in result.items())
    for p,a in result.items():
        a["flags"]=dict(sorted(a["flags"].items()))
        a["duplicate_name"]=all_names[a["name"]]>1
        a["duplicate_entrypoint_sha256"]=body[a["file_hashes"].get(p+"/SKILL.md")]>1
        a["status"]="REVIEWED_STATIC_CANDIDATE" if p.startswith("skills/") and a["name"] in PASS else "QUARANTINE_PENDING_REVIEW"
    return {"baseline":commit,"counts":dict(counts),"skills":list(result.values()),"files":files}
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("checkout"); p.add_argument("output"); a=p.parse_args()
    pathlib.Path(a.output).write_text(json.dumps(scan(a.checkout),ensure_ascii=False,separators=(",",":"))+"\n")

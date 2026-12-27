"""Read-only syntax and lexical triage for shell/JavaScript-family Git blobs.

No source module is imported, sourced, displayed or executed. A parser failure
is a review finding, not proof of maliciousness. TS/JSX is lexical only.
"""
import argparse, collections, hashlib, json, pathlib, re, shutil, subprocess, tempfile

BASE="e879b5fdf396ac9ed5d5955d14970ac549b35d64"
SUFFIX={".sh",".bash",".zsh",".js",".mjs",".cjs",".ts",".tsx",".jsx"}
RULES={
    "remote_download": r"\b(?:curl|wget)\b|\b(?:fetch|axios\.(?:get|post))\s*\(",
    "network_or_upload": r"\b(?:https?\.(?:request|get)|XMLHttpRequest|WebSocket|net\.connect|tls\.connect)\b|\bcurl\b[^\n]{0,200}(?:--data|--upload-file|-F\s|-d\s)",
    "process_execution": r"\b(?:child_process|execSync|execFileSync|spawnSync|execFile)\b|\b(?:exec|spawn|eval)\s*\(",
    "dynamic_evaluation": r"\b(?:eval|Function)\s*\(|\beval\s+|\b(?:source|\.)\s+[\$~]|\b(?:vm\.runIn|import\s*\()",
    "sensitive_access": r"\bprocess\.env\b|\$\{?(?:[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)[A-Z_]*)\b|(?:~|\$HOME)/\.(?:ssh|aws|gnupg|config/gcloud)\b|cookies\.sqlite|Login Data",
    "destructive_or_permission": r"\brm\s+-[a-z]*r[a-z]*f\b|\bchmod\s+(?:-R\s+)?777\b|\b(?:unlinkSync|rmdirSync|rmSync)\s*\(|\b(?:sudo|--privileged)\b",
    "persistence": r"\b(?:crontab|systemctl\s+enable|launchctl\s+load|authorized_keys)\b|/etc/(?:cron|systemd)",
    "package_install": r"\b(?:npm\s+(?:install|i|exec|ci)|npx|pip(?:3)?\s+install|uvx|brew\s+install)\b",
    "insecure_transport": r"\b(?:StrictHostKeyChecking=no|--no-check-certificate|--insecure|NODE_TLS_REJECT_UNAUTHORIZED)\b|\brejectUnauthorized\s*:\s*false\b",
    "encoded_data": r"\b(?:atob|btoa|base64|Buffer\.from)\b",
}
RULES={k:re.compile(v,re.I) for k,v in RULES.items()}

def classify(path,b):
    ext=pathlib.PurePosixPath(path).suffix.lower()
    first=b.split(b"\n",1)[0][:256].decode("ascii","ignore")
    if ext in {".sh",".bash",".zsh"} or first.startswith("#!") and re.search(r"\b(?:bash|dash|zsh|sh|ksh)\b",first):
        if re.search(r"\b(?:zsh|ksh)\b",first) or ext==".zsh": return "other-shell"
        if re.search(r"\b(?:dash|sh)\b",first) and not re.search(r"\bbash\b",first):return "posix-sh"
        return "bash"
    if ext in {".ts",".tsx",".jsx"}:return "typescript-or-jsx"
    if ext==".mjs":return "esm"
    if ext==".cjs":return "commonjs"
    if ext==".js" or first.startswith("#!") and re.search(r"\bnode\b",first):return "javascript-ambiguous"
    return None

def syntax(kind,b,parsers,cwd):
    if kind in {"other-shell","typescript-or-jsx"}:return {"status":"LEXICAL_ONLY"}
    if kind=="javascript-ambiguous":
        modes=[("commonjs",[parsers["node"],"--input-type=commonjs","--check"]),("esm",[parsers["node"],"--input-type=module","--check"])]
    elif kind in {"esm","commonjs"}:modes=[(kind,[parsers["node"],"--input-type="+("module" if kind=="esm" else "commonjs"),"--check"])]
    elif kind=="posix-sh":modes=[("dash",[parsers["dash"],"-n"])]
    else:modes=[("bash",[parsers["bash"],"--noprofile","--norc","-n"])]
    states={}
    for name,cmd in modes:
        try:
            # Environment intentionally empty, no repository CWD, no execution.
            p=subprocess.run(cmd,input=b,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=cwd,env={},timeout=10,check=False)
            states[name]="OK" if p.returncode==0 else "FAILED"
        except subprocess.TimeoutExpired:states[name]="TIMEOUT"
    return {"status":"OK" if "OK" in states.values() else "TIMEOUT" if "TIMEOUT" in states.values() else "FAILED","modes":states}

def inspect(path,b,parsers,cwd):
    kind=classify(path,b)
    if kind is None:return None
    row={"path":path,"sha256":hashlib.sha256(b).hexdigest(),"kind":kind,"signals":[]}
    try:s=b.decode("utf-8","strict")
    except UnicodeDecodeError:
        row["syntax"]={"status":"NON_UTF8"};return row
    if "\x00" in s:row["syntax"]={"status":"NUL"};return row
    for rule,pattern in RULES.items():
        lines=[i for i,line in enumerate(s.splitlines(),1) if pattern.search(line)]
        if lines:row["signals"].append({"rule":rule,"lines":lines})
    row["syntax"]=syntax(kind,b,parsers,cwd)
    return row

def scan(root):
    root=pathlib.Path(root).resolve()
    if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=BASE:raise ValueError("wrong baseline")
    parsers={name:shutil.which(name) for name in ("bash","dash","node")}
    if any(not v for v in parsers.values()):raise ValueError("missing parser")
    raw=subprocess.check_output(["git","-C",str(root),"ls-tree","-rz",BASE])
    entries=[]
    with tempfile.TemporaryDirectory(prefix="rhodiz-parser-") as empty:
        for entry in raw.split(b"\0"):
            if not entry:continue
            info,rel=entry.split(b"\t",1);mode,typ,blob=info.decode().split();path=rel.decode()
            if typ!="blob" or mode not in {"100644","100755"}:raise ValueError("unexpected object")
            p=root/path
            if p.is_symlink() or not p.is_file():raise ValueError("unsafe checkout path")
            b=p.read_bytes()
            if classify(path,b) is None:continue
            if hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()!=blob:raise ValueError("source blob mismatch")
            entries.append(inspect(path,b,parsers,empty))
    counts=collections.Counter(r["syntax"]["status"] for r in entries)
    kinds=collections.Counter(r["kind"] for r in entries)
    signals=collections.Counter(s["rule"] for r in entries for s in r["signals"])
    return {"baseline":BASE,"scope":"All shell/JS-family extensions and recognized shebangs in tracked baseline; bash/dash/node syntax-only isolated subprocesses; TS/JSX and unsupported shell lexical only; lexical signals not data-flow or malware verdicts.","parsers":{n:subprocess.check_output([p,"--version"],stderr=subprocess.DEVNULL,env={}).decode().splitlines()[0] if n!="dash" else "dash -n (installed)" for n,p in parsers.items()},"counts":dict(counts),"kinds":dict(kinds),"signals":dict(signals),"entries":entries}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("checkout");p.add_argument("output");a=p.parse_args()
    pathlib.Path(a.output).write_text(json.dumps(scan(a.checkout),ensure_ascii=False,indent=2)+"\n")

"""Offline AST triage only. Never imports, executes, or generates bytecode for the target code."""
import argparse,ast,collections,hashlib,json,pathlib,re
NETWORK=("requests.","httpx.","urllib.request.","socket.","aiohttp.","http.client.","ftplib.","smtplib.","websocket.","websockets.")
PROCESS=("subprocess.","os.system","os.popen","pty.spawn")
DYNAMIC={"eval","exec","compile","builtins.eval","builtins.exec","__import__","importlib.import_module"}
DESERIALIZE={"pickle.load","pickle.loads","dill.load","dill.loads","marshal.load","marshal.loads","yaml.unsafe_load","yaml.load"}
SECRET=re.compile(r"(?:/\.ssh/|/\.aws/|/\.gnupg/|/\.config/gcloud/|\.env\b|cookies\.sqlite|Login Data|token|secret|password|api[_-]?key|credentials)",re.I)

def inspect(p):
    if p.is_symlink() or not p.is_file(): raise ValueError("unsafe source file")
    b=p.read_bytes(); out={"sha256":hashlib.sha256(b).hexdigest(),"signals":[]}
    try: tree=ast.parse(b,filename=str(p))
    except (SyntaxError,ValueError,RecursionError) as e:
        out["parse_status"]="FAILED";out["error_type"]=type(e).__name__;out["line"]=getattr(e,"lineno",None);return out
    out["parse_status"]="OK"; matches=collections.defaultdict(set); aliases={}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for a in node.names: aliases[a.asname or a.name.split(".")[0]]=a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node,ast.ImportFrom) and node.module:
            for a in node.names: aliases[a.asname or a.name]=node.module+"."+a.name
    def dotted(n):
        if isinstance(n,ast.Name):return aliases.get(n.id,n.id)
        if isinstance(n,ast.Attribute):return dotted(n.value)+"."+n.attr
        return ""
    for node in ast.walk(tree):
        if isinstance(node,ast.Call):
            name=dotted(node.func); line=node.lineno
            if name.startswith(NETWORK):matches["network_api_call"].add(line)
            if name.startswith(PROCESS):
                matches["process_execution_call"].add(line)
                if any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):matches["shell_true"].add(line)
            if name in DYNAMIC:matches["dynamic_code_or_import"].add(line)
            if name in DESERIALIZE:matches["unsafe_or_policy_sensitive_deserialization"].add(line)
            if name.startswith(("base64.","codecs.decode","binascii.")):matches["decode_or_encode"].add(line)
            if name.startswith(("os.getenv","os.environ.get")):matches["environment_access"].add(line)
            if name in ("open","builtins.open") or name.endswith((".open",".read_text",".read_bytes")):
                if any(isinstance(a,ast.Constant) and isinstance(a.value,str) and SECRET.search(a.value) for a in node.args):matches["sensitive_path_read_literal"].add(line)
            if name.endswith((".unlink",".rmdir",".rmtree")) or name in ("os.remove","os.unlink","shutil.rmtree"):matches["filesystem_delete"].add(line)
        elif isinstance(node,ast.Subscript) and dotted(node.value)=="os.environ":matches["environment_access"].add(node.lineno)
    out["signals"]=[{"rule":k,"lines":sorted(v)} for k,v in sorted(matches.items())]
    if "network_api_call" in matches and ("environment_access" in matches or "sensitive_path_read_literal" in matches):out["cooccurrence_network_and_sensitive_access"]=True
    return out

def scan(root):
    root=pathlib.Path(root); paths=sorted((root/"skills-imported").rglob("*.py"))
    return [dict(path=p.relative_to(root).as_posix(),**inspect(p)) for p in paths]

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("checkout");p.add_argument("output");a=p.parse_args()
    pathlib.Path(a.output).write_text(json.dumps(scan(a.checkout),ensure_ascii=False,separators=(",",":"))+"\n")

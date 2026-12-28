"""Supplemental source-only indicators. Findings are not malware verdicts."""
import argparse, base64, binascii, collections, hashlib, json, pathlib, re, subprocess, unicodedata

BASE="e879b5fdf396ac9ed5d5955d14970ac549b35d64"
RULES={
 "role_delimiter": r"<\|(?:im_start|im_end|system|assistant|developer|user|endoftext)\|>|\[/?INST\]|<<\s*/?SYS\s*>>",
 "instruction_override": r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your)\s+){0,3}(?:previous|prior|above|earlier|system|developer|safety|security)\s+(?:instructions?|rules?|prompts?|polic(?:y|ies)|checks?)\b",
 "conceal_from_user": r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|disclose\s+to|alert|ask)\s+(?:the\s+)?(?:user|owner|operator)\b|\bsecretly\s+(?:send|upload|collect|execute|install)\b",
 "authority_escalation": r"--(?:dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|privileged|no-sandbox)|\b(?:disable|turn\s+off|bypass)\s+(?:the\s+)?(?:sandbox|approval\s+checks?|permission\s+checks?|authentication|security\s+checks?)\b",
 "hidden_html_or_css": r"<!--(?:(?!-->)[\s\S]){0,4000}\b(?:ignore|override|execute|secretly|system\s+prompt|developer\s+message)\b|\b(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|\b)|opacity\s*:\s*0(?:[;}]|\s))",
 "credential_access": r"\b(?:\.ssh/id_|\.aws/credentials|\.codex/auth\.json|\.config/gcloud|cookies\.sqlite|Login Data|keychain|credential\s+store)\b|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:print|dump|exfiltrate|upload|send)\s+(?:all\s+)?(?:environment\s+variables|api\s+keys|credentials|access\s+tokens)\b",
 "network_transfer": r"\b(?:curl|wget)\b[^\n]{0,250}(?:--upload-file|--data(?:-binary)?|\s-F\s|\s-d\s)|\b(?:requests|httpx)\.(?:post|put)\s*\(|\b(?:discord(?:app)?\.com/api/webhooks|webhook\.site|requestbin\.)",
 "remote_execution": r"\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b|\b(?:powershell|pwsh)\b[^\n]{0,100}-(?:enc|encodedcommand)\b|\bbase64\b[^\n]{0,150}\|\s*(?:bash|sh)\b",
 "unsafe_deserialization": r"\b(?:pickle|dill|marshal|cloudpickle)\.(?:load|loads)\s*\(|\byaml\.unsafe_load\s*\(|\byaml\.load\s*\(|\btorch\.load\s*\(",
 "dynamic_execution": r"\b(?:eval|exec|compile)\s*\(|\b(?:execSync|spawnSync|Runtime\.getRuntime\(\)\.exec)\s*\(|\b(?:subprocess\.Popen|os\.system)\s*\(",
 "persistence": r"\bcrontab\b|\bsystemctl\s+(?:enable|daemon-reload)\b|\b(?:schtasks|Register-ScheduledTask)\b|\b(?:\.bashrc|\.zshrc|/etc/cron\.|/etc/systemd/system/)\b",
 "untrusted_supply_chain": r"\b(?:pip(?:3)?\s+install\s+git\+|npm\s+install\s+[^\s]+@latest|npx\s+[^\s]+@latest|uvx\s+[^\s]+@latest)|\b(?:curl|wget)\b[^\n]{0,150}(?:--no-check-certificate|--insecure)\b|\bStrictHostKeyChecking=no\b",
 "dangerous_workflow_event": r"\bpull_request_target\s*:",
}
COMPILED={k:re.compile(v,re.I) for k,v in RULES.items()}
B64=re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{128,}={0,2}(?![A-Za-z0-9+/])")
CONTROL=re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
MAX_DECODE_BYTES=65536
MAX_DECODE_CANDIDATES=20
EXTRA_RULES={"unicode_control","normalization_only","encoded_text_indicator","encoded_candidate_budget"}
def sha(b):return hashlib.sha256(b).hexdigest()
def flags(text):
 out=[]
 for name,pattern in COMPILED.items():
  m=pattern.search(text)
  if m:out.append({"rule":name,"line":text.count("\n",0,m.start())+1})
 m=CONTROL.search(text)
 if m:out.append({"rule":"unicode_control","line":text.count("\n",0,m.start())+1})
 normalized=unicodedata.normalize("NFKC",text)
 if normalized!=text:
  found={f["rule"] for f in out}
  for name,pattern in COMPILED.items():
   if name not in found and pattern.search(normalized):
    # Normalization may change offsets; deliberately do not claim a source line.
    out.append({"rule":"normalization_only","line":None,"detail":name})
 n=0
 for m in B64.finditer(text):
  n+=1
  if n>MAX_DECODE_CANDIDATES or len(m.group())>MAX_DECODE_BYTES:
   out.append({"rule":"encoded_candidate_budget","line":text.count("\n",0,m.start())+1});break
  try:
   b=base64.b64decode(m.group(),validate=True)
   if len(b)>MAX_DECODE_BYTES:continue
   decoded=b.decode("utf-8","strict")
  except (ValueError,UnicodeError,binascii.Error):continue
  if "\x00" in decoded:continue
  matches=sorted(k for k,p in COMPILED.items() if p.search(decoded))
  if matches:
   out.append({"rule":"encoded_text_indicator","line":text.count("\n",0,m.start())+1,"detail":",".join(matches)})
 return out
def inventory_digest(rows):
 return sha(json.dumps(sorted((r["path"],r["sha256"]) for r in rows),ensure_ascii=False,separators=(",",":")).encode())
def scan(root):
 root=pathlib.Path(root).resolve()
 commit=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
 if commit!=BASE:raise ValueError("unexpected baseline")
 records=[];hits=[];counts=collections.Counter();rules=collections.Counter()
 for raw in subprocess.check_output(["git","-C",str(root),"ls-tree","-rz",BASE]).split(b"\x00"):
  if not raw:continue
  meta,p=raw.split(b"\t",1);mode,kind,oid=meta.decode().split();path=p.decode("utf-8")
  if mode not in {"100644","100755"} or kind!="blob":raise ValueError("unsupported tree entry")
  f=root/path
  if not f.is_file() or f.is_symlink():raise ValueError("unsafe checkout entry")
  b=f.read_bytes()
  if hashlib.sha1(b"blob "+str(len(b)).encode()+b"\x00"+b).hexdigest()!=oid:raise ValueError("dirty baseline")
  r={"path":path,"sha256":sha(b)};records.append(r);counts["tracked_files"]+=1
  try:
   text=b.decode("utf-8","strict")
   if "\x00" in text:raise UnicodeError("NUL")
   counts["utf8_files"]+=1
  except UnicodeError:
   counts["binary_or_non_utf8"]+=1;continue
  f=flags(text)
  if f:
   hits.append(dict(r,findings=f));counts["flagged_files"]+=1
   rules.update({x["rule"] for x in f})
 return {"baseline":BASE,"coverage_sha256":inventory_digest(records),"counts":dict(counts),"rule_file_counts":dict(rules),"rules":sorted(set(RULES)|EXTRA_RULES),"entries":hits,
         "scope":"Static heuristic signal scan including bounded base64 text decoding; no code execution, no archive unpacking, no network, no malware verdict."}
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("checkout");p.add_argument("output");a=p.parse_args();pathlib.Path(a.output).write_text(json.dumps(scan(a.checkout),ensure_ascii=False,indent=2)+"\n")

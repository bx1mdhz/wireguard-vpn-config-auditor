"""WireGuard VPN Config Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'private-key-missing', 'title': 'No PrivateKey in [Interface]', 'severity': 'high', 'category': 'keys', 'kind': 'missing', 'key': 'privatekey', 'values': [], 'good': 'REDACTED-EXAMPLE-KEY', 'fix': 'Each interface needs its own unique PrivateKey.'}, {'id': 'preshared-missing', 'title': 'No PresharedKey on peers', 'severity': 'low', 'category': 'keys', 'kind': 'missing', 'key': 'presharedkey', 'values': [], 'good': 'REDACTED-EXAMPLE-PSK', 'fix': 'Add a per-peer PresharedKey for post-quantum resistance.'}, {'id': 'allowedips-all', 'title': 'AllowedIPs routes all traffic (0.0.0.0/0)', 'severity': 'medium', 'category': 'routing', 'kind': 'contains', 'key': 'allowedips', 'values': ['0.0.0.0/0'], 'good': '10.8.0.2/32', 'fix': 'Use /32 per peer on the server; full-tunnel only on clients by design.'}, {'id': 'allowedips-v6-all', 'title': 'AllowedIPs routes all IPv6 (::/0)', 'severity': 'medium', 'category': 'routing', 'kind': 'contains', 'key': 'allowedips', 'values': ['::/0'], 'good': 'fd00::2/128', 'fix': 'Scope IPv6 AllowedIPs per peer.'}, {'id': 'listen-port-default', 'title': 'Default listen port 51820', 'severity': 'info', 'category': 'network', 'kind': 'eq', 'key': 'listenport', 'values': ['51820'], 'good': '51821', 'fix': 'A non-default port reduces noise (not a security control alone).'}, {'id': 'dns-missing', 'title': 'No DNS set (possible DNS leak)', 'severity': 'medium', 'category': 'routing', 'kind': 'missing', 'key': 'dns', 'values': [], 'good': '10.8.0.1', 'fix': 'Set DNS to a resolver reached through the tunnel.'}, {'id': 'dns-public', 'title': 'Public DNS bypass may leak queries', 'severity': 'low', 'category': 'routing', 'kind': 'contains', 'key': 'dns', 'values': ['8.8.8.8', '1.1.1.1'], 'good': '10.8.0.1', 'fix': 'Prefer a tunnel-internal resolver.'}, {'id': 'keepalive-missing', 'title': 'No PersistentKeepalive behind NAT', 'severity': 'info', 'category': 'network', 'kind': 'missing', 'key': 'persistentkeepalive', 'values': [], 'good': '25', 'fix': 'Set PersistentKeepalive=25 for NATed clients.'}, {'id': 'keepalive-high', 'title': 'PersistentKeepalive too frequent', 'severity': 'low', 'category': 'network', 'kind': 'lt', 'key': 'persistentkeepalive', 'values': ['10'], 'good': '25', 'fix': 'Use 25 seconds; lower wastes battery/bandwidth.'}, {'id': 'mtu-missing', 'title': 'MTU not set', 'severity': 'info', 'category': 'network', 'kind': 'missing', 'key': 'mtu', 'values': [], 'good': '1420', 'fix': 'Set MTU (often 1420) to avoid fragmentation issues.'}, {'id': 'mtu-high', 'title': 'MTU above 1500', 'severity': 'low', 'category': 'network', 'kind': 'gt', 'key': 'mtu', 'values': ['1500'], 'good': '1420', 'fix': 'Keep MTU at or below path MTU.'}, {'id': 'saveconfig', 'title': 'SaveConfig=true overwrites file with runtime state', 'severity': 'medium', 'category': 'ops', 'kind': 'eq', 'key': 'saveconfig', 'values': ['true'], 'good': 'false', 'fix': 'Set SaveConfig=false so keys are not rewritten unexpectedly.'}, {'id': 'postup-shell', 'title': 'PostUp runs shell commands', 'severity': 'medium', 'category': 'ops', 'kind': 'present', 'key': 'postup', 'values': [], 'good': '', 'fix': 'Review PostUp commands; they run as root.'}, {'id': 'postdown-shell', 'title': 'PostDown runs shell commands', 'severity': 'low', 'category': 'ops', 'kind': 'present', 'key': 'postdown', 'values': [], 'good': '', 'fix': 'Review PostDown commands; they run as root.'}, {'id': 'table-off', 'title': 'Table=off (manual routing)', 'severity': 'info', 'category': 'routing', 'kind': 'eq', 'key': 'table', 'values': ['off'], 'good': 'auto', 'fix': 'Confirm manual routes are intentional and complete.'}, {'id': 'fwmark-missing', 'title': 'No FwMark for policy routing', 'severity': 'info', 'category': 'routing', 'kind': 'missing', 'key': 'fwmark', 'values': [], 'good': '51820', 'fix': 'Set FwMark if you use policy routing / kill-switch rules.'}, {'id': 'endpoint-missing', 'title': 'Peer without Endpoint (server-only?)', 'severity': 'info', 'category': 'network', 'kind': 'missing', 'key': 'endpoint', 'values': [], 'good': 'vpn.example.com:51821', 'fix': 'Clients need an Endpoint; servers usually omit it.'}, {'id': 'endpoint-ip-http', 'title': 'Endpoint looks like a plain hostname without port', 'severity': 'low', 'category': 'network', 'kind': 'notin_contains', 'key': 'endpoint', 'values': [':'], 'good': 'vpn.example.com:51821', 'fix': 'Endpoint must include host:port.'}, {'id': 'publickey-missing', 'title': 'Peer without PublicKey', 'severity': 'high', 'category': 'keys', 'kind': 'missing', 'key': 'publickey', 'values': [], 'good': 'REDACTED-EXAMPLE-PUB', 'fix': 'Every peer needs its PublicKey.'}, {'id': 'address-missing', 'title': 'Interface without Address', 'severity': 'high', 'category': 'routing', 'kind': 'missing', 'key': 'address', 'values': [], 'good': '10.8.0.1/24', 'fix': 'Assign a tunnel Address to the interface.'}, {'id': 'address-public', 'title': 'Tunnel address is a public IP range', 'severity': 'medium', 'category': 'routing', 'kind': 'contains', 'key': 'address', 'values': ['8.8.', '1.1.'], 'good': '10.8.0.1/24', 'fix': 'Use private RFC1918 / ULA tunnel addresses.'}, {'id': 'allowedips-wide', 'title': 'AllowedIPs wider than /24 for a peer', 'severity': 'medium', 'category': 'routing', 'kind': 'contains', 'key': 'allowedips', 'values': ['/16', '/8'], 'good': '10.8.0.2/32', 'fix': 'Scope each peer to the smallest prefix.'}, {'id': 'private-key-shared-note', 'title': 'PrivateKey appears more than once', 'severity': 'critical', 'category': 'keys', 'kind': 'duplicate', 'key': 'privatekey', 'values': [], 'good': 'REDACTED-EXAMPLE-KEY', 'fix': 'One PrivateKey per interface; never share keys between devices.'}, {'id': 'weak-note-comment', 'title': 'Comment suggests a shared/default key', 'severity': 'high', 'category': 'keys', 'kind': 'contains', 'key': 'comment', 'values': ['default key', 'shared key', 'same key'], 'good': '', 'fix': 'Generate a unique key pair per device.'}, {'id': 'ipv6-no-allowed', 'title': 'IPv6 address but no IPv6 AllowedIPs', 'severity': 'medium', 'category': 'routing', 'kind': 'missing', 'key': 'allowedips', 'values': [], 'good': '10.8.0.2/32, fd00::2/128', 'fix': 'Cover IPv6 in AllowedIPs or disable IPv6 to avoid leaks.'}, {'id': 'killswitch-missing', 'title': 'No kill-switch enabled', 'severity': 'low', 'category': 'routing', 'kind': 'eq', 'key': 'killswitch_enabled', 'values': ['no', 'false'], 'good': 'yes', 'fix': 'Add a kill-switch so traffic cannot leak outside the tunnel.'}, {'id': 'preshared-shared', 'title': 'Same PresharedKey reused', 'severity': 'medium', 'category': 'keys', 'kind': 'duplicate', 'key': 'presharedkey', 'values': [], 'good': 'REDACTED-EXAMPLE-PSK', 'fix': 'Use a unique PresharedKey per peer pair.'}, {'id': 'endpoint-dynamic', 'title': 'Endpoint is a dynamic-DNS name', 'severity': 'info', 'category': 'network', 'kind': 'contains', 'key': 'endpoint', 'values': ['duckdns', 'no-ip', 'ddns'], 'good': 'vpn.example.com:51821', 'fix': 'Dynamic DNS is fine; monitor for hijack and keep DNS account MFA on.'}, {'id': 'allowedips-empty', 'title': 'AllowedIPs empty', 'severity': 'high', 'category': 'routing', 'kind': 'missing_or_empty', 'key': 'allowedips', 'values': [], 'good': '10.8.0.2/32', 'fix': 'AllowedIPs decides cryptokey routing; never leave it empty.'}, {'id': 'address-duplicate', 'title': 'Duplicate Address lines', 'severity': 'medium', 'category': 'routing', 'kind': 'duplicate', 'key': 'address', 'values': [], 'good': '10.8.0.1/24', 'fix': 'One Address assignment per interface (comma-separate extras).'}, {'id': 'mtu-low', 'title': 'MTU very low', 'severity': 'low', 'category': 'network', 'kind': 'lt', 'key': 'mtu', 'values': ['1000'], 'good': '1420', 'fix': 'Very low MTU hurts throughput; check path MTU.'}, {'id': 'keepalive-zero', 'title': 'PersistentKeepalive=0 behind NAT', 'severity': 'info', 'category': 'network', 'kind': 'eq', 'key': 'persistentkeepalive', 'values': ['0'], 'good': '25', 'fix': 'Use 25 if the client is behind NAT.'}, {'id': 'dns-single', 'title': 'Only one DNS resolver', 'severity': 'info', 'category': 'routing', 'kind': 'notin_contains', 'key': 'dns', 'values': [','], 'good': '10.8.0.1, 10.8.0.2', 'fix': 'Two tunnel resolvers avoid a single point of failure.'}, {'id': 'preup-shell', 'title': 'PreUp runs shell commands', 'severity': 'medium', 'category': 'ops', 'kind': 'present', 'key': 'preup', 'values': [], 'good': '', 'fix': 'Review PreUp commands; they run as root.'}]

def norm_key(k):
    return re.sub(r"[^a-z0-9.]","",k.strip().lower().replace("_","-").replace("-","_")) if False else k.strip().lower().replace("-","_")
# canonical: lower-case, '-' -> '_', keep dots for dotted keys
def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|presharedkey|secret|cookie|token)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    """Return dict canon_key -> list of raw values (strings)."""
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}

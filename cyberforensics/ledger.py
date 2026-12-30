"""Hash-linked custody records and independently verifiable case reports."""
import base64
import binascii
import hashlib
import json
from datetime import datetime, timezone
from .db import utc, rows, audit

MAX_FILE=8*1024*1024
MAX_STORAGE=100*1024*1024
GENESIS="0"*64
FIELDS=("case_id","seq","timestamp","actor","action","evidence_id","details","previous_hash")
EVIDENCE_FIELDS=("id","case_id","filename","sha256","size","source","custodian","notes","acquired_at","registered_by","registered_at")
def sha(data): return hashlib.sha256(data).hexdigest()
def canonical(obj): return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def text(v,label,maxlen=200,required=True):
    if not isinstance(v,str) or len(v)>maxlen or (required and not v.strip()):
        raise ValueError("Invalid "+label)
    return v.strip()

def time_value(x):
    if not isinstance(x,str): raise ValueError("Acquisition timestamp required")
    try:
        dt=datetime.fromisoformat(x.replace("Z","+00:00"))
        if dt.tzinfo is None: raise ValueError()
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (ValueError,OverflowError): raise ValueError("Use an ISO timestamp with timezone")

def append(c,case_id,actor,action,evidence_id=None,details=None):
    prev=c.execute("SELECT seq,entry_hash FROM journal WHERE case_id=? ORDER BY seq DESC LIMIT 1",(case_id,)).fetchone()
    entry={"case_id":case_id,"seq":prev["seq"]+1 if prev else 1,"timestamp":utc(),"actor":actor,"action":action,
           "evidence_id":evidence_id,"details":details or {},"previous_hash":prev["entry_hash"] if prev else GENESIS}
    digest=sha(canonical(entry))
    c.execute("INSERT INTO journal(case_id,seq,timestamp,actor,action,evidence_id,details,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?)",
              (case_id,entry["seq"],entry["timestamp"],actor,action,evidence_id,canonical(entry["details"]).decode(),entry["previous_hash"],digest))
    return digest

def journal(c,cid):
    result=rows(c,"SELECT "+",".join(FIELDS)+",entry_hash FROM journal WHERE case_id=? ORDER BY seq",(cid,))
    for r in result:r["details"]=json.loads(r["details"])
    return result

def metadata(c,cid):
    return rows(c,"SELECT "+",".join(EVIDENCE_FIELDS)+" FROM evidence WHERE case_id=? ORDER BY id",(cid,))

def current_holder(c,e):
    r=c.execute("SELECT details FROM journal WHERE evidence_id=? AND action='transfer' ORDER BY seq DESC LIMIT 1",(e["id"],)).fetchone()
    return json.loads(r["details"])["to"] if r else e["custodian"]

def store(c,cid,actor,d):
    name=text(d.get("filename"),"filename",200)
    if name in (".","..") or any(ch in name for ch in "/\\\x00") or any(ord(ch)<32 or ord(ch)==127 for ch in name):
        raise ValueError("Use a filename without paths or control characters")
    raw=d.get("base64")
    if not isinstance(raw,str) or len(raw)>((MAX_FILE+2)//3)*4:
        raise ValueError("Evidence exceeds 8 MiB")
    try: data=base64.b64decode(raw,validate=True)
    except (ValueError,binascii.Error): raise ValueError("Invalid base64 payload")
    if len(data)>MAX_FILE: raise ValueError("Evidence exceeds 8 MiB")
    if c.execute("SELECT COALESCE(SUM(size),0) FROM evidence").fetchone()[0]+len(data)>MAX_STORAGE:
        raise ValueError("Workspace evidence capacity exceeded (100 MiB)")
    acquired=time_value(d.get("acquired_at"))
    vals=(cid,name,sha(data),len(data),data,text(d.get("source"),"source",300),text(d.get("custodian"),"custodian",120),
          text(d.get("notes",""),"notes",3000,False),acquired,actor,utc())
    eid=c.execute("INSERT INTO evidence(case_id,filename,sha256,size,content,source,custodian,notes,acquired_at,registered_by,registered_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",vals).lastrowid
    e=dict(c.execute("SELECT "+",".join(EVIDENCE_FIELDS)+" FROM evidence WHERE id=?",(eid,)).fetchone())
    append(c,cid,actor,"registered",eid,e)
    audit(c,actor,"evidence_register",f"Case {cid}, evidence {eid}")
    return e

def integrity(c,e):
    r=c.execute("SELECT content FROM evidence WHERE id=?",(e["id"],)).fetchone()
    return len(r["content"])==e["size"] and sha(r["content"])==e["sha256"]

def verify_report(report):
    """Validate canonical entries, links, metadata and final head; no trust anchor implied."""
    errors=[]
    if not isinstance(report,dict) or report.get("format")!="cyberforensics-case-v1":
        return ["Unknown report format"]
    try:
        case=report["case"];cid=case["id"];entries=report["journal"];evidence=report["evidence"]
        previous=GENESIS;expected=1;registered={};holders={};status=None;created=None
        if not isinstance(entries,list) or not entries: return ["Journal missing"]
        for entry in entries:
            if entry["case_id"]!=cid or entry["seq"]!=expected or entry["previous_hash"]!=previous:
                errors.append(f"Sequence/link mismatch at {expected}")
            hashed=sha(canonical({k:entry[k] for k in FIELDS}))
            if entry["entry_hash"]!=hashed:errors.append(f"Entry digest mismatch at {expected}")
            action=entry["action"];eid=entry["evidence_id"];d=entry["details"]
            if action=="case_created":
                if expected!=1 or created is not None:errors.append("Invalid case creation")
                created=d;status="open"
            elif action=="registered":
                if eid in registered or d["id"]!=eid or d["case_id"]!=cid:errors.append(f"Invalid receipt at {expected}")
                registered[eid]=d;holders[eid]=d["custodian"]
            elif action=="transfer":
                if eid not in holders or d["from"]!=holders.get(eid):errors.append(f"Invalid custody transition at {expected}")
                holders[eid]=d["to"]
            elif action=="case_status":
                if d["from"]!=status or d["to"] not in ("open","review","closed"):errors.append(f"Invalid status transition at {expected}")
                status=d["to"]
            elif action in ("verified","download"):
                if eid not in registered:errors.append(f"Unknown evidence at {expected}")
            elif action!="case_note": errors.append(f"Unknown action at {expected}")
            previous=entry["entry_hash"];expected+=1
        if previous!=report["head"]:errors.append("Final head mismatch")
        if created is None or any(created.get(k)!=case.get(k) for k in ("id","reference","title","lead","description","created_at")) or status!=case["status"]:
            errors.append("Case metadata/status mismatch")
        seen=set()
        for e in evidence:
            eid=e["id"];seen.add(eid)
            if eid not in registered or any(registered[eid].get(k)!=e.get(k) for k in EVIDENCE_FIELDS) or holders.get(eid)!=e.get("current_custodian"):
                errors.append(f"Evidence metadata/custody mismatch: {eid}")
        if seen!=set(registered) or len(seen)!=len(evidence):errors.append("Evidence manifest mismatch")
    except (TypeError,ValueError,KeyError,AttributeError,IndexError):errors.append("Malformed report")
    return errors

def report(c,cid,check_bytes=False):
    case=dict(c.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone())
    evidence=metadata(c,cid)
    for e in evidence:
        e["current_custodian"]=current_holder(c,e)
        if check_bytes:e["stored_integrity"]=integrity(c,e)
    entries=journal(c,cid)
    r={"format":"cyberforensics-case-v1","generated_at":utc(),"case":case,"evidence":evidence,"journal":entries,"head":entries[-1]["entry_hash"] if entries else GENESIS}
    r["ledger_errors"]=verify_report(r)
    return r

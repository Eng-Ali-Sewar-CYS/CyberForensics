"""Local HTTP application. See the deployment limitations in README."""
import json
import logging
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from .db import connect, utc, hash_password, verify_password, hash_secret, audit, rows
from .ledger import append, store, integrity, report, text as valid_text, MAX_STORAGE, sha

STATIC = Path(__file__).parent / "static"
MAX_BODY = 12 * 1024 * 1024
SESSION_SECONDS = 8 * 3600
DUMMY_HASH = hash_password(secrets.token_urlsafe(24))
USERNAME = re.compile(r"^[a-zA-Z0-9_.-]{3,40}$")
log = logging.getLogger("cyberforensics")

class APIError(Exception):
    def __init__(self,status,message):
        self.status,self.message=status,message

def require(value,message,status=400):
    if not value:
        raise APIError(status,message)

def text(value,label,maximum,minimum=1):
    require(isinstance(value,str) and minimum<=len(value.strip())<=maximum,f"Invalid {label}")
    return value.strip()

def password_value(value):
    require(isinstance(value,str) and 12<=len(value)<=128,"Password must be 12–128 characters")
    return value

def user_list(c):
    return rows(c,"SELECT id,username,role,created_at FROM users ORDER BY username")

def create_handler(db_path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberForensics"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self,fmt,*args):
            pass

        def send(self,status,body,content_type="application/json; charset=utf-8",extra=None):
            if isinstance(body,dict) or isinstance(body,list):
                body=json.dumps(body,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            for k,v in (extra or {}).items():
                self.send_header(k,v)
            self.end_headers()
            self.wfile.write(body)

        def body(self):
            require(self.headers.get_content_type()=="application/json","JSON content type required",415)
            try:
                length=int(self.headers.get("Content-Length","0"))
            except ValueError:
                raise APIError(400,"Invalid Content-Length")
            require(0<length<=MAX_BODY,"Invalid request body size",413)
            try:
                data=json.loads(self.rfile.read(length))
            except (ValueError,UnicodeError):
                raise APIError(400,"Invalid JSON")
            require(isinstance(data,dict),"JSON object required")
            return data

        def session(self,c):
            try:
                jar=cookies.SimpleCookie()
                jar.load(self.headers.get("Cookie",""))
                session=jar["cyberforensics_session"].value
            except (KeyError,cookies.CookieError):
                return None
            return c.execute("""SELECT u.id,u.username,u.role,s.csrf,s.signature
                FROM sessions s JOIN users u ON s.user_id=u.id
                WHERE s.signature=? AND s.expires>?""",(hash_secret(session),int(time.time()))).fetchone()

        def login(self,c,data):
            username=text(data.get("username"),"username",40)
            pw=data.get("password")
            require(isinstance(pw,str) and len(pw)<=128,"Invalid credentials",401)
            now=int(time.time())
            ip=self.client_address[0]
            c.execute("DELETE FROM login_attempts WHERE ts<?",(now-86400,))
            n=c.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND ts>?",(ip,now-600)).fetchone()[0]
            require(n<5,"Too many attempts. Try again later.",429)
            u=c.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
            valid=verify_password(pw,u["password"] if u else DUMMY_HASH)
            if not u or not valid:
                c.execute("INSERT INTO login_attempts(ip,ts) VALUES(?,?)",(ip,now))
                audit(c,"anonymous","login_failed","Failed sign-in attempt")
                c.commit()
                raise APIError(401,"Invalid credentials")
            c.execute("DELETE FROM login_attempts WHERE ip=?",(ip,))
            c.execute("DELETE FROM sessions WHERE expires<=?",(now,))
            token=secrets.token_urlsafe(32)
            csrf=secrets.token_urlsafe(24)
            c.execute("INSERT INTO sessions(signature,user_id,csrf,expires) VALUES(?,?,?,?)",
                      (hash_secret(token),u["id"],csrf,now+SESSION_SECONDS))
            audit(c,u["username"],"login","Session created")
            return {"username":u["username"],"role":u["role"],"csrf":csrf}, {
                "Set-Cookie":f"cyberforensics_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}"}

        def dispatch(self,c,path,query,method):
            if path=="/api/login" and method=="POST": return self.login(c,self.body())
            u=self.session(c);require(u,"Sign-in required",401)
            actor=u["username"];admin=u["role"]=="admin"
            if method=="POST":
                require(secrets.compare_digest(self.headers.get("X-CSRF-Token",""),u["csrf"]),"Invalid CSRF token",403)
            if path=="/api/me" and method=="GET":
                return {k:u[k] for k in ("username","role","csrf")},{}
            if path=="/api/logout" and method=="POST":
                c.execute("DELETE FROM sessions WHERE signature=?",(u["signature"],))
                audit(c,actor,"logout","Session ended")
                return {"ok":True},{"Set-Cookie":"cyberforensics_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"}
            if method=="GET":
                if path=="/api/overview":
                    counts={r["status"]:r["n"] for r in c.execute("SELECT status,count(*) n FROM cases GROUP BY status")}
                    return {"counts":counts,"evidence":c.execute("SELECT count(*) FROM evidence").fetchone()[0],
                            "bytes":c.execute("SELECT coalesce(sum(size),0) FROM evidence").fetchone()[0],
                            "capacity":MAX_STORAGE,"entries":c.execute("SELECT count(*) FROM journal").fetchone()[0],
                            "recent":rows(c,"SELECT * FROM cases ORDER BY id DESC LIMIT 10")},{}
                if path=="/api/cases":
                    return rows(c,"SELECT c.*, (SELECT count(*) FROM evidence WHERE case_id=c.id) AS evidence_count FROM cases c ORDER BY c.id DESC"),{}
                m=re.fullmatch(r"/api/cases/(\d+)(/report)?",path)
                if m:
                    cid=int(m.group(1));require(c.execute("SELECT id FROM cases WHERE id=?",(cid,)).fetchone(),"Case not found",404)
                    result=report(c,cid,check_bytes=bool(m.group(2)))
                    return result,({"Content-Disposition":f"attachment; filename=case-report-{cid}.json"} if m.group(2) else {})
                if path=="/api/users":
                    require(admin,"Admin required",403);return user_list(c),{}
                if path=="/api/audit":
                    require(admin,"Admin required",403);return rows(c,"SELECT * FROM audit ORDER BY id DESC LIMIT 500"),{}
                raise APIError(404,"Not found")
            require(u["role"] in ("admin","analyst"),"Analyst or admin required",403)
            data=self.body()
            if path=="/api/cases":
                ref=valid_text(data.get("reference"),"reference",100);title=valid_text(data.get("title"),"title",200)
                lead=valid_text(data.get("lead"),"lead",120);description=valid_text(data.get("description",""),"description",3000,False)
                cid=c.execute("INSERT INTO cases(reference,title,lead,description,created_at) VALUES(?,?,?,?,?)",(ref,title,lead,description,utc())).lastrowid
                info=dict(c.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone())
                append(c,cid,actor,"case_created",details=info);audit(c,actor,"case_create",f"Case {cid}")
                return {"id":cid},{}
            m=re.fullmatch(r"/api/cases/(\d+)/(evidence|note|status|verify)",path)
            if m:
                cid=int(m.group(1));action=m.group(2)
                case=c.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone();require(case,"Case not found",404)
                if action=="verify":
                    r=report(c,cid,True);return {"valid":not r["ledger_errors"] and all(e["stored_integrity"] for e in r["evidence"]),"errors":r["ledger_errors"],"evidence":[{"id":e["id"],"valid":e["stored_integrity"]} for e in r["evidence"]],"head":r["head"]},{}
                if action=="status":
                    status=data.get("status");require(status in ("open","review","closed") and status!=case["status"],"Invalid or unchanged status")
                    require(admin or (status!="closed" and case["status"]!="closed"),"Admin required to close or reopen",403)
                    note=valid_text(data.get("note"),"reason",2000)
                    if status=="closed":
                        r=report(c,cid,True);require(not r["ledger_errors"] and all(e["stored_integrity"] for e in r["evidence"]),"Integrity check failed",409)
                    c.execute("UPDATE cases SET status=? WHERE id=?",(status,cid))
                    append(c,cid,actor,"case_status",details={"from":case["status"],"to":status,"note":note})
                    audit(c,actor,"case_status",f"Case {cid}: {status}");return {"ok":True},{}
                require(case["status"]!="closed","Case is closed",409)
                if action=="evidence": return store(c,cid,actor,data),{}
                append(c,cid,actor,"case_note",details={"note":valid_text(data.get("note"),"note",3000)})
                audit(c,actor,"case_note",f"Case {cid}");return {"ok":True},{}
            m=re.fullmatch(r"/api/evidence/(\d+)/(transfer|verify|download)",path)
            if m:
                eid=int(m.group(1));action=m.group(2)
                e=c.execute("SELECT id,case_id,sha256,size,custodian FROM evidence WHERE id=?",(eid,)).fetchone()
                require(e,"Evidence not found",404);cid=e["case_id"]
                from .ledger import current_holder
                if action=="transfer":
                    require(c.execute("SELECT status FROM cases WHERE id=?",(cid,)).fetchone()[0]!="closed","Case is closed",409)
                    holder=current_holder(c,e);new=valid_text(data.get("to"),"recipient",120)
                    require(new!=holder,"Recipient must differ")
                    append(c,cid,actor,"transfer",eid,{"from":holder,"to":new,"note":valid_text(data.get("note"),"reason",2000)})
                    audit(c,actor,"evidence_transfer",f"Evidence {eid}");return {"ok":True},{}
                valid=integrity(c,e)
                if action=="verify":
                    append(c,cid,actor,"verified",eid,{"valid":valid,"sha256":e["sha256"]})
                    audit(c,actor,"evidence_verify",f"Evidence {eid}: {valid}")
                    return {"valid":valid,"sha256":e["sha256"]},{}
                require(valid,"Evidence integrity failure; download blocked",409)
                reason=valid_text(data.get("note"),"download reason",2000)
                b=c.execute("SELECT content FROM evidence WHERE id=?",(eid,)).fetchone()[0]
                append(c,cid,actor,"download",eid,{"note":reason,"sha256":e["sha256"]})
                audit(c,actor,"evidence_download",f"Evidence {eid}")
                return b,{"Content-Disposition":f"attachment; filename=evidence-{eid}.evidence"}
            if path=="/api/users":
                require(admin,"Admin required",403)
                username=text(data.get("username"),"username",40);require(USERNAME.fullmatch(username),"Use 3–40 letters, digits, . _ -")
                role=data.get("role");require(role in ("admin","analyst","viewer"),"Invalid role")
                password=password_value(data.get("password"))
                c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",(username,hash_password(password),role,utc()))
                audit(c,actor,"user_create",f"Created {username} as {role}");return {"ok":True},{}
            raise APIError(404,"Not found")

        def handle_api(self,method):
            parts=urlsplit(self.path)
            c=connect(db_path)
            try:
                # Serialize writes, including rule evaluation, to avoid inconsistent counts.
                if method=="POST":
                    c.execute("BEGIN IMMEDIATE")
                else:
                    c.execute("BEGIN")
                result,headers=self.dispatch(c,parts.path,parse_qs(parts.query),method)
                c.commit()
                self.send(200,result,content_type="application/octet-stream" if isinstance(result,bytes) else "application/json; charset=utf-8",extra=headers)
            except APIError as err:
                c.rollback()
                self.send(err.status,{"error":err.message})
            except ValueError as err:
                c.rollback()
                self.send(400,{"error":str(err)})
            except sqlite3.IntegrityError:
                c.rollback()
                self.send(409,{"error":"Record already exists or conflicts"})
            except Exception:
                c.rollback()
                log.exception("Request failed")
                self.send(500,{"error":"Internal server error"})
            finally:
                c.close()

        def local_host(self):
            # Prevent DNS rebinding against the loopback-only workspace.
            allowed = ("127.0.0.1", f"127.0.0.1:{self.server.server_port}")
            if self.headers.get("Host", "") not in allowed:
                self.send(403, {"error": "Use the loopback address 127.0.0.1"})
                return False
            origin = self.headers.get("Origin")
            if origin and origin != f"http://127.0.0.1:{self.server.server_port}":
                self.send(403, {"error": "Invalid origin"})
                return False
            return True

        def do_GET(self):
            if not self.local_host():
                return
            path=urlsplit(self.path).path
            if path.startswith("/api/"):
                return self.handle_api("GET")
            files={"/":("index.html","text/html; charset=utf-8"),
                   "/style.css":("style.css","text/css; charset=utf-8"),
                   "/app.js":("app.js","text/javascript; charset=utf-8")}
            if path not in files:
                return self.send(404,{"error":"Not found"})
            name,media=files[path]
            self.send(200,(STATIC/name).read_bytes(),media)

        def do_POST(self):
            if not self.local_host():
                return
            if not urlsplit(self.path).path.startswith("/api/"):
                return self.send(404,{"error":"Not found"})
            return self.handle_api("POST")
    return Handler

def make_server(path,port):
    return ThreadingHTTPServer(("127.0.0.1",port),create_handler(path))

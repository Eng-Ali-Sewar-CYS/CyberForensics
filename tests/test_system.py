import base64,copy,hashlib,http.client,json,sqlite3,tempfile,threading,unittest
from pathlib import Path
from cyberforensics.db import init,connect,hash_password,utc
from cyberforensics.server import make_server
from cyberforensics.ledger import verify_report

class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.path=Path(cls.tmp.name)/"test.db";init(cls.path)
        c=connect(cls.path)
        for user,role in (("admin","admin"),("analyst","analyst"),("viewer","viewer")):
            c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",(user,hash_password("test-only-password"),role,utc()))
        c.commit();c.close();cls.server=make_server(cls.path,0)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.tmp.cleanup()
    def req(self,method,path,body=None,h=None):
        headers=dict(h or {})
        if body is not None:headers["Content-Type"]="application/json";body=json.dumps(body)
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=10)
        try:
            c.request(method,path,body,headers);r=c.getresponse();raw=r.read()
            return r.status,json.loads(raw) if r.getheader("Content-Type","").startswith("application/json") else raw,dict(r.getheaders())
        finally:c.close()
    def login(self,user="admin"):
        s,d,h=self.req("POST","/api/login",{"username":user,"password":"test-only-password"});self.assertEqual(s,200)
        return {"Cookie":h["Set-Cookie"].split(";")[0],"X-CSRF-Token":d["csrf"]}
    def case(self,h,ref):
        s,r,_=self.req("POST","/api/cases",{"reference":ref,"title":"Synthetic case","lead":"Test analyst","description":"Training only"},h);self.assertEqual(s,200)
        return r["id"]
    def data(self,content=b"test evidence"):
        return {"filename":"test.txt","base64":base64.b64encode(content).decode(),"source":"Lab","custodian":"Original","notes":"Synthetic","acquired_at":utc()}
    def evidence(self,h,cid,data=None):
        s,r,_=self.req("POST",f"/api/cases/{cid}/evidence",data or self.data(),h);self.assertEqual(s,200);return r
    def test_workflow(self):
        h=self.login();cid=self.case(h,"WORKFLOW");raw=b"arbitrary bytes\x00\xff";e=self.evidence(h,cid,self.data(raw));eid=e["id"]
        self.assertEqual(e["sha256"],hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.req("POST",f"/api/evidence/{eid}/transfer",{"to":"Second","note":"Lab handoff"},h)[0],200)
        self.assertTrue(self.req("POST",f"/api/evidence/{eid}/verify",{},h)[1]["valid"])
        s,b,headers=self.req("POST",f"/api/evidence/{eid}/download",{"note":"Authorized copy"},h)
        self.assertEqual((s,b),(200,raw));self.assertIn("attachment",headers["Content-Disposition"])
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/note",{"note":"Reviewed"},h)[0],200)
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/status",{"status":"review","note":"Reviewed"},h)[0],200)
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/status",{"status":"closed","note":"Verified"},h)[0],200)
        r=self.req("GET",f"/api/cases/{cid}/report",h=h)[1]
        self.assertEqual(verify_report(r),[]);self.assertEqual(r["evidence"][0]["current_custodian"],"Second")
        self.assertTrue(r["evidence"][0]["stored_integrity"])
        self.assertTrue(self.req("POST",f"/api/cases/{cid}/verify",{},h)[1]["valid"])
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/note",{"note":"Closed"},h)[0],409)
    def test_validation_and_dedup(self):
        h=self.login();cid=self.case(h,"VALIDATION");d=self.data()
        for invalid in (dict(d,filename="../x"),dict(d,filename="a\\b"),dict(d,base64="!"),dict(d,acquired_at="2025-01-01")):
            self.assertEqual(self.req("POST",f"/api/cases/{cid}/evidence",invalid,h)[0],400)
        self.evidence(h,cid,d);self.assertEqual(self.req("POST",f"/api/cases/{cid}/evidence",d,h)[0],409)
        self.assertEqual(len(self.req("GET",f"/api/cases/{cid}",h=h)[1]["evidence"]),1)
    def test_roles(self):
        h=self.login();cid=self.case(h,"ROLES");eid=self.evidence(h,cid)["id"];v=self.login("viewer");a=self.login("analyst")
        self.assertEqual(self.req("GET","/api/cases")[0],401)
        self.assertEqual(self.req("GET",f"/api/cases/{cid}",h=v)[0],200)
        self.assertEqual(self.req("POST",f"/api/evidence/{eid}/download",{"note":"No"},v)[0],403)
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/status",{"status":"closed","note":"No"},a)[0],403)
        self.assertEqual(self.req("POST",f"/api/cases/{cid}/note",{"note":"No"},{"Cookie":h["Cookie"]})[0],403)
        self.assertEqual(self.req("GET","/api/audit",h=v)[0],403)
    def test_tamper_and_append_only(self):
        h=self.login();cid=self.case(h,"TAMPER");eid=self.evidence(h,cid)["id"];r=self.req("GET",f"/api/cases/{cid}/report",h=h)[1]
        for mutate in (lambda x:x["journal"][0]["details"].update(title="changed"),lambda x:x["evidence"][0].update(size=999),lambda x:x.update(head="0"*64),lambda x:x["journal"].pop()):
            bad=copy.deepcopy(r);mutate(bad);self.assertTrue(verify_report(bad))
        c=connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):c.execute("UPDATE evidence SET content=? WHERE id=?",(b"changed",eid))
            with self.assertRaises(sqlite3.IntegrityError):c.execute("DELETE FROM journal WHERE case_id=?",(cid,))
        finally:c.close()
    def test_security_headers(self):
        s,r,h=self.req("GET","/");self.assertEqual(s,200);self.assertIn(b"CyberForensics",r);self.assertIn("Content-Security-Policy",h)
        self.assertEqual(self.req("GET","/",h={"Host":"example.org"})[0],403)
        self.assertEqual(self.req("POST","/api/login",{},{"Origin":"http://example.org"})[0],403)
    def test_custody_and_case_head(self):
        h=self.login();cid=self.case(h,"HEAD");e=self.evidence(h,cid)
        before=self.req("GET",f"/api/cases/{cid}",h=h)[1]["head"]
        self.assertEqual(self.req("POST",f"/api/evidence/{e['id']}/transfer",{"to":"Original","note":"Same"},h)[0],400)
        self.assertEqual(self.req("POST",f"/api/evidence/{e['id']}/transfer",{"to":"Receiver","note":"Handoff"},h)[0],200)
        after=self.req("GET",f"/api/cases/{cid}",h=h)[1]
        self.assertNotEqual(before,after["head"]);self.assertFalse(verify_report(after))
    def test_manifest_no_raw_bytes(self):
        h=self.login();cid=self.case(h,"PRIVACY");self.evidence(h,cid,self.data(b"private content"))
        report=self.req("GET",f"/api/cases/{cid}/report",h=h)[1]
        self.assertNotIn("content",report["evidence"][0]);self.assertNotIn("base64",report["evidence"][0])
        self.assertNotIn("private content",json.dumps(report))
if __name__=="__main__":unittest.main()

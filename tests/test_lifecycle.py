import contextlib
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import core
import web

class FakeCF:
    def __init__(self):
        self.data={}
        self.calls=[]
        self.next=1
        self.lose=False
        self.block=False

    def inventory(self,zone):
        return list(self.data.setdefault(zone,{}).values())

    def batch(self,zone,ops):
        if self.block: raise core.Deferred("Rate limit simulado")
        self.calls.append((zone,{k:len(v) for k,v in ops.items()}))
        data=self.data.setdefault(zone,{})
        result={}
        for action,rows in ops.items():
            result[action]=[]
            for row in rows:
                if action=="posts":
                    rid=f"{self.next:032x}"
                    self.next+=1
                    remote=dict(row,id=rid)
                    data[rid]=remote
                    result[action].append(remote)
                else:
                    result[action].append(data.pop(row["id"]))
        if self.lose:
            self.lose=False
            raise RuntimeError("Resposta perdida depois de operação concluída")
        return result

class FakeXUI:
    def __init__(self):
        self.domains={}
        self.calls=[]
        self.fail=False

    def apply(self,sid,add=(),remove=()):
        if self.fail: raise RuntimeError("XUI indisponível")
        self.calls.append((sid,list(add),list(remove)))
        self.domains[sid]=core.merge_domains(self.domains.get(sid,["manual.example.com"]),add,remove)

class TestLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_patch=patch.object(core,"DATA",Path(self.tmp.name))
        self.data_patch.start()
        self.addCleanup(self.data_patch.stop)
        self.clock=1000000
        self.time_patch=patch.object(core,"now",lambda:self.clock)
        self.time_patch.start()
        self.addCleanup(self.time_patch.stop)
        core.initialize()
        self.c=core.db()
        self.addCleanup(self.c.close)
        self.c.execute("INSERT INTO accounts(name,token,host,port,dbname,dbuser,dbpass,main_id,sync) VALUES(?,?,?,?,?,?,?,?,0)",
                       ("test",core.encrypt("testtoken"),"localhost",3306,"xui","user",core.encrypt("secret"),1))
        for i in range(5):
            self.c.execute("INSERT INTO zones(account,id,name) VALUES(1,?,?)",(f"{i+100:032x}",f"zone{i}.example.com"))
        self.cf=FakeCF()
        self.xui=FakeXUI()

    def lb(self,sid,minutes=30,quantity=2,selected=None):
        self.c.execute("INSERT INTO lbs(account,sid,name,ip,minutes,quantity,selected) VALUES(1,?,?,?,?,?,?)",
                       (sid,f"LB {sid}","192.0.2.10",minutes,quantity,json.dumps(selected or [])))

    def cycle(self):
        with contextlib.redirect_stdout(io.StringIO()):
            core.tick(self.c,lambda *_:self.cf,lambda *_:self.xui)

    def counts(self,state):
        return self.c.execute("SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation WHERE g.state=?",(state,)).fetchone()[0]

    def remote_count(self): return sum(len(x) for x in self.cf.data.values())

    def test_160_records_batch_create_and_grace(self):
        for sid in range(2,18): self.lb(sid)
        self.cycle()
        self.assertEqual(self.counts("active"),160)
        self.assertEqual(self.remote_count(),160)
        self.assertEqual([n for _,ops in self.cf.calls for n in ops.values()],[32]*5)
        self.clock+=30*60
        self.cycle()
        self.assertEqual(self.counts("active"),160)
        self.assertEqual(self.counts("grace"),160)
        self.assertEqual(self.remote_count(),320)
        self.clock+=1799
        self.cycle()
        self.assertEqual(self.remote_count(),320)
        # User manually deletes one old record. Only the other 159 go in DELETE.
        old=self.c.execute("SELECT r.* FROM records r JOIN generations g ON r.generation=g.id WHERE g.state='grace' LIMIT 1").fetchone()
        self.cf.data[old["zone"]].pop(old["remote_id"])
        self.clock+=1
        self.c.execute("UPDATE lbs SET minutes=0")
        self.cycle()
        self.assertEqual(self.counts("active"),160)
        self.assertEqual(self.counts("deleted"),160)
        self.assertEqual(self.remote_count(),160)
        self.assertEqual(sum(ops.get("deletes",0) for _,ops in self.cf.calls),159)
        self.assertEqual(sum(1 for _,_,remove in self.xui.calls if remove),16)
        for domains in self.xui.domains.values():
            self.assertEqual(len(domains),11)
            self.assertIn("manual.example.com",domains)

    def test_subset_and_all_tokens(self):
        self.lb(2,selected=[f"{100:032x}",f"{102:032x}"])
        self.lb(3)
        self.cycle()
        self.assertEqual(self.counts("active"),14)
        self.assertEqual(len(self.xui.domains[2]),5)
        self.assertEqual(len(self.xui.domains[3]),11)

    def test_lost_response_no_duplicate(self):
        self.lb(2)
        self.cf.lose=True
        self.cycle()
        self.assertEqual(self.counts("active"),0)
        self.assertEqual(self.counts("building"),10)
        self.assertEqual(self.remote_count(),2)
        self.clock+=61
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.remote_count(),10)
        self.assertEqual(sum(ops.get("posts",0) for _,ops in self.cf.calls),10)

    def test_xui_failure_keeps_old_active(self):
        self.lb(2)
        self.cycle()
        self.clock+=1800
        self.xui.fail=True
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.counts("building"),10)
        self.assertEqual(self.counts("grace"),0)
        self.clock+=61
        self.xui.fail=False
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.counts("grace"),10)
        self.assertEqual(self.remote_count(),20)

    def test_deferred_resumes_and_never_retires_early(self):
        self.lb(2,minutes=5)
        self.cf.block=True
        self.cycle()
        self.assertEqual(self.counts("building"),10)
        self.assertEqual(self.remote_count(),0)
        self.cf.block=False
        self.cycle()
        self.clock+=300
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.counts("grace"),10)
        self.assertEqual(self.remote_count(),20)

    def test_429_honors_retry_after(self):
        a=self.c.execute("SELECT * FROM accounts").fetchone()
        cf=core.Cloudflare(self.c,a)
        err=urllib.error.HTTPError("https://api.cloudflare.com/client/v4/zones",429,"Too Many Requests",
                                  {"Retry-After":"300","Ratelimit":'"default";r=0;t=300'},io.BytesIO(b'{}'))
        with patch("urllib.request.urlopen",side_effect=err) as network:
            with self.assertRaises(core.Deferred): cf.call("GET","/zones")
            self.assertEqual(int(core.meta(self.c,"resume_at")),self.clock+305)
            with self.assertRaises(core.Deferred): cf.call("GET","/zones")
            self.assertEqual(network.call_count,1)

    def test_global_budget(self):
        a=self.c.execute("SELECT * FROM accounts").fetchone()
        self.c.executemany("INSERT INTO api_calls(at) VALUES(?)",[(self.clock,)]*core.LIMIT)
        cf=core.Cloudflare(self.c,a)
        with patch("urllib.request.urlopen") as network:
            with self.assertRaises(core.Deferred): cf.call("GET","/zones")
            self.assertEqual(int(core.meta(self.c,"resume_at")),self.clock+301)
            network.assert_not_called()

    def test_conflicting_dns_never_deleted(self):
        self.lb(2)
        self.cycle()
        self.clock+=1800
        self.cycle()
        r=self.c.execute("SELECT r.* FROM records r JOIN generations g ON g.id=r.generation WHERE g.state='grace' LIMIT 1").fetchone()
        self.cf.data[r["zone"]][r["remote_id"]]["comment"]="edited manually"
        self.c.execute("UPDATE lbs SET minutes=0")
        self.clock+=1800
        self.cycle()
        self.assertIn(r["remote_id"],self.cf.data[r["zone"]])
        self.assertEqual(self.counts("active"),10)

    def test_direct_access_allowlist(self):
        with patch.dict("os.environ",{"CF_LITE_ALLOWED_CLIENTS":"192.0.2.10/32,198.51.100.0/24"}):
            self.assertTrue(web.client_allowed({"REMOTE_ADDR":"192.0.2.10"}))
            self.assertTrue(web.client_allowed({"REMOTE_ADDR":"198.51.100.42"}))
            self.assertFalse(web.client_allowed({"REMOTE_ADDR":"203.0.113.42","HTTP_X_FORWARDED_FOR":"192.0.2.10"}))
            self.assertFalse(web.client_allowed({}))
            started=[]
            result=web.application({"REMOTE_ADDR":"203.0.113.42","HTTP_X_FORWARDED_FOR":"192.0.2.10"},
                                   lambda status,headers:started.append(status))
            self.assertEqual(started,["403 Forbidden"])
            self.assertIn("IP não autorizado",b"".join(result).decode())
        with patch.dict("os.environ",{"CF_LITE_ALLOWED_CLIENTS":"0.0.0.0/0"}):
            self.assertFalse(web.client_allowed({"REMOTE_ADDR":"192.0.2.10"}))
        with patch.dict("os.environ",{"CF_LITE_BIND":"0.0.0.0:9000","CF_LITE_ALLOWED_CLIENTS":""}):
            self.assertFalse(web.client_allowed({"REMOTE_ADDR":"192.0.2.10"}))

    def test_public_direct_requires_login(self):
        web.set_password(self.c,"long-test-password-123")
        with patch.dict("os.environ",{"CF_LITE_BIND":"0.0.0.0:9000","CF_LITE_ALLOWED_CLIENTS":"","CF_LITE_PUBLIC_ACCESS":"1"}):
            for ip in ("192.0.2.10","203.0.113.42"):
                self.assertTrue(web.client_allowed({"REMOTE_ADDR":ip}))
                started=[]
                result=web.application({"REMOTE_ADDR":ip,"PATH_INFO":"/","REQUEST_METHOD":"GET"},
                                       lambda status,headers:started.append(status))
                self.assertEqual(started,["200 OK"])
                self.assertIn("Entrar",b"".join(result).decode())
            started=[]
            result=web.application({"REMOTE_ADDR":"203.0.113.42","PATH_INFO":"/","REQUEST_METHOD":"POST",
                "CONTENT_LENGTH":"12","wsgi.input":io.BytesIO(b"action=force")},
                lambda status,headers:started.append(status))
            self.assertEqual(started,["403 Forbidden"])

    def test_web_login_csrf_and_settings(self):
        self.lb(2,minutes=0)
        web.set_password(self.c,"long-test-password-123")
        def wsgi(method="GET",body="",cookie=""):
            started=[]
            env={"PATH_INFO":"/","REQUEST_METHOD":method,"HTTP_COOKIE":cookie,
                 "CONTENT_LENGTH":str(len(body.encode())),"wsgi.input":io.BytesIO(body.encode())}
            content=b"".join(web.application(env,lambda status,headers:started.append((status,headers)))).decode()
            return started[0],content
        status,body=wsgi()
        self.assertEqual(status[0],"200 OK")
        self.assertIn("Entrar",body)
        from urllib.parse import urlencode
        nonce=web.ticket(self.c)
        status,_=wsgi("POST",urlencode({"action":"login","nonce":nonce,"password":"long-test-password-123"}))
        self.assertEqual(status[0],"303 See Other")
        session=next(v for k,v in status[1] if k=="Set-Cookie").split(";")[0]
        status,body=wsgi(cookie=session)
        self.assertIn("Ativos gerenciados",body)
        payload={"action":"save_lb","account":"1","sid":"2","minutes":"15","quantity":"2","grace":"30"}
        status,_=wsgi("POST",urlencode(payload),session)
        self.assertEqual(status[0],"403 Forbidden")
        payload["csrf"]=web.csrf(self.c,session.split("=",1)[1])
        status,body=wsgi("POST",urlencode(payload),session)
        self.assertIn("Configuração salva",body)
        self.assertEqual(self.c.execute("SELECT minutes FROM lbs").fetchone()[0],15)

if __name__=="__main__": unittest.main()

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
        self.fail_check=False
        self.denied=set()
        self.zone_list=[{"id":f"{i+100:032x}","name":f"zone{i}.example.com","status":"active"} for i in range(5)]

    def zones(self):
        if self.fail_check: raise core.CFError(403,[10000])
        return self.zone_list

    def check_dns(self,zone):
        if self.fail_check or zone in self.denied: raise core.CFError(403,[10000])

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
        self.fail_check=False
        self.servers=[]

    def list_servers(self):
        if self.fail_check: raise RuntimeError("XUI: teste de conexão falhou")
        return self.servers

    def apply(self,sid,add=(),remove=()):
        if self.fail: raise RuntimeError("XUI indisponível")
        self.calls.append((sid,list(add),list(remove)))
        self.domains[sid]=core.merge_domains(self.domains.get(sid,["manual.example.com"]),add,remove)
        return self.domains[sid]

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
        self.c.executemany("INSERT INTO connection_checks(account,service,status,message) VALUES(1,?,'ok','mock')",
                           [("cloudflare",),("xui",)])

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

    def test_connections_checked_independently(self):
        self.xui.servers=[{"id":1,"server_name":"MAIN","server_ip":"192.0.2.1","domain_name":"main.example.com"},
                          {"id":2,"server_name":"LB test","server_ip":"192.0.2.2","domain_name":"old.example.com"}]
        core.request_check(self.c,1)
        self.cf.fail_check=True
        self.cycle()
        statuses={r["service"]:r["status"] for r in self.c.execute("SELECT * FROM connection_checks")}
        self.assertEqual(statuses,{"cloudflare":"error","xui":"ok"})
        self.assertEqual([r["sid"] for r in self.c.execute("SELECT * FROM lbs")],[2])
        self.assertIn("old.example.com",self.c.execute("SELECT domains FROM lb_inventory").fetchone()[0])
        self.assertEqual(self.remote_count(),0)
        self.cf.fail_check=False
        self.clock+=61
        core.request_check(self.c,1,("cloudflare",))
        self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM connection_checks WHERE status='ok'").fetchone()[0],2)
        self.assertEqual(self.remote_count(),0)
        core.request_check(self.c,1,("cloudflare","xui"))
        core.setmeta(self.c,"resume_at",self.clock+300)
        # A Cloudflare cooldown must not prevent even a second XUI check.
        def defer(*args): raise core.Deferred("Rate limit test")
        with patch.object(self.cf,"zones",side_effect=defer):
            self.cycle()
        statuses={r["service"]:r["status"] for r in self.c.execute("SELECT * FROM connection_checks")}
        self.assertEqual(statuses,{"cloudflare":"waiting","xui":"ok"})

    def test_removed_zones_hidden_and_catalogue_pruned(self):
        self.lb(2,minutes=0)
        for i in range(5,205):
            self.c.execute("INSERT INTO zones(account,id,name) VALUES(1,?,?)",(f"{i+100:032x}",f"removed{i}.example.com"))
        core.request_check(self.c,1,("cloudflare",))
        self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM zones").fetchone()[0],5)
        html=web.dashboard(self.c,web.ticket(self.c),query={"view":["domains"]})
        self.assertIn("5 domínios disponíveis",html)
        self.assertNotIn("removed5.example.com",html)
        html=web.dashboard(self.c,web.ticket(self.c),query={"view":["lbs"],"a":["1"],"lb":["2"]})
        self.assertNotIn("removed5.example.com",html)
        self.assertEqual(html.count('name="zone"'),5)
        self.assertEqual(self.remote_count(),0)

    def test_periodic_sync_removes_zone_without_manual_request(self):
        self.lb(2,minutes=0)
        self.cycle()
        self.cf.zone_list=self.cf.zone_list[:2]
        self.clock+=core.ZONE_REFRESH-1
        self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM zones WHERE available=1").fetchone()[0],5)
        self.clock+=1
        self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM zones WHERE available=1").fetchone()[0],2)
        self.assertEqual(self.remote_count(),0)

    def test_zones_visible_but_dns_access_denied(self):
        self.lb(2,minutes=0)
        self.cf.denied={z["id"] for z in self.cf.zone_list[2:]}
        self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM zones WHERE available=1").fetchone()[0],2)
        self.assertIn("3 zona(s) sem acesso DNS",self.c.execute("SELECT message FROM connection_checks WHERE service='cloudflare'").fetchone()[0])
        web.post(self.c,{"action":["force"],"account":["1"],"sid":["2"]})
        self.cycle()
        self.assertEqual(self.counts("active"),4)
        self.assertEqual(set(z for z,_ in self.cf.calls),{z["id"] for z in self.cf.zone_list[:2]})

    def test_revoked_zone_preserves_old_records_and_explicit_selection(self):
        removed=self.cf.zone_list[-1]["id"]
        self.lb(2,minutes=0,selected=[removed])
        self.lb(3,minutes=0)
        web.post(self.c,{"action":["all"],"account":["1"]})
        self.cycle()
        self.assertEqual(self.counts("active"),12)
        self.cf.zone_list=self.cf.zone_list[:-1]
        core.request_check(self.c,1,("cloudflare",))
        self.cycle()
        self.assertEqual(self.c.execute("SELECT available FROM zones WHERE id=?",(removed,)).fetchone()[0],0)
        html=web.dashboard(self.c,web.ticket(self.c),query={"view":["lbs"],"a":["1"],"lb":["2"]})
        self.assertNotIn(f'name="zone" value="{removed}"',html)
        self.assertIn("seleção(ões) indisponível",html)
        with self.assertRaises(ValueError): web.post(self.c,{"action":["force"],"account":["1"],"sid":["2"]})
        web.post(self.c,{"action":["force"],"account":["1"],"sid":["3"]})
        self.cycle()
        self.clock+=1800
        self.cycle()
        self.assertEqual(len(self.cf.data[removed]),4)
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.counts("grace"),10)
        self.assertNotIn(removed,{z for z,ops in self.cf.calls if "deletes" in ops})

    def test_partial_sync_does_not_replace_catalogue(self):
        self.lb(2,minutes=0)
        self.cf.zone_list=self.cf.zone_list[:3]
        with patch.object(self.cf,"check_dns",side_effect=core.Deferred("wait")):
            self.cycle()
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM zones WHERE available=1").fetchone()[0],5)
        html=web.dashboard(self.c,web.ticket(self.c),query={"view":["domains"]})
        self.assertIn("lista anterior oculta",html)
        self.assertNotIn('name="zone"',html)
        self.assertEqual(self.remote_count(),0)

    def test_building_generation_outside_scope_not_published(self):
        self.lb(2,minutes=0)
        web.post(self.c,{"action":["force"],"account":["1"],"sid":["2"]})
        self.cf.lose=True
        self.cycle()
        self.assertEqual(self.counts("building"),10)
        self.cf.zone_list=self.cf.zone_list[:-1]
        core.request_check(self.c,1,("cloudflare",))
        self.clock+=61
        self.cycle()
        self.assertEqual(self.counts("active"),0)
        self.assertEqual(self.counts("building"),10)
        self.assertEqual(len(self.cf.calls),1)
        self.assertEqual(self.xui.calls,[])
        self.assertIn("fora do token",self.c.execute("SELECT error FROM lbs").fetchone()[0])

    def test_manual_create_rotate_retire_while_paused(self):
        self.lb(2,minutes=0)
        f={"action":["force"],"account":["1"],"sid":["2"]}
        web.post(self.c,f)
        web.post(self.c,f)
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.remote_count(),10)
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM manual_requests").fetchone()[0],0)
        self.clock+=1800
        self.cycle()
        self.assertEqual(self.remote_count(),10)
        web.post(self.c,f)
        self.cycle()
        self.assertEqual(self.counts("active"),10)
        self.assertEqual(self.counts("grace"),10)
        retire={"action":["retire"],"account":["1"],"sid":["2"]}
        with self.assertRaises(ValueError): web.post(self.c,retire)
        retire["confirm"]=["yes"]
        web.post(self.c,retire)
        self.assertEqual(self.counts("active"),0)
        self.assertEqual(self.counts("grace"),20)
        self.clock+=1799
        self.cycle()
        self.assertEqual(self.remote_count(),20)
        self.clock+=1
        self.cycle()
        self.assertEqual(self.remote_count(),0)
        self.assertEqual(self.xui.domains[2],["manual.example.com"])

    def test_account_save_without_worker_lock(self):
        web.set_password(self.c,"long-test-password-123")
        token=web.ticket(self.c)
        from urllib.parse import urlencode
        body=urlencode({"action":"add_account","csrf":web.csrf(self.c,token),"name":"Integration2",
            "token":"fake-token","host":"db.example.com","port":"3306","dbname":"xui","dbuser":"demo","dbpass":"demo-pass","main_id":"1"}).encode()
        started=[]
        with core.lock():
            resp=web.application({"PATH_INFO":"/","REQUEST_METHOD":"POST","HTTP_COOKIE":"cf_lite_session="+token,
                "CONTENT_LENGTH":str(len(body)),"wsgi.input":io.BytesIO(body)},lambda status,headers:started.append(status))
        html=b"".join(resp).decode()
        self.assertEqual(started,["200 OK"])
        self.assertIn("Integração salva com sucesso",html)
        self.assertIn("Integration2",html)
        self.assertIn("Testar conexão",html)
        self.assertNotIn("fake-token",html)
        self.assertNotIn("demo-pass",html)
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM connection_checks WHERE account=2 AND status='pending'").fetchone()[0],2)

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

    def test_dashboard_navigation_and_separation(self):
        self.lb(2,minutes=0)
        self.lb(3,minutes=30)
        session=web.ticket(self.c)
        for name,(title,_) in web.PAGES.items():
            with self.subTest(view=name):
                text=web.dashboard(self.c,session,query={"view":[name]})
                self.assertIn("<h1>"+title+"</h1>",text)
                self.assertIn('aria-current="page"',text)
                self.assertEqual(text.count('aria-current="page"'),1)
                self.assertNotIn("testtoken",text)
                if name!="connections":
                    self.assertNotIn('name="token"',text)
                if name!="operations":
                    self.assertNotIn('value="retire_all"',text)
        self.assertNotIn('name="zone"',web.dashboard(self.c,session))
        records=web.dashboard(self.c,session,query={"view":["records"],"q":["<x>"]})
        self.assertIn("&lt;x&gt;",records)
        self.assertNotIn("<x>",records)
        self.assertIn('view=records',records)
        self.assertIn("DNS",records)

    def test_separate_domain_and_rotation_settings(self):
        self.lb(2,minutes=30,quantity=2,selected=[self.cf.zone_list[0]["id"]])
        web.post(self.c,{"action":["save_domains"],"account":["1"],"sid":["2"],
                         "zone":[self.cf.zone_list[1]["id"]]})
        row=self.c.execute("SELECT * FROM lbs WHERE sid=2").fetchone()
        self.assertEqual(row["minutes"],30)
        self.assertEqual(row["quantity"],2)
        self.assertEqual(json.loads(row["selected"]),[self.cf.zone_list[1]["id"]])
        web.post(self.c,{"action":["save_rotation"],"account":["1"],"sid":["2"],
                         "minutes":["15"],"quantity":["3"],"grace":["45"]})
        row=self.c.execute("SELECT * FROM lbs WHERE sid=2").fetchone()
        self.assertEqual((row["minutes"],row["quantity"],row["grace"]),(15,3,45))
        self.assertEqual(json.loads(row["selected"]),[self.cf.zone_list[1]["id"]])
        web.post(self.c,{"action":["pause_rotation"],"account":["1"],"sid":["2"]})
        self.assertEqual(self.c.execute("SELECT minutes FROM lbs WHERE sid=2").fetchone()[0],0)
        self.assertEqual(self.remote_count(),0)

    def test_bulk_rotation_only_selected_and_blank_fields_preserved(self):
        for sid in (2,3,4):
            self.lb(sid,minutes=30,quantity=sid,selected=[self.cf.zone_list[sid-2]["id"]])
        self.c.execute("UPDATE lbs SET grace=45,due=12345 WHERE sid=4")
        before={r["sid"]:dict(r) for r in self.c.execute("SELECT * FROM lbs")}
        resp=web.post(self.c,{"action":["configure_selected"],"account":["1"],"lb_ids":["2","4","2"],
                              "minutes":["15"],"quantity":[""],"grace":[""]})
        self.assertIn("2 LB(s)",resp)
        after={r["sid"]:dict(r) for r in self.c.execute("SELECT * FROM lbs")}
        self.assertEqual(after[3],before[3])
        for sid in (2,4):
            self.assertEqual(after[sid]["minutes"],15)
            for k in ("quantity","grace","selected"):
                self.assertEqual(after[sid][k],before[sid][k])
        web.post(self.c,{"action":["pause_selected"],"account":["1"],"lb_ids":["4"]})
        self.assertEqual([(r["sid"],r["minutes"]) for r in self.c.execute("SELECT * FROM lbs ORDER BY sid")],
                         [(2,15),(3,30),(4,0)])
        self.assertEqual(self.remote_count(),0)

    def test_bulk_assign_domains_only_selected(self):
        for sid in (2,3,4):
            self.lb(sid,minutes=15,quantity=sid,selected=[self.cf.zone_list[sid-2]["id"]])
        before={r["sid"]:dict(r) for r in self.c.execute("SELECT * FROM lbs")}
        zones=[self.cf.zone_list[3]["id"],self.cf.zone_list[4]["id"]]
        web.post(self.c,{"action":["assign_selected_domains"],"account":["1"],"lb_ids":["2","4"],
                         "zone_mode":["specific"],"zone":zones})
        after={r["sid"]:dict(r) for r in self.c.execute("SELECT * FROM lbs")}
        self.assertEqual(after[3],before[3])
        for sid in (2,4):
            self.assertEqual(json.loads(after[sid]["selected"]),zones)
            for k in ("minutes","quantity","grace"):
                self.assertEqual(after[sid][k],before[sid][k])
        web.post(self.c,{"action":["assign_selected_domains"],"account":["1"],"lb_ids":["2"],"zone_mode":["all"]})
        self.assertEqual(self.c.execute("SELECT selected FROM lbs WHERE sid=2").fetchone()[0],"[]")
        self.assertEqual(json.loads(self.c.execute("SELECT selected FROM lbs WHERE sid=4").fetchone()[0]),zones)

    def test_bulk_selection_rejects_empty_forged_and_inaccessible_values(self):
        self.lb(2)
        self.lb(3)
        self.c.execute("UPDATE lbs SET available=0 WHERE sid=3")
        before=[dict(r) for r in self.c.execute("SELECT * FROM lbs")]
        base={"action":["configure_selected"],"account":["1"],"minutes":["20"]}
        for selected in ([],["2","999"],["1"],["2","3"],["-1"]):
            with self.subTest(selected=selected),self.assertRaises(ValueError):
                web.post(self.c,dict(base,lb_ids=selected))
        with self.assertRaises(ValueError):
            web.post(self.c,dict(base,lb_ids=["2"],minutes=[""]))
        domains={"action":["assign_selected_domains"],"account":["1"],"lb_ids":["2"],"zone_mode":["specific"]}
        for zones in ([],["not-existing"],[self.cf.zone_list[0]["id"],"not-existing"]):
            with self.assertRaises(ValueError):
                web.post(self.c,dict(domains,zone=zones))
        with self.assertRaises(ValueError):
            web.post(self.c,dict(domains,zone_mode=["all"],zone=[self.cf.zone_list[0]["id"]]))
        self.assertEqual([dict(r) for r in self.c.execute("SELECT * FROM lbs")],before)

    def test_bulk_changes_rollback_if_one_lb_has_building_generation(self):
        self.lb(2,minutes=0)
        self.lb(3,minutes=0)
        lb=self.c.execute("SELECT * FROM lbs WHERE sid=3").fetchone()
        core.plan(self.c,lb)
        before=[dict(r) for r in self.c.execute("SELECT * FROM lbs")]
        with self.assertRaisesRegex(ValueError,"LB #3"):
            web.post(self.c,{"action":["configure_selected"],"account":["1"],"lb_ids":["2","3"],"quantity":["5"]})
        self.assertEqual([dict(r) for r in self.c.execute("SELECT * FROM lbs")],before)
        with self.assertRaisesRegex(ValueError,"LB #3"):
            web.post(self.c,{"action":["assign_selected_domains"],"account":["1"],"lb_ids":["2","3"],
                             "zone_mode":["specific"],"zone":[self.cf.zone_list[0]["id"]]})
        self.assertEqual([dict(r) for r in self.c.execute("SELECT * FROM lbs")],before)
        self.assertEqual(self.remote_count(),0)

    def test_bulk_post_scoped_to_account_and_redirects(self):
        from urllib.parse import urlencode
        self.lb(2)
        self.c.execute("""INSERT INTO accounts(name,token,host,port,dbname,dbuser,dbpass,main_id,sync)
                          VALUES(?,?,?,?,?,?,?,?,0)""",("second",core.encrypt("token2"),"host2",3306,"xui","user",core.encrypt("secret"),1))
        self.c.execute("INSERT INTO lbs(account,sid,name,ip,minutes) VALUES(2,2,'Other LB','192.0.2.20',30)")
        web.set_password(self.c,"long-test-password-123")
        session=web.ticket(self.c)
        body=urlencode({"action":"configure_selected","account":"1","lb_ids":["2"],
                        "minutes":"12","csrf":web.csrf(self.c,session)},doseq=True).encode()
        started=[]
        result=web.application({"PATH_INFO":"/","QUERY_STRING":"view=rotation&a=1","REQUEST_METHOD":"POST",
            "HTTP_COOKIE":"cf_lite_session="+session,"CONTENT_LENGTH":str(len(body)),"wsgi.input":io.BytesIO(body)},
            lambda status,headers:started.append((status,headers)))
        self.assertEqual(started[0][0],"303 See Other")
        self.assertIn(("Location","/?view=rotation&a=1"),started[0][1])
        self.assertEqual([(r["account"],r["minutes"]) for r in self.c.execute("SELECT account,minutes FROM lbs ORDER BY account")],
                         [(1,12),(2,30)])

    def test_bulk_forms_link_checkboxes_to_correct_account_and_csp(self):
        import hashlib
        import base64
        from html.parser import HTMLParser
        self.lb(2)
        self.lb(3)
        self.c.execute("UPDATE lbs SET available=0 WHERE sid=3")
        web.set_password(self.c,"long-test-password-123")
        session=web.ticket(self.c)
        class Controls(HTMLParser):
            def __init__(self):
                super().__init__()
                self.forms=set()
                self.boxes=[]
                self.actions=set()
                self.scripts=[]
                self.inscript=False
            def handle_starttag(self,tag,attrs):
                attr=dict(attrs)
                if tag=="form" and attr.get("id"): self.forms.add(attr["id"])
                if tag=="input" and attr.get("name")=="lb_ids": self.boxes.append(attr)
                if tag=="button" and attr.get("name")=="action": self.actions.add(attr["value"])
                if tag=="script": self.inscript=True
            def handle_endtag(self,tag):
                if tag=="script": self.inscript=False
            def handle_data(self,data):
                if self.inscript: self.scripts.append(data)
        for view,prefix,actions in (("rotation","rotation",{"configure_selected","pause_selected"}),
                                    ("lbs","domains",{"assign_selected_domains"})):
            started=[]
            html=b"".join(web.application({"PATH_INFO":"/","QUERY_STRING":f"view={view}&a=1","REQUEST_METHOD":"GET",
                "HTTP_COOKIE":"cf_lite_session="+session},lambda status,headers:started.append((status,headers)))).decode()
            parser=Controls();parser.feed(html)
            self.assertEqual(started[0][0],"200 OK")
            form=f"{prefix}-bulk-1"
            self.assertIn(form,parser.forms)
            self.assertEqual([box["form"] for box in parser.boxes],[form,form])
            self.assertNotIn("disabled",parser.boxes[0])
            self.assertIn("disabled",parser.boxes[1])
            self.assertEqual(parser.actions,actions)
            csp=dict(started[0][1])["Content-Security-Policy"]
            script_hash=base64.b64encode(hashlib.sha256("".join(parser.scripts).encode()).digest()).decode()
            self.assertIn("script-src 'sha256-"+script_hash+"'",csp)

    def test_records_search_and_overdue(self):
        self.lb(2,minutes=0)
        web.post(self.c,{"action":["force"],"account":["1"],"sid":["2"]})
        self.cycle()
        name=self.c.execute("SELECT name FROM records LIMIT 1").fetchone()[0]
        html=web.dashboard(self.c,web.ticket(self.c),query={"view":["records"],"a":["1"],"q":[name]})
        self.assertIn("1 registros",html)
        self.assertIn(name,html)
        overdue=web.dashboard(self.c,web.ticket(self.c),query={"view":["records"],"overdue":["1"]})
        self.assertIn("0 registros",overdue)

    def test_page_posts_redirect_back_without_replaying_actions(self):
        from urllib.parse import urlencode,urlsplit
        from http.cookies import SimpleCookie
        self.lb(2,minutes=0)
        web.set_password(self.c,"long-test-password-123")
        session=web.ticket(self.c)
        cookie="cf_lite_session="+session
        def call(url,method="GET",payload=None,cookie_header=cookie):
            path=urlsplit(url)
            body=urlencode(payload or {},doseq=True).encode()
            started=[]
            result=web.application({"PATH_INFO":path.path,"QUERY_STRING":path.query,"REQUEST_METHOD":method,
                    "HTTP_COOKIE":cookie_header,"CONTENT_LENGTH":str(len(body)),"wsgi.input":io.BytesIO(body)},
                    lambda status,headers:started.append((status,headers)))
            return started[0],b"".join(result).decode()
        form={"action":"save_domains","account":"1","sid":"2","zone":self.cf.zone_list[0]["id"],
              "csrf":web.csrf(self.c,session)}
        route="/?view=lbs&a=1&lb=2"
        (status,headers),_=call(route,"POST",form)
        self.assertEqual(status,"303 See Other")
        location=next(v for k,v in headers if k=="Location")
        self.assertEqual(location,route)
        notice=next(v for k,v in headers if k=="Set-Cookie")
        combined=cookie+"; "+notice.split(";",1)[0]
        (status,headers),html=call(location,cookie_header=combined)
        self.assertEqual(status,"200 OK")
        self.assertIn("Domínios do LB salvos",html)
        self.assertTrue(any(k=="Set-Cookie" and "Max-Age=0" in v for k,v in headers))
        self.assertNotIn("Domínios do LB salvos",call(location)[1])
        self.assertEqual(self.remote_count(),0)

    def test_all_pages_get_authenticated_and_non_nested_forms(self):
        from html.parser import HTMLParser
        self.lb(2,minutes=0)
        self.lb(3,minutes=30)
        web.set_password(self.c,"long-test-password-123")
        session=web.ticket(self.c)
        class Forms(HTMLParser):
            depth=0
            invalid=False
            def handle_starttag(self,tag,attrs):
                if tag=="form":
                    self.depth+=1
                    self.invalid|=self.depth>1
            def handle_endtag(self,tag):
                if tag=="form": self.depth-=1
        for view,(title,_) in web.PAGES.items():
            for extra in ("","&a=1&lb=2"):
                started=[]
                data=b"".join(web.application({"PATH_INFO":"/","QUERY_STRING":"view="+view+extra,"REQUEST_METHOD":"GET",
                    "HTTP_COOKIE":"cf_lite_session="+session},lambda status,headers:started.append(status))).decode()
                self.assertEqual(started,["200 OK"])
                self.assertIn(f"<h1>{title}</h1>",data)
                self.assertIn(f"<title>{title} · CF Panel Lite</title>",data)
                parser=Forms()
                parser.feed(data)
                self.assertFalse(parser.invalid)
                self.assertEqual(parser.depth,0)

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

"""CF Panel Lite — persistent desired-state reconciliation."""
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DATA = Path(os.environ.get("CF_LITE_DATA", "/var/lib/cf-panel-lite"))
BATCH = 100
LIMIT = 750  # conservative shared request budget per 300 seconds
ZONE_REFRESH = 300  # revalidate accessible zones every five minutes
ZONE_ID = re.compile(r"^[0-9a-f]{32}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts(
 id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,token TEXT NOT NULL,
 host TEXT NOT NULL,port INTEGER NOT NULL,dbname TEXT NOT NULL,dbuser TEXT NOT NULL,
 dbpass TEXT NOT NULL,main_id INTEGER NOT NULL CHECK(main_id>=1),
 sync INTEGER NOT NULL DEFAULT 1, retry_at INTEGER NOT NULL DEFAULT 0,
 error TEXT NOT NULL DEFAULT '', UNIQUE(host,port,dbname));
CREATE TABLE IF NOT EXISTS zones(
 account INTEGER NOT NULL REFERENCES accounts(id),id TEXT NOT NULL,name TEXT NOT NULL,
 available INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(account,id));
CREATE TABLE IF NOT EXISTS lbs(
 account INTEGER NOT NULL REFERENCES accounts(id),sid INTEGER NOT NULL,
 name TEXT NOT NULL,ip TEXT NOT NULL,available INTEGER NOT NULL DEFAULT 1,
 minutes INTEGER NOT NULL DEFAULT 0 CHECK(minutes=0 OR minutes BETWEEN 5 AND 60),
 grace INTEGER NOT NULL DEFAULT 30 CHECK(grace BETWEEN 30 AND 1440),
 quantity INTEGER NOT NULL DEFAULT 2 CHECK(quantity BETWEEN 1 AND 20),
 selected TEXT NOT NULL DEFAULT '[]',due INTEGER NOT NULL DEFAULT 0,
 error TEXT NOT NULL DEFAULT '', PRIMARY KEY(account,sid));
CREATE TABLE IF NOT EXISTS generations(
 id INTEGER PRIMARY KEY,account INTEGER NOT NULL,sid INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('building','active','grace','deleted')),
 created INTEGER NOT NULL, published INTEGER, retire_at INTEGER, grace INTEGER NOT NULL,
 FOREIGN KEY(account,sid) REFERENCES lbs(account,sid));
CREATE UNIQUE INDEX IF NOT EXISTS active_one ON generations(account,sid) WHERE state='active';
CREATE UNIQUE INDEX IF NOT EXISTS building_one ON generations(account,sid) WHERE state='building';
CREATE TABLE IF NOT EXISTS records(
 id INTEGER PRIMARY KEY,generation INTEGER NOT NULL REFERENCES generations(id),
 zone TEXT NOT NULL, name TEXT NOT NULL UNIQUE, ip TEXT NOT NULL, owner TEXT NOT NULL,
 remote_id TEXT, gone INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS r_generation ON records(generation);
CREATE INDEX IF NOT EXISTS g_state ON generations(state,retire_at);
CREATE TABLE IF NOT EXISTS connection_checks(
 account INTEGER NOT NULL REFERENCES accounts(id),
 service TEXT NOT NULL CHECK(service IN ('cloudflare','xui')),
 status TEXT NOT NULL CHECK(status IN ('pending','ok','error','waiting')),
 message TEXT NOT NULL DEFAULT '', checked_at INTEGER,
 retry_at INTEGER NOT NULL DEFAULT 0, request_id INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(account,service));
CREATE TABLE IF NOT EXISTS manual_requests(
 account INTEGER NOT NULL,sid INTEGER NOT NULL,requested_at INTEGER NOT NULL,
 PRIMARY KEY(account,sid),FOREIGN KEY(account,sid) REFERENCES lbs(account,sid));
CREATE TABLE IF NOT EXISTS lb_inventory(
 account INTEGER NOT NULL,sid INTEGER NOT NULL,domains TEXT NOT NULL,
 checked_at INTEGER NOT NULL,PRIMARY KEY(account,sid),
 FOREIGN KEY(account,sid) REFERENCES lbs(account,sid));
CREATE TABLE IF NOT EXISTS api_calls(at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS api_at ON api_calls(at);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,
 account INTEGER, message TEXT NOT NULL);
"""

def now():
    return int(time.time())

def db():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    conn = sqlite3.connect(DATA / "state.db", timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.executescript(SCHEMA)
    return conn

@contextlib.contextmanager
def transaction(conn):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.commit()
    except BaseException:
        conn.rollback()
        raise

@contextlib.contextmanager
def lock():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(DATA / "worker.lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)

def meta(c,k,default=""):
    row=c.execute("SELECT v FROM meta WHERE k=?",(k,)).fetchone()
    return row["v"] if row else default

def setmeta(c,k,v):
    c.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(k,str(v)))

def event(c,account,msg):
    c.execute("INSERT INTO events(at,account,message) VALUES(?,?,?)",(now(),account,str(msg)[:400]))
    print(f"{account or '-'} {msg}", flush=True)

def key():
    from cryptography.fernet import Fernet
    return Fernet((DATA / "secret.key").read_bytes().strip())

def encrypt(value):
    return key().encrypt(value.encode()).decode()

def decrypt(value):
    return key().decrypt(value.encode()).decode()

def initialize():
    from cryptography.fernet import Fernet
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    path=DATA/"secret.key"
    if not path.exists():
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(Fernet.generate_key())
    with lock(), contextlib.closing(db()) as c:
        if not meta(c,"instance"):
            setmeta(c,"instance",secrets.token_hex(8))
        if not meta(c,"session_secret"):
            setmeta(c,"session_secret",secrets.token_hex(32))

class Deferred(Exception):
    """Temporary provider budget / backoff; no work is discarded."""

class CFError(Exception):
    def __init__(self,status,codes):
        self.status=status
        self.codes=codes
        super().__init__(f"Cloudflare HTTP {status}, códigos {codes}")

class Cloudflare:
    def __init__(self,c,account):
        self.c=c
        self.token=decrypt(account["token"])

    def call(self,method,path,payload=None):
        c=self.c
        t=now()
        with transaction(c):
            resume=int(meta(c,"resume_at","0"))
            if resume>t:
                raise Deferred(f"Cloudflare: retomada em {resume-t}s")
            c.execute("DELETE FROM api_calls WHERE at<=?",(t-300,))
            n=c.execute("SELECT COUNT(*) FROM api_calls").fetchone()[0]
            exhausted=n>=LIMIT
            if exhausted:
                first=c.execute("SELECT MIN(at) FROM api_calls").fetchone()[0]
                setmeta(c,"resume_at",first+301)
            else:
                c.execute("INSERT INTO api_calls(at) VALUES(?)",(t,))
        if exhausted:
            raise Deferred("Orçamento local de API temporariamente esgotado")
        req=urllib.request.Request(
            "https://api.cloudflare.com/client/v4"+path,
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Authorization":"Bearer "+self.token,"Content-Type":"application/json"},
            method=method)
        try:
            with urllib.request.urlopen(req,timeout=20) as res:
                status=res.status
                headers=res.headers
                raw=res.read()
        except urllib.error.HTTPError as exc:
            status=exc.code
            headers=exc.headers
            raw=exc.read()
        except (OSError,TimeoutError) as exc:
            raise RuntimeError("Cloudflare: falha de rede; operação será reconciliada") from exc
        # Preserve the full Retry-After, not an arbitrary 120s cap.
        limit_header=headers.get("Ratelimit","")
        limits=[(int(r),int(s)) for r,s in re.findall(r"r\s*=\s*(\d+)\s*;\s*t\s*=\s*(\d+)",limit_header)]
        remaining_wait=max((s for r,s in limits if r<=10),default=0)
        if status==429:
            raw_retry=headers.get("Retry-After","")
            try:
                retry=int(raw_retry)
            except ValueError:
                from email.utils import parsedate_to_datetime
                try: retry=max(1,int(parsedate_to_datetime(raw_retry).timestamp())-now())
                except (TypeError,ValueError,OverflowError): retry=300
            wait=max(1,retry,remaining_wait)+5
            setmeta(c,"resume_at",max(int(meta(c,"resume_at","0")),now()+wait))
            raise Deferred(f"Cloudflare HTTP 429; fila preservada, espera {wait}s")
        if remaining_wait:
            setmeta(c,"resume_at",max(int(meta(c,"resume_at","0")),now()+remaining_wait+5))
        try:
            result=json.loads(raw)
        except (ValueError,TypeError) as exc:
            raise RuntimeError(f"Cloudflare: resposta inválida HTTP {status}") from exc
        if status>=400 or result.get("success") is not True:
            raise CFError(status,[e.get("code") for e in result.get("errors",[])])
        return result

    def list_pages(self,path,params=None,per_page=100):
        rows=[]
        page=1
        while True:
            query=urllib.parse.urlencode(dict(params or {},page=page,per_page=per_page))
            payload=self.call("GET",path+"?"+query)
            result=payload.get("result")
            info=payload.get("result_info") or {}
            if not isinstance(result,list) or not info:
                raise RuntimeError("Cloudflare: paginação incompleta; nenhuma alteração executada")
            rows.extend(result)
            pages=info.get("total_pages")
            if pages is None and "total_count" in info and info.get("per_page"):
                pages=(int(info["total_count"])+int(info["per_page"])-1)//int(info["per_page"])
            if pages is None:
                raise RuntimeError("Cloudflare: total de páginas não confirmado")
            if page>=int(pages):
                return rows
            if not result:
                raise RuntimeError("Cloudflare: página inesperadamente vazia")
            page+=1

    def zones(self):
        return self.list_pages("/zones",{"status":"active"},per_page=50)

    def check_dns(self,zone):
        if not ZONE_ID.fullmatch(zone): raise ValueError("Zona inválida")
        result=self.call("GET",f"/zones/{zone}/dns_records?per_page=5")["result"]
        if not isinstance(result,list):
            raise RuntimeError("Cloudflare: resposta DNS inválida")

    def inventory(self,zone):
        if not ZONE_ID.fullmatch(zone): raise ValueError("Zona inválida")
        records=self.list_pages(f"/zones/{zone}/dns_records",{"order":"name","direction":"asc"},per_page=1000)
        ids=[r.get("id") for r in records]
        if None in ids or len(set(ids))!=len(ids):
            raise RuntimeError("Cloudflare: inventário inconsistente; tentar novamente")
        return records

    def batch(self,zone,ops):
        if not ZONE_ID.fullmatch(zone): raise ValueError("Zona inválida")
        return self.call("POST",f"/zones/{zone}/dns_records/batch",ops)["result"]

class XUI:
    def __init__(self,account):
        self.a=account

    def connect(self):
        import pymysql
        a=self.a
        return pymysql.connect(host=a["host"],port=a["port"],database=a["dbname"],
            user=a["dbuser"],password=decrypt(a["dbpass"]),charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,connect_timeout=5,read_timeout=15,
            write_timeout=15,autocommit=False)

    def list_servers(self):
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id,server_name,server_ip,domain_name FROM servers WHERE id > %s ORDER BY id",(self.a["main_id"],))
            return cur.fetchall()

    def apply(self,sid,add=(),remove=()):
        if sid<=self.a["main_id"]:
            raise ValueError("Main Server protegido")
        with self.connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT domain_name FROM servers WHERE id=%s FOR UPDATE",(sid,))
                    row=cur.fetchone()
                    if row is None: raise RuntimeError("LB não encontrado no XUI")
                    # Exact case-insensitive hostname matching; preserve unrelated names.
                    parts=split_domains(row["domain_name"])
                    new=merge_domains(parts,add,remove)
                    if new!=parts:
                        cur.execute("UPDATE servers SET domain_name=%s WHERE id=%s",(",".join(new),sid))
                    cur.execute("SELECT domain_name FROM servers WHERE id=%s",(sid,))
                    confirmed=split_domains(cur.fetchone()["domain_name"])
                    if confirmed!=new: raise RuntimeError("XUI: divergência após escrita")
                conn.commit()
                return confirmed
            except BaseException:
                conn.rollback()
                raise

def split_domains(value):
    return [p.strip() for p in (value or "").split(",") if p.strip()]

def normalized(s):
    return s.rstrip(".").lower()

def merge_domains(parts,add,remove):
    gone={normalized(x) for x in remove}
    result=[x for x in parts if normalized(x) not in gone]
    known={normalized(x) for x in result}
    for x in add:
        if normalized(x) not in known:
            result.append(x)
            known.add(normalized(x))
    return result

def ip(value):
    return str(ipaddress.ip_address(value.strip()))

def chunks(items,n=BATCH):
    for i in range(0,len(items),n): yield items[i:i+n]

def selected_zones(c,lb):
    zones=c.execute("SELECT * FROM zones WHERE account=? AND available=1 ORDER BY name",(lb["account"],)).fetchall()
    selected=set(json.loads(lb["selected"]))
    if selected:
        zones=[z for z in zones if z["id"] in selected]
        if {z["id"] for z in zones}!=selected:
            raise ValueError("Um domínio selecionado não está disponível; revise a configuração")
    if not zones:
        raise ValueError("Nenhum domínio disponível; sincronize o token")
    return zones

def plan(c,lb):
    zones=selected_zones(c,lb)
    origin=ip(lb["ip"])
    with transaction(c):
        gid=c.execute("INSERT INTO generations(account,sid,state,created,grace) VALUES(?,?,'building',?,?)",
                      (lb["account"],lb["sid"],now(),lb["grace"])).lastrowid
        for z in zones:
            for _ in range(lb["quantity"]):
                label=secrets.token_hex(8)
                owner="cf-panel-lite:"+meta(c,"instance")+":"+secrets.token_hex(12)
                c.execute("INSERT INTO records(generation,zone,name,ip,owner) VALUES(?,?,?,?,?)",
                          (gid,z["id"],label+"."+z["name"],origin,owner))
    return gid

def record_type(r):
    return "A" if ipaddress.ip_address(r["ip"]).version==4 else "AAAA"

def same_ip(a,b):
    try: return ipaddress.ip_address(a)==ipaddress.ip_address(b)
    except (ValueError,TypeError): return False

def owned(r,remote):
    return (normalized(remote.get("name",""))==normalized(r["name"])
            and remote.get("comment")==r["owner"]
            and remote.get("type")==record_type(r)
            and same_ip(remote.get("content"),r["ip"])
            and remote.get("proxied") is True
            and isinstance(remote.get("id"),str) and ZONE_ID.fullmatch(remote["id"]) is not None)

def group(rows):
    result={}
    for r in rows: result.setdefault(r["zone"],[]).append(r)
    return result

def create_zone(c,cf,zone,rows):
    # Reconcile all planned names before retrying an ambiguous batch. Do not
    # create duplicate records when the response to a successful POST was lost.
    inventory={}
    for item in cf.inventory(zone):
        inventory.setdefault(normalized(item.get("name","")),[]).append(item)
    pending=[]
    for r in rows:
        found=inventory.get(normalized(r["name"]),[])
        if found:
            if len(found)!=1 or not owned(r,found[0]):
                raise RuntimeError("DNS: conflito de nome/identidade; intervenção necessária")
            c.execute("UPDATE records SET remote_id=? WHERE id=?",(found[0]["id"],r["id"]))
        else:
            c.execute("UPDATE records SET remote_id=NULL WHERE id=?",(r["id"],))
            pending.append(r)
    for batch in chunks(pending):
        posts=[{"name":r["name"],"content":r["ip"],"type":record_type(r),"ttl":1,
                "proxied":True,"comment":r["owner"]} for r in batch]
        result=cf.batch(zone,{"posts":posts})
        remote={normalized(x.get("name","")):x for x in (result.get("posts") or [])}
        if not all(r["name"] in remote and owned(r,remote[r["name"]]) for r in batch):
            raise RuntimeError("DNS: resposta de lote incompleta; reconciliação no próximo ciclo")
        with transaction(c):
            for r in batch:
                c.execute("UPDATE records SET remote_id=? WHERE id=?",(remote[r["name"]]["id"],r["id"]))

def delete_zone(c,cf,zone,rows):
    # A successful full inventory is proof of absence. Never interpret a
    # generic 404/permission error as deletion. Delete by exact managed ID.
    inventory={x["id"]:x for x in cf.inventory(zone) if x.get("id")}
    names={normalized(x.get("name","")) for x in inventory.values()}
    pending=[]
    for r in rows:
        item=inventory.get(r["remote_id"])
        if item is None:
            if normalized(r["name"]) in names:
                raise RuntimeError("DNS: nome antigo reutilizado por outro registro; exclusão bloqueada")
            c.execute("UPDATE records SET gone=1 WHERE id=?",(r["id"],))
        elif owned(r,item):
            pending.append(r)
        else:
            raise RuntimeError("DNS: registro alterado externamente; exclusão bloqueada")
    for batch in chunks(pending):
        result=cf.batch(zone,{"deletes":[{"id":r["remote_id"]} for r in batch]})
        confirmed={x.get("id") for x in (result.get("deletes") or [])}
        if not all(r["remote_id"] in confirmed for r in batch):
            raise RuntimeError("DNS: exclusão sem confirmação; reconciliação no próximo ciclo")
        with transaction(c):
            for r in batch: c.execute("UPDATE records SET gone=1 WHERE id=?",(r["id"],))

def request_check(c,aid,services=("cloudflare","xui")):
    for service in services:
        c.execute("""INSERT INTO connection_checks(account,service,status,message,retry_at)
            VALUES(?,?,'pending','Aguardando worker',0)
            ON CONFLICT(account,service) DO UPDATE SET status='pending',message='Aguardando worker',
            retry_at=0,request_id=request_id+1""",(aid,service))

def sync_cloudflare(c,a,cf,request_id=None):
    # Only a complete provider snapshot can replace the existing catalogue.
    zones=[z for z in cf.zones() if z.get("status")=="active" and ZONE_ID.fullmatch(z["id"])]
    accessible=[]
    denied=0
    for z in zones:
        try:
            cf.check_dns(z["id"])
        except CFError as exc:
            # Zone metadata visibility does not necessarily imply DNS access.
            if exc.status not in (403,404): raise
            denied+=1
            continue
        accessible.append(z)
    with transaction(c):
        if request_id is not None:
            current=c.execute("SELECT request_id FROM connection_checks WHERE account=? AND service='cloudflare'",(a["id"],)).fetchone()
            if not current or current["request_id"]!=request_id:
                return "Sincronização substituída por solicitação mais recente."
        c.execute("UPDATE zones SET available=0 WHERE account=?",(a["id"],))
        for z in accessible:
            c.execute("""INSERT INTO zones(account,id,name,available) VALUES(?,?,?,1)
                ON CONFLICT(account,id) DO UPDATE SET name=excluded.name,available=1""",
                (a["id"],z["id"],z["name"].lower()))
        # Keep historical zone IDs/names only when referenced by an existing
        # generation or an explicit LB selection. They are never eligible DNS.
        referenced={r["zone"] for r in c.execute("""SELECT DISTINCT r.zone FROM records r
            JOIN generations g ON g.id=r.generation WHERE g.account=?""",(a["id"],))}
        for lb in c.execute("SELECT selected FROM lbs WHERE account=?",(a["id"],)):
            referenced.update(json.loads(lb["selected"]))
        obsolete=c.execute("SELECT id FROM zones WHERE account=? AND available=0",(a["id"],)).fetchall()
        c.executemany("DELETE FROM zones WHERE account=? AND id=?",
                      [(a["id"],z["id"]) for z in obsolete if z["id"] not in referenced])
    if denied and not accessible:
        raise RuntimeError("Nenhuma zona com acesso DNS; confira o escopo e as permissões do token.")
    if not accessible: return "Token aceito; nenhuma zona ativa acessível. Revise o escopo."
    result=f"API e leitura DNS OK · {len(accessible)} zonas ativas. Escrita confirmada ao criar DNS."
    if denied: result+=f" {denied} zona(s) sem acesso DNS ignoradas."
    return result

def save_inventory(c,aid,sid,domains):
    if domains is not None:
        c.execute("""INSERT INTO lb_inventory(account,sid,domains,checked_at) VALUES(?,?,?,?)
            ON CONFLICT(account,sid) DO UPDATE SET domains=excluded.domains,checked_at=excluded.checked_at""",
            (aid,sid,json.dumps(domains),now()))

def sync_xui(c,a,xui):
    lbs=xui.list_servers()
    count=0
    omitted=0
    with transaction(c):
        c.execute("UPDATE lbs SET available=0 WHERE account=?",(a["id"],))
        for lb in lbs:
            if int(lb["id"])<=a["main_id"]: continue
            try: address=ip(lb["server_ip"])
            except (TypeError,ValueError,AttributeError):
                omitted+=1
                continue
            c.execute("""INSERT INTO lbs(account,sid,name,ip,available) VALUES(?,?,?,?,1)
                ON CONFLICT(account,sid) DO UPDATE SET name=excluded.name,ip=excluded.ip,available=1""",
                (a["id"],lb["id"],lb["server_name"] or f"LB {lb['id']}",address))
            save_inventory(c,a["id"],lb["id"],split_domains(lb.get("domain_name")))
            count+=1
    result=f"Conexão e leitura OK · {count} LBs encontrados (Main protegido)."
    if omitted: result+=f" {omitted} LB(s) ignorados: IP inválido."
    return result

def check_error(service,exc):
    # Do not display raw SQL exceptions: they may include connection/account data.
    if isinstance(exc,Deferred): return str(exc)
    if isinstance(exc,CFError):
        return str(exc)+(" · Revise token e permissões Zone Read / DNS Edit." if exc.status in (400,401,403) else "")
    if service=="xui":
        code=exc.args[0] if exc.args and isinstance(exc.args[0],int) else None
        messages={
            1044:"Acesso negado ao banco XUI; confira o GRANT.",
            1045:"Usuário/senha incorretos ou usuário não autorizado para o IP de origem.",
            1049:"Banco não existe; confira o nome do banco XUI.",
            1054:"Coluna inexistente na tabela servers; confira a versão/esquema XUIOne.",
            1142:"Permissão SELECT negada na tabela servers; confira o GRANT.",
            1143:"Permissão negada em uma coluna de servers; confira o GRANT.",
            1146:"Tabela servers não encontrada no banco informado.",
            2002:"Não foi possível abrir conexão MySQL.",
            2003:"Não foi possível conectar ao MySQL. Confira IP/porta, bind-address e firewall.",
            2005:"Host MySQL não encontrado; confira o endereço.",
            2006:"Conexão MySQL encerrada pelo servidor.",
            2013:"Conexão MySQL perdida durante a consulta."}
        if code in messages: return f"MySQL {code}: {messages[code]}"
        if code is not None: return f"MySQL erro {code}; confira o servidor e as permissões."
    if type(exc) in (RuntimeError,ValueError): return str(exc)[:300]
    return f"{type(exc).__name__}: falha de conexão; confira a configuração."

def run_checks(c,a,cf_factory,xui_factory):
    aid=a["id"]
    if a["sync"]:
        with transaction(c):
            request_check(c,aid)
            c.execute("UPDATE accounts SET sync=0 WHERE id=?",(aid,))
    # Upgrade existing installations without assuming the old sync succeeded.
    for service in ("cloudflare","xui"):
        c.execute("""INSERT OR IGNORE INTO connection_checks(account,service,status,message)
                  VALUES(?,?,'pending','Aguardando validação inicial')""",(aid,service))
    for check in c.execute("SELECT * FROM connection_checks WHERE account=? ORDER BY service",(aid,)).fetchall():
        service=check["service"]
        if check["retry_at"]>now(): continue
        if check["status"]=="ok" and (service!="cloudflare" or
            (check["checked_at"] is not None and now()-check["checked_at"]<ZONE_REFRESH)):
            continue
        try:
            if service=="cloudflare":
                message=sync_cloudflare(c,a,cf_factory(c,a),check["request_id"])
            else:
                message=sync_xui(c,a,xui_factory(a))
            status="ok";retry=0
        except Deferred as exc:
            status="waiting";message=check_error(service,exc)
            retry=max(now()+10,int(meta(c,"resume_at","0")))
        except Exception as exc:
            status="error";message=check_error(service,exc)
            retry=now()+60
        # A new request made while the old check ran must not be overwritten.
        updated=c.execute("""UPDATE connection_checks SET status=?,message=?,checked_at=?,retry_at=?
                       WHERE account=? AND service=? AND request_id=?""",
                       (status,message[:400],now(),retry,aid,service,check["request_id"])).rowcount
        if updated: event(c,aid,f"{service.upper()}: {message[:300]}")
    return c.execute("SELECT COUNT(*) FROM connection_checks WHERE account=? AND status='ok'",(aid,)).fetchone()[0]==2

def queue_manual(c,aid,sid):
    c.execute("""INSERT OR IGNORE INTO manual_requests(account,sid,requested_at) VALUES(?,?,?)""",(aid,sid,now()))

def schedule_retire(c,aid,sid,grace):
    if c.execute("SELECT 1 FROM generations WHERE account=? AND sid=? AND state='building'",(aid,sid)).fetchone():
        raise ValueError("Há uma geração em preparação; conclua a operação antes de excluir.")
    c.execute("DELETE FROM manual_requests WHERE account=? AND sid=?",(aid,sid))
    c.execute("UPDATE lbs SET minutes=0,due=0 WHERE account=? AND sid=?",(aid,sid))
    changed=c.execute("""UPDATE generations SET state='grace',retire_at=?
        WHERE account=? AND sid=? AND state='active'""",(now()+max(30,grace)*60,aid,sid)).rowcount
    return changed

def cleanup(c,a,cf,xui):
    rows=c.execute("""SELECT r.* FROM records r JOIN generations g ON g.id=r.generation
        WHERE g.account=? AND g.state='grace' AND g.retire_at<=? AND r.gone=0
        ORDER BY g.retire_at,r.id""",(a["id"],now())).fetchall()
    available={r["id"] for r in c.execute("SELECT id FROM zones WHERE account=? AND available=1",(a["id"],))}
    # Preserve the entire retiring generation if one of its zones is no
    # longer accessible, so XUI is not left with partially deleted DNS.
    blocked={r["generation"] for r in rows if r["zone"] not in available}
    for zone,records in group([r for r in rows if r["generation"] not in blocked]).items():
        delete_zone(c,cf,zone,records)
    # Once all DNS for a generation are confirmed gone, one XUI transaction
    # per LB (combining all due generations). Existing unrelated domains survive.
    gens=c.execute("""SELECT g.* FROM generations g WHERE g.account=? AND g.state='grace'
        AND g.retire_at<=? AND NOT EXISTS(SELECT 1 FROM records r WHERE r.generation=g.id AND r.gone=0)""",
        (a["id"],now())).fetchall()
    bylb={}
    for g in gens: bylb.setdefault(g["sid"],[]).append(g)
    for sid,gs in bylb.items():
        names=[r["name"] for g in gs for r in c.execute("SELECT name FROM records WHERE generation=?",(g["id"],))]
        domains=xui.apply(sid,remove=names)
        with transaction(c):
            save_inventory(c,a["id"],sid,domains)
            for g in gs: c.execute("UPDATE generations SET state='deleted' WHERE id=?",(g["id"],))
        event(c,a["id"],f"LB {sid}: {len(names)} DNS antigos excluídos e reconciliados")

def rotate(c,a,cf,xui):
    lbs=c.execute("""SELECT l.*,m.requested_at AS manual_at FROM lbs l LEFT JOIN manual_requests m
        ON m.account=l.account AND m.sid=l.sid WHERE l.account=? AND l.available=1
        AND (l.minutes>0 OR m.sid IS NOT NULL) ORDER BY l.sid""",(a["id"],)).fetchall()
    for lb in lbs:
        if lb["manual_at"] is None and lb["due"]>now(): continue
        existing=c.execute("SELECT id FROM generations WHERE account=? AND sid=? AND state='building'",
                           (a["id"],lb["sid"])).fetchone()
        if existing: continue
        try:
            plan(c,lb)
            c.execute("UPDATE lbs SET error='' WHERE account=? AND sid=?",(a["id"],lb["sid"]))
        except ValueError as exc:
            c.execute("UPDATE lbs SET error=? WHERE account=? AND sid=?",(str(exc),a["id"],lb["sid"]))
    rows=c.execute("""SELECT r.* FROM records r JOIN generations g ON g.id=r.generation
        JOIN lbs l ON l.account=g.account AND l.sid=g.sid
        WHERE g.account=? AND g.state='building' AND l.available=1 AND
        (l.minutes>0 OR EXISTS(SELECT 1 FROM manual_requests m WHERE m.account=l.account AND m.sid=l.sid)) ORDER BY r.id""",
        (a["id"],)).fetchall()
    # Never publish or continue a partially built generation outside the
    # current scope. Keep its journal for recovery if access is restored.
    available={r["id"] for r in c.execute("SELECT id FROM zones WHERE account=? AND available=1",(a["id"],))}
    blocked={r["generation"] for r in rows if r["zone"] not in available}
    for gid in blocked:
        c.execute("""UPDATE lbs SET error='Geração em preparação contém domínio fora do token; restaure o acesso para reconciliar.'
            WHERE account=? AND sid=(SELECT sid FROM generations WHERE id=?)""",(a["id"],gid))
    # All eligible LBs share batch calls grouped by Cloudflare zone.
    for zone,records in group([r for r in rows if r["generation"] not in blocked]).items():
        create_zone(c,cf,zone,records)
    gens=c.execute("""SELECT g.*,l.minutes,l.grace AS current_grace FROM generations g
        JOIN lbs l ON l.account=g.account AND l.sid=g.sid
        WHERE g.account=? AND g.state='building' AND l.available=1 AND
        (l.minutes>0 OR EXISTS(SELECT 1 FROM manual_requests m WHERE m.account=l.account AND m.sid=l.sid))
        AND NOT EXISTS(SELECT 1 FROM records r WHERE r.generation=g.id AND r.remote_id IS NULL)
        ORDER BY g.sid""",(a["id"],)).fetchall()
    for g in gens:
        if g["id"] in blocked: continue
        names=[r["name"] for r in c.execute("SELECT name FROM records WHERE generation=?",(g["id"],))]
        if not names: raise RuntimeError("Geração vazia; publicação bloqueada")
        domains=xui.apply(g["sid"],add=names)
        t=now()
        # Only after DNS and XUI are confirmed, retire the previous active set.
        with transaction(c):
            grace=max(30,g["grace"],g["current_grace"])*60
            c.execute("""UPDATE generations SET state='grace',retire_at=?
                WHERE account=? AND sid=? AND state='active'""",(t+grace,a["id"],g["sid"]))
            c.execute("UPDATE generations SET state='active',published=? WHERE id=?",(t,g["id"]))
            c.execute("UPDATE lbs SET due=?,error='' WHERE account=? AND sid=?",(t+g["minutes"]*60,a["id"],g["sid"]))
            save_inventory(c,a["id"],g["sid"],domains)
            c.execute("DELETE FROM manual_requests WHERE account=? AND sid=?",(a["id"],g["sid"]))
        event(c,a["id"],f"LB {g['sid']}: {len(names)} DNS publicados; carência {grace//60} min")

def tick(c,cf_factory=Cloudflare,xui_factory=XUI):
    setmeta(c,"worker_started",now())
    for a in c.execute("SELECT * FROM accounts ORDER BY id").fetchall():
        # Connection diagnostics are independent, even while Cloudflare is throttled.
        if not run_checks(c,a,cf_factory,xui_factory): continue
        if a["retry_at"]>now(): continue
        if int(meta(c,"resume_at","0"))>now(): continue
        try:
            cf=cf_factory(c,a)
            xui=xui_factory(a)
            cleanup(c,a,cf,xui)
            rotate(c,a,cf,xui)
            c.execute("UPDATE accounts SET error='',retry_at=0 WHERE id=?",(a["id"],))
        except Deferred as exc:
            event(c,a["id"],str(exc))
            continue
        except Exception as exc:
            # Do not leak connection strings, token, raw database errors or payloads.
            msg=check_error("cloudflare" if isinstance(exc,CFError) else "xui",exc)
            c.execute("UPDATE accounts SET error=?,retry_at=? WHERE id=?",(msg[:300],now()+60,a["id"]))
            event(c,a["id"],"Reagendado: "+msg[:300])
    # Bound log history without deleting the lifecycle journal.
    with transaction(c):
        cutoff=now()-7*86400
        c.execute("DELETE FROM events WHERE at<?",(cutoff,))
        c.execute("""DELETE FROM records WHERE generation IN
            (SELECT id FROM generations WHERE state='deleted' AND retire_at<?)""",(cutoff,))
        c.execute("DELETE FROM generations WHERE state='deleted' AND retire_at<?",(cutoff,))
    setmeta(c,"worker_finished",now())

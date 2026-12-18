"""Small authenticated WSGI panel; run behind a local Gunicorn socket."""
import contextlib
import hashlib
import hmac
import ipaddress
import html
import json
import os
import re
import secrets
import time
import urllib.parse
from datetime import datetime, timezone
from http.cookies import SimpleCookie

import core

def esc(value): return html.escape(str(value),quote=True)
def stamp(t): return datetime.fromtimestamp(t,timezone.utc).strftime("%d/%m %H:%M UTC") if t else "—"
def password_hash(password,salt):
    return hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()

def set_password(c,password):
    if len(password)<12: raise ValueError("Senha deve ter no mínimo 12 caracteres")
    salt=secrets.token_hex(16)
    with core.transaction(c):
        core.setmeta(c,"admin_salt",salt)
        core.setmeta(c,"admin_hash",password_hash(password,salt))
        core.setmeta(c,"session_secret",secrets.token_hex(32))

def sign(c,s):
    return hmac.new(bytes.fromhex(core.meta(c,"session_secret")),s.encode(),hashlib.sha256).hexdigest()

def ticket(c):
    token=f"{int(time.time())+43200}.{secrets.token_hex(24)}"
    return token+"."+sign(c,token)

def get_session(c,env):
    try:
        cookies=SimpleCookie(env.get("HTTP_COOKIE",""))
        value=cookies["cf_lite_session"].value
        token,sig=value.rsplit(".",1)
        if int(token.split(".")[0])<=time.time() or not hmac.compare_digest(sign(c,token),sig):
            return ""
        return value
    except (KeyError,ValueError): return ""

def csrf(c,session): return sign(c,"csrf:"+session)

def input_field(name,label,kind="text",value="",attrs=""):
    return f'<label>{esc(label)}<input name="{name}" type="{kind}" value="{esc(value)}" {attrs}></label>'

def form(token,action,inner,button,cls=""):
    return f'<form method="post" class="{cls}"><input type="hidden" name="csrf" value="{esc(token)}"><input type="hidden" name="action" value="{action}">{inner}<button type="submit">{esc(button)}</button></form>'

def hidden(k,v):
    return f'<input type="hidden" name="{k}" value="{esc(v)}">'

CSS="""
:root{color-scheme:dark;--bg:#0c111b;--panel:#121b29;--line:#273448;--text:#e9f0fa;--muted:#9aacc2;--accent:#38c4a8}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
header{padding:19px 4vw;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:12px;background:#101827}
.brand{font-size:20px;font-weight:750;letter-spacing:-.6px;color:#fff}.brand span{color:var(--accent)}
main{max-width:1400px;margin:auto;padding:30px 4vw 50px}h1{font-size:28px;letter-spacing:-.7px;margin:0 0 4px}h2{font-size:19px;margin:0 0 12px}h3{font-size:15px;margin:0 0 8px}
p{margin:4px 0 14px;color:var(--muted)}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:18px}.stat strong{font-size:30px;display:block;color:var(--accent);line-height:1.2;margin-bottom:6px}
.panel{margin-bottom:16px}.row{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
label{display:block;color:var(--muted);font-size:12px;font-weight:600}input,select{display:block;margin-top:5px;width:100%;background:#0d1521;border:1px solid var(--line);border-radius:7px;color:var(--text);padding:9px;font:inherit}
input[type=checkbox]{display:inline;width:auto;margin-right:5px;accent-color:var(--accent)}button{border:0;border-radius:7px;background:var(--accent);color:#062c26;font-weight:750;padding:9px 15px;cursor:pointer;white-space:nowrap}button:hover{filter:brightness(1.15)}
form{margin:0}form:not(.inline)>button{margin-top:12px}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:11px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600;white-space:nowrap}
small,.muted{color:var(--muted)}.warn{color:#ffcb77}.error{color:#ff9e9e}.success{color:var(--accent)}.tabs{display:flex;gap:10px;flex-wrap:wrap}details>summary{cursor:pointer;color:var(--accent);font-weight:650}details[open]>summary{margin-bottom:12px}
.zone{display:inline-block;margin:2px 12px 2px 0}.msg{background:#18382f;padding:12px;border-radius:8px;margin:16px 0}.login{max-width:420px;margin:8vh auto}.login label{margin-bottom:14px}
a{color:var(--accent)}.mono{font-family:ui-monospace,monospace;word-break:break-word}.pill{padding:3px 8px;border:1px solid var(--line);border-radius:20px;white-space:nowrap}
@media(max-width:720px){main{padding:20px 12px}header{padding:14px}.panel{padding:13px}.stats{grid-template-columns:1fr 1fr}}
"""

def document(content):
    return '<!doctype html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CF Panel Lite</title><style>'+CSS+'</style></head><body>'+content+'</body></html>'

def login_page(c,env,msg=""):
    # Signed pre-login token prevents cross-site login submission.
    nonce=ticket(c)
    body='<main class="login"><div class="panel"><div class="brand">CF <span>Panel Lite</span></div><h1>Entrar</h1><p>Administração de DNS e load balancers.</p>'
    if msg: body+='<p class="error">'+esc(msg)+'</p>'
    body+='<form method="post">'+hidden("action","login")+hidden("nonce",nonce)+input_field("password","Senha do administrador","password",attrs='required autocomplete="current-password"')+'<button>Entrar</button></form></div></main>'
    return document(body)

def number(form,name,low,high):
    try: value=int(form.get(name,[""])[0])
    except ValueError: raise ValueError("Número inválido")
    if not low<=value<=high: raise ValueError(f"{name}: valor fora do intervalo {low}–{high}")
    return value

def val(f,k,default=""):
    return f.get(k,[default])[0].strip()

def account_add(c,f):
    name=val(f,"name")
    host=val(f,"host")
    database=val(f,"dbname")
    dbuser=val(f,"dbuser")
    token=val(f,"token")
    secret=f.get("dbpass",[""])[0]
    if not name or len(name)>100 or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}",host) or not re.fullmatch(r"[A-Za-z0-9_$-]{1,64}",database) or not dbuser or not token or not secret:
        raise ValueError("Preencha todos os dados da integração e revise host/banco")
    c.execute("""INSERT INTO accounts(name,token,host,port,dbname,dbuser,dbpass,main_id)
        VALUES(?,?,?,?,?,?,?,?)""",(name,core.encrypt(token),host.lower(),number(f,"port",1,65535),database,dbuser,core.encrypt(secret),number(f,"main_id",1,2147483647)))

def ids(c,f):
    aid=number(f,"account",1,2147483647)
    sid=number(f,"sid",1,2147483647)
    lb=c.execute("SELECT l.*,a.main_id FROM lbs l JOIN accounts a ON a.id=l.account WHERE l.account=? AND l.sid=?",(aid,sid)).fetchone()
    if not lb or sid<=lb["main_id"]: raise ValueError("LB inválido ou Main Server protegido")
    return aid,sid,lb

def update_lb(c,f):
    aid,sid,lb=ids(c,f)
    minutes=number(f,"minutes",0,60)
    if 0<minutes<5: raise ValueError("Rotação: 0 ou 5–60 minutos")
    qty=number(f,"quantity",1,20)
    grace=number(f,"grace",30,1440)
    selected=sorted(set(f.get("zone",[])))
    valid={z["id"] for z in c.execute("SELECT id FROM zones WHERE account=?",(aid,))}
    if not set(selected)<=valid: raise ValueError("Seleção de domínios inválida")
    if not lb["available"] and minutes: raise ValueError("LB indisponível")
    changed=(qty!=lb["quantity"] or selected!=json.loads(lb["selected"]) or minutes!=lb["minutes"])
    due=0 if changed else lb["due"]
    building=c.execute("SELECT 1 FROM generations WHERE account=? AND sid=? AND state='building'",(aid,sid)).fetchone()
    if building and (qty!=lb["quantity"] or selected!=json.loads(lb["selected"])):
        raise ValueError("Há uma geração em preparação. Retome e conclua antes de mudar domínios ou quantidade.")
    c.execute("UPDATE lbs SET minutes=?,quantity=?,grace=?,selected=?,due=?,error='' WHERE account=? AND sid=?",
              (minutes,qty,grace,json.dumps(selected),due,aid,sid))

def post(c,f):
    action=val(f,"action")
    if action=="add_account": account_add(c,f); return "Integração adicionada. Sincronização enfileirada."
    if action=="sync":
        c.execute("UPDATE accounts SET sync=1,retry_at=0 WHERE id=?",(number(f,"account",1,2147483647),))
        return "Sincronização enfileirada."
    if action=="save_lb": update_lb(c,f); return "Configuração salva."
    if action=="force":
        aid,sid,lb=ids(c,f)
        if not lb["minutes"] or not lb["available"]: raise ValueError("Ative primeiro a rotação desse LB")
        c.execute("UPDATE lbs SET due=0 WHERE account=? AND sid=?",(aid,sid))
        return "Criação/rotação enfileirada."
    if action=="all":
        aid=number(f,"account",1,2147483647)
        c.execute("UPDATE lbs SET due=0 WHERE account=? AND minutes>0 AND available=1",(aid,))
        return "Todos os LBs habilitados foram enfileirados."
    if action=="configure_all":
        aid=number(f,"account",1,2147483647)
        minutes=number(f,"minutes",0,60)
        if 0<minutes<5: raise ValueError("Rotação: 0 ou 5–60 minutos")
        qty=number(f,"quantity",1,20)
        grace=number(f,"grace",30,1440)
        with core.transaction(c):
            for lb in c.execute("SELECT sid,selected FROM lbs WHERE account=? AND available=1",(aid,)).fetchall():
                update_lb(c,{"account":[str(aid)],"sid":[str(lb["sid"])],"minutes":[str(minutes)],"quantity":[str(qty)],"grace":[str(grace)],"zone":json.loads(lb["selected"])})
        return "Configuração aplicada a todos os LBs disponíveis (seleção individual preservada)."
    raise ValueError("Ação inválida")

def dashboard(c,session,msg=""):
    token=csrf(c,session)
    counts={r["state"]:r["n"] for r in c.execute("""SELECT g.state,COUNT(r.id) n FROM generations g
         JOIN records r ON r.generation=g.id GROUP BY g.state""")}
    overdue=c.execute("""SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation
        WHERE g.state='grace' AND g.retire_at<=?""",(core.now(),)).fetchone()[0]
    resume=max(0,int(core.meta(c,"resume_at","0"))-core.now())
    out=['<header><div class="brand">CF <span>Panel Lite</span></div><div class="tabs"><a href="/">Atualizar</a>',
         form(token,"logout","","Sair","inline"),'</div></header><main><h1>DNS e Load Balancers</h1><p>Gerencie os registros DNS por LB, com substituição em lote e exclusão após carência.</p>']
    if msg: out.append('<div class="msg">'+esc(msg)+'</div>')
    out.append('<div class="stats">')
    for label,n in [("Ativos gerenciados",counts.get("active",0)),("Em criação",counts.get("building",0)),("Carência / exclusão",counts.get("grace",0)),("Exclusões vencidas",overdue)]:
        out.append(f'<div class="stat"><strong>{n}</strong>{label}</div>')
    out.append('</div>')
    if resume: out.append(f'<div class="panel warn">Cloudflare: espera compartilhada de {resume}s. Nenhuma operação será perdida.</div>')
    out.append('<div class="panel"><details><summary>Adicionar integração Cloudflare + XUI</summary>')
    fields=[input_field("name","Nome da integração",attrs="required"),input_field("token","Cloudflare API Token","password",attrs="required autocomplete=off"),input_field("host","Host do banco XUI",attrs="required"),input_field("port","Porta","number",3306,"required min=1 max=65535"),input_field("dbname","Banco XUI",value="xui",attrs="required"),input_field("dbuser","Usuário MySQL",attrs="required"),input_field("dbpass","Senha MySQL","password",attrs="required autocomplete=off"),input_field("main_id","ID do Main protegido","number",1,"required min=1")]
    out.append(form(token,"add_account",'<div class="grid">'+''.join(fields)+'</div>',"Adicionar"))
    out.append("</details></div>")
    for a in c.execute("SELECT * FROM accounts ORDER BY id").fetchall():
        aid=a["id"]
        aidfield=hidden("account",aid)
        zones=c.execute("SELECT * FROM zones WHERE account=? ORDER BY name",(aid,)).fetchall()
        lbs=c.execute("SELECT * FROM lbs WHERE account=? ORDER BY sid",(aid,)).fetchall()
        zone_names={z["id"]:z["name"] for z in zones}
        out.append(f'<section class="panel"><div class="row"><div><h2>{esc(a["name"])}</h2><p>{len(lbs)} LBs · {sum(z["available"] for z in zones)} domínios disponíveis</p></div><div class="tabs">')
        out.append(form(token,"sync",aidfield,"Sincronizar","inline"))
        out.append(form(token,"all",aidfield,"Criar/rotacionar todos ativos","inline"))
        out.append('</div></div>')
        if a["sync"]: out.append('<p class="warn">Sincronização pendente.</p>')
        if a["error"]: out.append('<p class="error">'+esc(a["error"])+'</p>')
        out.append('<p>'+esc(", ".join(z["name"] for z in zones if z["available"]) or "Nenhum domínio sincronizado")+'</p>')
        if lbs:
            fields=aidfield+'<div class="grid">'+input_field("minutes","Rotação (0 ou 5–60 min)","number",30,"required min=0 max=60")+input_field("quantity","Subdomínios por domínio/LB","number",2,"required min=1 max=20")+input_field("grace","Carência (min)","number",30,"required min=30 max=1440")+'</div>'
            out.append('<details><summary>Configurar todos os LBs</summary>'+form(token,"configure_all",fields,"Aplicar a todos")+ '</details>')
        out.append('<div class="scroll"><table><thead><tr><th>LB</th><th>Domínios</th><th>Ativos / desejados</th><th>Rotação</th><th>Próxima</th><th>Ações</th></tr></thead><tbody>')
        for lb in lbs:
            sid=lb["sid"]
            sels=json.loads(lb["selected"])
            active=c.execute("""SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation
              WHERE g.account=? AND g.sid=? AND g.state='active'""",(aid,sid)).fetchone()[0]
            try: desired=len(core.selected_zones(c,lb))*lb["quantity"]
            except ValueError: desired="—"
            domains=', '.join(zone_names.get(z,z) for z in sels) if sels else "Todos do token"
            out.append(f'<tr><td><b>{esc(lb["name"])}</b> <small>#{sid}</small><br><span class="mono">{esc(lb["ip"])}</span>'+(' <span class="warn">Indisponível</span>' if not lb["available"] else '')+'</td>')
            out.append(f'<td>{esc(domains)}</td><td>{active} / {desired}</td><td>{str(lb["minutes"])+" min" if lb["minutes"] else "Pausada"}</td><td>{stamp(lb["due"]) if lb["minutes"] else "—"}</td><td>')
            if lb["minutes"] and lb["available"]: out.append(form(token,"force",aidfield+hidden("sid",sid),"Enfileirar","inline"))
            out.append('</td></tr><tr><td colspan="6"><details><summary>Configurar LB '+str(sid)+'</summary>')
            fields=aidfield+hidden("sid",sid)+'<div class="grid">'+input_field("minutes","Rotação (0 ou 5–60 min)","number",lb["minutes"],"required min=0 max=60")+input_field("quantity","Subdomínios por domínio","number",lb["quantity"],"required min=1 max=20")+input_field("grace","Carência (min)","number",lb["grace"],"required min=30 max=1440")+'</div><p>Selecione os domínios deste LB. Sem seleção: todos os domínios ativos do token.</p>'
            for z in zones:
                check="checked" if z["id"] in sels else ""
                fields+=f'<label class="zone"><input type="checkbox" name="zone" value="{esc(z["id"])}" {check}>{esc(z["name"])}{"" if z["available"] else " (indisponível)"}</label>'
            out.append(form(token,"save_lb",fields,"Salvar LB"))
            if lb["error"]: out.append('<p class="error">'+esc(lb["error"])+'</p>')
            out.append('</details></td></tr>')
        out.append('</tbody></table></div></section>')
    out.append('<section class="panel"><h2>Registros gerenciados</h2><p>Últimos 200 DNS ativos, em preparação ou carência. Horário UTC.</p><div class="scroll"><table><thead><tr><th>DNS</th><th>LB</th><th>Estado</th><th>Publicação</th><th>Excluir após</th></tr></thead><tbody>')
    for r in c.execute("""SELECT r.*,g.account,g.sid,g.state,g.published,g.retire_at FROM records r JOIN generations g ON g.id=r.generation
        WHERE g.state!='deleted' ORDER BY g.id DESC,r.id DESC LIMIT 200"""):
        status={"building":"Em criação","active":"Ativo","grace":"Carência"}[r["state"]]
        if r["gone"]: status="DNS removido / XUI pendente"
        out.append(f'<tr><td class="mono">{esc(r["name"])}</td><td>{r["account"]}/{r["sid"]}</td><td>{status}</td><td>{stamp(r["published"])}</td><td>{stamp(r["retire_at"])}</td></tr>')
    out.append('</tbody></table></div></section><section class="panel"><h2>Atividade recente</h2><div class="scroll"><table><thead><tr><th>Data</th><th>Integração</th><th>Evento</th></tr></thead><tbody>')
    for e in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 50"):
        out.append(f'<tr><td>{stamp(e["at"])}</td><td>{esc(e["account"] or "—")}</td><td>{esc(e["message"])}</td></tr>')
    out.append('</tbody></table></div></section></main>')
    return document(''.join(out))

def response(start,status,body,headers=()):
    content=body.encode()
    start(status,[("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(content))),
        ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),
        ("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")]+list(headers))
    return [content]

def cookie(value,age,secure=False):
    return ("Set-Cookie",f"cf_lite_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"+("; Secure" if secure else ""))

def client_allowed(env):
    """Only trust the actual socket peer, never client-supplied proxy headers."""
    setting=os.environ.get("CF_LITE_ALLOWED_CLIENTS","").strip()
    if not setting:
        # Explicit direct/public mode permits any peer; login and CSRF still apply.
        if os.environ.get("CF_LITE_PUBLIC_ACCESS")=="1":
            return True
        # Otherwise fail closed for an accidentally configured external bind.
        bind=os.environ.get("CF_LITE_BIND","127.0.0.1:8095")
        return bind.startswith("127.0.0.1:")
    try:
        remote=ipaddress.ip_address(env.get("REMOTE_ADDR",""))
        networks=[ipaddress.ip_network(x.strip(),strict=False) for x in setting.split(",")]
        if not networks or any(x.prefixlen==0 for x in networks):
            return False
        return any(remote.version==n.version and remote in n for n in networks)
    except ValueError:
        return False

def application(env,start):
    if not client_allowed(env):
        return response(start,"403 Forbidden","IP não autorizado.")
    if env.get("PATH_INFO")!="/": return response(start,"404 Not Found","Not found")
    secure=os.environ.get("CF_LITE_SECURE_COOKIE")=="1"
    with contextlib.closing(core.db()) as c:
        session=get_session(c,env)
        if not core.meta(c,"admin_hash"):
            return response(start,"503 Service Unavailable","Configure o administrador com manage.py password.")
        method=env.get("REQUEST_METHOD")
        if method=="GET":
            return response(start,"200 OK",dashboard(c,session) if session else login_page(c,env))
        if method!="POST": return response(start,"405 Method Not Allowed","Método inválido")
        try: length=int(env.get("CONTENT_LENGTH") or 0)
        except ValueError: return response(start,"400 Bad Request","Requisição inválida")
        if length<0 or length>65536: return response(start,"413 Payload Too Large","Requisição muito grande")
        f=urllib.parse.parse_qs(env["wsgi.input"].read(length).decode("utf-8",errors="replace"),keep_blank_values=True,max_num_fields=5000)
        action=val(f,"action")
        if action=="login":
            nonce=val(f,"nonce")
            try:
                raw,sig=nonce.rsplit(".",1)
                valid=int(raw.split(".")[0])>time.time() and hmac.compare_digest(sign(c,raw),sig)
            except ValueError: valid=False
            # Global login throttle (local admin panel), persistent per window.
            with core.transaction(c):
                t=core.now()
                window=int(core.meta(c,"login_window","0"))
                attempts=int(core.meta(c,"login_attempts","0"))
                if t-window>=60: window=t;attempts=0
                if attempts>=10: return response(start,"429 Too Many Requests",login_page(c,env,"Muitas tentativas. Aguarde um minuto."))
                core.setmeta(c,"login_window",window);core.setmeta(c,"login_attempts",attempts+1)
            pw=f.get("password",[""])[0]
            if valid and len(pw)<=1024 and hmac.compare_digest(password_hash(pw,core.meta(c,"admin_salt")),core.meta(c,"admin_hash")):
                return response(start,"303 See Other","", [("Location","/"),cookie(ticket(c),43200,secure)])
            return response(start,"401 Unauthorized",login_page(c,env,"Senha inválida."))
        if not session or not hmac.compare_digest(val(f,"csrf"),csrf(c,session)):
            return response(start,"403 Forbidden","Sessão ou CSRF inválido")
        if action=="logout": return response(start,"303 See Other","",[("Location","/"),cookie("",0,secure)])
        try:
            with core.lock():
                msg=post(c,f)
        except BlockingIOError:
            msg="Worker processando. Aguarde este ciclo e tente novamente."
        except (ValueError,core.sqlite3.IntegrityError) as exc:
            msg=str(exc) if isinstance(exc,ValueError) else "Configuração duplicada ou inválida."
        return response(start,"200 OK",dashboard(c,session,msg))

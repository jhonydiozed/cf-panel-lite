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
    return f'<form method="post" action="/" class="{cls}"><input type="hidden" name="csrf" value="{esc(token)}"><input type="hidden" name="action" value="{action}">{inner}<button type="submit">{esc(button)}</button></form>'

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
form.danger button{background:#753b43;color:#ffe2e2}details{margin:10px 0}.stat p{margin-top:8px}.stat form{margin-top:10px}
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

def account_id(c,f):
    aid=number(f,"account",1,2147483647)
    a=c.execute("SELECT * FROM accounts WHERE id=?",(aid,)).fetchone()
    if not a: raise ValueError("Integração não encontrada.")
    return a

def account_fields(f,existing=None):
    name=val(f,"name")
    host=val(f,"host").lower()
    database=val(f,"dbname")
    dbuser=val(f,"dbuser")
    token=val(f,"token")
    secret=f.get("dbpass",[""])[0]
    if not name or len(name)>100 or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}",host) or not re.fullmatch(r"[A-Za-z0-9_$-]{1,64}",database) or not dbuser or (existing is None and (not token or not secret)):
        raise ValueError("Preencha todos os dados da integração e revise host/banco.")
    return (name,core.encrypt(token) if token else existing["token"],host,number(f,"port",1,65535),
            database,dbuser,core.encrypt(secret) if secret else existing["dbpass"],number(f,"main_id",1,2147483647))

def account_add(c,f):
    fields=account_fields(f)
    with core.transaction(c):
        aid=c.execute("""INSERT INTO accounts(name,token,host,port,dbname,dbuser,dbpass,main_id,sync)
            VALUES(?,?,?,?,?,?,?,?,0)""",fields).lastrowid
        core.request_check(c,aid)
        core.event(c,aid,"Integração cadastrada; testes de conexão pendentes.")
    return aid

def account_update(c,f):
    a=account_id(c,f)
    fields=account_fields(f,a)
    # Never point a managed generation to another DB or change the protected ID
    # while records are still active, building or in grace.
    if (fields[2],fields[3],fields[4],fields[7])!=(a["host"],a["port"],a["dbname"],a["main_id"]):
        if c.execute("SELECT 1 FROM generations WHERE account=? AND state!='deleted'",(a["id"],)).fetchone():
            raise ValueError("Há registros gerenciados neste XUI. Host, banco e Main não podem ser trocados até concluir a exclusão.")
        if c.execute("SELECT 1 FROM generations WHERE account=?",(a["id"],)).fetchone():
            raise ValueError("Para trocar o XUI de uma integração com histórico, cadastre outra integração.")
        with core.transaction(c):
            c.execute("DELETE FROM manual_requests WHERE account=?",(a["id"],))
            c.execute("DELETE FROM lb_inventory WHERE account=?",(a["id"],))
            c.execute("DELETE FROM lbs WHERE account=?",(a["id"],))
            c.execute("UPDATE accounts SET name=?,token=?,host=?,port=?,dbname=?,dbuser=?,dbpass=?,main_id=?,sync=0,retry_at=0,error='' WHERE id=?",fields+(a["id"],))
            core.request_check(c,a["id"])
    else:
        with core.transaction(c):
            c.execute("UPDATE accounts SET name=?,token=?,host=?,port=?,dbname=?,dbuser=?,dbpass=?,main_id=?,sync=0,retry_at=0,error='' WHERE id=?",fields+(a["id"],))
            core.request_check(c,a["id"])

def ready_for_manual(c,aid):
    if c.execute("SELECT COUNT(*) FROM connection_checks WHERE account=? AND status='ok'",(aid,)).fetchone()[0]!=2:
        raise ValueError("Valide Cloudflare e XUIOne antes de criar/rotacionar DNS.")

def ids(c,f):
    aid=number(f,"account",1,2147483647)
    sid=number(f,"sid",1,2147483647)
    lb=c.execute("SELECT l.*,a.main_id FROM lbs l JOIN accounts a ON a.id=l.account WHERE l.account=? AND l.sid=?",(aid,sid)).fetchone()
    if not lb or sid<=lb["main_id"]: raise ValueError("LB inválido ou Main Server protegido")
    return aid,sid,lb

def update_lb(c,f,preserve_selection=False):
    aid,sid,lb=ids(c,f)
    minutes=number(f,"minutes",0,60)
    if 0<minutes<5: raise ValueError("Rotação: 0 ou 5–60 minutos")
    qty=number(f,"quantity",1,20)
    grace=number(f,"grace",30,1440)
    selected=sorted(set(f.get("zone",[])))
    valid={z["id"] for z in c.execute("SELECT id FROM zones WHERE account=? AND available=1",(aid,))}
    if not preserve_selection:
        if c.execute("SELECT 1 FROM connection_checks WHERE account=? AND service='cloudflare' AND status='ok'",(aid,)).fetchone() is None:
            raise ValueError("Sincronize os domínios da Cloudflare antes de alterar a seleção.")
        if not set(selected)<=valid: raise ValueError("Seleção contém domínio fora do token; sincronize e selecione novamente.")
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
    if action=="add_account":
        account_add(c,f)
        return "Integração salva com sucesso. Os dois testes estão na fila; clique em Atualizar status em alguns segundos."
    if action=="edit_account":
        account_update(c,f)
        return "Configuração atualizada. Novos testes de conexão enfileirados."
    if action in ("sync","test_cf","test_xui"):
        aid=account_id(c,f)["id"]
        services={"sync":("cloudflare","xui"),"test_cf":("cloudflare",),"test_xui":("xui",)}[action]
        with core.transaction(c):
            core.request_check(c,aid,services)
            c.execute("UPDATE accounts SET retry_at=0 WHERE id=?",(aid,))
        return "Teste solicitado. Aguarde o worker e clique em Atualizar status."
    if action=="save_lb": update_lb(c,f); return "Configuração salva."
    if action=="force":
        aid,sid,lb=ids(c,f)
        with core.transaction(c):
            aid,sid,lb=ids(c,f)
            ready_for_manual(c,aid)
            if not lb["available"]: raise ValueError("LB indisponível.")
            core.selected_zones(c,lb)
            core.queue_manual(c,aid,sid)
        return "Criação/rotação manual enfileirada, mesmo com rotação automática em 0."
    if action in ("all","create_missing"):
        aid=account_id(c,f)["id"]
        ready_for_manual(c,aid)
        candidates=c.execute("SELECT * FROM lbs WHERE account=? AND available=1",(aid,)).fetchall()
        queued=0
        with core.transaction(c):
            for lb in candidates:
                if action=="create_missing" and c.execute("SELECT 1 FROM generations WHERE account=? AND sid=? AND state='active'",(aid,lb["sid"])).fetchone():
                    continue
                core.selected_zones(c,lb)
                core.queue_manual(c,aid,lb["sid"])
                queued+=1
        return f"{queued} LB(s) enfileirados. A rotação automática não foi alterada."
    if action in ("retire","retire_all"):
        if val(f,"confirm")!="yes": raise ValueError("Confirme a exclusão após a carência.")
        if action=="retire":
            aid,sid,lb=ids(c,f)
            candidates=[lb]
        else:
            aid=account_id(c,f)["id"]
            candidates=c.execute("SELECT * FROM lbs WHERE account=?",(aid,)).fetchall()
        with core.transaction(c):
            retired=sum(core.schedule_retire(c,aid,lb["sid"],lb["grace"]) for lb in candidates)
        core.event(c,aid,f"Exclusão manual agendada: {retired} geração(ões); rotação pausada.")
        return f"{retired} geração(ões) serão excluídas após a carência. Rotação pausada."
    if action=="configure_all":
        aid=number(f,"account",1,2147483647)
        minutes=number(f,"minutes",0,60)
        if 0<minutes<5: raise ValueError("Rotação: 0 ou 5–60 minutos")
        qty=number(f,"quantity",1,20)
        grace=number(f,"grace",30,1440)
        with core.transaction(c):
            for lb in c.execute("SELECT sid,selected FROM lbs WHERE account=? AND available=1",(aid,)).fetchall():
                update_lb(c,{"account":[str(aid)],"sid":[str(lb["sid"])],"minutes":[str(minutes)],"quantity":[str(qty)],"grace":[str(grace)],"zone":json.loads(lb["selected"])},preserve_selection=True)
        return "Configuração aplicada a todos os LBs disponíveis (seleção individual preservada)."
    raise ValueError("Ação inválida")

def dashboard(c,session,msg="",query=None):
    token=csrf(c,session)
    query=query or {}
    counts={r["state"]:r["n"] for r in c.execute("""SELECT g.state,COUNT(r.id) n FROM generations g
         JOIN records r ON r.generation=g.id GROUP BY g.state""")}
    overdue=c.execute("""SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation
        WHERE g.state='grace' AND g.retire_at<=?""",(core.now(),)).fetchone()[0]
    resume=max(0,int(core.meta(c,"resume_at","0"))-core.now())
    out=['<header><div class="brand">CF <span>Panel Lite</span></div><div class="tabs"><a href="/">Atualizar status</a>',
         form(token,"logout","","Sair","inline"),'</div></header><main><h1>DNS e Load Balancers</h1><p>Gerencie os registros DNS por LB, com substituição em lote e exclusão após carência.</p>']
    if msg: out.append('<div class="msg">'+esc(msg)+'</div>')
    out.append('<div class="stats">')
    for label,n in [("Ativos gerenciados",counts.get("active",0)),("Em criação",counts.get("building",0)),("Carência / exclusão",counts.get("grace",0)),("Exclusões vencidas",overdue)]:
        out.append(f'<div class="stat"><strong>{n}</strong>{label}</div>')
    out.append('</div>')
    if resume: out.append(f'<div class="panel warn">Cloudflare: espera compartilhada de {resume}s. Nenhuma operação será perdida.</div>')
    accounts=c.execute("SELECT * FROM accounts ORDER BY id").fetchall()
    started=int(core.meta(c,"worker_started","0"))
    finished=int(core.meta(c,"worker_finished","0"))
    worker_text=(
        f"Último ciclo concluído: {stamp(finished)}" if finished and finished>=started else
        f"Ciclo iniciado: {stamp(started)}" if started else "Worker ainda não registrou execução.")
    css="success" if finished and core.now()-finished<=120 else "warn"
    out.append(f'<div class="panel row"><div><b>Worker</b> · <span class="{css}">{esc(worker_text)}</span></div><a href="/">Atualizar status</a></div>')
    if not accounts:
        out.append('<div class="panel"><h2>Nenhuma integração cadastrada</h2><p>Salve a integração abaixo. Os testes de Cloudflare e XUIOne serão exibidos separadamente e os LBs aparecerão após a consulta ao banco.</p></div>')
    out.append('<div class="panel"><details'+(' open' if not accounts else '')+'><summary>Adicionar integração Cloudflare + XUI</summary>')
    fields=[input_field("name","Nome da integração",attrs="required"),input_field("token","Cloudflare API Token","password",attrs="required autocomplete=off"),input_field("host","Host do banco XUI",attrs="required"),input_field("port","Porta","number",3306,"required min=1 max=65535"),input_field("dbname","Banco XUI",value="xui",attrs="required"),input_field("dbuser","Usuário MySQL",attrs="required"),input_field("dbpass","Senha MySQL","password",attrs="required autocomplete=off"),input_field("main_id","ID do Main protegido","number",1,"required min=1")]
    out.append(form(token,"add_account",'<div class="grid">'+''.join(fields)+'</div>',"Salvar e testar conexão"))
    out.append("</details></div>")
    for a in accounts:
        aid=a["id"]
        aidfield=hidden("account",aid)
        checks={r["service"]:r for r in c.execute("SELECT * FROM connection_checks WHERE account=?",(aid,))}
        cf_ok=bool(checks.get("cloudflare") and checks["cloudflare"]["status"]=="ok")
        zones=c.execute("SELECT * FROM zones WHERE account=? AND available=1 ORDER BY name",(aid,)).fetchall() if cf_ok else []
        lbs=c.execute("SELECT * FROM lbs WHERE account=? ORDER BY sid",(aid,)).fetchall()
        zone_names={z["id"]:z["name"] for z in zones}
        out.append(f'<section class="panel"><div class="row"><div><h2>{esc(a["name"])}</h2><p>{len(lbs)} LBs · {len(zones)} domínios disponíveis</p></div><div class="tabs">')
        out.append(form(token,"sync",aidfield,"Testar ambas / sincronizar","inline"))
        out.append('</div></div>')
        out.append('<div class="grid">')
        for service,title,act in (("cloudflare","Cloudflare API","test_cf"),("xui","XUIOne / MySQL","test_xui")):
            check=checks.get(service)
            state=check["status"] if check else "pending"
            label={"ok":"Conectado","error":"Falha","waiting":"Aguardando API","pending":"Pendente"}[state]
            color={"ok":"success","error":"error","waiting":"warn","pending":"warn"}[state]
            out.append(f'<div class="stat"><div class="row"><b>{title}</b><span class="pill {color}">{label}</span></div>')
            if service=="xui": out.append(f'<small>{esc(a["host"])}:{a["port"]} / {esc(a["dbname"])}</small>')
            out.append(f'<p>{esc(check["message"] if check else "Aguardando primeira validação")}</p>')
            if check and check["checked_at"]: out.append(f'<small>Último teste: {stamp(check["checked_at"])}</small>')
            out.append(form(token,act,aidfield,"Testar conexão","inline")+'</div>')
        out.append('</div>')
        ready=all(checks.get(k) and checks[k]["status"]=="ok" for k in ("cloudflare","xui"))
        if a["error"]: out.append('<p class="error">Operação: '+esc(a["error"])+'</p>')
        out.append('<div class="row"><h3>Domínios do token</h3>'+form(token,"test_cf",aidfield,"Sincronizar domínios agora","inline")+'</div>')
        out.append('<p>'+esc(", ".join(z["name"] for z in zones) or ("Nenhum domínio acessível" if cf_ok else "Aguardando validação do token; lista anterior oculta."))+'</p><small>Atualização automática a cada 5 minutos, respeitando o limite da API.</small>')
        edit=[input_field("name","Nome",value=a["name"],attrs="required"),input_field("token","Novo token (opcional)","password",attrs="autocomplete=off"),
              input_field("host","Host XUI",value=a["host"],attrs="required"),input_field("port","Porta","number",a["port"],"required min=1 max=65535"),
              input_field("dbname","Banco XUI",value=a["dbname"],attrs="required"),input_field("dbuser","Usuário MySQL",value=a["dbuser"],attrs="required"),
              input_field("dbpass","Nova senha MySQL (opcional)","password",attrs="autocomplete=off"),input_field("main_id","Main protegido","number",a["main_id"],"required min=1")]
        out.append('<details><summary>Editar conexão / credenciais</summary>'+form(token,"edit_account",aidfield+'<div class="grid">'+''.join(edit)+'</div>',"Salvar e testar")+'</details>')
        if not ready: out.append('<p class="warn">Valide ambas as conexões para liberar criação/rotação de DNS. Os testes não alteram registros.</p>')
        if not lbs: out.append('<p class="warn">Nenhum LB consultado. Confira o status do XUIOne e o ID do Main.</p>')
        if lbs:
            out.append('<div class="row"><h3>Gerenciamento de CDNs</h3><div class="tabs">')
            if ready and zones:
                out.append(form(token,"create_missing",aidfield,"Criar DNS faltantes","inline"))
                out.append(form(token,"all",aidfield,"Rotacionar todos os LBs","inline"))
            out.append('</div></div>')
            out.append('<details><summary>Excluir DNS gerenciados de todos os LBs</summary><p>Agenda a exclusão da geração ativa depois da carência e pausa a rotação. DNS externos não serão removidos.</p>')
            out.append(form(token,"retire_all",aidfield+'<label><input type="checkbox" name="confirm" value="yes" required>Confirmo a remoção após a carência e a pausa de todos os LBs.</label>',"Agendar exclusão em lote","danger")+'</details>')
            fields=aidfield+'<div class="grid">'+input_field("minutes","Rotação (0 ou 5–60 min)","number",30,"required min=0 max=60")+input_field("quantity","Subdomínios por domínio/LB","number",2,"required min=1 max=20")+input_field("grace","Carência (min)","number",30,"required min=30 max=1440")+'</div>'
            out.append('<details><summary>Configurar todos os LBs</summary>'+form(token,"configure_all",fields,"Aplicar a todos")+ '</details>')
        out.append('<div class="scroll"><table><thead><tr><th>LB</th><th>Domínios</th><th>Ativos / desejados</th><th>Rotação</th><th>Próxima</th><th>Ações</th></tr></thead><tbody>')
        for lb in lbs:
            sid=lb["sid"]
            sels=json.loads(lb["selected"])
            active=c.execute("""SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation
              WHERE g.account=? AND g.sid=? AND g.state='active'""",(aid,sid)).fetchone()[0]
            try: desired=len(core.selected_zones(c,lb))*lb["quantity"] if cf_ok else "—"
            except ValueError: desired="—"
            missing=set(sels)-set(zone_names)
            domains=', '.join(zone_names[z] for z in sels if z in zone_names) if sels else "Todos do token"
            if sels and missing: domains+=(f" · {len(missing)} seleção(ões) indisponível(is); revise" if cf_ok else " (aguardando sincronização)")
            out.append(f'<tr><td><b>{esc(lb["name"])}</b> <small>#{sid}</small><br><span class="mono">{esc(lb["ip"])}</span>'+(' <span class="warn">Indisponível</span>' if not lb["available"] else '')+'</td>')
            out.append(f'<td>{esc(domains)}</td><td>{active} / {desired}</td><td>{str(lb["minutes"])+" min" if lb["minutes"] else "Pausada"}</td><td>{stamp(lb["due"]) if lb["minutes"] else "—"}</td><td>')
            manual=c.execute("SELECT 1 FROM manual_requests WHERE account=? AND sid=?",(aid,sid)).fetchone()
            building=c.execute("SELECT 1 FROM generations WHERE account=? AND sid=? AND state='building'",(aid,sid)).fetchone()
            if manual or building: out.append('<span class="pill warn">Na fila / preparando</span>')
            if ready and zones and not missing and lb["available"]:
                out.append(form(token,"force",aidfield+hidden("sid",sid),"Rotacionar DNS" if active else "Criar DNS","inline"))
            if active and not building:
                out.append('<details><summary>Excluir DNS</summary>'+form(token,"retire",aidfield+hidden("sid",sid)+'<label><input type="checkbox" name="confirm" value="yes" required>Excluir após carência e pausar LB</label>',"Confirmar exclusão","danger")+'</details>')
            if lb["error"]: out.append('<p class="error">'+esc(lb["error"])+'</p>')
            out.append('</td></tr><tr><td colspan="6"><details><summary>Configurar LB '+str(sid)+' · ver DNS do XUIOne</summary>')
            fields=aidfield+hidden("sid",sid)+'<div class="grid">'+input_field("minutes","Rotação (0 ou 5–60 min)","number",lb["minutes"],"required min=0 max=60")+input_field("quantity","Subdomínios por domínio","number",lb["quantity"],"required min=1 max=20")+input_field("grace","Carência (min)","number",lb["grace"],"required min=30 max=1440")+'</div><p>Selecione os domínios deste LB. Sem seleção: todos os domínios ativos do token.</p>'
            if cf_ok:
                if missing: fields+='<p class="warn">Domínios anteriormente selecionados foram removidos do token. Revise a seleção antes de salvar; vazio significa todos os domínios atuais.</p>'
                for z in zones:
                    check="checked" if z["id"] in sels else ""
                    fields+=f'<label class="zone"><input type="checkbox" name="zone" value="{esc(z["id"])}" {check}>{esc(z["name"])}</label>'
                out.append(form(token,"save_lb",fields,"Salvar LB"))
            else:
                out.append('<p class="warn">Sincronize a Cloudflare antes de editar os domínios deste LB.</p>')
            inv=c.execute("SELECT * FROM lb_inventory WHERE account=? AND sid=?",(aid,sid)).fetchone()
            if inv:
                out.append(f'<h3>Domínios lidos do XUIOne ({stamp(inv["checked_at"])})</h3><p class="mono">'+esc(", ".join(json.loads(inv["domains"])) or "Nenhum domínio cadastrado")+'</p><small>Inclui domínios externos, que o Lite não excluirá.</small>')
            if lb["error"]: out.append('<p class="error">'+esc(lb["error"])+'</p>')
            out.append('</details></td></tr>')
        out.append('</tbody></table></div></section>')
    status_filter=val(query,"state","all")
    if status_filter not in ("all","active","building","grace","deleted"): status_filter="all"
    aid_filter=val(query,"a","")
    sid_filter=val(query,"lb","")
    if not aid_filter.isdigit() or len(aid_filter)>10: aid_filter=""
    if not sid_filter.isdigit() or len(sid_filter)>10: sid_filter=""
    try: page=max(1,min(100000,int(val(query,"page","1"))))
    except ValueError: page=1
    conditions=[];params=[]
    if status_filter=="all": conditions.append("g.state!='deleted'")
    else: conditions.append("g.state=?");params.append(status_filter)
    if aid_filter: conditions.append("g.account=?");params.append(int(aid_filter))
    if sid_filter: conditions.append("g.sid=?");params.append(int(sid_filter))
    where=" WHERE "+" AND ".join(conditions)
    total=c.execute("SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation"+where,params).fetchone()[0]
    pages=max(1,(total+99)//100)
    page=min(page,pages)
    out.append('<section class="panel" id="records"><h2>Registros gerenciados</h2><form method="get" action="/#records"><div class="grid"><label>Estado<select name="state">')
    for k,l in (("all","Todos não excluídos"),("active","Ativos"),("building","Em preparação"),("grace","Carência"),("deleted","Excluídos")):
        out.append(f'<option value="{k}"'+(' selected' if k==status_filter else '')+f'>{l}</option>')
    out.append('</select></label><label>Integração<select name="a"><option value="">Todas</option>')
    for a in accounts:
        out.append(f'<option value="{a["id"]}"'+(' selected' if str(a["id"])==aid_filter else '')+'>'+esc(a["name"])+'</option>')
    out.append('</select></label>'+input_field("lb","ID do LB (opcional)","number",sid_filter,"min=1")+'</div><button>Filtrar DNS</button></form>')
    out.append(f'<p>{total} registros · página {page} de {pages} · horário UTC.</p><div class="scroll"><table><thead><tr><th>DNS</th><th>LB</th><th>Estado</th><th>Publicação</th><th>Excluir após</th></tr></thead><tbody>')
    for r in c.execute("""SELECT r.*,g.account,g.sid,g.state,g.published,g.retire_at,a.name AS account_name,l.name AS lb_name
        FROM records r JOIN generations g ON g.id=r.generation JOIN accounts a ON a.id=g.account
        JOIN lbs l ON l.account=g.account AND l.sid=g.sid"""+where+" ORDER BY g.id DESC,r.id DESC LIMIT 100 OFFSET ?",params+[(page-1)*100]):
        status={"building":"Em criação","active":"Ativo","grace":"Carência","deleted":"Excluído"}[r["state"]]
        if r["gone"] and r["state"]!="deleted": status="DNS removido / XUI pendente"
        out.append(f'<tr><td class="mono">{esc(r["name"])}</td><td>{esc(r["account_name"])} / {esc(r["lb_name"])} #{r["sid"]}</td><td>{status}</td><td>{stamp(r["published"])}</td><td>{stamp(r["retire_at"])}</td></tr>')
    if not total: out.append('<tr><td colspan="5" class="muted">Nenhum DNS corresponde ao filtro.</td></tr>')
    out.append('</tbody></table></div><div class="tabs">')
    for label,target in (("Página anterior",page-1),("Próxima página",page+1)):
        if 1<=target<=pages:
            link=urllib.parse.urlencode({"state":status_filter,"a":aid_filter,"lb":sid_filter,"page":target})
            out.append(f'<a href="/?{esc(link)}#records">{label}</a>')
    out.append('</div>')
    out.append('</section><section class="panel"><h2>Atividade recente</h2><div class="scroll"><table><thead><tr><th>Data</th><th>Integração</th><th>Evento</th></tr></thead><tbody>')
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
            try: query=urllib.parse.parse_qs(env.get("QUERY_STRING",""),max_num_fields=30)
            except ValueError: query={}
            return response(start,"200 OK",dashboard(c,session,query=query) if session else login_page(c,env))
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
            if action in ("add_account","sync","test_cf","test_xui","force","all","create_missing"):
                msg=post(c,f)
            else:
                with core.lock():
                    msg=post(c,f)
        except BlockingIOError:
            msg="Worker processando. Aguarde este ciclo e tente novamente."
        except (ValueError,core.sqlite3.IntegrityError) as exc:
            msg=str(exc) if isinstance(exc,ValueError) else "Configuração duplicada ou inválida. Confira o nome e o banco XUI; uma integração por banco."
        return response(start,"200 OK",dashboard(c,session,msg))

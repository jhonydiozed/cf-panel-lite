"""Small authenticated WSGI panel; run behind a local Gunicorn socket."""
import base64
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

def form(token,action,inner,button,cls="",url="/"):
    return f'<form method="post" action="{esc(url)}" class="{esc(cls)}"><input type="hidden" name="csrf" value="{esc(token)}"><input type="hidden" name="action" value="{action}">{inner}<button type="submit">{esc(button)}</button></form>'

def hidden(k,v):
    return f'<input type="hidden" name="{k}" value="{esc(v)}">'

BULK_JS = """document.querySelectorAll('form[data-bulk]').forEach(function(form) {
  var boxes = Array.from(form.elements).filter(function(el) { return el.name === 'lb_ids' && el.type === 'checkbox' && !el.disabled; });
  var count = form.querySelector('[data-count]');
  var toolbars = Array.from(document.querySelectorAll('[data-bulk-for]')).filter(function(el) { return el.dataset.bulkFor === form.id; });
  var actions = form.querySelectorAll('[data-requires-selection]');
  function update() {
    var n = boxes.filter(function(el) { return el.checked; }).length;
    var label = n + ' de ' + boxes.length + ' LBs selecionados';
    if (count) count.textContent = label;
    toolbars.forEach(function(el) { el.querySelector('[data-count]').textContent = label; });
    actions.forEach(function(el) { el.disabled = n === 0; });
  }
  toolbars.forEach(function(tools) {
    tools.hidden = false;
    tools.querySelectorAll('[data-mark]').forEach(function(button) {
      button.addEventListener('click', function() {
        boxes.forEach(function(el) { el.checked = button.dataset.mark === 'all'; });
        update();
      });
    });
  });
  boxes.forEach(function(el) { el.addEventListener('change', update); });
  update();
  var mode = form.querySelector('[name="zone_mode"]');
  if (mode) {
    var zones = Array.from(form.elements).filter(function(el) { return el.name === 'zone'; });
    function zoneMode() {
      zones.forEach(function(el) { el.disabled = mode.value === 'all'; });
    }
    mode.addEventListener('change', zoneMode);
    zoneMode();
  }
});"""
BULK_SCRIPT_HASH = base64.b64encode(hashlib.sha256(BULK_JS.encode()).digest()).decode()

CSS="""
:root{color-scheme:dark;--bg:#0b111c;--sidebar:#101826;--panel:#141f30;--sub:#101a29;--line:#28374a;--text:#edf3fa;--muted:#a3b4c8;--accent:#56d6bd;--accent-bg:#193b38;--warn:#f8cb82;--error:#ffa3a9}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}button,input,select{font:inherit}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.shell{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}
.sidebar{background:var(--sidebar);border-right:1px solid var(--line);position:sticky;top:0;height:100vh;overflow:auto;padding:24px 14px 18px;display:flex;flex-direction:column}
.brand{display:flex;align-items:center;gap:11px;font-size:19px;font-weight:760;letter-spacing:-.5px;color:#fff;padding:0 10px}.brand span{color:var(--accent)}.brand-mark{width:34px;height:34px;border:1px solid #3f776e;background:#1c3b39;color:var(--accent);border-radius:9px;display:grid;place-items:center;font-size:13px;font-weight:800;letter-spacing:0;flex:none}
.sidebar nav{margin-top:35px;display:flex;flex-direction:column;gap:4px}.nav-heading{color:var(--muted);font-size:11px;font-weight:650;margin:18px 10px 4px;text-transform:uppercase;letter-spacing:.6px}
.nav-link{color:var(--muted);padding:10px 13px;border:1px solid transparent;border-radius:8px;font-weight:600;display:flex;align-items:center;gap:8px}
.nav-link:hover{background:#1b293b;text-decoration:none;color:var(--text)}.nav-link[aria-current=page]{background:#1b3839;border-color:#30635e;color:var(--accent)}
.side-footer{margin-top:auto;padding:24px 10px 0;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
.workspace{min-width:0}.topbar{min-height:65px;display:flex;justify-content:space-between;align-items:center;gap:12px;padding:13px 30px;background:#101826;border-bottom:1px solid var(--line)}
.topbar .tabs{justify-content:flex-end}.breadcrumb{color:var(--muted);font-size:13px}.breadcrumb b{color:var(--text)}
main{max-width:1470px;margin:auto;padding:28px 30px 50px;min-width:0}
.page-head{margin:0 0 25px}.page-head h1{font-size:29px;line-height:1.2;letter-spacing:-.8px;margin:0 0 6px;font-weight:730}.page-head p{margin:0;color:var(--muted);max-width:75ch}
h1,h2,h3{line-height:1.3}h2{font-size:18px;margin:0 0 14px;font-weight:700}h3{font-size:15px;margin:0 0 8px}p{margin:4px 0 14px;color:var(--muted)}small,.muted{color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:22px}
.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;min-width:0}.stat{display:flex;flex-direction:column;gap:7px}.stat strong{font-size:31px;color:var(--text);line-height:1.2;letter-spacing:-1px;font-variant-numeric:tabular-nums}.stat .metric-label{font-size:13px;color:var(--muted);font-weight:600}.stat a{font-size:12px;margin-top:4px;align-self:flex-start}.panel{margin-bottom:18px}.panel h2:last-child,.panel p:last-child{margin-bottom:0}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.row.start{align-items:flex-start}.row h2,.row h3,.row p{margin:0}.section-head{margin-bottom:15px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px}.grid.two{grid-template-columns:repeat(2,minmax(0,1fr))}.grid.three{grid-template-columns:repeat(3,minmax(0,1fr))}
.subpanel{padding:16px;border:1px solid var(--line);background:var(--sub);border-radius:9px;min-width:0}.subpanel p{margin-bottom:10px}.split{display:grid;grid-template-columns: minmax(0,1.5fr) minmax(0,1fr);gap:18px;align-items:start}.tabs{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
label{display:block;color:var(--muted);font-size:12px;font-weight:650}input,select{display:block;margin-top:6px;width:100%;background:#0e1726;border:1px solid #3a4b62;border-radius:7px;color:var(--text);padding:10px;min-height:39px}
input[type=checkbox]{display:inline-block;min-height:0;width:auto;margin:0 7px 0 0;accent-color:var(--accent);vertical-align:middle}
button,.btn{display:inline-flex;align-items:center;justify-content:center;border:1px solid transparent;border-radius:7px;background:var(--accent);color:#092d2a;font-weight:720;padding:9px 14px;cursor:pointer;text-decoration:none;line-height:1.4;text-align:center;min-height:38px}
button:hover,.btn:hover{filter:brightness(1.12);text-decoration:none}.btn.secondary,form.secondary button,form.inline.secondary button{border-color:#3a4b62;background:#1b2a3c;color:var(--text)}form.danger button,.btn.danger{background:#432830;color:#ffc4c7;border-color:#79444d}
button:disabled{opacity:.5;cursor:not-allowed}form{margin:0}form:not(.inline)>button{margin-top:14px}.toolbar{display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap}.toolbar label{min-width:160px;flex:1}.toolbar button{white-space:nowrap}.toolbar form{flex:1}
.scroll{overflow:auto;margin-top:12px}table{border-collapse:collapse;width:100%;font-size:13px;text-align:left}td,th{padding:12px 11px;border-bottom:1px solid var(--line);vertical-align:middle}th{color:var(--muted);font-size:12px;font-weight:650;background:#101a29;white-space:nowrap}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#192637}td b{font-weight:650}td small{display:block;margin-top:3px}
.pill{display:inline-flex;align-items:center;gap:5px;border-radius:5px;font-size:11px;line-height:1.45;padding:4px 8px;font-weight:650;border:1px solid #3a4b62;color:var(--muted);background:#1a293b;white-space:normal}
.pill.success{color:#9debd1;background:#17352d;border-color:#2e5d50}.pill.warn{color:var(--warn);background:#372e21;border-color:#655438}.pill.error{color:var(--error);background:#3b252e;border-color:#70414c}.success{color:var(--accent)}.warn{color:var(--warn)}.error{color:var(--error)}
details>summary{cursor:pointer;color:var(--accent);font-weight:650}details[open]>summary{margin-bottom:14px}details{margin:10px 0}.zone{display:flex;align-items:center;gap:4px;border:1px solid var(--line);background:var(--sub);padding:12px;border-radius:7px;overflow-wrap:anywhere;color:var(--text);min-width:0}.zone input{flex:none}
.msg,.notice{padding:13px 15px;border-radius:8px;margin-bottom:18px;background:#18362e;border:1px solid #2f6453;color:#bceada}.msg.error,.notice.error{background:#38252c;border-color:#70414c;color:#ffc4c7}.notice.warn{background:#332b20;border-color:#625039;color:var(--warn)}.notice a{color:inherit;text-decoration:underline}.empty{padding:28px;text-align:center;color:var(--muted)}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere;word-break:break-word;font-size:12px}
.login{max-width:440px;margin:9vh auto;padding:16px}.login .brand{padding:0;margin-bottom:22px}.login h1{font-size:25px}.login label{margin-bottom:14px}
[hidden]{display:none!important}.bulk-edit{margin-top:18px;border-color:#3a635e}.bulk-edit h3{margin:0 0 10px}.bulk-edit .tabs{margin-top:12px}.bulk-count{font-weight:650;color:var(--accent)}.bulk-tools{margin:0 0 12px}.bulk-edit .btn{min-height:34px}.bulk-select{text-align:center}.bulk-select input{margin:0}.bulk-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:15px}.bulk-actions .secondary{background:#1b2a3c;border-color:#3a4b62;color:var(--text)}.bulk-mode{max-width:420px;margin-bottom:14px}.spaced{margin-top:18px}.spacer{height:14px}.stack{display:flex;flex-direction:column;gap:9px}.danger-zone{border-color:#63404a}.pager{border-top:1px solid var(--line);padding-top:12px;margin-top:10px}.text-right{text-align:right}.domain-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px;max-height:460px;overflow:auto}
@media(min-width:1500px){.shell{grid-template-columns:244px minmax(0,1fr)}}
@media(max-width:1050px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.grid.three{grid-template-columns:1fr}.split{grid-template-columns:1fr}}
@media(max-width:760px){.shell{display:block}.sidebar{position:static;height:auto;border-right:0;border-bottom:1px solid var(--line);padding:14px}.sidebar nav{margin-top:12px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px}.nav-heading{grid-column:1/-1;margin:8px 8px 0}.nav-link{padding:7px 9px;font-size:12px}.side-footer{display:none}.topbar{padding:12px 14px}.topbar .breadcrumb{display:none}.topbar .tabs{width:100%;justify-content:space-between}main{padding:20px 14px 32px}.page-head h1{font-size:23px}.panel,.stat{padding:15px}.stats{gap:9px}.grid.two{grid-template-columns:1fr}.toolbar label{min-width:125px}.domain-list{grid-template-columns:1fr}.stat strong{font-size:27px}}
"""

def document(content,title="CF Panel Lite"):
    return '<!doctype html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'+esc(title)+'</title><style>'+CSS+'</style></head><body>'+content+'<script>'+BULK_JS+'</script></body></html>'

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

def selected_lbs(c,f):
    a=account_id(c,f)
    aid=a["id"]
    values=f.get("lb_ids",[])
    if not values:
        raise ValueError("Marque pelo menos um LB para editar.")
    seen=set()
    result=[]
    for value in values:
        sid=number({"sid":[value]},"sid",1,2147483647)
        if sid in seen: continue
        seen.add(sid)
        _,_,lb=ids(c,{"account":[str(aid)],"sid":[str(sid)]})
        if not lb["available"]:
            raise ValueError(f'LB {sid} indisponível; sincronize os LBs e tente novamente.')
        result.append(lb)
    return aid,result

def bulk_update(c,f,action):
    with core.transaction(c):
        aid,lbs=selected_lbs(c,f)
        zone_mode=val(f,"zone_mode")
        fields={}
        if action=="configure_selected":
            for key,low,high in (("minutes",0,60),("quantity",1,20),("grace",30,1440)):
                if val(f,key)!="": fields[key]=str(number(f,key,low,high))
            if not fields:
                raise ValueError("Preencha pelo menos um campo para alterar; os demais serão mantidos.")
            if "minutes" in fields and 0<int(fields["minutes"])<5:
                raise ValueError("Rotação: 0 ou 5–60 minutos.")
        elif action=="assign_selected_domains":
            zones=sorted(set(f.get("zone",[])))
            if zone_mode=="specific":
                if not zones:
                    raise ValueError("Marque pelo menos um domínio ou escolha Todos do token.")
            elif zone_mode=="all":
                if zones:
                    raise ValueError("Para usar Todos do token, desmarque os domínios individuais.")
                zones=[]
            else:
                raise ValueError("Escolha o modo de atribuição de domínios.")
            if not c.execute("SELECT 1 FROM zones WHERE account=? AND available=1",(aid,)).fetchone():
                raise ValueError("Nenhum domínio disponível; sincronize a Cloudflare antes de editar.")
        for lb in lbs:
            sid=lb["sid"]
            if action=="pause_selected":
                c.execute("UPDATE lbs SET minutes=0,due=0 WHERE account=? AND sid=?",(aid,sid))
                continue
            current={"account":[str(aid)],"sid":[str(sid)],
                     "minutes":[str(lb["minutes"])],"quantity":[str(lb["quantity"])],
                     "grace":[str(lb["grace"])],"zone":json.loads(lb["selected"])}
            if action=="configure_selected":
                current.update({k:[v] for k,v in fields.items()})
            else:
                current["zone"]=zones
            try:
                update_lb(c,current,preserve_selection=action=="configure_selected")
            except ValueError as exc:
                raise ValueError(f'LB #{sid} ({lb["name"]}): {exc}') from exc
        n=len(lbs)
        if action=="pause_selected":
            message=f"Rotação automática pausada em {n} LB(s) selecionados. A fila de exclusão continua."
        elif action=="configure_selected":
            message=f"Configuração aplicada a {n} LB(s) selecionados. Campos vazios e domínios preservados."
        else:
            message=f"Domínios atribuídos a {n} LB(s) selecionados. Rotação, quantidade e carência preservadas."
        core.event(c,aid,message)
    return message

def post(c,f):
    action=val(f,"action")
    if action in ("configure_selected","pause_selected","assign_selected_domains"):
        return bulk_update(c,f,action)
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
    if action in ("save_domains","save_rotation"):
        aid,sid,lb=ids(c,f)
        values={"account":[str(aid)],"sid":[str(sid)],"minutes":[str(lb["minutes"])],
                "quantity":[str(lb["quantity"])],"grace":[str(lb["grace"])],
                "zone":json.loads(lb["selected"])}
        if action=="save_domains":
            values["zone"]=f.get("zone",[])
            update_lb(c,values)
            return "Domínios do LB salvos. Rotação e quantidade preservadas."
        for key in ("minutes","quantity","grace"):
            values[key]=f.get(key,[""])
        update_lb(c,values,preserve_selection=True)
        return "Configuração de rotação salva. Domínios preservados."
    if action in ("pause_rotation","pause_all"):
        if action=="pause_rotation":
            aid,sid,lb=ids(c,f)
            c.execute("UPDATE lbs SET minutes=0,due=0 WHERE account=? AND sid=?",(aid,sid))
            return "Rotação automática pausada neste LB. A fila de exclusão continua."
        aid=account_id(c,f)["id"]
        c.execute("UPDATE lbs SET minutes=0,due=0 WHERE account=?",(aid,))
        return "Rotação automática pausada em todos os LBs da integração. A fila de exclusão continua."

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

PAGES = {
    "overview": ("Visão geral", "Acompanhe a situação das integrações, DNS e filas."),
    "connections": ("Integrações", "Cadastre e valide separadamente a Cloudflare e o banco XUIOne."),
    "domains": ("Domínios", "Veja as zonas atualmente autorizadas, sem o catálogo de domínios removidos."),
    "lbs": ("Load Balancers", "Escolha quais domínios cada LB recebe e confira o cadastro no XUIOne."),
    "rotation": ("Rotação automática", "Controle intervalos, quantidades e carência de exclusão."),
    "operations": ("Operações CDN", "Crie, rotacione ou agende a exclusão dos registros gerenciados."),
    "records": ("Registros DNS", "Consulte os subdomínios e acompanhe seu ciclo de vida."),
    "activity": ("Atividade", "Consulte os eventos do sistema, testes, operações e erros."),
}

ACTION_PAGE = {
    "add_account":"connections", "edit_account":"connections", "sync":"connections", "test_cf":"domains", "test_xui":"connections",
    "save_lb":"rotation", "save_domains":"lbs", "save_rotation":"rotation", "configure_all":"rotation",
    "pause_rotation":"rotation","pause_all":"rotation","configure_selected":"rotation","pause_selected":"rotation",
    "assign_selected_domains":"lbs",
    "force":"operations","all":"operations","create_missing":"operations","retire":"operations","retire_all":"operations",
}

def href(view,**params):
    return "/?"+urllib.parse.urlencode({"view":view,**{k:v for k,v in params.items() if v not in (None,"")}})

def link(view,label,cls="btn secondary",**params):
    return f'<a class="{esc(cls)}" href="{esc(href(view,**params))}">{esc(label)}</a>'

def pill(text,kind=""):
    return f'<span class="pill {esc(kind)}">{esc(text)}</span>'

def table(headers,rows,empty="Nenhum registro encontrado."):
    head="".join(f"<th>{esc(h)}</th>" for h in headers)
    body="".join("<tr>"+"".join(f"<td>{cell}</td>" for cell in row)+"</tr>" for row in rows)
    if not body: body=f'<tr><td colspan="{len(headers)}" class="empty">{esc(empty)}</td></tr>'
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'

def option(v,label,selected):
    return f'<option value="{esc(v)}"'+(" selected" if str(v)==str(selected) else "")+f'>{esc(label)}</option>'

def rotation_fields(minutes,quantity,grace):
    return '<div class="grid three">'+input_field("minutes","Intervalo (minutos)","number",minutes,"required min=0 max=60")+input_field("quantity","Subdomínios por domínio / LB","number",quantity,"required min=1 max=20")+input_field("grace","Carência (minutos)","number",grace,"required min=30 max=1440")+'</div>'

def credential_fields(a=None):
    def get(k,default=""): return a[k] if a else default
    secret_attrs='autocomplete="off"'+(' required' if not a else '')
    return ('<div class="grid two">'+input_field("name","Nome da integração",value=get("name"),attrs="required")+
            input_field("token","Novo API Token (opcional)" if a else "Cloudflare API Token","password",attrs=secret_attrs)+'</div>'+
            '<h3 class="spaced">Banco XUIOne</h3><div class="grid">'+
            input_field("host","Host / IP",value=get("host"),attrs="required")+
            input_field("port","Porta","number",get("port",3306),"required min=1 max=65535")+
            input_field("dbname","Banco de dados",value=get("dbname","xui"),attrs="required")+
            input_field("dbuser","Usuário MySQL",value=get("dbuser"),attrs="required")+
            input_field("dbpass","Nova senha (opcional)" if a else "Senha MySQL","password",attrs=secret_attrs)+
            input_field("main_id","ID do Main protegido","number",get("main_id",1),"required min=1")+'</div>')

class PanelUI:
    def __init__(self,c,session,query):
        self.c=c
        self.token=csrf(c,session)
        self.query=query or {}
        default="records" if "state" in self.query else "overview"
        view=val(self.query,"view",default)
        self.view=view if view in PAGES else "overview"
        self.accounts=c.execute("SELECT * FROM accounts ORDER BY name,id").fetchall()
        self.a=val(self.query,"a")
        if self.a not in {str(a["id"]) for a in self.accounts}: self.a=""
        self.scope=[a for a in self.accounts if not self.a or str(a["id"])==self.a]
        self.lb=val(self.query,"lb")
        if not self.lb.isdigit() or len(self.lb)>10: self.lb=""
        self.checks={(r["account"],r["service"]):r for r in c.execute("SELECT * FROM connection_checks")}
        self.zone_map={}
        self.lb_map={}
        for a in self.accounts:
            aid=a["id"]
            self.zone_map[aid]=c.execute("SELECT * FROM zones WHERE account=? AND available=1 ORDER BY name",(aid,)).fetchall() if self.ok(aid,"cloudflare") else []
            self.lb_map[aid]=c.execute("SELECT * FROM lbs WHERE account=? ORDER BY sid",(aid,)).fetchall()
        self.counts={(r["account"],r["sid"],r["state"]):r["n"] for r in c.execute("""SELECT g.account,g.sid,g.state,COUNT(r.id) n FROM generations g JOIN records r ON r.generation=g.id WHERE g.state!='deleted' GROUP BY g.account,g.sid,g.state""")}
        self.pending={(r["account"],r["sid"]) for r in c.execute("SELECT account,sid FROM manual_requests")}
        self.building={(r["account"],r["sid"]) for r in c.execute("SELECT account,sid FROM generations WHERE state='building'")}
        self.resume=max(0,int(core.meta(c,"resume_at","0"))-core.now())

    def ok(self,aid,service):
        ck=self.checks.get((aid,service))
        return bool(ck and ck["status"]=="ok")

    def ready(self,aid):
        return self.ok(aid,"cloudflare") and self.ok(aid,"xui") and bool(self.zone_map[aid])

    def state(self,aid,service):
        ck=self.checks.get((aid,service))
        state=ck["status"] if ck else "pending"
        label,kind={"ok":("Conectado","success"),"error":("Falha","error"),
                    "waiting":("Aguardando API","warn"),"pending":("Pendente","warn")}[state]
        return pill(label,kind)

    def count(self,aid,sid,state):
        return self.counts.get((aid,sid,state),0)

    def total(self,aid,state):
        return sum(n for (a,_,s),n in self.counts.items() if a==aid and s==state)

    def domain_state(self,aid,lb):
        zones=self.zone_map[aid]
        names={z["id"]:z["name"] for z in zones}
        selected=set(json.loads(lb["selected"]))
        missing=selected-set(names)
        if not self.ok(aid,"cloudflare"):
            return "Aguardando sincronização",None,missing
        if selected:
            label=", ".join(names[z] for z in sorted(selected & set(names)))
            if missing:
                label=(label+" · " if label else "")+f"{len(missing)} seleção(ões) indisponível(is); revise"
            qty=None if missing else len(selected)*lb["quantity"]
        else:
            label=f"Todos do token ({len(zones)})"
            qty=len(zones)*lb["quantity"]
        return label,qty,missing

    def can_create(self,aid,lb):
        _,qty,missing=self.domain_state(aid,lb)
        return self.ready(aid) and bool(lb["available"]) and bool(qty) and not missing

    def url(self,view=None,**changes):
        params={"a":self.a}
        if self.view in ("lbs","rotation","operations","records"): params["lb"]=self.lb
        if self.view in ("records","activity"):
            params.update({k:val(self.query,k) for k in ("state","q","page","overdue")})
        if self.view=="connections" and val(self.query,"add")=="1": params["add"]=1
        params.update(changes)
        return href(view or self.view,**params)

    def action(self,action,inner,button,cls="",aid=None,sid=None):
        fields=(hidden("account",aid) if aid is not None else "")+(hidden("sid",sid) if sid is not None else "")+inner
        return form(self.token,action,fields,button,cls,url=self.url())

    def controls(self,aid,lb):
        sid=lb["sid"]
        queued=(aid,sid) in self.pending or (aid,sid) in self.building
        active=self.count(aid,sid,"active")
        content=""
        if queued:
            content+=pill("Na fila / preparando","warn")
        if self.can_create(aid,lb):
            content+=self.action("force","","Retomar / enfileirar" if queued else ("Rotacionar DNS" if active else "Criar DNS"),"inline",aid,sid)
        elif not queued:
            content+='<small>Revise integração e domínios.</small>'
        if active and (aid,sid) not in self.building:
            content+=('<details><summary>Excluir DNS</summary><p>Agenda exclusão após carência e pausa a rotação deste LB.</p>'+
                self.action("retire",'<label><input type="checkbox" name="confirm" value="yes" required>Confirmar exclusão deste LB</label>',"Agendar exclusão","danger",aid,sid)+'</details>')
        return content

    def account_filter(self):
        if len(self.accounts)<2: return ""
        options=option("","Todas as integrações",self.a)+"".join(option(a["id"],a["name"],self.a) for a in self.accounts)
        return f'<form class="toolbar panel" method="get" action="/">{hidden("view",self.view)}<label>Integração<select name="a">{options}</select></label><button>Selecionar</button></form>'

    def panel(self,title,body,actions=""):
        return f'<section class="panel"><div class="row section-head"><h2>{esc(title)}</h2>{actions}</div>{body}</section>'

    def empty_accounts(self):
        return self.panel("Nenhuma integração cadastrada",'<p>Cadastre uma integração para consultar domínios Cloudflare e LBs do XUIOne.</p>'+link("connections","Adicionar integração","btn",add=1))

    def shell(self,body,msg="",error=False):
        nav=[]
        for heading,keys in (("Painel",("overview",)),("Configuração",("connections","domains","lbs","rotation")),("Gerenciamento",("operations","records","activity"))):
            nav.append(f'<div class="nav-heading">{heading}</div>')
            for key in keys:
                current=' aria-current="page"' if key==self.view else ""
                nav.append(f'<a class="nav-link" href="{esc(href(key,a=self.a))}"{current}>{esc(PAGES[key][0])}</a>')
        title,desc=PAGES[self.view]
        alert=f'<div class="msg {"error" if error else ""}" role="status">{esc(msg)}</div>' if msg else ""
        wait=f'<div class="notice warn">Cloudflare em espera por {self.resume}s. A fila foi preservada.</div>' if self.resume else ""
        return document('<div class="shell"><aside class="sidebar"><a class="brand" href="/"><span class="brand-mark">CF</span><span>Panel <span>Lite</span></span></a><nav aria-label="Menu principal">'+''.join(nav)+'</nav><div class="side-footer">CF Panel Lite v0.3.1</div></aside><div class="workspace"><header class="topbar"><div class="breadcrumb">Painel / <b>'+esc(title)+'</b></div><div class="tabs"><a class="btn secondary" href="'+esc(self.url())+'">Atualizar status</a>'+self.action("logout","","Sair","inline secondary")+'</div></header><main><div class="page-head"><h1>'+esc(title)+'</h1><p>'+esc(desc)+'</p></div>'+alert+wait+body+'</main></div></div>',title+' · CF Panel Lite')

    def overview(self):
        c=self.c
        if not self.accounts: return self.empty_accounts()
        scoped={a["id"] for a in self.scope}
        counts={s:sum(n for (a,_,state),n in self.counts.items() if a in scoped and state==s) for s in ("active","building","grace")}
        overdue=c.execute("""SELECT g.account,COUNT(r.id) n FROM records r JOIN generations g ON g.id=r.generation
            WHERE g.state='grace' AND g.retire_at<=? GROUP BY g.account""",(core.now(),)).fetchall()
        due=sum(r["n"] for r in overdue if r["account"] in scoped)
        metrics=(("Ativos gerenciados",counts["active"],"active"),("Em preparação",counts["building"],"building"),("Em carência",counts["grace"],"grace"),("Exclusões vencidas",due,"grace"))
        out=[self.account_filter(),'<div class="stats">']
        for label,n,state in metrics:
            out.append(f'<div class="stat"><span class="metric-label">{label}</span><strong>{n}</strong>'+link("records","Ver registros","",a=self.a,state=state,**({"overdue":1} if label=="Exclusões vencidas" else {}))+'</div>')
        out.append('</div>')
        started=int(core.meta(c,"worker_started","0"))
        finished=int(core.meta(c,"worker_finished","0"))
        healthy=bool(finished and core.now()-finished<=120)
        worker=(f"Último ciclo concluído: {stamp(finished)}" if finished and finished>=started else f"Ciclo iniciado: {stamp(started)}" if started else "Nenhum ciclo registrado.")
        out.append(self.panel("Serviço automático",'<div class="row"><div>'+pill("Em execução" if started>finished else ("Operacional" if healthy else "Verificar worker"),"success" if healthy else "warn")+' <span class="muted">'+esc(worker)+'</span></div>'+link("activity","Ver atividade",a=self.a)+'</div>'))
        rows=[]
        for a in self.scope:
            aid=a["id"]
            lbs=self.lb_map[aid]
            rows.append((f'<b>{esc(a["name"])}</b><small>{esc(a["host"])} / {esc(a["dbname"])}</small>',
                         self.state(aid,"cloudflare"),self.state(aid,"xui"),str(len(self.zone_map[aid])),
                         f'{sum(bool(l["available"]) for l in lbs)} disponíveis',str(sum(l["minutes"]>0 for l in lbs)),
                         str(self.total(aid,"active")),link("connections","Detalhes",a=aid)))
        out.append(self.panel("Integrações",table(("Integração","Cloudflare","XUIOne","Domínios","LBs","Rotação ativa","DNS ativos",""),rows),link("connections","Gerenciar integrações")))
        out.append('<div class="grid two">'+self.panel("Próximas rotações",self.next_rotations())+self.panel("Eventos recentes",self.event_table(limit=5),link("activity","Ver todos",a=self.a))+'</div>')
        return ''.join(out)

    def next_rotations(self):
        rows=[]
        for a in self.scope:
            for lb in self.lb_map[a["id"]]:
                if lb["minutes"] and lb["available"]:
                    rows.append((lb["due"],a,lb))
        rows.sort(key=lambda x:x[0])
        return table(("LB","Próxima"),[(link("rotation",f'{a["name"]} / {lb["name"]}',"",a=a["id"],lb=lb["sid"]),stamp(due) if due else "Pendente") for due,a,lb in rows[:8]],"Nenhuma rotação automática habilitada.")

    def connections(self):
        add=not self.accounts or val(self.query,"add")=="1"
        out=[self.account_filter()]
        out.append(self.panel("Nova integração",self.action("add_account",credential_fields(),"Salvar e testar conexão") if add else '<p>Use uma integração para cada banco XUIOne. O Main permanece protegido.</p>'+link("connections","Adicionar integração","btn",add=1)))
        for a in self.scope:
            aid=a["id"]
            cards=[]
            for service,title,action in (("cloudflare","Cloudflare API","test_cf"),("xui","XUIOne / MySQL","test_xui")):
                check=self.checks.get((aid,service))
                cards.append(f'<div class="subpanel"><div class="row section-head"><h3>{title}</h3>{self.state(aid,service)}</div>')
                if service=="xui":
                    cards.append(f'<div class="mono">{esc(a["host"])}:{a["port"]} / {esc(a["dbname"])}</div><p>Main protegido: #{a["main_id"]}</p>')
                cards.append('<p>'+esc(check["message"] if check else "Aguardando primeira validação")+'</p>')
                if check and check["checked_at"]: cards.append(f'<small>Último teste: {stamp(check["checked_at"])}</small><div class="spacer"></div>')
                cards.append(self.action(action,"","Testar conexão","inline secondary",aid)+'</div>')
            body='<div class="grid two">'+''.join(cards)+'</div><div class="spacer"></div>'
            body+=f'<div class="row"><span class="muted">{len(self.zone_map[aid])} domínios disponíveis · {len(self.lb_map[aid])} LBs cadastrados</span><div class="tabs">'+link("domains","Ver domínios",a=aid)+link("lbs","Ver LBs",a=aid)+'</div></div>'
            if a["error"]: body+='<p class="error">Operação: '+esc(a["error"])+'</p>'
            body+='<details><summary>Editar conexão / credenciais</summary><p>Deixe token e senha em branco para manter os atuais.</p>'+self.action("edit_account",credential_fields(a),"Salvar e testar",aid=aid)+'</details>'
            out.append(self.panel(a["name"],body,self.action("sync","","Testar ambas as conexões","inline",aid)))
        return ''.join(out)

    def domains(self):
        if not self.accounts: return self.empty_accounts()
        out=[self.account_filter()]
        for a in self.scope:
            aid=a["id"]
            zones=self.zone_map[aid]
            ck=self.checks.get((aid,"cloudflare"))
            body='<div class="row"><div><b>'+str(len(zones))+' domínios disponíveis</b><p>Sincronização automática a cada 5 minutos.</p></div>'+self.state(aid,"cloudflare")+'</div>'
            if ck and ck["checked_at"]: body+='<p>Última consulta: '+stamp(ck["checked_at"])+'</p>'
            if not self.ok(aid,"cloudflare"): body+='<div class="notice warn">Aguardando validação do token; lista anterior oculta.</div>'
            zone_rows=[]
            for z in zones:
                n=sum(1 for lb in self.lb_map[aid] if lb["available"] and (not json.loads(lb["selected"]) or z["id"] in json.loads(lb["selected"])))
                zone_rows.append((f'<b>{esc(z["name"])}</b>',pill("Disponível","success"),str(n),link("lbs","Configurar LBs","",a=aid)))
            body+=table(("Domínio / zona","Acesso DNS","LBs que selecionam a zona",""),zone_rows,"Nenhum domínio acessível.")
            out.append(self.panel(a["name"],body,self.action("test_cf","","Sincronizar domínios agora","inline",aid)))
        return ''.join(out)

    def find_lb(self):
        if not self.a or not self.lb: return None
        return next((l for l in self.lb_map[int(self.a)] if str(l["sid"])==self.lb),None)

    def lb_details(self,lb):
        aid,sid=lb["account"],lb["sid"]
        a=next(a for a in self.accounts if a["id"]==aid)
        label,qty,missing=self.domain_state(aid,lb)
        back=link("lbs","Voltar aos LBs",a=aid)
        identity=self.panel(f'{lb["name"]} · #{sid}',f'<div class="row"><div><b>{esc(a["name"])}</b><p class="mono">{esc(lb["ip"])}</p></div>{pill("Disponível","success") if lb["available"] else pill("Indisponível","warn")}</div><p>Ativos: {self.count(aid,sid,"active")} · Desejados: {qty if qty is not None else "—"} · {esc(label)}</p>',back)
        if not self.ok(aid,"cloudflare"):
            setup='<p class="warn">Sincronize a Cloudflare antes de editar os domínios deste LB.</p>'+link("domains","Sincronizar domínios",a=aid)
        else:
            selected=set(json.loads(lb["selected"]))
            fields='<p>Marque os domínios permitidos para este LB. Sem seleção, ele usa todos os domínios ativos do token. A alteração não exclui imediatamente os DNS existentes.</p>'
            if missing: fields+='<div class="notice warn">Domínios anteriormente selecionados foram removidos do token. Revise a seleção antes de salvar.</div>'
            fields+='<div class="domain-list">'
            for z in self.zone_map[aid]:
                fields+=f'<label class="zone"><input type="checkbox" name="zone" value="{esc(z["id"])}"'+(" checked" if z["id"] in selected else "")+f'>{esc(z["name"])}</label>'
            fields+='</div>'
            if not self.zone_map[aid]: fields+='<p class="warn">Nenhum domínio disponível no token.</p>'
            setup=self.action("save_domains",fields,"Salvar domínios",aid=aid,sid=sid)
        inv=self.c.execute("SELECT * FROM lb_inventory WHERE account=? AND sid=?",(aid,sid)).fetchone()
        inventory=""
        if inv:
            inventory='<p>Última leitura: '+stamp(inv["checked_at"])+' · Inclui DNS externos.</p>'
            inventory+=table(("Domínio no XUIOne",),[(f'<span class="mono">{esc(name)}</span>',) for name in json.loads(inv["domains"])],"Nenhum domínio cadastrado.")
        else: inventory='<p>Nenhuma leitura registrada.</p>'
        inventory+=self.action("test_xui","","Atualizar dados do XUIOne","inline secondary",aid)
        if lb["error"]: identity+='<div class="notice error">'+esc(lb["error"])+'</div>'
        return identity+'<div class="split">'+self.panel("Domínios atribuídos",setup)+self.panel("Atalhos",'<div class="stack">'+link("rotation","Configurar rotação",a=aid,lb=sid)+link("operations","Operações deste LB",a=aid,lb=sid)+link("records","Consultar registros DNS",a=aid,lb=sid)+'</div>')+'</div>'+self.panel("Domínios cadastrados no XUIOne",inventory)

    def lb_checkbox(self,lb,form_id,main_id):
        selectable=lb["available"] and lb["sid"]>main_id
        label=f'Selecionar {lb["name"]} (LB #{lb["sid"]})'
        return ('<div class="bulk-select"><input type="checkbox" name="lb_ids" value="'+str(lb["sid"])+
                '" form="'+esc(form_id)+'" aria-label="'+esc(label)+'"'+('' if selectable else ' disabled')+'></div>')

    def bulk_toolbar(self,form_id):
        return (f'<div class="row bulk-tools" data-bulk-for="{esc(form_id)}" hidden>'+
                '<div class="tabs"><button type="button" class="btn secondary" data-mark="all">Selecionar todos</button>'+
                '<button type="button" class="btn secondary" data-mark="none">Limpar seleção</button></div>'+
                '<span class="bulk-count" data-count aria-live="polite">0 LBs selecionados</span></div>')

    def bulk_form(self,aid,form_id,body,buttons):
        return (f'<form id="{esc(form_id)}" method="post" action="{esc(self.url())}" data-bulk class="subpanel bulk-edit">'+
                hidden("account",aid)+hidden("csrf",self.token)+
                '<div class="row"><h3>Editar LBs selecionados</h3><span class="bulk-count" data-count aria-live="polite">Marque os LBs na tabela</span></div>'+
                body+'<div class="bulk-actions">'+buttons+'</div></form>')

    def bulk_domains(self,aid,form_id):
        if not self.ok(aid,"cloudflare") or not self.zone_map[aid]:
            return '<div class="notice warn">Sincronize os domínios da Cloudflare para liberar a atribuição em massa. '+link("domains","Ver domínios","",a=aid)+'</div>'
        fields=('<p>Marque os LBs na tabela e escolha os domínios abaixo. A atribuição substitui a seleção atual apenas nas máquinas marcadas. Os DNS existentes continuam até a rotação e carência normais.</p>'+
                '<label class="bulk-mode">Atribuição de domínios<select name="zone_mode"><option value="specific">Somente os domínios marcados</option><option value="all">Todos do token (inclusive novos)</option></select></label>'+
                '<div class="domain-list">')
        for z in self.zone_map[aid]:
            fields+=f'<label class="zone"><input type="checkbox" name="zone" value="{esc(z["id"])}">{esc(z["name"])}</label>'
        fields+='</div>'
        return self.bulk_form(aid,form_id,fields,'<button type="submit" name="action" value="assign_selected_domains" data-requires-selection>Aplicar domínios aos selecionados</button>')

    def bulk_rotation(self,aid,form_id):
        fields=('<p>Marque os LBs na tabela. Preencha somente os campos que deseja mudar; campos vazios mantêm os valores de cada LB.</p>'+
                '<div class="grid three">'+
                input_field("minutes","Intervalo em minutos (0 = pausa)","number","",'min=0 max=60 placeholder="Manter atual"')+
                input_field("quantity","Subdomínios por domínio / LB","number","",'min=1 max=20 placeholder="Manter atual"')+
                input_field("grace","Carência em minutos","number","",'min=30 max=1440 placeholder="Manter atual"')+'</div>')
        buttons=('<button type="submit" name="action" value="configure_selected" data-requires-selection>Aplicar aos selecionados</button>'+
                 '<button type="submit" name="action" value="pause_selected" class="secondary" formnovalidate data-requires-selection>Pausar selecionados</button>')
        return self.bulk_form(aid,form_id,fields,buttons)

    def lbs(self):
        if not self.accounts: return self.empty_accounts()
        detail=self.find_lb()
        if detail: return self.lb_details(detail)
        out=[self.account_filter()]
        for a in self.scope:
            aid=a["id"]
            rows=[]
            form_id=f"domains-bulk-{aid}"
            can_bulk=self.ok(aid,"cloudflare") and bool(self.zone_map[aid]) and any(lb["available"] and lb["sid"]>a["main_id"] for lb in self.lb_map[aid])
            for lb in self.lb_map[aid]:
                sid=lb["sid"]
                label,qty,missing=self.domain_state(aid,lb)
                status=pill("Disponível","success") if lb["available"] else pill("Indisponível","warn")
                if lb["error"]: status+='<small class="error">'+esc(lb["error"])+'</small>'
                rows.append(((self.lb_checkbox(lb,form_id,a["main_id"]),) if can_bulk else ())+(f'<b>{esc(lb["name"])}</b><small>#{sid}</small>',f'<span class="mono">{esc(lb["ip"])}</span>',status,esc(label),f'{self.count(aid,sid,"active")} / {qty if qty is not None else "—"}',link("lbs","Configurar domínios",a=aid,lb=sid)))
            headers=(("Marcar",) if can_bulk else ())+("LB","IP de origem","Estado","Domínios","DNS ativos / desejados","Ações")
            bulk=self.bulk_domains(aid,form_id) if can_bulk else ('<p class="warn">Valide a Cloudflare e sincronize os domínios para editar a seleção em massa.</p>' if self.lb_map[aid] and (not self.ok(aid,"cloudflare") or not self.zone_map[aid]) else "")
            toolbar=self.bulk_toolbar(form_id) if can_bulk else ""
            out.append(self.panel(a["name"],'<p>Main protegido: #'+str(a["main_id"])+'</p>'+toolbar+table(headers,rows,"Nenhum LB sincronizado.")+bulk,self.action("test_xui","","Sincronizar LBs","inline",aid)))
        return ''.join(out)

    def rotation(self):
        if not self.accounts: return self.empty_accounts()
        expl='<div class="notice">0 pausa novas rotações automáticas. Use de 5 a 60 minutos para ativar; os DNS antigos permanecem na fila de exclusão por pelo menos 30 minutos. Operações manuais continuam disponíveis.</div>'
        detail=self.find_lb()
        if detail:
            aid,sid=detail["account"],detail["sid"]
            body=rotation_fields(detail["minutes"],detail["quantity"],detail["grace"])
            return expl+self.panel(f'{detail["name"]} · #{sid}',self.action("save_rotation",body,"Salvar rotação",aid=aid,sid=sid),link("rotation","Voltar à rotação",a=aid))
        out=[expl,self.account_filter()]
        for a in self.scope:
            aid=a["id"]
            rows=[]
            lbs=self.lb_map[aid]
            form_id=f"rotation-bulk-{aid}"
            can_bulk=any(lb["available"] and lb["sid"]>a["main_id"] for lb in lbs)
            for lb in lbs:
                sid=lb["sid"]
                label,qty,_=self.domain_state(aid,lb)
                status=pill(f'{lb["minutes"]} min',"success") if lb["minutes"] else pill("Pausada")
                next_due=(stamp(lb["due"]) if lb["due"] else "Pendente") if lb["minutes"] else "—"
                actions=link("rotation","Configurar",a=aid,lb=sid)
                if lb["minutes"]:
                    actions+=self.action("pause_rotation","","Pausar","inline secondary",aid,sid)
                rows.append(((self.lb_checkbox(lb,form_id,a["main_id"]),) if can_bulk else ())+(f'<b>{esc(lb["name"])}</b><small>#{sid}</small>',status,str(lb["quantity"]),f'{lb["grace"]} min',str(qty) if qty is not None else "—",next_due,'<div class="tabs">'+actions+'</div>'))
            fields='<p>Aplica intervalo, quantidade e carência a todos os LBs disponíveis, mantendo os domínios selecionados individualmente.</p>'+rotation_fields(30,2,30)
            bulk='<details><summary>Configurar todos os LBs</summary>'+self.action("configure_all",fields,"Aplicar a todos",aid=aid)+'</details>' if lbs else ""
            headers=(("Marcar",) if can_bulk else ())+("LB","Rotação","Por domínio","Carência","DNS desejados","Próxima rotação","Ações")
            selected_bulk=self.bulk_rotation(aid,form_id) if can_bulk else ""
            toolbar=self.bulk_toolbar(form_id) if can_bulk else ""
            out.append(self.panel(a["name"],toolbar+table(headers,rows,"Nenhum LB sincronizado.")+selected_bulk+bulk,self.action("pause_all","","Pausar todas","inline secondary",aid) if lbs else ""))
        return ''.join(out)

    def operations(self):
        if not self.accounts: return self.empty_accounts()
        out=[self.account_filter()]
        detail=self.find_lb()
        for a in self.scope:
            aid=a["id"]
            lbs=[detail] if detail else self.lb_map[aid]
            if not self.ready(aid):
                out.append('<div class="notice warn">'+esc(a["name"])+': valide Cloudflare, XUIOne e os domínios antes de criar/rotacionar. '+link("connections","Ver integrações","",a=aid)+'</div>')
            if a["error"]: out.append('<div class="notice error">'+esc(a["error"])+'</div>')
            if not detail and lbs:
                blocks=[]
                for title,desc,action,btn in (
                    ("Criar DNS faltantes","Cria DNS apenas nos LBs que ainda não têm geração ativa.","create_missing","Criar faltantes"),
                    ("Rotacionar todos","Cria uma nova geração nos LBs da integração; as anteriores ficam em carência.","all","Rotacionar todos os LBs")):
                    blocks.append('<div class="subpanel"><h3>'+title+'</h3><p>'+desc+'</p>'+(self.action(action,"",btn,"inline",aid) if self.ready(aid) else '<p class="warn">Validação pendente.</p>')+'</div>')
                out.append(self.panel(f'{a["name"]} · Operações em lote','<div class="grid two">'+''.join(blocks)+'</div><div class="spacer"></div><details class="subpanel danger-zone"><summary>Agendar exclusão em lote</summary><p>Agenda a exclusão de todos os DNS gerenciados após a carência e pausa a rotação. Não remove DNS externos.</p>'+self.action("retire_all",'<label><input type="checkbox" name="confirm" value="yes" required>Confirmar exclusão e pausa de todos os LBs desta integração.</label>',"Agendar exclusão em lote","danger",aid)+'</details>'))
            rows=[]
            for lb in lbs:
                sid=lb["sid"]
                _,qty,_=self.domain_state(aid,lb)
                rows.append((f'<b>{esc(lb["name"])}</b><small>#{sid}</small>',str(self.count(aid,sid,"active")),str(self.count(aid,sid,"building")),str(self.count(aid,sid,"grace")),str(qty) if qty is not None else "—",'<div class="stack">'+self.controls(aid,lb)+'</div>',link("records","Ver DNS",a=aid,lb=sid)))
            out.append(self.panel(a["name"]+" · Operações por LB",table(("LB","Ativos","Preparação","Carência","Desejados","Operações",""),rows,"Nenhum LB sincronizado."),link("operations","Ver todos os LBs",a=aid) if detail else ""))
        return ''.join(out)

    def record_filters(self,state,q,overdue):
        options=option("","Todas",self.a)+"".join(option(a["id"],a["name"],self.a) for a in self.accounts)
        lb_names={}
        for a in self.scope:
            for lb in self.lb_map[a["id"]]:
                label=f'{lb["name"]} · #{lb["sid"]}' if self.a else f'ID #{lb["sid"]}'
                lb_names[lb["sid"]]=label
        lb_options=option("","Todos",self.lb)+"".join(option(s,n,self.lb) for s,n in sorted(lb_names.items()))
        status_options="".join(option(k,l,state) for k,l in (("all","Todos não excluídos"),("active","Ativos"),("building","Em preparação"),("grace","Carência"),("deleted","Excluídos")))
        return ('<form class="panel toolbar" method="get" action="/">'+hidden("view","records")+
                '<label>Integração<select name="a">'+options+'</select></label>'+
                '<label>LB<select name="lb">'+lb_options+'</select></label>'+
                '<label>Estado<select name="state">'+status_options+'</select></label>'+
                input_field("q","Pesquisar DNS",value=q)+
                '<label><input type="checkbox" name="overdue" value="1"'+(" checked" if overdue else "")+'>Somente exclusões vencidas</label><button>Filtrar</button>'+link("records","Limpar filtros")+'</form>')

    def records(self):
        c=self.c
        state=val(self.query,"state","all")
        if state not in ("all","active","building","grace","deleted"): state="all"
        q=val(self.query,"q")[:253]
        overdue=val(self.query,"overdue")=="1"
        if overdue: state="grace"
        conditions=[];params=[]
        if state=="all": conditions.append("g.state!='deleted'")
        else: conditions.append("g.state=?");params.append(state)
        if overdue: conditions.append("g.retire_at<=?");params.append(core.now())
        if self.a: conditions.append("g.account=?");params.append(int(self.a))
        if self.lb: conditions.append("g.sid=?");params.append(int(self.lb))
        if q: conditions.append("instr(lower(r.name),lower(?))>0");params.append(q)
        where=" WHERE "+" AND ".join(conditions)
        total=c.execute("SELECT COUNT(*) FROM records r JOIN generations g ON g.id=r.generation"+where,params).fetchone()[0]
        pages=max(1,(total+99)//100)
        page=self.page_number(pages)
        rows=[]
        for r in c.execute("""SELECT r.*,g.account,g.sid,g.state,g.published,g.retire_at,a.name AS account_name,l.name AS lb_name
            FROM records r JOIN generations g ON g.id=r.generation JOIN accounts a ON a.id=g.account
            JOIN lbs l ON l.account=g.account AND l.sid=g.sid"""+where+" ORDER BY g.id DESC,r.id DESC LIMIT 100 OFFSET ?",params+[(page-1)*100]):
            status,kind={"building":("Em preparação","warn"),"active":("Ativo","success"),"grace":("Carência","warn"),"deleted":("Excluído","")}[r["state"]]
            if r["gone"] and r["state"]!="deleted": status="DNS removido / XUI pendente"
            rows.append((f'<span class="mono">{esc(r["name"])}</span>',f'<b>{esc(r["lb_name"])}</b><small>{esc(r["account_name"])} · #{r["sid"]}</small>',pill(status,kind),stamp(r["published"]),stamp(r["retire_at"])))
        body=self.record_filters(state,q,overdue)
        title=f'{total} registros'
        pager=self.pager(page,pages,state=state,q=q,overdue=1 if overdue else "")
        body+=self.panel(title,table(("DNS","LB / integração","Estado","Publicação","Excluir após"),rows,"Nenhum DNS corresponde ao filtro.")+pager)
        return body

    def page_number(self,pages):
        try: return min(pages,max(1,int(val(self.query,"page","1"))))
        except (ValueError,OverflowError): return 1

    def pager(self,page,pages,**params):
        links=[]
        if page>1: links.append(link(self.view,"Página anterior",a=self.a,lb=self.lb,page=page-1,**params))
        if page<pages: links.append(link(self.view,"Próxima página",a=self.a,lb=self.lb,page=page+1,**params))
        return f'<div class="row pager"><small>Página {page} de {pages} · horário UTC</small><div class="tabs">'+''.join(links)+'</div></div>'

    def event_table(self,limit=100,page=1,q=""):
        conditions=[];params=[]
        if self.a: conditions.append("e.account=?");params.append(int(self.a))
        if q: conditions.append("instr(lower(e.message),lower(?))>0");params.append(q)
        where=" WHERE "+" AND ".join(conditions) if conditions else ""
        rows=[]
        for e in self.c.execute("SELECT e.*,a.name AS account_name FROM events e LEFT JOIN accounts a ON a.id=e.account"+where+" ORDER BY e.id DESC LIMIT ? OFFSET ?",params+[limit,(page-1)*limit]):
            rows.append((stamp(e["at"]),esc(e["account_name"] or "Sistema"),esc(e["message"])))
        return table(("Data","Integração","Evento"),rows,"Nenhuma atividade registrada.")

    def activity(self):
        q=val(self.query,"q")[:200]
        conditions=[];params=[]
        if self.a: conditions.append("account=?");params.append(int(self.a))
        if q: conditions.append("instr(lower(message),lower(?))>0");params.append(q)
        total=self.c.execute("SELECT COUNT(*) FROM events"+(" WHERE "+" AND ".join(conditions) if conditions else ""),params).fetchone()[0]
        pages=max(1,(total+99)//100)
        page=self.page_number(pages)
        opts=option("","Todas",self.a)+"".join(option(a["id"],a["name"],self.a) for a in self.accounts)
        filters='<form method="get" action="/" class="panel toolbar">'+hidden("view","activity")+'<label>Integração<select name="a">'+opts+'</select></label>'+input_field("q","Pesquisar evento",value=q)+'<button>Filtrar</button>'+link("activity","Limpar filtros")+'</form>'
        return filters+self.panel(f'{total} eventos',self.event_table(page=page,q=q)+self.pager(page,pages,q=q))

def dashboard(c,session,msg="",query=None,error=False):
    ui=PanelUI(c,session,query)
    return ui.shell(getattr(ui,ui.view)(),msg,error)

def response(start,status,body,headers=()):
    content=body.encode()
    start(status,[("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(content))),
        ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),
        ("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-"+BULK_SCRIPT_HASH+"'; form-action 'self'; frame-ancestors 'none'")]+list(headers))
    return [content]

def cookie(value,age,secure=False):
    return ("Set-Cookie",f"cf_lite_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}"+("; Secure" if secure else ""))

def notice_cookie(c,session,msg,error,secure=False):
    # Signed, short-lived, session-bound flash message for POST/Redirect/GET.
    payload=base64.urlsafe_b64encode(json.dumps([int(time.time())+60,str(msg)[:500],bool(error)]).encode()).decode()
    sig=sign(c,"notice:"+session+":"+payload)
    return ("Set-Cookie",f"cf_lite_notice={payload}.{sig}; Path=/; HttpOnly; SameSite=Strict; Max-Age=60"+("; Secure" if secure else ""))

def read_notice(c,session,env):
    try:
        cookies=SimpleCookie(env.get("HTTP_COOKIE",""))
        value=cookies["cf_lite_notice"].value
        payload,sig=value.rsplit(".",1)
        if len(payload)>4096 or not hmac.compare_digest(sign(c,"notice:"+session+":"+payload),sig): return "",False
        expires,msg,error=json.loads(base64.urlsafe_b64decode(payload))
        if int(expires)<time.time(): return "",False
        return str(msg)[:500],bool(error)
    except (KeyError,ValueError,TypeError,UnicodeError): return "",False

def clear_notice(secure=False):
    return ("Set-Cookie","cf_lite_notice=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"+("; Secure" if secure else ""))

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
        try: query=urllib.parse.parse_qs(env.get("QUERY_STRING",""),max_num_fields=30)
        except ValueError: query={}
        if method=="GET":
            if not session: return response(start,"200 OK",login_page(c,env))
            msg,error=read_notice(c,session,env)
            headers=[clear_notice(secure)] if "cf_lite_notice=" in env.get("HTTP_COOKIE","") else []
            return response(start,"200 OK",dashboard(c,session,msg,query,error),headers)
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
        if action=="logout": return response(start,"303 See Other","",[("Location","/"),cookie("",0,secure),clear_notice(secure)])
        error=False
        try:
            if action in ("add_account","sync","test_cf","test_xui","force","all","create_missing"):
                msg=post(c,f)
            else:
                with core.lock():
                    msg=post(c,f)
        except BlockingIOError:
            error=True
            msg="Worker processando. Aguarde este ciclo e tente novamente."
        except (ValueError,core.sqlite3.IntegrityError) as exc:
            error=True
            msg=str(exc) if isinstance(exc,ValueError) else "Configuração duplicada ou inválida. Confira o nome e o banco XUI; uma integração por banco."
        if "view" in query:
            ui=PanelUI(c,session,query)
            return response(start,"303 See Other","",[("Location",ui.url()),notice_cookie(c,session,msg,error,secure)])
        query["view"]=[ACTION_PAGE.get(action,"overview")]
        return response(start,"200 OK",dashboard(c,session,msg,query,error))

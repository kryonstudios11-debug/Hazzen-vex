"""Segurança e monitoramento do Rastro. Roda por cima do app.py sem alterá-lo."""
import base64, hashlib, hmac, ipaddress, json, logging, os, re, secrets, struct, threading, time, urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote_plus

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from app import app, ACCESS_KEY, ADMIN_TOKEN

TRUST_CF = os.getenv("TRUST_CF", "1" if os.getenv("RENDER") else "0") == "1"
DAYS = int(os.getenv("RETENTION_DAYS", "30"))
LOG_FILE = os.getenv("LOG_FILE", "/tmp/seguranca.jsonl")
CHAIN_KEY = (os.getenv("LOG_KEY") or ADMIN_TOKEN or secrets.token_hex()).encode()
WEBHOOK = os.getenv("ALERT_WEBHOOK", "")
TOTP = os.getenv("TOTP_SECRET", "").replace(" ", "")
GEO = os.getenv("GEO", "1") == "1"
logging.getLogger("uvicorn.access").disabled = True  # evita a chave ?k= nos logs

ATTACKS = {
    "sql_injection": r"(union\s+(all\s+)?select|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d|;\s*drop\s+table|sleep\s*\(\d|information_schema|'\s*or\s*')",
    "xss": r"(<\s*script|javascript:|\bon(error|load)\s*=|<\s*(img|svg|iframe)\b)",
}
FILES = re.compile(r"(\.\./|/\.env|/\.git|wp-admin|wp-login|phpmyadmin|\.php\b|/etc/passwd|\.(sql|bak)\b|id_rsa|\.py\b)", re.I)
ADMIN_PATHS = ("/api/admin", "/api/security")

lock = threading.Lock()
events, blocks, geo = deque(maxlen=2000), {}, {}
marks = defaultdict(deque)
pool = ThreadPoolExecutor(max_workers=1)
last = {"alert": 0, "hash": "", "rewrite": 0}


def sign(e):
    data = {k: v for k, v in e.items() if k != "hash"}
    return hmac.new(CHAIN_KEY, json.dumps(data, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def prune():
    limit = time.time() - DAYS * 86400
    while events and events[0]["ts"] < limit:
        events.popleft()
    if time.time() - last["rewrite"] > 3600:
        last["rewrite"] = time.time()
        try:
            with open(LOG_FILE, "w") as f:
                f.writelines(json.dumps(e) + "\n" for e in events)
        except OSError:
            pass


try:
    with open(LOG_FILE) as f:
        events.extend(json.loads(line) for line in f if line.strip())
    last["hash"] = events[-1]["hash"] if events else ""
except (OSError, ValueError, KeyError):
    pass


def count(kind, ip, window):
    now, q = time.time(), marks[(kind, ip)]
    q.append(now)
    while q and now - q[0] > window:
        q.popleft()
    return len(q)


def recent(kind, ip, window):
    return sum(time.time() - t <= window for t in marks.get((kind, ip), ()))


def locate(ip):
    try:
        if not ipaddress.ip_address(ip).is_global:
            return
        with urllib.request.urlopen(f"https://ipwho.is/{ip}", timeout=6) as r:
            d = json.load(r)
        if d.get("success"):
            geo[ip] = {"pais": d.get("country"), "estado": d.get("region"), "cidade": d.get("city"),
                       "provedor": (d.get("connection") or {}).get("isp")}
    except Exception:
        geo.pop(ip, None)


def agent(ua):
    def first(pairs):
        return next((name for key, name in pairs if key in ua), "Outro")
    return (first([("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"), ("Safari", "Safari"), ("curl", "curl"), ("python", "Python")]),
            first([("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"), ("Windows", "Windows"), ("Mac OS", "macOS"), ("Linux", "Linux")]))


def send_alert(text):
    try:
        req = urllib.request.Request(WEBHOOK, json.dumps({"content": text, "text": text}).encode(),
                                     {"Content-Type": "application/json", "User-Agent": "rastro"})
        urllib.request.urlopen(req, timeout=6).close()
    except Exception:
        print("alert failed", flush=True)


def record(request, ip, kind, risk, action="registrado"):
    ua = request.headers.get("user-agent", "")[:200]
    browser, system = agent(ua)
    with lock:
        e = {"ts": time.time(), "tipo": kind, "risco": risk, "acao": action, "ip": ip,
             "pais_cf": request.headers.get("cf-ipcountry", "") if TRUST_CF else "",
             "metodo": request.method, "caminho": request.url.path[:120],
             "navegador": browser, "sistema": system, "user_agent": ua, "anterior": last["hash"]}
        e["hash"] = last["hash"] = sign(e)
        events.append(e)
        try:
            with open(LOG_FILE, "a") as f:
                f.write(json.dumps(e) + "\n")
        except OSError:
            pass
        prune()
        if GEO and ip not in geo and len(geo) < 2000:
            geo[ip] = {}
            pool.submit(locate, ip)
    print(json.dumps({"security": {k: v for k, v in e.items() if k not in ("hash", "anterior")}}), flush=True)
    if WEBHOOK and risk == "alto" and time.time() - last["alert"] > 60:
        last["alert"] = time.time()
        pool.submit(send_alert, f"Rastro: {kind} de {ip} ({action})")


def block(request, ip, kind, minutes):
    blocks[ip] = time.time() + minutes * 60
    record(request, ip, kind, "alto", f"bloqueado {minutes} min")


def deny(status, text):
    return JSONResponse({"detail": text}, status, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path == "/health":
        return await call_next(request)
    # Só confia no cabeçalho da Cloudflare quando a hospedagem passa por ela; ignora X-Forwarded-For.
    ip = request.client.host
    if TRUST_CF:
        ip = request.headers.get("cf-connecting-ip", ip)
    request.scope["client"] = (ip, 0)

    def same(a, b):
        return bool(b) and secrets.compare_digest(a.encode(), b.encode())

    member = same(request.cookies.get("key", ""), ACCESS_KEY)
    given = request.query_params.get("k")
    auth = request.headers.get("authorization", "")
    admin = path.startswith(ADMIN_PATHS)
    if len(marks) > 5000:
        marks.clear()

    if blocks.get(ip, 0) > time.time():
        if admin or not (member or same(given or "", ACCESS_KEY)):
            return deny(429, "Acesso bloqueado temporariamente. Tente mais tarde.")
    if count("req", ip, 60) > (600 if member else 120):
        if count("limit", ip, 60) == 1:
            record(request, ip, "excesso_de_requisicoes", "medio", "limitado")
        return deny(429, "Muitas requisições. Aguarde um minuto.")

    query = "&".join(f"{k}={v}" for k, v in request.query_params.multi_items() if k != "k")
    body = b""
    if request.method == "POST":
        size = request.headers.get("content-length", "")
        if not size.isdigit() or int(size) > 4096:
            record(request, ip, "requisicao_anormal", "medio", "recusado")
            return deny(413, "Requisição grande demais.")
        body = await request.body()
    text = unquote_plus(unquote_plus(f"{path}?{query} {body.decode(errors='ignore')}"))
    found = next((n for n, p in ATTACKS.items() if re.search(p, text, re.I)), None)
    if not found and FILES.search(unquote_plus(path)) and path != "/static/app.js":
        found = "arquivo_restrito"
    if not found and (len(path) + len(query) > 600 or request.method not in ("GET", "POST", "HEAD", "OPTIONS")):
        found = "requisicao_anormal"
    if found:
        if count("attack", ip, 600) >= 2 and not member:
            block(request, ip, found, 30)
        else:
            record(request, ip, found, "alto", "recusado")
        return deny(403, "Requisição recusada.")

    # Segundo fator (opcional) para o painel depois de falhas recentes
    if TOTP and auth and admin and recent("fail", ip, 3600):
        if not totp_ok(request.headers.get("x-code", "")):
            if count("fail", ip, 600) >= 5:
                block(request, ip, "forca_bruta", 15)
            return deny(401, "Informe o código do autenticador.")

    response = await call_next(request)
    status = response.status_code
    failed = (path == "/" and given is not None and not same(given, ACCESS_KEY)) or (admin and auth and status == 401)
    if failed:
        kind = "admin_nao_autorizado" if admin else "login_falhou"
        if count("fail", ip, 600) >= 5:
            block(request, ip, "forca_bruta", 15)
        else:
            record(request, ip, kind, "medio")
    elif path == "/" and given is not None:
        record(request, ip, "login_ok", "normal")
    elif admin and auth and status < 400:
        if count("adminok", ip, 600) == 1:
            record(request, ip, "acesso_admin", "normal")
    elif status in (401, 404, 405) and not member:
        hits = count("scan", ip, 60)
        if hits >= 10:
            block(request, ip, "varredura", 15)
        elif admin or path.startswith("/seguranca"):
            record(request, ip, "admin_nao_autorizado", "medio")
    elif path == "/" and count("visit", ip, 600) == 1:
        record(request, ip, "acesso", "normal")
    return response


def totp_ok(code):
    try:
        key = base64.b32decode(TOTP.upper() + "=" * (-len(TOTP) % 8))
    except ValueError:
        return False
    for step in (-1, 0, 1):
        h = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + step), hashlib.sha1).digest()
        n = (struct.unpack(">I", h[h[-1] & 15:][:4])[0] & 0x7FFFFFFF) % 1000000
        if secrets.compare_digest(code.encode(), f"{n:06d}".encode()):
            return True
    return False


def admin_only(request):
    token = request.headers.get("authorization", "")
    if not (ADMIN_TOKEN and ACCESS_KEY and secrets.compare_digest(token.encode(), f"Bearer {ADMIN_TOKEN}".encode())
            and secrets.compare_digest(request.cookies.get("key", "").encode(), ACCESS_KEY.encode())):
        raise HTTPException(401, "Token inválido ou acesso sem a chave.")


@app.get("/api/security")
def report(request: Request):
    admin_only(request)
    with lock:
        prune()
        rows = list(events)
    intact = all(sign(e) == e["hash"] and (i == 0 or e["anterior"] == rows[i - 1]["hash"]) for i, e in enumerate(rows))
    total = Counter(e["ip"] for e in rows)
    bad = Counter(e["ip"] for e in rows if e["risco"] != "normal")
    ips = [{"ip": ip, "tentativas": n, "suspeitas": bad[ip], **geo.get(ip, {}),
            "bloqueado_min": max(0, round((blocks.get(ip, 0) - time.time()) / 60))} for ip, n in total.most_common(100)]
    return {"integro": intact, "retencao_dias": DAYS, "ips": ips,
            "eventos": [{**e, **geo.get(e["ip"], {})} for e in rows[::-1]]}


@app.post("/api/security/unblock")
async def unblock(request: Request):
    admin_only(request)
    ip = str((await request.json()).get("ip", ""))
    blocks.pop(ip, None)
    for kind in ("fail", "scan", "attack"):
        marks.pop((kind, ip), None)
    record(request, request.client.host, "desbloqueio_manual", "normal", f"liberou {ip[:45]}")
    return {"ok": True}


PAGE = """<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Segurança</title><link rel="stylesheet" href="/static/style.css"><main><h1>Segurança</h1><p><a href="/">Voltar à busca</a></p>
<form id="f"><input id="t" type="password" placeholder="Token de administrador" required><input id="c" inputmode="numeric" placeholder="Código 2FA (se pedido)"><button>Atualizar</button></form>
<p id="msg" role="status"></p><button id="save" class="ghost" hidden>Baixar backup</button>
<h2>IPs</h2><div id="ips" class="grid"></div><h2>Histórico</h2><div id="ev" class="grid"></div>
<p class="note">Registros guardados por tempo limitado, apenas para segurança. A localização por IP é aproximada.</p></main><script src="/seguranca/app.js"></script>"""

SCRIPT = """const $=id=>document.getElementById(id);let data;
const head=()=>({Authorization:"Bearer "+$("t").value.trim(),"X-Code":$("c").value.trim(),"Content-Type":"application/json"});
const place=x=>[x.cidade,x.estado,x.pais||x.pais_cf].filter(Boolean).join(", ")||"local desconhecido";
function card(lines){const d=document.createElement("div");d.className="hit";d.append(lines[0]);for(const l of lines.slice(1)){const s=document.createElement("small");s.textContent=l;d.append(s)}return d}
async function load(){const r=await fetch("/api/security",{headers:head()});const j=await r.json();if(!r.ok){$("msg").textContent=j.detail;return}data=j;
$("msg").textContent=(j.integro?"Registros íntegros":"ATENÇÃO: registros alterados")+". "+j.eventos.length+" eventos, guardados por até "+j.retencao_dias+" dias.";$("save").hidden=false;
$("ips").replaceChildren(...j.ips.map(i=>{const d=card([i.ip,place(i),i.provedor||"provedor desconhecido",i.tentativas+" registros, "+i.suspeitas+" suspeitos",i.bloqueado_min?"Bloqueado por "+i.bloqueado_min+" min":"Liberado"]);
if(i.bloqueado_min){const b=document.createElement("button");b.textContent="Desbloquear";b.onclick=async()=>{await fetch("/api/security/unblock",{method:"POST",headers:head(),body:JSON.stringify({ip:i.ip})});load()};d.append(b)}return d}));
$("ev").replaceChildren(...j.eventos.slice(0,200).map(e=>card([e.tipo+" (risco "+e.risco+")",new Date(e.ts*1000).toLocaleString("pt-BR"),e.ip+", "+place(e),e.provedor||"",e.acao+": "+e.metodo+" "+e.caminho,e.navegador+" / "+e.sistema,e.user_agent])))}
$("f").onsubmit=e=>{e.preventDefault();load()};
$("save").onclick=()=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,1)],{type:"application/json"}));a.download="backup-seguranca.json";a.click()};"""


def locked_headers(response):
    response.headers.update({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                             "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
    return response


@app.get("/seguranca")
def page(request: Request):
    if not (ACCESS_KEY and secrets.compare_digest(request.cookies.get("key", "").encode(), ACCESS_KEY.encode())):
        raise HTTPException(401, "Abra o link secreto primeiro.")
    return locked_headers(HTMLResponse(PAGE))


@app.get("/seguranca/app.js")
def script():
    return locked_headers(Response(SCRIPT, media_type="text/javascript"))

import json, os, re, secrets, threading, time, uuid, urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import BaseModel
import sherlock_project
from sherlock_project.notify import QueryNotify
from sherlock_project.result import QueryStatus
from sherlock_project.sherlock import sherlock
from sherlock_project.sites import SitesInformation

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
ACCESS_KEY = os.getenv("ACCESS_KEY", "")  # sem ela, ninguém entra
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
PER_HOUR = int(os.getenv("SEARCHES_PER_HOUR", "0"))
MAX_QUEUE = 10
CACHE_TTL = 900
USERNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{1,37})[A-Za-z0-9_]$")

CATEGORIES = {
    "Desenvolvimento": "github gitlab bitbucket codeberg replit docker pypi npm hackerrank leetcode codepen kaggle",
    "Redes sociais": "twitter instagram tiktok reddit pinterest tumblr snapchat vk mastodon bluesky threads",
    "Vídeo e música": "youtube twitch vimeo soundcloud spotify bandcamp mixcloud dailymotion",
    "Jogos": "steam roblox chess lichess xbox speedrun osu itch",
    "Criação e design": "behance dribbble deviantart artstation flickr medium wattpad patreon",
}

# usa a lista que vem no pacote: o servidor sobe mesmo se o domínio de dados estiver fora
sites = SitesInformation(os.path.join(os.path.dirname(sherlock_project.__file__), "resources", "data.json"))
sites.remove_nsfw_sites()
SITE_DATA = {s.name: s.information for s in sites}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
pool = ThreadPoolExecutor(max_workers=2)
lock = threading.Lock()
jobs, cache, hits = {}, {}, defaultdict(deque)
stats, blocked = Counter(), set()


def category(name):
    low = name.lower()
    for cat, keys in CATEGORIES.items():
        if any(low.startswith(k) for k in keys.split()):
            return cat
    return "Outros"


class Progress(QueryNotify):
    def __init__(self, job):
        super().__init__()
        self.job = job

    def update(self, result):
        with lock:
            self.job["done"] += 1
            if result.status == QueryStatus.CLAIMED:
                self.job["results"].append({"site": result.site_name, "url": result.site_url_user,
                                            "category": category(result.site_name)})


def github_public_email(username):
    """Só o e-mail que o dono publicou no próprio perfil (API oficial)."""
    if not GITHUB_TOKEN or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", username):
        return None
    req = urllib.request.Request(f"https://api.github.com/users/{username}",
                                 headers={"Authorization": f"Bearer {GITHUB_TOKEN}", "User-Agent": "sherlock-web"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r).get("email")
    except Exception:
        return None


def run(job, key):
    job["status"] = "running"
    try:
        sherlock(username=job["username"], site_data=SITE_DATA, query_notify=Progress(job), timeout=15)
        if any(r["site"] == "GitHub" for r in job["results"]):
            job["public_email"] = github_public_email(job["username"])
        job["status"] = "done"
        cache[key] = job
    except Exception as e:
        print("search failed:", repr(e), flush=True)
        job["status"] = "error"
        stats["errors"] += 1


class Search(BaseModel):
    username: str


@app.middleware("http")
async def headers(request, call_next):
    def valid(value):
        return bool(ACCESS_KEY) and secrets.compare_digest(value.encode(), ACCESS_KEY.encode())

    path = request.url.path
    given = request.query_params.get("k", "")
    if path == "/" and valid(given):
        res = RedirectResponse("/", status_code=303)
        res.set_cookie("key", given, max_age=31536000, httponly=True, samesite="lax",
                       secure=request.url.scheme == "https")
    elif (path == "/" or path.startswith("/api/")) and not valid(request.cookies.get("key", "")):
        res = HTMLResponse('<!doctype html><meta name="viewport" content="width=device-width">'
                           '<title>Acesso privado</title><form><input name="k" type="password" '
                           'placeholder="Chave de acesso" required> <button>Entrar</button></form>', 401)
    else:
        res = await call_next(request)
    res.headers["X-Robots-Tag"] = "noindex, nofollow"
    res.headers["Cache-Control"] = "no-store"
    res.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["Referrer-Policy"] = "no-referrer"
    return res


@app.post("/api/search")
def search(body: Search, request: Request):
    name = body.username.strip()
    if not USERNAME.fullmatch(name):
        raise HTTPException(400, "Use de 3 a 39 letras, números, ponto, hífen ou _.")
    key, now = name.lower(), time.time()
    with lock:
        if key in blocked:
            raise HTTPException(403, "Este nome não está disponível para pesquisa.")
        for k, j in list(jobs.items()):
            if now - j["created"] > CACHE_TTL and j["status"] in ("done", "error"):
                del jobs[k]
        for k, j in list(cache.items()):
            if now - j["created"] > CACHE_TTL:
                del cache[k]
        for ip, q in list(hits.items()):
            while q and now - q[0] > 3600:
                q.popleft()
            if not q:
                del hits[ip]
        ip = request.client.host
        if PER_HOUR and len(hits[ip]) >= PER_HOUR:  # 0 = sem limite
            stats["limited"] += 1
            raise HTTPException(429, "Limite por hora atingido. Tente mais tarde.")
        if key in cache:
            hits[ip].append(now)
            return {"id": cache[key]["id"]}
        if sum(j["status"] in ("queued", "running") for j in jobs.values()) >= MAX_QUEUE:
            raise HTTPException(503, "Fila cheia. Tente em alguns minutos.")
        hits[ip].append(now)
        job = {"id": uuid.uuid4().hex, "username": name, "status": "queued", "done": 0,
               "total": len(SITE_DATA), "results": [], "public_email": None, "created": now}
        jobs[job["id"]] = job
        stats["searches"] += 1
    pool.submit(run, job, key)
    return {"id": job["id"]}


@app.get("/api/search/{job_id}")
def status(job_id: str):
    with lock:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(404, "Pesquisa expirada. Faça outra.")
        return {**job, "results": list(job["results"])}


def admin_only(auth):
    if not ADMIN_TOKEN or not secrets.compare_digest(auth.encode(), f"Bearer {ADMIN_TOKEN}".encode()):
        raise HTTPException(401, "Token inválido.")


@app.get("/api/admin")
def admin(authorization: str = Header("")):
    admin_only(authorization)
    with lock:
        return {**stats, "active": sum(j["status"] in ("queued", "running") for j in jobs.values()),
                "sites": len(SITE_DATA), "blocked": sorted(blocked)}


@app.post("/api/admin/block")
def block(body: Search, authorization: str = Header("")):
    admin_only(authorization)
    key = body.username.strip().lower()
    with lock:
        blocked.symmetric_difference_update({key})
        cache.pop(key, None)
        for k, j in list(jobs.items()):
            if j["username"].lower() == key:
                del jobs[k]
    return {"blocked": sorted(blocked)}


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse("index.html")


@app.get("/sw.js")
def service_worker():
    return FileResponse("sw.js", media_type="text/javascript")


PUBLIC = {"style.css", "app.js", "manifest.webmanifest", "icon-192.png", "icon-512.png"}


@app.get("/static/{name}")
def static_file(name: str):
    if name not in PUBLIC:
        raise HTTPException(404)
    return FileResponse(name)
    import gc
_sherlock_original = sherlock

def sherlock(username, site_data, query_notify, timeout):
    items = list(site_data.items())
    for i in range(0, len(items), 40):
        _sherlock_original(username=username, site_data=dict(items[i:i+40]),
                           query_notify=query_notify, timeout=timeout)
        gc.collect()

pool = ThreadPoolExecutor(max_workers=1)

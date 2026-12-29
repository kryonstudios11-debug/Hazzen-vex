"""Aba de consultas públicas. Carrega o app com a segurança e acrescenta /consultas."""
import secrets

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from security import app
from app import ACCESS_KEY

PAGE = """<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Consultas</title><link rel="stylesheet" href="/static/style.css"><main><p><a href="/">← Busca de usuários</a></p><h1>Consultas públicas</h1>
<form id="f"><select id="tipo" aria-label="Tipo de consulta"><option value="cep">CEP</option><option value="cnpj">CNPJ (empresa)</option><option value="banks">Código de banco</option><option value="ddd">DDD</option><option value="vcpf">Validar CPF</option><option value="vcnpj">Validar CNPJ</option></select>
<input id="v" placeholder="Digite o número" required><button>Consultar</button></form><p id="msg" role="status"></p><dl id="out"></dl>
<p class="note">Dados de CEP, CNPJ, banco e DDD vêm da BrasilAPI. A validação só confere os dígitos, no seu aparelho: não diz se o documento existe nem de quem é.</p></main><script src="/consultas/app.js"></script>"""

SCRIPT = """const $=id=>document.getElementById(id);
function check(v,cpf){const s=v.toUpperCase().replace(/[.\\/\\s-]/g,"");
if(!(cpf?/^\\d{11}$/:/^[0-9A-Z]{12}\\d{2}$/).test(s)||/^(.)\\1+$/.test(s))return false;
const n=[...s].map(c=>c.charCodeAt(0)-48),len=s.length-2;
for(let p=len;p<len+2;p++){let sum=0;for(let i=0;i<p;i++)sum+=n[i]*(cpf?p+1-i:(p-1-i)%8+2);const r=sum%11;if(n[p]!==(r<2?0:11-r))return false}return true}
const show=rows=>$("out").replaceChildren(...rows.filter(r=>r[1]).flatMap(([k,v])=>[Object.assign(document.createElement("dt"),{textContent:k}),Object.assign(document.createElement("dd"),{textContent:v})]));
const fields={cep:d=>[["CEP",d.cep],["Rua",d.street],["Bairro",d.neighborhood],["Cidade",d.city],["Estado",d.state]],
cnpj:d=>[["Razão social",d.razao_social],["Nome fantasia",d.nome_fantasia],["Situação",d.descricao_situacao_cadastral],["Abertura",d.data_inicio_atividade],["Atividade",d.cnae_fiscal_descricao],["Cidade",d.municipio],["Estado",d.uf]],
banks:d=>[["Código",String(d.code)],["Banco",d.fullName||d.name],["ISPB",d.ispb]],
ddd:d=>[["Estado",d.state],["Cidades",(d.cities||[]).join(", ")]]};
$("f").onsubmit=async e=>{e.preventDefault();const t=$("tipo").value,v=$("v").value.trim();show([]);
if(t[0]==="v"){$("msg").textContent=check(v,t==="vcpf")?"✅ Dígitos válidos":"❌ Dígitos inválidos";return}
const q=v.toUpperCase().replace(/[^0-9A-Z]/g,"");if(!q){$("msg").textContent="Digite um número.";return}
$("msg").textContent="⏳ Consultando…";
try{const r=await fetch("https://brasilapi.com.br/api/"+(t==="cep"?"cep/v2":t+"/v1")+"/"+q);if(!r.ok)throw 0;show(fields[t](await r.json()));$("msg").textContent="✅ Consulta concluída."}
catch{$("msg").textContent="❌ Não encontrado ou serviço indisponível."}};"""

CSP = "default-src 'self'; connect-src https://brasilapi.com.br; frame-ancestors 'none'; base-uri 'none'"


def member(request):
    if not (ACCESS_KEY and secrets.compare_digest(request.cookies.get("key", "").encode(), ACCESS_KEY.encode())):
        raise HTTPException(401, "Abra o link secreto primeiro.")


@app.middleware("http")
async def allow_api(request, call_next):
    response = await call_next(request)
    if request.url.path == "/consultas":
        response.headers["Content-Security-Policy"] = CSP
    return response


@app.get("/consultas")
def page(request: Request):
    member(request)
    return HTMLResponse(PAGE)


@app.get("/consultas/app.js")
def script():
    return Response(SCRIPT, media_type="text/javascript")

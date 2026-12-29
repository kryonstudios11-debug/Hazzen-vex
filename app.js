const $ = id => document.getElementById(id);
const el = (tag, text = "", props = {}) => Object.assign(document.createElement(tag), { textContent: text, ...props });
const load = () => { try { return JSON.parse(localStorage.history || "[]"); } catch { return []; } };
const save = list => { try { localStorage.history = JSON.stringify(list); } catch {} drawHistory(); };

async function api(url, body, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(url, body ? { method: "POST", headers, body: JSON.stringify(body) } : { headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || "O servidor não respondeu. Abra o link secreto de novo.");
  return data;
}

function drawHistory() {
  $("history").replaceChildren(...load().map(name => {
    const li = el("li");
    li.append(el("button", name, { className: "ghost", onclick: () => { $("user").value = name; $("form").requestSubmit(); } }));
    return li;
  }));
}

$("form").onsubmit = async e => {
  e.preventDefault();
  if ($("go").disabled) return;
  const username = $("user").value.trim();
  const groups = {};
  let drawn = 0, job;
  $("go").disabled = true;
  $("results").replaceChildren();
  $("email").textContent = "";
  $("msg").textContent = "Na fila…";
  try {
    const { id } = await api("/api/search", { username });
    save([username, ...load().filter(n => n !== username)].slice(0, 10));
    $("bar").hidden = false;
    do {
      job = await api(`/api/search/${id}`);
      for (const r of job.results.slice(drawn)) {
        if (!/^https?:\/\//.test(r.url)) continue;
        if (!groups[r.category]) {
          groups[r.category] = el("div", "", { className: "grid" });
          $("results").append(el("h2", r.category), groups[r.category]);
        }
        const a = el("a", r.site, { className: "hit", href: r.url, target: "_blank", rel: "noopener noreferrer" });
        a.append(el("small", r.url));
        groups[r.category].append(a);
      }
      drawn = job.results.length;
      $("bar").value = job.done / job.total;
      $("msg").textContent = `${job.done} de ${job.total} sites, ${drawn} perfis encontrados`;
      if (job.status !== "done") await new Promise(r => setTimeout(r, 2000));
    } while (job.status === "queued" || job.status === "running");
    if (job.status === "error") throw new Error("A pesquisa falhou. Tente de novo.");
    if (job.public_email) $("email").textContent = `E-mail público no GitHub: ${job.public_email}`;
  } catch (err) { $("msg").textContent = err.message; }
  $("go").disabled = false;
};

async function showStats() {
  const s = await api("/api/admin", null, $("token").value.trim());
  const labels = { searches: "Pesquisas", active: "Em andamento", errors: "Erros", sites: "Sites", blocked: "Bloqueados" };
  $("stats").replaceChildren(...Object.entries(labels).flatMap(([k, t]) => [el("dt", t), el("dd", String(s[k] ?? 0))]));
}
$("adminBtn").onclick = () => { $("admin").hidden = !$("admin").hidden; $("admin").scrollIntoView(); };
$("adminForm").onsubmit = e => { e.preventDefault(); showStats().catch(x => alert(x.message)); };
$("blockForm").onsubmit = e => {
  e.preventDefault();
  api("/api/admin/block", { username: $("blockName").value }, $("token").value.trim()).then(showStats).catch(x => alert(x.message));
};
$("clear").onclick = () => save([]);
drawHistory();
const aviso = el("p", "", { role: "status" });
$("form").after(aviso);
new MutationObserver(() => {
  const msg = $("msg").textContent;
  if ($("go").disabled) aviso.textContent = "⏳ Buscando…";
  else if (msg.includes("perfis encontrados")) aviso.textContent = "✅ Busca concluída.";
  else aviso.textContent = "❌ A busca parou: " + msg;
}).observe($("go"), { attributes: true });$("form").before(el("a", "Consultas públicas →", { href: "/consultas" }));
$("admin").append(el("a", "Abrir painel de segurança →", { href: "/seguranca" }));

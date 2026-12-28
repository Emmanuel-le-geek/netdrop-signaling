"""Page web d'administration NetDrop (`/admin`) — sombre, moderne et mobile-friendly."""

from __future__ import annotations

ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetDrop Admin — Licences & Abonnements</title>
<style>
  :root {
    --bg: #0B0F17;
    --surface: #121826;
    --surface-2: #172033;
    --border: #1E293B;
    --text: #F1F5F9;
    --muted: #94A3B8;
    --accent: #3B82F6;
    --accent-hover: #2563EB;
    --ok: #10B981;
    --warn: #F59E0B;
    --err: #EF4444;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    min-height: 100vh;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 20px 16px 48px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; flex-wrap: wrap; margin-bottom: 20px;
    padding-bottom: 14px; border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 34px; height: 34px; border-radius: 10px;
    background: linear-gradient(135deg, #60A5FA, #2563EB);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 16px; color: #fff;
  }
  h1 { margin: 0; font-size: 18px; letter-spacing: -0.2px; }
  .sub { color: var(--muted); font-size: 12px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px; margin-bottom: 16px;
  }
  .card h2 { margin: 0 0 12px; font-size: 15px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }
  label { display: block; font-size: 11.5px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  input, select, textarea {
    width: 100%; background: var(--bg); color: var(--text);
    border: 1px solid var(--border); border-radius: 9px;
    padding: 9px 11px; font-size: 13.5px; outline: none;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--accent); }
  button {
    border: none; border-radius: 9px; padding: 9px 14px; font-size: 13px;
    font-weight: 600; cursor: pointer; color: #fff; background: var(--accent);
    transition: background .14s ease, opacity .14s ease;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary { background: var(--surface-2); border: 1px solid var(--border); color: var(--text); }
  button.secondary:hover { background: #1F2B44; }
  button.ok { background: #0D7F5A; }
  button.ok:hover { background: #0A6849; }
  button.danger { background: #991B1B; }
  button.danger:hover { background: #B91C1C; }
  button.sm { padding: 6px 10px; font-size: 11.5px; border-radius: 7px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .hidden { display: none !important; }
  .login-box { max-width: 420px; margin: 72px auto; }
  .result-box {
    margin-top: 14px; padding: 12px; border-radius: 10px;
    background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.35);
  }
  .code-pill {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 15px; font-weight: 700; letter-spacing: 0.6px;
    background: var(--bg); border: 1px solid var(--border);
    padding: 8px 12px; border-radius: 8px; display: inline-block; color: #6EE7B7;
    word-break: break-all;
  }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
  .filters input { flex: 1; min-width: 180px; }
  .filters select { width: auto; min-width: 150px; }
  .list { display: flex; flex-direction: column; gap: 10px; }
  .lic-item {
    background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 12px; padding: 13px; display: flex; flex-direction: column; gap: 8px;
  }
  .lic-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; flex-wrap: wrap; }
  .lic-meta { font-size: 12px; color: var(--muted); display: flex; gap: 12px; flex-wrap: wrap; }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.3px;
  }
  .b-active { background: rgba(16,185,129,.16); color: #6EE7B7; }
  .b-unused { background: rgba(59,130,246,.18); color: #93C5FD; }
  .b-expired { background: rgba(245,158,11,.18); color: #FCD34D; }
  .b-revoked { background: rgba(239,68,68,.18); color: #FCA5A5; }
  .dev-chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .chip {
    font-size: 11px; padding: 3px 8px; border-radius: 7px;
    background: var(--bg); border: 1px solid var(--border); color: var(--text);
  }
  #toast {
    position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%);
    background: #1E293B; color: #F8FAFC; border: 1px solid #334155;
    padding: 9px 16px; border-radius: 999px; font-size: 12.5px; font-weight: 600;
    box-shadow: 0 10px 24px rgba(0,0,0,.45); z-index: 99;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">N</div>
      <div>
        <h1>NetDrop Admin</h1>
        <div class="sub">Gestion des licences & abonnements</div>
      </div>
    </div>
    <div class="row hidden" id="hdr-actions">
      <button class="secondary sm" id="btn-refresh" type="button">Actualiser</button>
      <button class="danger sm" id="btn-logout" type="button">Déconnexion</button>
    </div>
  </header>

  <section class="card login-box" id="login-view">
    <h2>Connexion administrateur</h2>
    <p class="sub" style="margin:0 0 12px;">La clé <code>ADMIN_API_KEY</code> est stockée uniquement dans la session du navigateur (<code>sessionStorage</code>).</p>
    <form id="login-form" class="row" style="flex-direction:column;align-items:stretch;">
      <div>
        <label for="admin-key-input">Clé ADMIN_API_KEY</label>
        <input id="admin-key-input" type="password" autocomplete="off" placeholder="Coller votre ADMIN_API_KEY…" required />
      </div>
      <button type="submit">Se connecter</button>
      <div id="login-err" class="sub" style="color:#FCA5A5;"></div>
    </form>
  </section>

  <main id="app-view" class="hidden">
    <section class="card">
      <h2>Créer une clé de licence</h2>
      <form id="create-form">
        <div class="grid">
          <div>
            <label for="c-customer">Client (nom ou WhatsApp)</label>
            <input id="c-customer" type="text" placeholder="Ex: Jean +24177000000" />
          </div>
          <div>
            <label for="c-plan">Offre / Plan</label>
            <select id="c-plan">
              <option value="starter_monthly" selected>Essentiel — 1 000 FCFA / 30 j (1 app.)</option>
              <option value="starter_annual">Essentiel Annuel — 10 000 FCFA / 365 j (1 app.)</option>
              <option value="plus_monthly">Plus — 2 000 FCFA / 30 j (2 app. + Trafic)</option>
              <option value="plus_annual">Plus Annuel — 25 000 FCFA / 365 j (2 app. + Trafic)</option>
              <option value="business_monthly">Bureau / Cyber — 10 000 FCFA / 30 j (15 postes)</option>
              <option value="enterprise_annual">Entreprise Annuel — 90 000 FCFA / 365 j (15 postes)</option>
              <option value="fleet_monthly">Flotte — 1 500 FCFA / véh. / 30 j (1 app. + Trafic)</option>
              <option value="lifetime">À vie (legacy) — 180 000 FCFA / Illimité</option>
            </select>
          </div>
          <div>
            <label for="c-qty">Quantité</label>
            <input id="c-qty" type="number" min="1" max="50" value="1" />
          </div>
          <div>
            <label for="c-maxdev">Appareils max</label>
            <input id="c-maxdev" type="number" min="1" max="1000" value="1" />
          </div>
          <div>
            <label for="c-extradev">Postes suppl. (facturés)</label>
            <input id="c-extradev" type="number" min="0" max="1000" value="0" />
          </div>
          <div>
            <label for="c-payref">Réf. paiement (optionnel)</label>
            <input id="c-payref" type="text" placeholder="Ex: AirtelMoney-123" />
          </div>
          <div>
            <label for="c-notes">Notes (optionnel)</label>
            <input id="c-notes" type="text" placeholder="Remarque interne" />
          </div>
        </div>
        <div class="row" style="margin-top:12px;">
          <button type="submit">Générer la clé</button>
        </div>
      </form>
      <div id="create-result" class="result-box hidden"></div>
    </section>

    <section class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <h2 style="margin:0;">Abonnés & clés (<span id="lic-count">0</span>)</h2>
      </div>
      <div class="filters">
        <input id="f-query" type="search" placeholder="Rechercher par client, 4 derniers car. ou réf…" />
        <select id="f-status">
          <option value="all">Tous les statuts</option>
          <option value="active">Actives</option>
          <option value="unused">Non utilisées</option>
          <option value="expired">Expirées</option>
          <option value="revoked">Révoquées</option>
        </select>
      </div>
      <div id="lic-list" class="list"></div>
    </section>
  </main>
</div>
<div id="toast" class="hidden"></div>

<script>
(function() {
  "use strict";
  const KEY_SLOT = "netdrop_admin_api_key";
  const PLAN_DEFAULT_DEVICES = {
    starter_monthly: 1,
    starter_annual: 1,
    plus_monthly: 2,
    plus_annual: 2,
    business_monthly: 15,
    enterprise_annual: 15,
    fleet_monthly: 1,
    lifetime: 15,
    trial: 1,
    monthly: 2,
    quarterly: 2,
    yearly: 2
  };
  const PLAN_LABELS = {
    starter_monthly: "Essentiel",
    starter_annual: "Essentiel Annuel",
    plus_monthly: "Plus",
    plus_annual: "Plus Annuel",
    business_monthly: "Bureau / Cyber",
    enterprise_annual: "Entreprise Annuel",
    fleet_monthly: "Flotte",
    lifetime: "À vie",
    trial: "Essai 7 j (legacy)",
    monthly: "Mensuel (legacy)",
    quarterly: "Trimestriel (legacy)",
    yearly: "Annuel (legacy)"
  };
  const el = (id) => document.getElementById(id);
  let toastTimer = null;

  function syncDefaultMaxDevices() {
    const plan = el("c-plan").value;
    if (Object.prototype.hasOwnProperty.call(PLAN_DEFAULT_DEVICES, plan)) {
      el("c-maxdev").value = String(PLAN_DEFAULT_DEVICES[plan]);
    }
  }
  el("c-plan").addEventListener("change", syncDefaultMaxDevices);
  syncDefaultMaxDevices();

  function toast(msg, isErr) {
    const t = el("toast");
    t.textContent = msg;
    t.style.borderColor = isErr ? "#EF4444" : "#334155";
    t.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 2600);
  }

  function getKey() { return sessionStorage.getItem(KEY_SLOT) || ""; }
  function setKey(k) { k ? sessionStorage.setItem(KEY_SLOT, k) : sessionStorage.removeItem(KEY_SLOT); }

  async function api(path, opts) {
    const res = await fetch(path, Object.assign({}, opts, {
      headers: Object.assign(
        { "Authorization": "Bearer " + getKey(), "Content-Type": "application/json" },
        (opts && opts.headers) || {}
      )
    }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || ("Erreur HTTP " + res.status));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function esc(s) {
    return String(s || "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleDateString("fr-FR", { day:"2-digit", month:"short", year:"numeric" }); }
    catch (_e) { return iso; }
  }

  async function copyText(txt, okLabel) {
    try { await navigator.clipboard.writeText(txt); }
    catch (_e) {
      const ta = document.createElement("textarea");
      ta.value = txt; document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    toast(okLabel || "Copié !");
  }

  function showApp(show) {
    el("login-view").classList.toggle("hidden", show);
    el("app-view").classList.toggle("hidden", !show);
    el("hdr-actions").classList.toggle("hidden", !show);
  }

  async function loadLicenses() {
    const q = encodeURIComponent(el("f-query").value.trim());
    const st = encodeURIComponent(el("f-status").value);
    try {
      const data = await api("/api/admin/licenses?q=" + q + "&status=" + st);
      const list = data.licenses || [];
      el("lic-count").textContent = String(list.length);
      const wrap = el("lic-list");
      if (!list.length) {
        wrap.innerHTML = '<div class="sub" style="padding:18px;text-align:center;">Aucune licence trouvée.</div>';
        return;
      }
      wrap.innerHTML = list.map((l) => {
        const stEff = l.effective_status || l.status;
        const planLabel = PLAN_LABELS[l.plan] || l.plan;
        const isLifetime = l.plan === "lifetime";
        const devs = (l.devices || []).map((d) =>
          '<span class="chip">' + esc(d.platform) + ' • ' + esc(d.device_name || d.device_id) + '</span>'
        ).join("");
        const extendBtns = isLifetime
          ? (stEff === "revoked" ? `<button class="ok sm" data-act="extend" data-days="30" data-id="${l.id}" type="button">Réactiver</button>` : "")
          : `<button class="secondary sm" data-act="extend" data-days="30" data-id="${l.id}" type="button">+30 j</button>
             <button class="secondary sm" data-act="extend" data-days="365" data-id="${l.id}" type="button">+365 j</button>`;
        return `
          <div class="lic-item">
            <div class="lic-top">
              <div>
                <strong>#${l.id} • ••••-${esc(l.code_last4)}</strong>
                <span class="sub" style="margin-left:8px;">${esc(l.customer_label || "Sans nom")}</span>
              </div>
              <span class="badge b-${esc(stEff)}">${esc(stEff)}</span>
            </div>
            <div class="lic-meta">
              <span>Plan : <strong>${esc(planLabel)}</strong></span>
              <span>Appareils : <strong>${l.devices_used}/${l.max_devices}</strong></span>
              <span>Activée : ${fmtDate(l.activated_at)}</span>
              <span>Expire : ${isLifetime ? "À vie (illimité)" : fmtDate(l.expires_at)}</span>
              ${l.payment_ref ? `<span>Réf : ${esc(l.payment_ref)}</span>` : ""}
            </div>
            ${devs ? `<div class="dev-chips">${devs}</div>` : ""}
            <div class="row">
              ${extendBtns}
              <button class="secondary sm" data-act="reset" data-id="${l.id}" type="button">Réinitialiser appareils</button>
              ${stEff !== "revoked" ? `<button class="danger sm" data-act="revoke" data-id="${l.id}" type="button">Révoquer</button>` : ""}
            </div>
          </div>`;
      }).join("");
    } catch (err) {
      if (err.status === 401) { setKey(""); showApp(false); }
      toast(err.message, true);
    }
  }

  el("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    el("login-err").textContent = "";
    const k = el("admin-key-input").value.trim();
    if (!k) return;
    setKey(k);
    try {
      await api("/api/admin/licenses?status=all");
      showApp(true);
      await loadLicenses();
    } catch (err) {
      setKey("");
      el("login-err").textContent = err.message;
    }
  });

  el("btn-logout").addEventListener("click", () => {
    setKey(""); el("admin-key-input").value = ""; showApp(false);
  });
  el("btn-refresh").addEventListener("click", loadLicenses);
  el("f-status").addEventListener("change", loadLicenses);
  let qTimer = null;
  el("f-query").addEventListener("input", () => { clearTimeout(qTimer); qTimer = setTimeout(loadLicenses, 220); });

  el("create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const extraDev = Math.max(0, Number(el("c-extradev").value || 0));
      const baseMax = PLAN_DEFAULT_DEVICES[el("c-plan").value] || 1;
      const typedMax = Number(el("c-maxdev").value || baseMax);
      const payload = {
        customer_label: el("c-customer").value.trim(),
        plan: el("c-plan").value,
        quantity: Number(el("c-qty").value || 1),
        extra_devices: extraDev,
        max_devices: extraDev > 0 && typedMax === baseMax ? (baseMax + extraDev) : typedMax,
        payment_ref: el("c-payref").value.trim(),
        notes: el("c-notes").value.trim()
      };
      const data = await api("/api/admin/licenses/create", { method: "POST", body: JSON.stringify(payload) });
      const items = data.created || [];
      const box = el("create-result");
      box.innerHTML = `<div class="sub" style="color:#6EE7B7;margin-bottom:8px;"><strong>${items.length} clé(s) générée(s)</strong> — copiez-la maintenant (elle ne sera plus affichée en clair).</div>` +
        items.map((it, idx) => `
          <div style="margin-bottom:10px;padding-bottom:10px;border-bottom:1px solid rgba(255,255,255,.08);">
            <div class="row" style="margin-bottom:6px;">
              <span class="code-pill">${esc(it.code)}</span>
              <button class="secondary sm" data-copy="${idx}" data-kind="code" type="button">Copier la clé</button>
              <button class="ok sm" data-copy="${idx}" data-kind="wa" type="button">Copier le message WhatsApp</button>
            </div>
          </div>
        `).join("");
      box.classList.remove("hidden");
      box._items = items;
      toast("Clé créée !");
      await loadLicenses();
    } catch (err) {
      toast(err.message, true);
    }
  });

  el("create-result").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-copy]");
    if (!btn) return;
    const it = (el("create-result")._items || [])[Number(btn.dataset.copy)];
    if (!it) return;
    if (btn.dataset.kind === "wa") copyText(it.whatsapp_message, "Message WhatsApp copié !");
    else copyText(it.code, "Clé copiée !");
  });

  el("lic-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const id = btn.dataset.id;
    const act = btn.dataset.act;
    try {
      if (act === "extend") {
        const defaultDays = String(btn.dataset.days || "30");
        const raw = prompt("Nombre de jours à ajouter :", defaultDays);
        if (!raw) return;
        const days = Math.max(1, parseInt(raw, 10) || Number(defaultDays));
        await api("/api/admin/licenses/" + id + "/extend", { method: "POST", body: JSON.stringify({ days }) });
        toast("Licence mise à jour (+" + days + " j) !");
      } else if (act === "reset") {
        if (!confirm("Libérer tous les appareils liés à la licence #" + id + " ?")) return;
        await api("/api/admin/licenses/" + id + "/reset-devices", { method: "POST", body: "{}" });
        toast("Appareils réinitialisés.");
      } else if (act === "revoke") {
        if (!confirm("Révoquer définitivement la licence #" + id + " ?")) return;
        await api("/api/admin/licenses/" + id + "/revoke", { method: "POST", body: "{}" });
        toast("Licence révoquée.");
      }
      await loadLicenses();
    } catch (err) {
      toast(err.message, true);
    }
  });

  if (getKey()) {
    api("/api/admin/licenses?status=all").then(() => { showApp(true); loadLicenses(); }).catch(() => { setKey(""); showApp(false); });
  }
})();
</script>
</body>
</html>
"""

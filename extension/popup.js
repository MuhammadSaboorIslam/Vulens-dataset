const $ = (id) => document.getElementById(id);
const DEFAULT_SERVER = "http://127.0.0.1:8000";
const MAX_BYTES = 2000000;
const params = new URLSearchParams(location.search);

let server = DEFAULT_SERVER;
let csrf = null;

async function api(path, options = {}) {
  let res;
  try {
    res = await fetch(server + path, { credentials: "include", ...options });
  } catch {
    throw new Error(`Cannot reach the Vulens server at ${server}.`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = new Error(body.detail || `The server answered ${res.status}.`);
    error.status = res.status;
    throw error;
  }
  return body;
}

async function targetTab() {
  if (params.has("tabId")) return chrome.tabs.get(Number(params.get("tabId")));
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function show(view) {
  $("login").hidden = view !== "login";
  $("main").hidden = view !== "main";
  $("result").hidden = true;
  $("status").textContent = "";
}

async function showMain(user) {
  csrf = user.csrf_token;
  show("main");
  $("who").textContent = `${user.username} (${user.role})`;
  const tab = await targetTab();
  $("page-url").textContent = tab?.url || "";
}

// Runs inside the page, so it cannot use anything from this file.
function capturePage(maxBytes) {
  const size = (text) => new Blob([text]).size;
  const serialize = (root) => "<!doctype html>\n" + root.outerHTML;
  let html = serialize(document.documentElement);
  if (size(html) <= maxBytes) return { html, trimmed: false };

  const root = document.documentElement.cloneNode(true);
  root.querySelectorAll("style").forEach((el) => { el.textContent = ""; });
  root.querySelectorAll("svg").forEach((el) => el.replaceChildren());
  root.querySelectorAll("[src^='data:image'], [href^='data:image']").forEach((el) => {
    el.removeAttribute(el.hasAttribute("src") ? "src" : "href");
  });
  html = serialize(root);
  for (const keep of [20000, 2000]) {
    if (size(html) <= maxBytes) break;
    root.querySelectorAll("script:not([src])").forEach((el) => {
      if (el.textContent.length > keep) el.textContent = el.textContent.slice(0, keep);
    });
    html = serialize(root);
  }
  while (size(html) > maxBytes) html = html.slice(0, Math.floor(html.length * 0.9));
  return { html, trimmed: true };
}

async function checkPage() {
  $("check").disabled = true;
  $("result").hidden = true;
  $("status").textContent = "Checking…";
  try {
    const tab = await targetTab();
    let html, trimmed;
    try {
      const [shot] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: capturePage, args: [MAX_BYTES] });
      ({ html, trimmed } = shot.result);
    } catch {
      throw new Error("This page cannot be read by extensions (browser pages, the web store, PDFs).");
    }
    const form = new FormData();
    form.append("file", new Blob([html], { type: "text/html" }), "page.html");
    if (/^https?:/.test(tab.url)) form.append("source_url", tab.url);
    const res = await api("/api/samples", { method: "POST", headers: { "X-CSRF-Token": csrf }, body: form });
    renderResult(res.analysis);
    if (trimmed) $("status").textContent = "Large page: styles, images and long scripts were shortened before checking.";
  } catch (error) {
    if (error.status === 401) show("login");
    $("status").textContent = error.message;
  } finally {
    $("check").disabled = false;
  }
}

function renderResult(analysis) {
  $("status").textContent = "";
  $("verdict").textContent = analysis.decision;
  $("verdict").className = `verdict ${analysis.decision}`;
  $("score").textContent = `Score ${Math.round(analysis.score * 100)}%` +
    (analysis.ml ? ` · model ${Math.round(analysis.ml.probability * 100)}%` : " · rules only");
  $("action").textContent = analysis.recommended_action;
  const rules = analysis.rules.fired.map((rule) => {
    const item = document.createElement("li");
    item.textContent = `${rule.id} · ${rule.name}`;
    return item;
  });
  if (!rules.length) {
    const item = document.createElement("li");
    item.textContent = "No warning rule fired.";
    rules.push(item);
  }
  $("rules").replaceChildren(...rules);
  $("report").href = `${server}/#/result/${analysis.id}`;
  $("result").hidden = false;
}

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  server = $("server").value.trim().replace(/\/+$/, "");
  try {
    const user = await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("username").value, password: $("password").value }),
    });
    await chrome.storage.local.set({ server });
    $("password").value = "";
    await showMain(user);
  } catch (error) {
    $("status").textContent = error.message;
  }
});

$("logout").addEventListener("click", async (event) => {
  event.preventDefault();
  await api("/api/auth/logout", { method: "POST", headers: { "X-CSRF-Token": csrf } }).catch(() => {});
  show("login");
});

$("check").addEventListener("click", checkPage);

(async () => {
  const stored = await chrome.storage.local.get("server");
  server = stored.server || DEFAULT_SERVER;
  $("server").value = server;
  try {
    await showMain(await api("/api/auth/me"));
  } catch {
    show("login");
  }
})();

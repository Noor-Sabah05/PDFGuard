import { renderEvidence } from "./evidence.js";
import { setupAdmin } from "./admin.js";

const element = id => document.getElementById(id);
const login = element("login");
const account = element("account");
const retry = element("retry");
const message = element("message");
let session = null;
let revision = 0;

async function request(path, options = {}, download = false) {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...options });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const error = new Error(payload.error?.message || "Request failed. Please try again.");
    error.status = response.status;
    error.code = payload.error?.code;
    throw error;
  }
  return download ? response.blob() : response.json();
}

function show(next, feedback) {
  session = next;
  login.reset();
  login.hidden = Boolean(next);
  account.hidden = !next;
  retry.hidden = true;
  element("heading").textContent = next ? "Case dashboard" : "Sign in";
  element("identity").textContent = next?.user.username || "";
  element("role").textContent = next?.user.role || "";
  message.textContent = feedback;
  resetDashboard(next);
}

async function restore() {
  const current = ++revision;
  show(null, "Checking your session…");
  login.hidden = true;
  try {
    const next = await request("/auth/me");
    if (current === revision) show(next, "Signed in to PDFGuard.");
  } catch (error) {
    if (current !== revision) return;
    if (error.status === 401) {
      show(null, error.code === "SESSION_EXPIRED" ? error.message : "Use your PDFGuard account.");
    } else {
      message.textContent = "Could not check your session. Check the connection and retry.";
      retry.hidden = false;
    }
  }
}

login.addEventListener("submit", async event => {
  event.preventDefault();
  const current = ++revision;
  const submit = login.querySelector("button");
  submit.disabled = true;
  try {
    const body = { username: element("username").value, password: element("password").value };
    const next = await request("/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
    });
    if (current === revision) show(next, "Signed in to PDFGuard.");
  } catch (error) {
    if (current === revision) {
      message.textContent = error.status ? error.message : "Could not reach PDFGuard. Try again.";
      element("password").value = "";
      element("password").focus();
    }
  } finally {
    submit.disabled = false;
  }
});

element("logout").addEventListener("click", async event => {
  const button = event.currentTarget;
  const current = ++revision;
  button.disabled = true;
  try {
    await request("/auth/logout", { method: "POST", headers: { "X-CSRF-Token": session.csrf_token } });
    if (current === revision) show(null, "You have signed out.");
  } catch (error) {
    if (current !== revision) return;
    if (error.status === 401) show(null, "Your session ended. Sign in again.");
    else if (error.code === "CSRF_FAILED") await restore();
    else message.textContent = "Sign-out could not be confirmed. Try again.";
  } finally {
    button.disabled = false;
  }
});

const filters = element("filters");
const upload = element("upload");
const pageSize = 20;
let applied = new URLSearchParams();
let offset = 0;
let listVersion = 0;

function resetDashboard(next) {
  resetAdmin(next);
  if (caseDialog.open) caseDialog.close();
  clearCase();
  ++listVersion;
  applied = new URLSearchParams();
  offset = 0;
  filters.reset();
  upload.reset();
  element("rows").replaceChildren();
  element("upload-feedback").textContent = "";
  element("history-feedback").textContent = "";
  element("analyze").disabled = false;
  element("file").disabled = false;
  for (const id of ["total", "completed", "high"]) element(id).textContent = "—";
  element("main").classList.toggle("signed-in", Boolean(next));
  element("dashboard").hidden = !next;
  element("upload-panel").hidden = !next?.permissions.includes("case.upload");
  if (next) loadCases();
}

function rowFor(item) {
  const row = document.createElement("tr");
  const submitted = new Date(item.created_at * 1000).toLocaleString();
  const link = document.createElement("button");
  link.className = "case-link";
  link.textContent = item.filename;
  link.addEventListener("click", () => openCase(item));
  row.insertCell().append(link);
  for (const value of [item.status, item.severity ?? "Unscored", item.risk_score ?? "-", submitted]) {
    const cell = row.insertCell();
    cell.textContent = value;
  }
  return row;
}

async function loadCases() {
  const version = ++listVersion;
  const query = new URLSearchParams(applied);
  query.set("limit", pageSize);
  query.set("offset", offset);
  const feedback = element("history-feedback");
  feedback.textContent = "Loading cases…";
  element("previous").disabled = element("next").disabled = true;
  element("rows").replaceChildren();
  try {
    const [page, counts] = await Promise.all([request("/cases?" + query), request("/cases/summary")]);
    if (version !== listVersion) return;
    if (offset > 0 && !page.items.length) {
      offset = 0;
      return loadCases();
    }
    element("total").textContent = counts.total;
    element("completed").textContent = counts.by_status.completed;
    element("high").textContent = counts.by_severity.high;
    element("rows").replaceChildren(...page.items.map(rowFor));
    feedback.textContent = page.total
      ? `Showing ${offset + 1}–${offset + page.items.length} of ${page.total} cases.`
      : counts.total ? "No cases match these filters." : "No cases yet.";
    element("previous").disabled = offset === 0;
    element("next").disabled = offset + page.items.length >= page.total;
  } catch (error) {
    if (version !== listVersion) return;
    if (error.status === 401) show(null, "Your session ended. Sign in again.");
    else feedback.textContent = "Could not load cases. Select Apply filters to retry.";
  }
}

filters.addEventListener("submit", event => {
  event.preventDefault();
  applied = new URLSearchParams();
  for (const [key, value] of new FormData(filters)) {
    if (value.trim()) applied.set(key, value.trim());
  }
  offset = 0;
  loadCases();
});

element("previous").addEventListener("click", () => { offset -= pageSize; loadCases(); });
element("next").addEventListener("click", () => { offset += pageSize; loadCases(); });

upload.addEventListener("submit", async event => {
  event.preventDefault();
  const owner = session;
  if (!owner?.permissions.includes("case.upload") || element("analyze").disabled) return;
  const body = new FormData(upload);
  const feedback = element("upload-feedback");
  element("analyze").disabled = element("file").disabled = true;
  feedback.textContent = "Uploading and analyzing…";
  try {
    const data = await request("/cases", {
      method: "POST", body, headers: { "X-CSRF-Token": owner.csrf_token }
    });
    if (session !== owner) return;
    feedback.textContent = data.duplicate
      ? `Already uploaded: ${data.case.filename}. Existing case retained.`
      : `${data.case.filename} — ${data.case.status}.`;
    upload.reset();
    offset = 0;
  } catch (error) {
    if (session !== owner) return;
    if (error.status === 401) { show(null, "Your session ended. Sign in again."); return; }
    feedback.textContent = error.status ? error.message : "Upload could not be confirmed. Check case history.";
  } finally {
    if (session === owner) {
      element("analyze").disabled = element("file").disabled = false;
      loadCases();
    }
  }
});

const caseDialog = element("case-dialog");
const caseFeedback = element("case-feedback");
const actions = ["export", "rerun", "delete"];
let selection = null;

function clearCase() {
  selection = null;
  element("case-details").replaceChildren();
  element("case-heading").textContent = "";
  caseFeedback.textContent = "";
  for (const action of actions) element(action + "-case").hidden = true;
}

caseDialog.addEventListener("close", () => { if (!caseDialog.open) clearCase(); });

async function openCase(item, notice = "", offset = 0) {
  clearCase();
  const current = { path: "/cases/" + encodeURIComponent(item.id), item };
  selection = current;
  element("case-heading").textContent = item.filename;
  caseFeedback.textContent = "Loading evidence…";
  if (!caseDialog.open) caseDialog.showModal();
  try {
    const detail = await request(current.path + "?history_offset=" + offset);
    if (selection !== current || !caseDialog.open) return;
    const panel = element("case-details");
    renderEvidence(panel, detail);
    for (const [label, target] of [["Newer runs", offset - 200], ["Older runs", offset + 200]]) {
      if (target < 0 || target >= detail.history_total) continue;
      const button = document.createElement("button");
      button.textContent = label;
      button.addEventListener("click", () => openCase(item, "", target));
      panel.append(button);
    }
    for (const action of actions) {
      const button = element(action + "-case");
      button.hidden = !detail.available_actions.includes(action);
      button.disabled = false;
    }
    caseFeedback.textContent = notice;
  } catch (error) {
    if (selection !== current) return;
    if (error.status === 401) show(null, "Your session ended. Sign in again.");
    else caseFeedback.textContent = error.status ? error.message : "Could not load evidence. Close and reopen this case to retry.";
  }
}

async function caseAction(action) {
  const current = selection;
  const owner = session;
  if (!current || !owner) return;
  if (action === "delete" && !window.confirm("Delete " + current.item.filename + "? This removes the case from history and discards the stored PDF.")) return;
  for (const name of actions) element(name + "-case").disabled = true;
  caseFeedback.textContent = { export: "Preparing report…", rerun: "Running analysis…", delete: "Deleting case…" }[action];
  try {
    if (action === "export") {
      const blob = await request(current.path + "/export", {}, true);
      if (selection !== current || session !== owner || !caseDialog.open) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "pdfguard-case-" + current.item.id + ".json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      caseFeedback.textContent = "Report download started.";
    } else {
      const deleting = action === "delete";
      await request(current.path + (deleting ? "?confirm=true" : "/rerun"), {
        method: deleting ? "DELETE" : "POST", headers: { "X-CSRF-Token": owner.csrf_token }
      });
      if (session !== owner) return;
      loadCases();
      if (selection !== current || !caseDialog.open) return;
      if (deleting) {
        caseDialog.close();
        message.textContent = "Case deleted.";
      } else await openCase(current.item, "Analysis complete. History updated.");
    }
  } catch (error) {
    if (session !== owner) return;
    if (error.status === 401) { show(null, "Your session ended. Sign in again."); return; }
    if (action !== "export") loadCases();
    if (selection === current && caseDialog.open) {
      const feedback = error.status ? error.message : "Request could not be confirmed.";
      if (action === "rerun") await openCase(current.item, feedback);
      else caseFeedback.textContent = feedback;
    }
  } finally {
    if (selection === current) for (const name of actions) element(name + "-case").disabled = false;
  }
}

for (const action of actions) element(action + "-case").addEventListener("click", () => caseAction(action));

const resetAdmin = setupAdmin(request, () => show(null, "Your session ended. Sign in again."));
retry.addEventListener("click", restore);
window.addEventListener("pageshow", event => { if (event.persisted) restore(); });
restore();

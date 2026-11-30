const element = id => document.getElementById(id);
const login = element("login");
const account = element("account");
const retry = element("retry");
const message = element("message");
let session = null;
let revision = 0;

async function request(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...options });
  const payload = await response.json();
  if (!response.ok) {
    const error = new Error(payload.error?.message || "Request failed. Please try again.");
    error.status = response.status;
    error.code = payload.error?.code;
    throw error;
  }
  return payload;
}

function show(next, feedback) {
  session = next;
  login.reset();
  login.hidden = Boolean(next);
  account.hidden = !next;
  retry.hidden = true;
  element("heading").textContent = next ? "Your workspace" : "Sign in";
  element("identity").textContent = next?.user.username || "";
  element("role").textContent = next?.user.role || "";
  message.textContent = feedback;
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

retry.addEventListener("click", restore);
window.addEventListener("pageshow", event => { if (event.persisted) restore(); });
restore();

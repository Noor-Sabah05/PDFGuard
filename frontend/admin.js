const el = id => document.getElementById(id);
const localTime = seconds => new Date(seconds * 1000).toLocaleString();

function eventRow(event) {
  const row = document.createElement("tr");
  const actor = event.actor ? [event.actor.username, event.actor.role].filter(Boolean).join(" · ") : "—";
  for (const value of [localTime(event.timestamp), actor, event.action, event.outcome,
    [event.target_type, event.target_id].filter(Boolean).join(" · ") || "—"]) {
    row.insertCell().textContent = value;
  }
  const details = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent = "Event " + event.id;
  const content = document.createElement("pre");
  content.textContent = JSON.stringify({ request_id: event.request_id, detail: event.detail }, null, 2);
  details.append(title, content);
  row.insertCell().append(details);
  return row;
}

function renderInputs(group, names, values) {
  const labels = names.map(name => {
    const label = document.createElement("label");
    label.textContent = name;
    const input = document.createElement("input");
    input.type = "number";
    input.min = group === "weights" ? "0" : "1";
    input.max = "100";
    input.required = true;
    input.name = group + "." + name;
    input.value = values[name];
    label.append(input);
    return label;
  });
  el("rule-" + group).replaceChildren(...labels);
}

function changesFor(form, current) {
  const changes = {};
  for (const [group, names] of [["weights", current.editable_rules], ["thresholds", current.editable_thresholds]]) {
    for (const name of names) {
      const value = form.elements.namedItem(group + "." + name).valueAsNumber;
      if (value !== current[group][name]) {
        (changes[group] ??= {})[name] = value;
      }
    }
  }
  return changes;
}

export function setupAdmin(request, expired) {
  const filters = el("audit-filters");
  const form = el("rules-edit");
  let controller;

  return function reset(session) {
    controller?.abort();
    controller = new AbortController();
    const { signal } = controller;
    const audit = session?.permissions.includes("audit.read");
    const edit = session?.permissions.includes("rules.write");
    el("audit-panel").hidden = !audit;
    el("rules-panel").hidden = !edit;
    filters.reset();
    form.reset();
    form.hidden = true;
    for (const id of ["audit-events", "verification", "audit-status", "rule-reason", "rule-history",
      "rule-weights", "rule-thresholds", "rules-status"]) el(id).replaceChildren();
    el("audit-verify").disabled = el("rules-load").disabled = el("rule-save").disabled = false;
    if (!audit && !edit) return;

    const headers = { "X-CSRF-Token": session.csrf_token };
    const listen = (target, type, fn) => target.addEventListener(type, fn, { signal });
    function errorMessage(id, error) {
      if (signal.aborted) return;
      if (error.status === 401) expired();
      else el(id).textContent = error.status ? error.message : "Request could not be confirmed. Check your connection.";
    }

    let query = new URLSearchParams();
    let offset = 0;
    let auditVersion = 0;
    const limit = 20;
    async function loadAudit() {
      const version = ++auditVersion;
      const params = new URLSearchParams(query);
      params.set("offset", offset);
      params.set("limit", limit);
      el("audit-prev").disabled = el("audit-next").disabled = true;
      el("audit-events").replaceChildren();
      el("audit-status").textContent = "Loading events…";
      try {
        const page = await request("/admin/audit?" + params, { signal });
        if (signal.aborted || version !== auditVersion) return;
        el("audit-events").replaceChildren(...page.items.map(eventRow));
        el("audit-status").textContent = page.total
          ? `Showing ${offset + 1}–${offset + page.items.length} of ${page.total} events.` : "No matching events.";
        el("audit-prev").disabled = offset === 0;
        el("audit-next").disabled = offset + page.items.length >= page.total;
      } catch (error) {
        if (version === auditVersion) errorMessage("audit-status", error);
      }
    }
    if (audit) {
      listen(filters, "submit", event => {
        event.preventDefault();
        query = new URLSearchParams();
        for (const [key, value] of new FormData(filters)) if (value.trim()) query.set(key, value.trim());
        offset = 0;
        loadAudit();
      });
      listen(el("audit-prev"), "click", () => { offset -= limit; loadAudit(); });
      listen(el("audit-next"), "click", () => { offset += limit; loadAudit(); });
      listen(el("audit-verify"), "click", async () => {
        el("audit-verify").disabled = true;
        el("verification").textContent = "Verifying audit chain…";
        try {
          const report = await request("/admin/audit/verify", { method: "POST", headers, signal });
          if (signal.aborted) return;
          el("verification").textContent = report.ok ? `Chain verified across ${report.checked} events.`
            : report.reason === "checkpoint_unavailable" ? "The trusted checkpoint could not be verified."
            : `Verification failed at event ${report.first_bad_id}.`;
          loadAudit();
        } catch (error) { errorMessage("verification", error); }
        finally { if (!signal.aborted) el("audit-verify").disabled = false; }
      });
      loadAudit();
    }

    let current;
    async function loadRules(notice = "") {
      el("rules-load").disabled = true;
      form.hidden = true;
      current = null;
      el("rules-status").textContent = "Loading rules…";
      try {
        const [rules, history] = await Promise.all([request("/rules", { signal }), request("/rules/versions", { signal })]);
        if (signal.aborted) return;
        current = rules;
        renderInputs("weights", rules.editable_rules, rules.weights);
        renderInputs("thresholds", rules.editable_thresholds, rules.thresholds);
        el("rule-reason").value = "";
        el("rule-history").replaceChildren(...history.items.map(version => {
          const item = document.createElement("li");
          item.textContent = `v${version.version} · ${localTime(version.created_at)} · ${version.changed_by} · ${version.reason}`;
          return item;
        }));
        form.hidden = false;
        el("rules-status").textContent = `${notice}Active version: ${rules.version}.`;
      } catch (error) { errorMessage("rules-status", error); }
      finally { if (!signal.aborted) el("rules-load").disabled = false; }
    }
    if (edit) {
      listen(el("rules-load"), "click", () => loadRules());
      listen(form, "submit", async event => {
        event.preventDefault();
        if (!current || el("rule-save").disabled) return;
        const changes = changesFor(form, current);
        const reason = el("rule-reason").value.trim();
        const thresholds = { ...current.thresholds, ...changes.thresholds };
        const status = el("rules-status");
        if (!Object.keys(changes).length) { status.textContent = "Change a weight or threshold first."; return; }
        if (reason.length < 3) { status.textContent = "Enter a reason of at least three characters."; return; }
        if (thresholds.medium >= thresholds.high) { status.textContent = "Medium must be below high."; return; }
        const summary = Object.entries(changes).flatMap(([group, values]) => Object.entries(values)
          .map(([name, value]) => `${name}: ${current[group][name]} → ${value}`));
        if (!window.confirm(["Save these scoring changes?", ...summary, "Reason: " + reason].join("\n"))) return;
        el("rule-save").disabled = el("rules-load").disabled = true;
        try {
          const saved = await request("/rules?confirm=true", { method: "PUT", signal,
            headers: { ...headers, "Content-Type": "application/json" },
            body: JSON.stringify({ ...changes, base_version: current.version, reason }) });
          if (signal.aborted) return;
          if (audit) loadAudit();
          await loadRules(`Saved version ${saved.version}. `);
        } catch (error) {
          if (signal.aborted) return;
          if (error.status === 409) await loadRules("Another change was saved. Review the latest values. ");
          else errorMessage("rules-status", error);
        } finally {
          if (!signal.aborted) el("rule-save").disabled = el("rules-load").disabled = false;
        }
      });
      loadRules();
    }
  };
}

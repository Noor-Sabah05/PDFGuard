function node(tag, text) {
  const el = document.createElement(tag);
  el.textContent = text;
  return el;
}

function fields(parent, pairs) {
  const list = document.createElement("dl");
  for (const [label, value] of pairs) {
    list.append(node("dt", label), node("dd", value == null || value === "" ? "Unavailable" : value));
  }
  parent.append(list);
}

function findings(parent, title, items, empty, describe) {
  parent.append(node("h3", title));
  if (!items.length) {
    parent.append(node("p", empty));
    return;
  }
  const list = document.createElement("ul");
  for (const item of items) list.append(node("li", describe(item)));
  parent.append(list);
}

export function renderEvidence(parent, { case: file, result, history, history_total }) {
  parent.replaceChildren();
  fields(parent, [
    ["Status", file.status], ["Risk score", result?.risk_score ?? "Unscored"],
    ["Severity", result?.severity ?? "Unscored"], ["Size (bytes)", file.size_bytes], ["SHA-256", file.sha256]
  ]);
  if (result) {
    parent.append(node("h3", "Assessment"), node("p", result.explanation || "No explanation recorded."));
    fields(parent, [
      ["Recommended action", result.recommended_action], ["Rule version", result.rule_version],
      ["Engine version", result.engine_version], ["Analysis time (ms)", result.latency_ms],
      ...(result.reason_code ? [["Reason", result.reason_code]] : []),
      ...(result.thresholds ? [["Severity thresholds", `Medium ≥ ${result.thresholds.medium}, high ≥ ${result.thresholds.high}`]] : [])
    ]);
    if (result.metadata) {
      const metadata = result.metadata;
      parent.append(node("h3", "Document metadata"));
      fields(parent, [["Title", metadata.title], ["Author", metadata.author], ["Pages", metadata.pages],
        ["Encrypted", metadata.encrypted == null ? null : metadata.encrypted ? "Yes" : "No"]]);
    }
    findings(parent, "Contributing rules", result.reasons, "No scoring rules recorded.",
      rule => `${rule.rule_id} (+${rule.weight}) · ${rule.explanation}`);
    findings(parent, "Indicator evidence", result.indicators, "No indicator evidence recorded.",
      hit => `${hit.indicator} at ${hit.location} · ${hit.reason}`);
  } else {
    parent.append(node("p", "Analysis results are unavailable for this case."));
  }
  if (history_total > history.length) parent.append(node("p", `Showing ${history.length} of ${history_total} analyses.`));
  findings(parent, "Analysis history", history, "No analysis runs recorded.", run => {
    const date = new Date(run.created_at * 1000).toLocaleString();
    const score = run.risk_score == null ? "unscored" : `${run.severity}, score ${run.risk_score}`;
    return `${date} · ${run.status} · ${score} · rules v${run.rule_version} · engine v${run.engine_version}`;
  });
}

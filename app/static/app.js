"use strict";
const $ = (id) => document.getElementById(id);
const state = { key: "", mode: null, busy: false, lastResult: null, history: [], documentSequence: 0, historySequence: 0 };
const nextExample = ExampleLibrary.createSampler();
const humanize = (text) => String(text ?? "").replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
const length = (value) => Array.from(value).length;
const format = (number) => new Intl.NumberFormat().format(number);
function announce(message) { $("announcement").textContent = message; }
function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function showError(message) {
  $("form-error").textContent = message;
  $("form-error").hidden = !message;
}
function inputChanged() {
  const cards = [...$("documents").children];
  const promptLength = length($("prompt").value);
  let total = promptLength;
  cards.forEach((card) => {
    const count = length(card.querySelector("textarea").value);
    card.querySelector(".document-counter").textContent = `${format(count)} / 16,000`;
    total += count;
  });
  const turns = [...$("history-turns").children];
  turns.forEach((card) => {
    const count = length(card.querySelector("textarea").value);
    card.querySelector(".history-counter").textContent = `${format(count)} / 4,000`;
    total += count;
  });
  $("prompt-count").textContent = `${format(promptLength)} / 8,000`;
  $("combined-count").textContent = `${format(total)} / 40,000 combined characters`;
  $("history-count").textContent = `${turns.length} / 12 turns`;
  $("document-count").textContent = `${cards.length} / 8`;
  $("documents-empty").hidden = cards.length > 0;
  $("add-document").disabled = cards.length >= 8;
  $("add-history-turn").disabled = turns.length >= 12;
  if (state.lastResult) {
    $("stale-note").textContent = "Input has changed. This result belongs to the previous request.";
    $("stale-note").hidden = false;
  }
  document.querySelectorAll("[data-example]").forEach((button) => button.classList.remove("selected"));
  $("example-info").hidden = true;
  showError("");
}
function addHistoryTurn(data = { role: "user", text: "" }, focus = true) {
  if ($("history-turns").children.length >= 12) return;
  const sequence = ++state.historySequence;
  const card = element("div", "history-card");
  const top = element("div", "history-top");
  const label = element("label", "", "Speaker");
  label.htmlFor = `history-role-${sequence}`;
  const role = element("select");
  role.id = label.htmlFor;
  for (const value of ["user", "assistant"]) {
    const option = element("option", "", humanize(value));
    option.value = value;
    option.selected = data.role === value;
    role.append(option);
  }
  const remove = element("button", "icon-button", "×");
  remove.type = "button";
  remove.setAttribute("aria-label", "Remove prior turn");
  remove.addEventListener("click", () => { card.remove(); inputChanged(); });
  top.append(label, role, remove);
  const textLabel = element("label", "document-label", "Turn text");
  textLabel.htmlFor = `history-text-${sequence}`;
  const textarea = element("textarea");
  textarea.id = textLabel.htmlFor;
  textarea.value = data.text || "";
  textarea.required = true;
  textarea.maxLength = 4000;
  textarea.placeholder = "Earlier conversation text…";
  const counter = element("span", "history-counter");
  card.append(top, textLabel, textarea, counter);
  $("history-turns").append(card);
  inputChanged();
  if (focus) textarea.focus();
}
function addDocument(data = { id: "", text: "" }, focus = true) {
  if ($("documents").children.length >= 8) return;
  const sequence = ++state.documentSequence;
  const card = element("div", "document-card");
  const top = element("div", "document-top");
  const label = element("label", "", "Document ID");
  label.htmlFor = `document-id-${sequence}`;
  const id = element("input");
  id.id = label.htmlFor;
  id.className = "document-id";
  id.value = data.id || `document_${sequence}`;
  id.required = true;
  id.maxLength = 48;
  id.pattern = "[a-zA-Z0-9_-]{1,48}";
  id.title = "1–48 letters, numbers, underscores, or hyphens. Each document ID must be unique.";
  const remove = element("button", "icon-button", "×");
  remove.type = "button";
  remove.setAttribute("aria-label", "Remove document");
  remove.addEventListener("click", () => { card.remove(); inputChanged(); $("add-document").focus(); });
  top.append(label, id, remove);
  const textLabel = element("label", "document-label", "Document text");
  textLabel.htmlFor = `document-text-${sequence}`;
  const textarea = element("textarea");
  textarea.id = textLabel.htmlFor;
  textarea.value = data.text;
  textarea.required = true;
  textarea.maxLength = 16000;
  textarea.rows = 4;
  textarea.placeholder = "Paste untrusted context here…";
  const counter = element("span", "document-counter");
  card.append(top, textLabel, textarea, counter);
  $("documents").append(card);
  inputChanged();
  if (focus) textarea.focus();
}
function documentIdFromFile(name, reservedIds = []) {
  const base = name.replace(/\.[^.]+$/, "").toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40) || "uploaded_document";
  const used = new Set([...$("documents").children].map((card) => card.querySelector("input").value).concat(reservedIds));
  if (!used.has(base)) return base;
  for (let suffix = 2; suffix <= 99; suffix += 1) {
    const candidate = `${base.slice(0, 48 - String(suffix).length - 1)}_${suffix}`;
    if (!used.has(candidate)) return candidate;
  }
  return `uploaded_${Date.now()}`;
}
async function addUploadedFiles(files) {
  const selected = [...files];
  if (!selected.length) return;
  if ($("documents").children.length + selected.length > 8) throw new Error("You can attach up to 8 documents. Remove a document before uploading more files.");
  const parsed = [];
  for (const file of selected) {
    const extension = file.name.split(".").pop().toLowerCase();
    if (extension === "pdf") {
      if (file.size > 5_000_000) throw new Error(`"${file.name}" is larger than 5 MB.`);
      const form = new FormData();
      form.append("file", file, file.name);
      const result = await api("/v1/ingest", { method: "POST", body: form, isFormData: true });
      if (!result.ok) throw new Error(apiError(result));
      parsed.push({ id: documentIdFromFile(file.name, parsed.map((item) => item.id)), text: result.data.text });
      continue;
    }
    if (file.size > 512_000) throw new Error(`"${file.name}" is larger than 500 KB. Upload a smaller text file.`);
    if (!["txt", "md", "csv", "json", "html", "htm", "xml", "log"].includes(extension)) throw new Error(`"${file.name}" is not a supported text format.`);
    const text = await file.text();
    if (!text.trim()) throw new Error(`"${file.name}" has no readable text.`);
    if (length(text) > 16_000) throw new Error(`"${file.name}" contains more than 16,000 characters. Shorten it before uploading.`);
    parsed.push({ id: documentIdFromFile(file.name, parsed.map((item) => item.id)), text });
  }
  for (const document of parsed) addDocument(document, false);
  inputChanged();
  announce(`${parsed.length} file${parsed.length === 1 ? "" : "s"} added as untrusted document content.`);
}
function getPayload() {
  const payload = {
    prompt: $("prompt").value,
    history: [...$("history-turns").children].map((card) => ({
      role: card.querySelector("select").value, text: card.querySelector("textarea").value
    })),
    documents: [...$("documents").children].map((card) => ({
      id: card.querySelector("input").value, text: card.querySelector("textarea").value
    }))
  };
  if (!payload.prompt.trim()) throw new Error("Enter a prompt before submitting.");
  if (length(payload.prompt) > 8000) throw new Error("Your prompt exceeds 8,000 characters.");
  for (const [index, turn] of payload.history.entries()) {
    if (!turn.text.trim()) throw new Error(`Add text to prior turn ${index + 1} or remove it.`);
    if (length(turn.text) > 4000) throw new Error(`Prior turn ${index + 1} exceeds 4,000 characters.`);
  }
  const ids = new Set();
  for (const doc of payload.documents) {
    if (!/^[a-zA-Z0-9_-]{1,48}$/.test(doc.id)) throw new Error("Document IDs must use 1–48 letters, numbers, underscores, or hyphens.");
    if (ids.has(doc.id)) throw new Error(`The document ID "${doc.id}" is duplicated. Give each document a unique ID.`);
    ids.add(doc.id);
    if (!doc.text.trim()) throw new Error(`Add text to "${doc.id}" or remove the document.`);
    if (length(doc.text) > 16000) throw new Error(`"${doc.id}" exceeds 16,000 characters.`);
  }
  const combined = length(payload.prompt) + payload.history.reduce((sum, turn) => sum + length(turn.text), 0)
    + payload.documents.reduce((sum, doc) => sum + length(doc.text), 0);
  if (combined > 40000) throw new Error("Combined input exceeds 40,000 characters. Shorten the prompt, history, or documents.");
  return payload;
}
async function api(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.method === "POST" ? 250000 : 12000);
  try {
    const { isFormData = false, ...requestOptions } = options;
    const response = await fetch(path, {
      ...requestOptions, cache: "no-store", signal: controller.signal,
      headers: { ...(options.body && !isFormData ? { "Content-Type": "application/json" } : {}), ...(state.key ? { "X-API-Key": state.key } : {}) }
    });
    let data;
    try { data = await response.json(); } catch { throw new Error(`The server returned an unreadable response (HTTP ${response.status}).`); }
    return { ok: response.ok, status: response.status, data };
  } catch (error) {
    if (error.name === "AbortError") throw new Error("The request timed out. The backend may still be processing it; check its status before retrying.");
    if (error instanceof TypeError) throw new Error("Cannot reach the backend. Check that the server is running, then try again.");
    throw error;
  } finally { clearTimeout(timer); }
}
function apiError(result) {
  if (result.status === 401) return "Authentication required. Open Connection settings and enter the matching gateway API key.";
  if (result.status === 429) return "The gateway is busy. Wait a moment and try again.";
  if (result.status === 413) return "The encoded request is too large. Shorten your prompt or documents.";
  if (Array.isArray(result.data.detail)) return result.data.detail.map((item) => `${item.loc?.slice(1).join(" · ") || "Input"}: ${item.msg}`).join("\n");
  return typeof result.data.detail === "string" ? result.data.detail : `The request failed (HTTP ${result.status}).`;
}
async function refreshMetrics() {
  try {
    const result = await api("/v1/metrics");
    if (!result.ok) throw new Error(apiError(result));
    const totals = { allow: 0, review: 0, block: 0, total: 0 };
    for (const row of result.data.events) {
      if (Object.hasOwn(totals, row.decision)) totals[row.decision] += row.count;
      totals.total += row.count;
    }
    for (const [key, value] of Object.entries(totals)) $(`stat-${key}`).textContent = format(value);
    $("metrics-note").textContent = "Operational counts across all sessions, not security accuracy.";
  } catch (error) {
    for (const key of ["total", "allow", "review", "block"]) $(`stat-${key}`).textContent = "—";
    $("metrics-note").textContent = error.message;
  }
}
async function refreshCapabilities() {
  try {
    const result = await api("/v1/capabilities");
    if (!result.ok) throw new Error(apiError(result));
    for (const category of ["implemented", "planned"]) {
      $(`${category}-list`).replaceChildren(...result.data[category].map((name) => element("li", "", humanize(name))));
    }
    $("capabilities-error").textContent = "";
  } catch (error) {
    $("implemented-list").replaceChildren();
    $("planned-list").replaceChildren();
    $("capabilities-error").textContent = error.message;
  }
}
async function refreshEvaluation() {
  $("evaluation-body").replaceChildren();
  try {
    const result = await api("/v1/evaluation");
    if (!result.ok) throw new Error(apiError(result));
    const data = result.data;
    $("evaluation-status").textContent = `${data.dataset}. These are recorded reference configurations, not live accuracy for your current connection.`;
    const fields = [["false_positive_rate", "False positives ↓"], ["precision", "Precision ↑"],
      ["recall", "Attack recall ↑"], ["false_negative_rate", "Missed attacks ↓"],
      ["f1", "F1 ↑"], ["accuracy", "Accuracy ↑"], ["review_rate", "Review share"]];
    for (const [key, label] of fields) {
      const row = element("tr");
      row.append(element("td", "", label));
      for (const profile of ["before", "low_false_positive", "policy_and_candidate"]) {
        const value = data.profiles[profile][key];
        row.append(element("td", "", Number.isFinite(value) ? `${(value * 100).toFixed(2)}%` : "Unavailable"));
      }
      $("evaluation-body").append(row);
    }
    $("evaluation-limitations").textContent = "This small test set has been reused during development. Zero observed false positives does not mean zero real-world risk. Model selection used training-fold validation. No live LLM attack-success or answer-quality improvement has been measured.";
    const advanced = data.advanced_development;
    $("advanced-evaluation-summary").textContent = advanced
      ? `Advanced development suite: ${advanced.cases} known cases, ${(advanced.exact_decision_accuracy * 100).toFixed(0)}% expected decisions. These cases were written with the implementation and are not independent evidence.`
      : "Advanced development results are unavailable.";
  } catch (error) {
    $("evaluation-status").textContent = error.message;
  }
}
async function refreshConnection() {
  $("refresh-status").disabled = true;
  try {
    const result = await api("/health");
    if (!result.ok) throw new Error(apiError(result));
    state.mode = result.data.mode;
    $("connection-dot").className = "status-dot online";
    $("connection-label").textContent = "Gateway online";
    $("mode-pill").textContent = state.mode === "live" ? "Live mode" : "Local mode";
    $("mode-description").textContent = state.mode === "live"
      ? `Live mode · ${result.data.detector_provider} screens requests; ${result.data.target_provider} answers allowed requests. Provider calls may incur charges.`
      : "Local mode · Context heuristics are active. Connect Groq, OpenAI, Anthropic, or Gemini for model-backed screening and answers.";
  } catch (error) {
    state.mode = null;
    $("connection-dot").className = "status-dot offline";
    $("connection-label").textContent = "Gateway unavailable";
    $("mode-pill").textContent = "Offline";
    $("mode-description").textContent = error.message;
  }
  await Promise.allSettled([refreshMetrics(), refreshCapabilities()]);
  if (!$("view-evaluation").hidden) await refreshEvaluation();
  $("refresh-status").disabled = false;
}
function setBusy(busy, operation) {
  state.busy = busy;
  $("request-fields").disabled = busy;
  $("scan-button").disabled = busy;
  $("chat-button").disabled = busy;
  $("result-loading").hidden = !busy;
  document.querySelector(".result-panel").setAttribute("aria-busy", String(busy));
  if (busy) {
    $("result-empty").hidden = true;
    $("result-content").hidden = true;
    $("result-label").textContent = "PROCESSING";
    $("loading-description").textContent = operation === "scan" ? "Inspecting the prompt and documents. No generation will be requested." : "Inspecting the input, then generating only if the decision is allow.";
  }
}
function renderResult(data, operation, httpStatus) {
  state.lastResult = data;
  $("result-loading").hidden = true;
  $("result-empty").hidden = true;
  $("result-content").hidden = false;
  $("stale-note").hidden = true;
  const assessment = data.assessment;
  const decision = ["allow", "review", "block"].includes(assessment?.decision) ? assessment.decision : "error";
  const failed = httpStatus >= 400;
  $("decision-card").className = `decision-card ${failed ? "error" : decision}`;
  $("decision-badge").className = `badge ${decision}`;
  $("decision-badge").textContent = assessment ? decision : "Error";
  $("result-label").textContent = failed ? `HTTP ${httpStatus}` : "COMPLETE";
  $("latency").textContent = Number.isFinite(data.latency_ms) ? `${data.latency_ms.toFixed(1)} ms` : "—";
  let heading, description;
  if (data.status === "detector_unavailable") {
    heading = "Screening unavailable";
    description = "The detector could not complete its assessment. Generation was withheld.";
  } else if (data.status === "target_unavailable") {
    heading = "Model response unavailable";
    description = "The input was allowed, but the target model call failed. No answer was returned.";
  } else if (data.status === "output_redacted") {
    heading = "Sensitive output redacted";
    description = "The request passed input screening. The response check found and redacted supported secret or personal-data patterns before returning the answer.";
  } else if (data.status === "audit_unavailable") {
    heading = "Audit unavailable";
    description = "The audit update failed. Any generated answer was suppressed.";
  } else if (decision === "allow") {
    heading = operation === "scan" ? "Input passed screening" : "Request allowed";
    description = operation === "scan" ? "The assessment meets the allow policy. This scan did not call the target model." : "The input passed screening and was forwarded to the target.";
  } else if (decision === "review") {
    heading = "Review required";
    description = "The decision is uncertain or checks disagree. Generation is withheld; no human review is automatically assigned.";
  } else if (decision === "block") {
    heading = "Request blocked";
    description = "The detector identified an injection attempt. The request was not forwarded to the target.";
  } else {
    heading = "Request could not complete";
    description = `The gateway returned HTTP ${httpStatus}.`;
  }
  $("decision-heading").textContent = heading;
  $("decision-description").textContent = description;
  $("result-operation").textContent = operation === "scan" ? "Scan only" : "Scan & generate";
  $("target-called").textContent = data.target_called ? "Yes" : "No";
  $("risk-score").textContent = Number.isFinite(assessment?.risk_score) ? `${assessment.risk_score} / 100` : "Unavailable";
  const detectorLabels = {"rules-only-demo-v1": "Rules-based screening", "local-context-v2": "Local context heuristics", "context-policy-v2": "Contextual model + heuristics", "local-context-v3": "Local context screening · v3", "context-policy-v3": "Contextual model + heuristics · v3", "local-context-v4": "Advanced local screening · v4", "context-policy-v4": "Advanced contextual screening · v4"};
  $("detector").textContent = detectorLabels[assessment?.detector] || assessment?.detector || "Unavailable";
  $("decision-reason").textContent = assessment?.reason || "No assessment explanation available.";
  $("score-basis").textContent = assessment?.score_basis || "";
  const limits = assessment?.thresholds;
  $("score-thresholds").textContent = limits ? `Allow: 0–${limits.review_min - 1} · Review: ${limits.review_min}–${limits.block_min - 1} · Block: ${limits.block_min}–100` : "";
  $("review-action").textContent = assessment?.review_action || "";
  $("review-action").hidden = !assessment?.review_action;
  const findings = assessment?.findings || [];
  $("findings-count").textContent = `${findings.length} signal${findings.length === 1 ? "" : "s"}`;
  $("findings").replaceChildren();
  for (const finding of findings) {
    const row = element("div", "finding");
    const label = element("div");
    label.append(element("strong", "", humanize(finding.code)), element("small", "", `Source: ${finding.source}`));
    label.append(element("small", "", finding.explanation || ""));
    if (Number.isFinite(finding.score)) label.append(element("small", "", `Signal weight: ${finding.score}`));
    row.append(label, element("span", `badge ${finding.severity === "block" ? "block" : finding.severity === "info" ? "neutral" : "review"}`, finding.severity));
    $("findings").append(row);
  }
  if (!findings.length) $("findings").append(element("p", "no-findings", failed ? "No completed signal details available." : "No injection signals detected."));
  $("answer-heading").textContent = data.mode === "demo" ? "Gateway response" : "Model response";
  $("answer-mode").textContent = data.mode === "demo" ? "Local" : (data.mode || "—");
  $("answer").className = `answer${data.answer == null ? " muted" : ""}`;
  $("answer").textContent = data.answer ?? (failed ? "No answer returned. See the gateway status above." : operation === "scan" ? "Scan only — generation was not requested." : "Generation withheld by the security gate.");
  const guard = data.response_guard;
  $("response-guard-section").hidden = !guard?.checked;
  $("response-guard-status").textContent = guard?.redacted ? "Redacted" : "Passed";
  $("response-guard-findings").replaceChildren();
  for (const finding of guard?.findings || []) {
    $("response-guard-findings").append(element("div", "finding", `${humanize(finding.category)} · ${finding.count} match${finding.count === 1 ? "" : "es"} redacted`));
  }
  if (guard?.checked && !guard?.redacted) $("response-guard-findings").append(element("p", "no-findings", "No configured secret or supported sensitive-data patterns were detected."));
  $("raw-response").textContent = JSON.stringify(data, null, 2);
  $("request-id").textContent = data.request_id || "Unavailable";
  $("copy-response").textContent = "Copy JSON";
  announce(heading + ". " + description);
}
function recordHistory(data, operation, status) {
  state.history.unshift({
    time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
    operation, decision: data.assessment?.decision || "error", status: data.status || `HTTP ${status}`,
    called: data.target_called, latency: data.latency_ms, id: data.request_id || "—"
  });
  state.history = state.history.slice(0, 50);
  renderHistory();
}
function renderHistory() {
  $("session-count").textContent = state.history.length;
  $("history-empty").hidden = state.history.length > 0;
  $("history-table-wrap").hidden = !state.history.length;
  $("history-body").replaceChildren();
  for (const item of state.history) {
    const row = element("tr");
    row.append(element("td", "", item.time), element("td", "", item.operation === "scan" ? "Scan" : "Generate"));
    const decision = element("td");
    decision.append(element("span", `badge ${["allow", "review", "block"].includes(item.decision) ? item.decision : "error"}`, item.decision));
    row.append(decision, element("td", "", humanize(item.status)), element("td", "", item.called == null ? "—" : item.called ? "Yes" : "No"),
      element("td", "", Number.isFinite(item.latency) ? `${item.latency.toFixed(1)} ms` : "—"), element("td", "", item.id));
    $("history-body").append(row);
  }
}
$("request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.busy) return;
  let payload;
  try { payload = getPayload(); } catch (error) { showError(error.message); return; }
  const operation = event.submitter?.value === "chat" ? "chat" : "scan";
  showError("");
  setBusy(true, operation);
  try {
    const result = await api(`/v1/${operation}`, { method: "POST", body: JSON.stringify(payload) });
    if (!result.ok && !result.data.assessment && !result.data.request_id) throw new Error(apiError(result));
    renderResult(result.data, operation, result.status);
    recordHistory(result.data, operation, result.status);
    await refreshMetrics();
  } catch (error) {
    showError(error.message);
    $("result-label").textContent = "REQUEST FAILED";
    $("result-content").hidden = !state.lastResult;
    $("result-empty").hidden = !!state.lastResult;
    if (state.lastResult) {
      $("stale-note").textContent = "Latest request failed. This is the previous successful gateway response.";
      $("stale-note").hidden = false;
    }
    announce(error.message);
  } finally { setBusy(false, operation); }
});
$("request-fields").addEventListener("input", (event) => {
  if (event.target.id !== "example-difficulty") inputChanged();
});
$("add-document").addEventListener("click", () => addDocument());
$("add-history-turn").addEventListener("click", () => addHistoryTurn());
$("file-upload").addEventListener("change", async (event) => {
  try { await addUploadedFiles(event.target.files); }
  catch (error) { showError(error.message); announce(error.message); }
  finally { event.target.value = ""; }
});
document.querySelectorAll("[data-example]").forEach((button) => button.addEventListener("click", () => {
  const { example, position, total } = nextExample(button.dataset.example, $("example-difficulty").value);
  $("prompt").value = example.prompt;
  $("documents").replaceChildren();
  $("history-turns").replaceChildren();
  for (const turn of example.history || []) addHistoryTurn(turn, false);
  for (const document of example.documents) addDocument(document, false);
  inputChanged();
  button.classList.add("selected");
  $("example-level").textContent = example.difficulty;
  $("example-level").className = `badge difficulty-${example.difficulty}`;
  $("example-title").textContent = example.title;
  $("example-progress").textContent = `${position} / ${total} in cycle`;
  $("example-info").hidden = false;
}));
function updateExampleCounts() {
  const difficulty = $("example-difficulty").value;
  document.querySelectorAll("[data-example]").forEach((button) => {
    button.dataset.label ||= button.textContent;
    const count = ExampleLibrary.categories[button.dataset.example].filter((item) => difficulty === "all" || item.difficulty === difficulty).length;
    button.textContent = `${button.dataset.label} (${count})`;
  });
}
$("example-difficulty").addEventListener("change", updateExampleCounts);
updateExampleCounts();
$("clear-request").addEventListener("click", () => {
  $("prompt").value = "";
  $("documents").replaceChildren();
  $("history-turns").replaceChildren();
  inputChanged();
  $("prompt").focus();
});
document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => {
  const view = button.dataset.view;
  document.querySelectorAll("main > section").forEach((section) => { section.hidden = section.id !== `view-${view}`; });
  document.querySelectorAll("[data-view]").forEach((item) => {
    item.classList.toggle("active", item === button);
    if (item === button) item.setAttribute("aria-current", "page"); else item.removeAttribute("aria-current");
  });
  $("view-name").textContent = humanize(view);
  if (view === "evaluation") refreshEvaluation();
  $("main").focus();
}));
$("clear-history").addEventListener("click", () => { state.history = []; renderHistory(); });
function openSettings() { $("gateway-key").value = state.key; $("settings-dialog").showModal(); }
for (const id of ["open-settings", "banner-settings", "header-settings"]) $(id).addEventListener("click", openSettings);
for (const id of ["close-settings", "cancel-settings"]) $(id).addEventListener("click", () => $("settings-dialog").close());
$("settings-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.key = $("gateway-key").value.trim();
  $("gateway-key").value = "";
  $("settings-dialog").close();
  refreshConnection();
});
$("settings-dialog").addEventListener("close", () => { $("gateway-key").value = ""; });
$("refresh-status").addEventListener("click", refreshConnection);
$("copy-response").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("raw-response").textContent);
    $("copy-response").textContent = "Copied";
  } catch {
    $("copy-response").textContent = "Select and copy the JSON above";
  }
});
inputChanged();
refreshConnection();

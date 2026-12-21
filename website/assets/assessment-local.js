import {createVerdictPopup} from "./verdict-popup.js";

const byId = (id) => document.getElementById(id);
const form = byId("assessment-form");
const input = byId("url");
const analyse = byId("analyse");
const clear = byId("clear");
const feedback = byId("feedback");
const result = byId("result");
const verdict = byId("verdict");
const details = byId("technical-details");
const searchWindow = form.closest(".browser-window");
const popup = createVerdictPopup(document.querySelector("[data-verdict-popup]"), {
  anchor: input,
  retrieve: (state) => searchWindow.classList.toggle("is-retrieving", state),
  restoreFocus: () => (result.hidden ? analyse : verdict).focus({preventScroll: true}),
});
const MAX_URL = 8192;
const groupLabels = new Map([
  ["warning", "Warning evidence"], ["context", "Contextual observations"],
  ["transport", "Transport observations"], ["incomplete", "Incomplete checks"],
]);
const plainReasons = new Map([
  ["embedded_domain", "A trusted-looking domain appears inside a different site's hostname."],
  ["userinfo", "The site name before @ is not where this link goes."],
  ["single_edit", "The destination's name closely resembles a known brand."],
  ["unicode_confusable", "Some letters in the destination's name look like letters from a known brand."],
  ["brand_auth_boundary", "The site name combines a known brand with sign-in wording."],
  ["embedded_authority", "A URL inside this link shows a site name before @ but points somewhere else."],
]);
const checkLabels = new Map([
  ["parsing", "URL parsing"], ["boundary", "Destination boundary"], ["brand", "Brand comparison"],
  ["structural", "Structural analysis"], ["embedded_destination", "Embedded destination"],
  ["inference", "Evidence review"], ["processing", "Assessment service"],
]);

function clearResult() {
  popup.cancel(false);
  result.hidden = true;
  delete result.dataset.verdict;
  for (const id of ["verdict", "summary", "destination-value", "coverage", "primary-evidence",
    "recommendation", "evidence", "limitations"]) {
    byId(id).replaceChildren();
  }
  for (const id of ["destination", "coverage", "primary-warning", "technical-limits"]) byId(id).hidden = true;
  details.open = false;
}

function syncClear() {
  clear.hidden = !input.value && result.hidden;
}

function reset() {
  input.removeAttribute("aria-invalid");
  feedback.textContent = "";
  clearResult();
  syncClear();
}

function addItem(list, value) {
  const node = document.createElement("li");
  node.textContent = value;
  list.append(node);
  return node;
}

function domainText(identity) {
  const name = identity?.registrable_domain;
  return typeof name === "string" && name.length <= 253 && /^[a-z0-9.-]+$/.test(name) ? name : "";
}

function findingGroup(finding, supporting) {
  if (supporting || finding.inference_category === "strong_deception") return "warning";
  if (finding.inference_category === "missing_or_unavailable") return "incomplete";
  return finding.observation_code === "transport" ? "transport" : "context";
}

function transportText(finding) {
  if (finding.observation_code !== "transport") return finding.explanation;
  if (finding.details?.scheme === "https") {
    return "The link uses HTTPS, which requests an encrypted connection. It does not verify the site's legitimacy.";
  }
  if (finding.details?.scheme === "http") {
    return "The link uses HTTP. Opening it could send information without encryption.";
  }
  return finding.explanation;
}

function renderDetails(data, supports, incompleteNames) {
  const groups = new Map([...groupLabels.keys()].map((key) => [key, new Map()]));
  for (const finding of data.evidence) {
    if (typeof finding?.explanation !== "string") continue;
    const supporting = supports.has(finding.id);
    const nested = domainText(finding.details?.embedded_destination);
    const text = transportText(finding);
    const group = groups.get(findingGroup(finding, supporting));
    if (!group.has(text)) group.set(text, new Set());
    const notes = group.get(text);
    if (supporting) notes.add("Supports this warning.");
    if (nested) notes.add("Embedded destination domain: " + nested + ".");
    for (const limitation of Array.isArray(finding.limitations) ? finding.limitations : []) {
      if (typeof limitation !== "string"
          || (finding.observation_code === "transport" && ["http", "https"].includes(finding.details?.scheme))) continue;
      notes.add(limitation);
    }
    if (finding.observation_code === "transport" && finding.details?.scheme === "http") {
      notes.add("HTTP alone is not proof of phishing.");
    }
  }
  if (incompleteNames.length) {
    groups.get("incomplete").set("Checks affected: " + incompleteNames.join(", ") + ".", new Set());
  }
  const evidence = byId("evidence");
  for (const [key, items] of groups) {
    if (!items.size) continue;
    const heading = document.createElement("h3");
    heading.textContent = groupLabels.get(key);
    const list = document.createElement("ul");
    list.dataset.findings = key;
    for (const [text, notes] of items) {
      const li = addItem(list, text);
      if (notes.size) {
        const note = document.createElement("span");
        note.className = "evidence-detail";
        note.textContent = [...notes].join(" ");
        li.append(note);
      }
    }
    evidence.append(heading, list);
  }
  if (!evidence.childElementCount) {
    const empty = document.createElement("p");
    empty.textContent = "No technical findings were reported.";
    evidence.append(empty);
  }
  const limitations = new Set(data.limitations.filter((x) => typeof x === "string"));
  // The permanent caveat and visible coverage line already explain these limits.
  limitations.delete("Only URL text was analysed. No destination was contacted or verified.");
  limitations.delete("Some in-scope checks were incomplete; see check status.");
  for (const limitation of limitations) {
    const text = limitation === "A warning is not confirmed phishing. No warning does not mean the link is safe."
      ? "A warning is not confirmed phishing." : limitation;
    addItem(byId("limitations"), text);
  }
  byId("technical-limits").hidden = !limitations.size;
}

function render(data) {
  if (data?.schema_version !== "cf-assessment-1" || data.candidate_version !== "cf.5-candidate.1"
      || data.status !== "assessed" || typeof data.warning !== "boolean"
      || data.verdict !== (data.warning ? "suspicious" : "inconclusive")
      || typeof data.analysis_complete !== "boolean" || typeof data.explanation?.summary !== "string"
      || typeof data.recommended_action !== "string" || !Array.isArray(data.evidence)
      || !Array.isArray(data.supporting_evidence_ids) || !Array.isArray(data.limitations)) {
    throw new Error("Unexpected assessment contract");
  }
  const supports = new Set(data.supporting_evidence_ids);
  const primary = data.evidence.find((finding) => finding
      && supports.has(finding.id) && finding.inference_category === "strong_deception"
      && typeof finding.explanation === "string");
  if (data.warning && (supports.size !== 1 || !primary)) {
    throw new Error("Missing warning evidence");
  }
  verdict.textContent = data.warning ? "Suspicious patterns detected"
    : data.analysis_complete ? "No strong suspicious patterns detected" : "Analysis incomplete";
  const plain = data.warning && primary.observation_code === data.reason_code
    ? plainReasons.get(primary.observation_code) : null;
  byId("summary").textContent = data.warning ? (plain || data.explanation.summary)
    : data.analysis_complete ? "The available checks found no strong sign of deception in this URL."
      : "The available checks could not fully assess this URL.";
  const destination = domainText(data.destination);
  byId("destination-value").textContent = destination;
  byId("destination").hidden = !destination;
  const partial = Object.entries(data.checks || {}).filter(([, check]) =>
    check?.state === "unavailable" || check?.state === "partial");
  const names = partial.map(([name]) => checkLabels.get(name)).filter(Boolean);
  byId("coverage").textContent = !data.analysis_complete
    ? "Some checks were incomplete" + (names.length ? ": " + names.join(", ") + "." : ".") : "";
  byId("coverage").hidden = data.analysis_complete;
  if (data.warning) {
    const corroboration = primary.details?.account_path_corroboration === true
      ? " The link's path also contains account-related wording." : "";
    byId("primary-evidence").textContent = primary.explanation + corroboration;
    byId("primary-warning").hidden = false;
  }
  byId("recommendation").textContent = data.analysis_complete && !data.warning
    ? "If the link was unexpected, find the intended service independently." : data.recommended_action;
  renderDetails(data, supports, names);
  result.dataset.verdict = data.warning ? "suspicious" : data.analysis_complete ? "inconclusive" : "incomplete";
  result.hidden = false;
  syncClear();
}

function inputError(message) {
  feedback.textContent = message;
  input.setAttribute("aria-invalid", "true");
  input.focus();
}

// Inlined into the approved presentation controller by build.mjs.
export async function startAssessment() {
  const {assess} = await import("../core/engine.mjs");
  const probe = assess("https://accounts.google.com/");
  if (probe.status !== "assessed" || probe.candidate_version !== "cf.5-candidate.1" ||
      !probe.analysis_complete || probe.destination?.registrable_domain !== "google.com" ||
      !probe.evidence.some(row => row.observation_code === "official_domain_recognised")) {
    throw new Error("Local detection self-check failed");
  }
  byId("engine").textContent = "CF.5 offline candidate";
  byId("psl").textContent = "Verified";
  byId("domain-recognition").textContent = "Available";
  feedback.textContent = "";
  form.addEventListener("submit", event => {
    event.preventDefault();
    reset();
    const raw = input.value;
    if (!/^https?:\/\//i.test(raw)) return inputError("Enter a complete http:// or https:// link.");
    if (raw.length > MAX_URL * 2 || Array.from(raw).length > MAX_URL)
      return inputError("The URL exceeds the 8,192-character limit.");
    try {
      const data = assess(raw);
      if (data.status === "input_error")
        return inputError("This URL did not pass validation. Enter a complete http:// or https:// link.");
      render(data);
      verdict.focus({preventScroll: true});
      popup.play(result.dataset.verdict);
    } catch {
      clearResult();
      syncClear();
      feedback.textContent = "The local engine could not assess the link. No result was produced.";
    }
  });
  input.disabled = false;
  analyse.disabled = false;
}

input.addEventListener("input", reset);
window.addEventListener("pagehide", () => popup.cancel(false));
clear.addEventListener("click", () => {
  input.value = "";
  reset();
  input.focus();
});
byId("close-result").addEventListener("click", () => {
  clearResult();
  syncClear();
  analyse.focus();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) {
    input.value = "";
    reset();
  }
  syncClear();
});

const shortcuts = document.querySelectorAll(".desktop-shortcuts button");
const movable = matchMedia("(min-width: 1001px) and (pointer: fine)");
let info = null;
let drag = null;

function closeInfo(restoreFocus) {
  if (!info) return;
  const previous = info;
  info = null;
  drag = null;
  previous.window.close();
  previous.window.classList.remove("positioned");
  previous.window.style.removeProperty("left");
  previous.window.style.removeProperty("top");
  if (restoreFocus) previous.shortcut.focus({preventScroll: true});
}

function focusInfo(window) {
  window.querySelector("h2").focus({preventScroll: true});
}

for (const shortcut of shortcuts) {
  const window = byId(shortcut.getAttribute("aria-controls"));
  const bar = window.querySelector(".info-bar");
  shortcut.addEventListener("click", () => {
    if (info?.window === window) {
      focusInfo(window);
      return;
    }
    closeInfo(false);
    info = {window, shortcut, moved: false};
    window.show();
    if (movable.matches) anchorInfo(window, shortcut);
    focusInfo(window);
  });
  shortcut.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    if (!event.repeat) shortcut.click();
  });
  window.querySelector("[data-close]").addEventListener("click", () => closeInfo(true));
  window.addEventListener("cancel", (event) => {
    event.preventDefault();
    if (info?.window === window) closeInfo(true);
  });
  bar.addEventListener("pointerdown", (event) => {
    if (!movable.matches || event.button !== 0 || event.target.closest("button")) return;
    const box = window.getBoundingClientRect();
    drag = {window, pointer: event.pointerId, x: event.clientX - box.left, y: event.clientY - box.top};
    bar.setPointerCapture(event.pointerId);
    event.preventDefault();
  });
  bar.addEventListener("pointermove", (event) => {
    if (drag?.window === window && drag.pointer === event.pointerId) {
      info.moved = true;
      positionInfo(window, event.clientX - drag.x, event.clientY - drag.y);
    }
  });
  bar.addEventListener("lostpointercapture", () => { if (drag?.window === window) drag = null; });
}

function positionInfo(window, x, y) {
  const {width, height} = window.getBoundingClientRect();
  const edge = 8;
  const within = (value, max) => Math.max(edge, Math.min(value, max - edge));
  window.style.left = within(x, document.documentElement.clientWidth - width) + "px";
  window.style.top = within(y, document.documentElement.clientHeight - height) + "px";
  window.classList.add("positioned");
}

function anchorInfo(window, shortcut) {
  const anchor = shortcut.getBoundingClientRect();
  // Overlap with the search window is preferable to losing the shortcut anchor.
  positionInfo(window, anchor.right + 16, anchor.top);
}

addEventListener("resize", () => {
  const window = info?.window;
  if (!window) return;
  if (movable.matches) {
    const {left, top} = window.getBoundingClientRect();
    if (info.moved) positionInfo(window, left, top);
    else anchorInfo(window, info.shortcut);
  } else {
    window.classList.remove("positioned");
    window.style.removeProperty("left");
    window.style.removeProperty("top");
    drag = null;
    info.moved = false;
  }
});

addEventListener("keydown", (event) => {
  if (!info || event.key !== "Escape" || event.defaultPrevented || event.isComposing) return;
  if (event.target === input && !info.window.contains(document.activeElement)) return;
  event.preventDefault();
  closeInfo(true);
});


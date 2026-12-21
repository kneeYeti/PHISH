// Serialized by scripting.executeScript. All input is from our worker, never a page message.
export function renderInPage(result, css, icon, art, mount = null) {
  if (!result || result.schema_version !== "cf-assessment-1" ||
      result.candidate_version !== "cf.5-candidate.1" ||
      !["assessed", "input_error", "processing_error"].includes(result.status) ||
      typeof result.warning !== "boolean" || typeof result.analysis_complete !== "boolean" ||
      typeof result.explanation?.summary !== "string" || typeof result.recommended_action !== "string" ||
      !Array.isArray(result.evidence) || !Array.isArray(result.limitations)) return false;
  const inline = Boolean(mount);
  const key = Symbol.for("phish.local.verdict");
  const previous = globalThis[key]?.previous ?? document.activeElement;
  if (!inline) globalThis[key]?.close(false);
  const el = (tag, text, name) => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (name) node.className = name;
    return node;
  };
  function image(encoded, size, style) {
    const canvas = el("canvas", "", style);
    canvas.width = canvas.height = size;
    canvas.setAttribute("aria-hidden", "true");
    if (encoded) {
      // Decode bundled pixels in memory, with no page-visible image URL or request.
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      void createImageBitmap(new Blob([bytes], {type: "image/png"})).then(bitmap => {
        try {
          const scale = Math.min(size / bitmap.width, size / bitmap.height);
          const w = bitmap.width * scale, h = bitmap.height * scale;
          canvas.getContext("2d")?.drawImage(bitmap, (size - w) / 2, (size - h) / 2, w, h);
        } finally { bitmap.close(); }
      }).catch(() => {});
    }
    return canvas;
  }
  const panel = el("section", "", "phish-panel");
  panel.dataset.warning = String(result.warning);
  panel.setAttribute("aria-labelledby", "phish-verdict-heading");
  if (!inline) panel.setAttribute("role", "dialog");
  const bar = el("header", "", "phish-bar"), body = el("div", "", "phish-body");
  bar.append(image(icon, 16), el("span", "phish!"));
  panel.append(bar, body);
  const heading = el("h2", result.status === "input_error" ? "Invalid URL" :
    result.status === "processing_error" ? "Analysis incomplete" : result.presentation);
  heading.id = "phish-verdict-heading";
  heading.tabIndex = -1;
  if (art && result.status === "assessed") body.append(image(art, 72, "phish-art"));
  body.append(heading, el("p", result.explanation.summary));
  const destination = result.destination?.registrable_domain;
  if (typeof destination === "string" && destination.length <= 253 && /^[a-z0-9.-]+$/.test(destination)) {
    const line = el("p", "Destination: ");
    line.append(el("strong", destination));
    body.append(line);
  }
  if (result.status === "assessed" && !result.analysis_complete)
    body.append(el("p", "Some checks were incomplete."));
  if (result.status === "assessed")
    body.append(el("p", result.warning ? "Phishing is not confirmed." : "Not verified safe."));
  body.append(el("p", result.recommended_action));
  const disclosure = el("details");
  disclosure.append(el("summary", "Evidence and limitations"));
  const list = el("ul");
  for (const finding of result.evidence)
    if (typeof finding.explanation === "string") list.append(el("li", finding.explanation));
  if (!list.childElementCount) list.append(el("li", "No findings were reported."));
  disclosure.append(list);
  const limits = el("ul");
  for (const limit of result.limitations)
    if (typeof limit === "string") limits.append(el("li", limit));
  disclosure.append(limits);
  for (const [name, check] of Object.entries(result.checks ?? {})) {
    if (check?.state !== "partial" && check?.state !== "unavailable") continue;
    disclosure.append(el("p", name.replaceAll("_", " ") + ": " + String(check.reason).replaceAll("_", " ") + "."));
  }
  body.append(disclosure);
  if (inline) {
    mount.replaceChildren(panel);
    heading.focus();
    return true;
  }
  const host = el("div");
  const shadow = host.attachShadow({mode: "closed"});
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(css);
  shadow.adoptedStyleSheets = [sheet];
  // The host itself is in the page; important inline resets beat ordinary host-page rules.
  host.style.setProperty("all", "initial", "important");
  for (const [name, value] of Object.entries({position: "fixed", inset: "0", "z-index": "2147483647",
    display: "block", "pointer-events": "none"})) host.style.setProperty(name, value, "important");
  const close = el("button", "X");
  close.type = "button";
  close.setAttribute("aria-label", "Close PHISH! assessment");
  bar.append(close);
  const entry = {close(restore = true) {
    host.remove();
    if (globalThis[key] === entry) delete globalThis[key];
    if (restore && previous?.isConnected) previous.focus({preventScroll: true});
  }, previous};
  close.addEventListener("click", () => entry.close());
  shadow.addEventListener("keydown", event => {
    if (event.key === "Escape") { event.stopPropagation(); event.preventDefault(); entry.close(); }
  });
  shadow.append(panel);
  document.documentElement.append(host);
  globalThis[key] = entry;
  heading.focus({preventScroll: true});
  return true;
}

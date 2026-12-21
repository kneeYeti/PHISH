const verdicts = new Map([
  ["inconclusive", ["No strong suspicious patterns detected", "Not verified safe."]],
  ["suspicious", ["Suspicious patterns detected", "Phishing is not confirmed."]],
  ["incomplete", ["Analysis incomplete", "Some checks could not run."]],
]);

function pixelMask(mask, width, height) {
  const svg = "http://www.w3.org/2000/svg";
  const columns = Math.ceil(width / 7), rows = Math.ceil(height / 7), batches = 8;
  const groups = Array.from({length: batches}, () => document.createElementNS(svg, "g"));
  for (let y = 0; y < rows; y++) {
    for (let x = 0; x < columns; x++) {
      const tile = document.createElementNS(svg, "rect");
      tile.setAttribute("x", -.03 + x * 1.06 / columns);
      tile.setAttribute("y", -.04 + y * 1.08 / rows);
      tile.setAttribute("width", 1.06 / columns + .001);
      tile.setAttribute("height", 1.08 / rows + .001);
      tile.setAttribute("fill", "white");
      // Deterministic scattered batches; the mask only fades out, never flashes back.
      const batch = Math.imul(x + 1, 374761393) ^ Math.imul(y + 1, 668265263);
      groups[(batch ^ (batch >>> 11)) & (batches - 1)].append(tile);
    }
  }
  mask.replaceChildren(...groups);
}

export function createVerdictPopup(root, {anchor, retrieve, restoreFocus}) {
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const close = root.querySelector("[data-dismiss]");
  const label = root.querySelector("[data-verdict-label]");
  const note = root.querySelector("[data-verdict-note]");
  const slot = root.querySelector("[data-art-slot]");
  const artwork = root.querySelector("[data-verdict-art]").content;
  const mask = root.querySelector("mask");
  const timers = new Set();
  let running = false;

  function later(delay, action) {
    const id = setTimeout(() => {
      timers.delete(id);
      action();
    }, delay);
    timers.add(id);
  }

  function cancel(restore = true) {
    if (!running) return false;
    const hadFocus = root.contains(document.activeElement);
    for (const id of timers) clearTimeout(id);
    timers.clear();
    running = false;
    retrieve(false);
    root.hidden = true;
    slot.replaceChildren();
    mask.replaceChildren();
    delete root.dataset.stage;
    delete root.dataset.verdict;
    if (restore && hadFocus) restoreFocus();
    return true;
  }

  function position() {
    if (root.hidden) return;
    const field = anchor.getBoundingClientRect();
    const {width, height} = root.getBoundingClientRect();
    const viewport = document.documentElement;
    if (field.bottom <= 0 || field.top >= viewport.clientHeight) {
      cancel();
      return;
    }
    const clamp = (value, max) => Math.max(8, Math.min(value, max - 8));
    root.style.left = clamp(field.left + (field.width - width) / 2, viewport.clientWidth - width) + "px";
    root.style.top = clamp(field.top + (field.height - height) / 2, viewport.clientHeight - height) + "px";
  }

  function play(state) {
    cancel();
    const copy = verdicts.get(state);
    if (!copy || motion.matches
        || getComputedStyle(root).getPropertyValue("--verdict-overlay-ready").trim() !== "yes") return;
    const art = artwork.querySelector('[data-art="' + state + '"]').cloneNode(true);
    running = true;
    [label.textContent, note.textContent] = copy;
    root.dataset.verdict = state;
    slot.append(art);
    retrieve(true);
    later(500, () => {
      retrieve(false);
      root.hidden = false;
      position();
      if (!running) return;
      const {width, height} = root.getBoundingClientRect();
      pixelMask(mask, width, height);
      root.dataset.stage = "visible";
    });
    later(2300, () => { root.dataset.stage = "dissolving"; });
    later(3000, () => cancel());
  }

  close.addEventListener("click", () => cancel());
  window.addEventListener("resize", position);
  window.addEventListener("scroll", position, {passive: true});
  motion.addEventListener("change", () => { if (motion.matches) cancel(); });
  return {play, cancel};
}

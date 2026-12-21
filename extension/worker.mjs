import {assess} from "./core/engine.mjs";
import {art, css} from "./presentation.mjs";
import {renderInPage} from "./render.mjs";

const menu = "phish-analyse";
const latest = new Map();
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) return;
    chrome.contextMenus.create({id: menu, title: "Analyse with PHISH!", contexts: ["link", "selection"]},
      () => void chrome.runtime.lastError);
  });
});

// Only Chrome's native menu dispatches analysis. No runtime, external or DOM message listener.
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info?.menuItemId !== menu || !Number.isInteger(tab?.id) || tab.id < 0) return;
  const raw = typeof info.selectionText === "string" ? info.selectionText : info.linkUrl;
  if (typeof raw !== "string") return;
  void analyse(info, tab, raw);
});

async function analyse(info, tab, raw) {
  const tabId = tab.id, token = {};
  latest.set(tabId, token);
  try {
    // Render only in the document Chrome granted, never in arbitrary cross-origin frames.
    if ((Number.isInteger(info.frameId) && info.frameId !== 0) ||
        typeof tab.url !== "string" || !/^https?:\/\//.test(tab.url) ||
        (info.pageUrl && info.pageUrl !== tab.url)) throw new Error("No eligible page");
    const result = assess(raw);
    const state = result.status !== "assessed" ? null : result.warning ? "suspicious"
      : result.analysis_complete ? "inconclusive" : "incomplete";
    const [document] = await chrome.scripting.executeScript({
      target: {tabId, frameIds: [0]}, func: () => location.href, world: "ISOLATED",
    });
    if (latest.get(tabId) !== token) return;
    if (!document?.documentId || document.result !== tab.url) throw new Error("Document changed");
    const [rendered] = await chrome.scripting.executeScript({
      target: {tabId, documentIds: [document.documentId]}, world: "ISOLATED",
      func: renderInPage, args: [result, css, art.icon, state ? art[state] : null],
    });
    if (!rendered?.result) throw new Error("No rendered result");
    if (latest.get(tabId) === token) await Promise.allSettled([
      chrome.action.setBadgeText({tabId, text: ""}),
      chrome.action.setTitle({tabId, title: "PHISH!: paste a URL or use the right-click menu"}),
    ]);
  } catch {
    if (latest.get(tabId) !== token) return;
    // A per-tab badge carries no submitted data. The toolbar gives a local paste fallback.
    await Promise.allSettled([
      chrome.action.setBadgeText({tabId, text: "!"}),
      chrome.action.setTitle({tabId, title: "PHISH!: no in-page result. Open PHISH! to paste the URL."}),
    ]);
  } finally {
    if (latest.get(tabId) === token) latest.delete(tabId);
  }
}

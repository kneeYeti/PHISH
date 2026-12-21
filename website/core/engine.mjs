// Standalone CF.5 port. No server, network, persistence, or submitted URL logging.
import refs from "./dist/references.mjs";
import {createParser, ascii} from "./parsing.mjs";
import {createFindings, identity} from "./findings.mjs";

const priority = ["userinfo", "embedded_domain", "unicode_confusable", "single_edit",
  "brand_auth_boundary", "embedded_authority"];
const context = new Set([...priority, "brand_subdomain", "embedded_external", "potential_brand_impersonation",
  "potential_deceptive_hostname", "auth_terms", "redirect_key"]);
const check = (state, reason = null) => ({state, reason});
const strong = "strong_deception";

function resolve(rows, supported) {
  const seen = new Map(), collisions = new Set();
  for (const row of rows) {
    if (seen.has(row.id) && JSON.stringify(seen.get(row.id)) !== JSON.stringify(row)) collisions.add(row.id);
    else seen.set(row.id, row);
  }
  const accepted = [...seen.values()].filter(r => !collisions.has(r.id));
  const brandConflict = accepted.some(r => r.observation_code === "brand_ambiguous");
  const evidence = accepted.map(row => {
    const code = row.observation_code;
    let category = "security_observation";
    if (row.availability !== "observed" || code === "brand_ambiguous") category = "missing_or_unavailable";
    else if (supported.has(row.id) && priority.includes(code) &&
        !(brandConflict && row.correlation_group === "hostname_identity")) category = strong;
    else if (context.has(code)) category = "corroborating_context";
    return {...row, inference_category: category};
  });
  const primary = priority.map(code => evidence.find(r => r.observation_code === code && r.inference_category === strong))
    .find(Boolean);
  return {evidence, primary, conflict: Boolean(brandConflict || collisions.size)};
}

function result(checks, {status = "assessed", message, destination = identity(), evidence = [], primary} = {}) {
  const missing = Object.values(checks).some(c => c.state === "partial" || c.state === "unavailable");
  const complete = status === "assessed" && !missing;
  let presentation, summary, recommended_action;
  if (primary) {
    presentation = "Suspicious patterns detected";
    summary = primary.explanation + (primary.details.account_path_corroboration
      ? " The URL path also contains account-related wording." : "");
    recommended_action = "Do not use this link to sign in or pay. Find the intended service independently.";
  } else if (status === "input_error") {
    presentation = null;
    summary = message;
    recommended_action = "Correct the URL and try again. Do not include passwords or private tokens.";
  } else if (!complete) {
    presentation = "Analysis incomplete";
    summary = "Some URL checks could not be completed. No supported warning was established.";
    recommended_action = "Verify the destination independently before opening the link.";
  } else {
    presentation = "No strong suspicious patterns detected";
    summary = "The completed URL checks did not find a supported warning pattern.";
    recommended_action = "Verify unexpected links independently. Do not rely on this result as an all-clear.";
  }
  const limitations = ["Only URL text was analysed. No destination was contacted or verified.",
    "A warning is not confirmed phishing. No warning does not mean the link is safe."];
  if (missing) limitations.push("Some in-scope checks were incomplete; see check status.");
  return {schema_version: "cf-assessment-1", candidate_version: "cf.5-candidate.1", status,
    verdict: primary ? "suspicious" : status === "assessed" ? "inconclusive" : null,
    reason_code: primary?.observation_code ?? (status === "input_error" ? "input_rejected"
      : complete ? "insufficient_evidence" : "checks_incomplete"),
    presentation, warning: Boolean(primary), analysis_complete: complete, destination, checks, evidence,
    supporting_evidence_ids: primary ? [primary.id] : [], explanation: {summary}, limitations, recommended_action};
}

const parser = createParser(refs);
const f = createFindings(refs, parser);

// Exposes only validation and the error code, never transient parser components.
export function validate(raw) {
  const {status, error = null} = parser.parse(raw);
  return {status, error};
}

export function assess(raw) {
  try {
    return inspect(raw);
  } catch {
    return result({processing: check("unavailable", "processing_error")}, {status: "processing_error"});
  }
}

function inspect(raw) {
  const exact = check("out_of_scope", "no_qualified_source");
  const checks = {exact_url_intelligence: exact};
  const parsed = parser.parse(raw), page = parsed.page;
  if (!page) {
    checks.parsing = check("unavailable", parsed.error);
    return result(checks, {status: "input_error", message: parsed.message});
  }
  checks.parsing = check("complete");
  if (!parser.verified(page)) {
    checks.boundary = check("unavailable", !ascii(page.display) && !refs.scripts
      ? "unicode_reference_unavailable" : "unverified_browser_host_profile");
    return result(checks);
  }
  checks.boundary = page.ipVersion ? check("not_applicable", "ip_literal") :
    page.domain ? check("complete") : check("unavailable", "no_pinned_domain_boundary");
  const rows = [], supported = new Set();
  try {
    rows.push(...f.structural(page));
    if (f.reviewed(page)) supported.add("core_rules:userinfo:authority");
    checks.structural = check("complete");
  } catch { checks.structural = check("unavailable", "processing_error"); }
  if (page.ipVersion) checks.brand = check("not_applicable", "ip_literal");
  else if (!page.domain || !f.brandAvailable) checks.brand = check("unavailable", "missing_boundary_or_reference");
  else {
    try {
      const [findings, winner] = f.brandFindings(page);
      rows.push(...findings, ...f.brandContext(page, findings));
      if (winner) supported.add(winner.id);
      const incomplete = findings.find(r => ["brand_ambiguous", "unicode_unavailable"].includes(r.observation_code))
        ?.observation_code ?? (page.sub.length > refs.maxSubdomains ? "subdomain_budget" : null);
      checks.brand = incomplete ? check("partial", incomplete) : check("complete");
    } catch { checks.brand = check("unavailable", "processing_error"); }
  }
  try {
    const [nested, state] = f.embedded(page);
    if (!nested) {
      if (page.query && !page.ipVersion && !page.domain)
        checks.embedded_destination = check("unavailable", "no_pinned_domain_boundary");
      else if (state === "not_applicable") checks.embedded_destination = check("not_applicable");
      else {
        checks.embedded_destination = check("partial", state);
        rows.push(f.extra(page, "embedded_ambiguous", "query", {}, "unsupported_scope"));
      }
    } else {
      const unsafeNested = !parser.verified(nested);
      if (!unsafeNested && (nested.cross || nested.domain !== page.domain)) {
        const code = nested.cross ? "embedded_authority" : "embedded_external";
        const row = f.extra(page, code, "query", {embedded_destination: identity(nested),
          wrapper_decoded_once: state === "decoded_once"});
        rows.push(row);
        if (f.reviewed(nested)) supported.add(row.id);
      }
      checks.embedded_destination = unsafeNested ? check("partial", "unverified_browser_host_profile")
        : nested.cross && !f.brandAvailable ? check("partial", "missing_brand_reference") : check("complete");
    }
  } catch { checks.embedded_destination = check("unavailable", "processing_error"); }
  const {evidence, primary, conflict} = resolve(rows, supported);
  checks.inference = check(conflict ? "partial" : "complete", conflict ? "conflicting_evidence" : null);
  return result(checks, {destination: identity(page), evidence, primary});
}

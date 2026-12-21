import {ascii, length, splitAt, undot, unquote} from "./parsing.mjs";

const H = "hostname", Q = "query", P = "path", A = "authority", U = "url", D = "registrable_domain";
export function identity(page) {
  if (page?.domain && !/\.(?:local|localhost|internal|home\.arpa|lan)$/.test(page.domain))
    return {registrable_domain: page.domain, kind: "domain"};
  return {registrable_domain: null, kind: page?.ipVersion ? "ip_literal" : "unavailable"};
}

function singleEdit(candidate, official) {
  const gap = candidate.length - official.length;
  if (Math.abs(gap) > 1 || candidate === official) return null;
  if (gap) {
    const [longer, shorter] = gap > 0 ? [candidate, official] : [official, candidate];
    let i = 0;
    while (i < shorter.length && longer[i] === shorter[i]) i++;
    if (longer.slice(i + 1) !== shorter.slice(i)) return null;
    return gap < 0 ? "deletion" : longer[i] === longer[i - 1] || longer[i] === longer[i + 1]
      ? "repeated_character" : "insertion";
  }
  const diff = [...candidate].flatMap((c, i) => c === official[i] ? [] : [i]);
  if (diff.length === 1) return "substitution";
  const [a, b] = diff;
  return diff.length === 2 && b === a + 1 && candidate[a] === official[b] && candidate[b] === official[a]
    ? "adjacent_transposition" : null;
}

export function createFindings(ref, parser) {
  const [domains, hosts, aliases] = ref.brand?.map(Object.entries).map(x => new Map(x)) ?? [];
  const auth = new Set(ref.auth), moreAuth = new Set([...auth, "accounts", "auth", "verification"]);
  const olderAuth = new Set(["account", "accounts", "login", "signin", "verify", "verification", "password"]);
  const redirects = new Set(ref.redirect);
  const psl = Boolean(ref.psl);
  const brandAvailable = domains && (!psl || [
    ...[...domains.keys()].map(d => [d, d]), ...[...hosts].map(([h, [d]]) => [h, d]),
  ].every(([h, d]) => !parser.parts(h) || parser.parts(h).domain === d));
  const esc = /%[a-fA-F0-9]{2}/g;
  const absolute = /^https?:\/\//i;
  function accountPath(path) {
    const normalized = path.replace(esc, match => {
      const c = String.fromCharCode(parseInt(match.slice(1), 16));
      return /[A-Za-z0-9]/.test(c) ? c : match;
    });
    return parser.lower(normalized).split(/[/._~-]/).some(word => auth.has(word));
  }
  function core(page, code, scope, details = {}, group = code, category = "structural", source = "core_rules", availability = "observed") {
    let [explanation, limit] = ref.messages[code];
    if (details.brand_id) explanation = explanation.replace("{brand}", ref.names[details.brand_id]);
    if (details.brand_pattern) explanation += {
      auth_label: " A brand label is paired with a sign-in or account term.",
      digit_substitution: " One digit substitutes for a letter in the brand name.",
      embedded_boundary: " The hostname begins with an official-looking domain before its actual domain boundary.",
      brand_subdomain: " The hostname's first label is an exact brand name.",
    }[details.brand_pattern];
    if (code === "userinfo" && details.cross_domain_host_like_userinfo) {
      explanation = "Hostname-like text before the @ sign and the actual hostname have different registrable domains.";
      limit = "A dotted username can be legitimate. The URL structure does not establish who owns the destination or prove phishing.";
    }
    return {id: [source, code, scope, details.failed_rule].filter(Boolean).join(":"), schema_version: "1.0",
      category, source_id: source, source_version: source === "brand_reference" ? "phase9_2b_v1" : "1.0",
      observation_code: code, explanation, details, scope, availability, freshness: "not_applicable",
      observed_at: null, retrieved_at: null, expires_at: null, limitations: [limit], related_evidence_ids: [],
      correlation_group: group, destination: identity(page), component: scope};
  }
  function extra(page, code, scope = H, details = {}, availability = "observed") {
    const [explanation, limit] = ref.cf2[code];
    return {id: "cf2:" + code, observation_code: code,
      category: code.startsWith("embedded_") ? "url_deception" : "brand_context",
      component: scope, scope, source_id: "cf2_local", destination: identity(page),
      explanation, limitations: [limit], availability, details,
      correlation_group: scope === Q ? "embedded_destination" : "hostname_identity"};
  }
  function reviewed(page) {
    if (!brandAvailable || !page.cross) return false;
    const host = undot(page.apparent), suffix = parser.parts(host);
    return Boolean(suffix?.domain && (domains.has(suffix.domain) || hosts.get(host)?.[0] === suffix.domain));
  }
  function structural(page) {
    const {ipVersion, sub, domain, scheme, port, path, query, fragment} = page;
    const rows = [];
    const add = (...args) => rows.push(core(page, ...args));
    const threshold = (code, scope, field, value, bound, group) => {
      if (value >= bound) add(code, scope, {[field]: value, threshold: bound}, group);
    };
    if (!ipVersion && !domain) add(psl ? "psl_unknown" : "psl_unavailable", H,
      {}, undefined, "availability", "core_parser", "unavailable");
    add("transport", U, {scheme});
    if (ipVersion) add("ip_literal", H, {ip_version: ipVersion}, "address_type");
    if (page.special) add("special_ip", H, {ip_version: ipVersion}, "address_type");
    if (page.hasUser) {
      add("userinfo", A, page.cross ? {cross_domain_host_like_userinfo: true} : {});
      if (reviewed(page)) rows.at(-1).explanation =
        "A reviewed site identity appears before @, but the link points to a different registrable domain.";
    }
    if (port !== null && port !== (scheme === "https" ? 443 : 80)) add("nondefault_port", A, {port});
    if (domain) threshold("deep_subdomain", H, "depth", sub.length, 3, "hostname_structure");
    if (!ipVersion) threshold("long_hostname", H, "length", undot(page.a).length, 55, "hostname_structure");
    if (page.a !== page.display) add("idn", H, {}, "hostname_structure");
    if (!ipVersion) threshold("host_composition", H, "count", page.a.match(/[0-9-]/g)?.length ?? 0, 6, "hostname_structure");
    if ((parser.lower(path).match(/[a-z]+/g) ?? []).some(word => auth.has(word))) add("auth_terms", P);
    threshold("long_path", P, "length", length(path), 160);
    threshold("deep_path", P, "depth", path.split("/").filter(Boolean).length, 6);
    const keys = query.split("&").flatMap(field => {
      const [key, , sep] = splitAt(field, "=");
      return key && sep ? [parser.lower(unquote(key.replace(/\+/g, " ")))] : [];
    });
    threshold("many_query_pairs", Q, "count", keys.length, 10, "query_structure");
    const count = [path, query, fragment].reduce((n, x) => n + (x.match(esc)?.length ?? 0), 0);
    if (count) add("encoded", U, {count}, "encoding");
    if ([path, query, fragment].some(x => /%25[a-fA-F0-9]{2}/.test(x))) add("nested_encoding", U, {}, "encoding");
    if (path.includes("//")) add("repeated_slash", P);
    if (keys.some(k => redirects.has(k))) add("redirect_key", Q, {}, "query_structure");
    return rows;
  }
  const authAlias = (label, terms) => {
    const tokens = label.split("-");
    if (tokens.length !== 2 || !tokens.some(t => terms.has(t))) return null;
    const key = terms.has(tokens[0]) ? tokens[1] : tokens[0];
    const match = aliases.get(key);
    return match && match[1] !== "recognition_only" && key.length >= 4 ? match : null;
  };
  function brandFindings(page) {
    const out = [];
    const host = undot(page.a), unicode = undot(page.display), idn = !ascii(unicode);
    if (idn) out.push(extra(page, "internationalized_host"));
    const [label] = page.domain.split(".");
    const runs = page.sub.length <= ref.maxSubdomains ? [page.sub] : [page.sub.slice(0, 4), page.sub.slice(-4)];
    const bounded = runs.flat();
    const exact = hosts.get(host);
    const owned = new Set([domains.get(page.domain), exact?.[0] === page.domain ? exact[1] : null].filter(Boolean));
    const marks = new Map();
    const mark = (brand, code, scope, pattern, strong, keep = false) => {
      if (!marks.has(brand)) marks.set(brand, new Map());
      if (!keep || !marks.get(brand).has(code)) marks.get(brand).set(code, [scope, pattern, strong]);
    };
    for (const [reference, brand] of [...domains, ...[...hosts].map(([h, row]) => [h, row[1]])]) {
      const components = reference.split(".");
      if (runs.some(run => run.some((_, i) => components.every((x, j) => run[i + j] === x))))
        mark(brand, "embedded_domain", "subdomain", "reviewed_boundary", true);
    }
    const corroborated = accountPath(page.path);
    for (const [current, scope] of [[label, "registrable_label"], ...bounded.map(p => [p, "subdomain"])]) {
      const match = authAlias(current, moreAuth), whole = aliases.get(current);
      if (match) mark(match[0], "brand_auth_boundary", scope, "bounded_auth_token",
        scope === "registrable_label" && match[1] === "distinctive" && corroborated, true);
      if (scope === "subdomain" && whole?.[1] === "distinctive" && current.length >= 6)
        mark(whole[0], "brand_subdomain", scope, "whole_label", false);
    }
    const spellings = new Map(host.split(".").map((l, i) => [l, unicode.split(".")[i]]));
    const registrableIDN = label.startsWith("xn--");
    const tables = idn && ref.confusables;
    if (idn && !tables) out.push(extra(page, "unicode_unavailable", H, {}, "unavailable"));
    const skeleton = tables && registrableIDN ? parser.skeleton(spellings.get(label)) : null;
    const subSkeletons = new Set(tables ? bounded.filter(p => p.startsWith("xn--"))
      .map(p => parser.skeleton(spellings.get(p))) : []);
    for (const [alias, [brand, policy]] of aliases) {
      if (policy !== "distinctive" || alias.length < 6 || alias.length > 24 || owned.has(brand)) continue;
      if (!registrableIDN && /^[a-z0-9]{5,25}$/.test(label)) {
        const edit = singleEdit(label, alias);
        if (edit) mark(brand, "single_edit", "registrable_label", edit, corroborated);
      }
      if (tables && (skeleton || subSkeletons.size)) {
        const reference = parser.skeleton(alias);
        if (reference === skeleton || subSkeletons.has(reference))
          mark(brand, "unicode_confusable", reference === skeleton ? "registrable_label" : "subdomain",
            "equal_skeleton", reference === skeleton && corroborated);
      }
    }
    for (const brand of owned) marks.delete(brand);
    if (marks.size > 1) return [[...out, extra(page, "brand_ambiguous")], null];
    if (!marks.size) return [out, null];
    const [brand, patterns] = marks.entries().next().value;
    let winner = null;
    for (const code of ["embedded_domain", "unicode_confusable", "single_edit", "brand_auth_boundary", "brand_subdomain"]) {
      if (!patterns.has(code)) continue;
      const [scope, pattern, strong] = patterns.get(code);
      const item = extra(page, code, H, {brand_id: brand, label_scope: scope, pattern,
        account_path_corroboration: strong && code !== "embedded_domain"});
      out.push(item);
      if (strong && !winner) winner = item;
    }
    return [out, winner];
  }
  function olderCandidate(label, contextual = false) {
    const match = authAlias(label, olderAuth);
    if (match) return [match[0], "auth_label"];
    if (contextual || label.includes("-")) return null;
    const hits = [...label.matchAll(/[0-9]/g)], substitute = {0: "o", 1: "l", 3: "e", 5: "s"};
    if (label.length >= 6 && hits.length === 1 && substitute[hits[0][0]]) {
      const {index} = hits[0], mapped = aliases.get(label.slice(0, index) + substitute[hits[0][0]] + label.slice(index + 1));
      if (mapped?.[1] === "distinctive") return [mapped[0], "digit_substitution"];
    }
    return null;
  }
  function brandContext(page, found) {
    const row = (code, scope = H, details = {}) => core(page, code, scope, details,
      "hostname_identity", "domain_context", "brand_reference");
    const exact = hosts.get(undot(page.a));
    if (exact?.[0] === page.domain) return [row("official_domain_recognised", H, {brand_id: exact[1]})];
    if (domains.has(page.domain)) return [row("official_domain_recognised", D, {brand_id: domains.get(page.domain)})];
    const marks = [], match = olderCandidate(page.domain.split(".")[0]);
    if (match) marks.push(["potential_brand_impersonation", ...match]);
    if (page.sub.length) {
      const embedded = new Map();
      for (let n = 2; n <= page.sub.length; n++) {
        const prefix = page.sub.slice(0, n).join("."), brand = hosts.get(prefix)?.[1] ?? domains.get(prefix);
        if (brand) embedded.set(brand, "embedded_boundary");
      }
      const first = aliases.get(page.sub[0]), contextual = olderCandidate(page.sub[0], true);
      if (!embedded.size && first?.[1] === "distinctive" && page.sub[0].length >= 6)
        embedded.set(first[0], "brand_subdomain");
      if (contextual && !embedded.has(contextual[0])) embedded.set(...contextual);
      for (const [brand, method] of embedded) marks.push(["potential_deceptive_hostname", brand, method]);
    }
    if (new Set(marks.map(([, brand]) => brand)).size > 1) return [row("domain_evidence_insufficient")];
    return [row("domain_unrecognised", D), ...marks.sort().flatMap(([code, brand_id, brand_pattern]) =>
      found.some(r => r.details.brand_id === brand_id) ? [] : [row(code, H, {brand_id, brand_pattern})])];
  }
  function embedded(page) {
    if (!psl || !page.domain || !page.query) return [null, "not_applicable"];
    const fields = page.query.split("&"), candidates = [];
    for (const field of fields.slice(0, 32)) {
      const [key, value, sep] = splitAt(field, "=");
      if (sep && redirects.has(parser.lower(unquote(key)))) candidates.push(value);
    }
    if (!candidates.length) return [null, fields.length > 32 ? "field_budget" : "not_applicable"];
    if (candidates.length !== 1 || fields.length > 32 || length(candidates[0]) > 2048) return [null, "ambiguous_or_bounded"];
    const [original] = candidates;
    let value;
    try { value = absolute.test(original) ? original : unquote(original, true); }
    catch { return [null, "malformed_target"]; }
    if (!absolute.test(value)) return [null, "outside_absolute_scope"];
    const nested = parser.parse(value).page;
    if (!nested?.domain || nested.special) return [null, "target_unavailable"];
    return [nested, original === value ? "literal" : "decoded_once"];
  }
  return {structural, reviewed, extra, brandFindings, brandContext, embedded, brandAvailable};
}

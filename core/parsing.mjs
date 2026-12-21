// Port of the pinned Python parser. Never pass a submitted string to URL().
export const length = text => [...text].length;
export const undot = host => host.endsWith(".") ? host.slice(0, -1) : host;
export const ascii = text => !/[^\x00-\x7f]/.test(text);
const dns = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {ignoreBOM: true});
const fatal = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true});

export function splitAt(text, separator) {
  const i = text.indexOf(separator);
  return i < 0 ? [text, "", false] : [text.slice(0, i), text.slice(i + 1), true];
}

function bytes(text) {
  const out = [];
  for (const chunk of text.split(/(%[a-fA-F0-9]{2})/)) {
    if (/^%[a-fA-F0-9]{2}$/.test(chunk)) out.push(parseInt(chunk.slice(1), 16));
    else for (const byte of encoder.encode(chunk)) out.push(byte);
  }
  return Uint8Array.from(out);
}
export const unquote = (text, strict = false) => (strict ? fatal : decoder).decode(bytes(text));

function inRanges(point, ranges) {
  let low = 0, high = ranges.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if (ranges[mid][0] <= point) low = mid + 1;
    else high = mid;
  }
  return low > 0 && point <= ranges[low - 1][1];
}

const point = c => c.codePointAt(0);
const chr = String.fromCodePoint;
const adapt = (d, n, first) => {
  d = Math.floor(d / (first ? 700 : 2));
  d += Math.floor(d / n);
  let k = 0;
  while (d > 455) { d = Math.floor(d / 35); k += 36; }
  return k + Math.floor(36 * d / (d + 38));
};
const digit = n => chr(n < 26 ? n + 97 : n + 22);
const threshold = (k, bias) => Math.max(1, Math.min(26, k - bias));

function punyEncode(text) {
  const input = [...text].map(point);
  let out = input.filter(c => c < 128).map(c => chr(c)).join("");
  let h = out.length, n = 128, d = 0, bias = 72;
  const basic = h;
  if (h) out += "-";
  while (h < input.length) {
    let m = Infinity;
    for (const c of input) if (c >= n && c < m) m = c;
    d += (m - n) * (h + 1); n = m;
    for (const c of input) {
      if (c < n) d++;
      if (c !== n) continue;
      let q = d;
      for (let k = 36; ; k += 36) {
        const t = threshold(k, bias);
        if (q < t) break;
        out += digit(t + ((q - t) % (36 - t)));
        q = Math.floor((q - t) / (36 - t));
      }
      out += digit(q);
      bias = adapt(d, ++h, h === basic + 1); d = 0;
    }
    d++; n++;
  }
  return out;
}

function punyDecode(text) {
  const boundary = text.lastIndexOf("-");
  const output = boundary < 0 ? [] : [...text.slice(0, boundary)].map(point);
  let n = 128, i = 0, bias = 72, at = boundary + 1;
  while (at < text.length) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      const c = text.charCodeAt(at++);
      const d = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : NaN;
      i += d * w;
      if (!Number.isSafeInteger(i) || i > 0x110000 * 64) throw new Error("Invalid A-label");
      const t = threshold(k, bias);
      if (d < t) break;
      w *= 36 - t;
    }
    const size = output.length + 1;
    bias = adapt(i - old, size, old === 0);
    n += Math.floor(i / size);
    if (n > 0x10ffff) throw new Error("Invalid A-label");
    i %= size;
    output.splice(i++, 0, n);
  }
  return output.map(c => chr(c)).join("");
}

function normalize(text, table, compose) {
  const [mapping, cc, pairs] = table;
  const canonical = [], pending = [];
  const flush = () => {
    pending.sort((a, b) => cc[point(a)] - cc[point(b)]);
    for (const c of pending) canonical.push(c);
    pending.length = 0;
  };
  for (const c of text) {
    const s = point(c) - 0xac00;
    const d = s >= 0 && s < 11172
      ? chr(0x1100 + Math.floor(s / 588), 0x1161 + Math.floor((s % 588) / 28)) + (s % 28 ? chr(0x11a7 + s % 28) : "")
      : mapping[point(c)] ?? c;
    for (const x of d) {
      if (cc[point(x)]) pending.push(x);
      else { flush(); canonical.push(x); }
    }
  }
  flush();
  if (!compose) return canonical.join("");
  const out = [];
  let starter = -1, prev = 0;
  for (const c of canonical) {
    const cl = cc[point(c)] ?? 0;
    if (starter >= 0 && (prev < cl || !prev)) {
      const a = point(out[starter]), b = point(c);
      const hangul = a >= 0x1100 && a <= 0x1112 && b >= 0x1161 && b <= 0x1175
        ? chr(0xac00 + ((a - 0x1100) * 21 + b - 0x1161) * 28)
        : a >= 0xac00 && a <= 0xd7a3 && (a - 0xac00) % 28 === 0 && b > 0x11a7 && b <= 0x11c2
          ? chr(a + b - 0x11a7) : null;
      const merged = hangul ?? pairs[out[starter] + c];
      if (merged) { out[starter] = merged; continue; }
    }
    if (!cl) starter = out.length;
    out.push(c); prev = cl;
  }
  return out.join("");
}

function ipv4(host) {
  const labels = host.split(".");
  if (labels.length !== 4 || labels.some(x => !/^(?:0|[1-9][0-9]{0,2})$/.test(x) || +x > 255)) return null;
  return labels.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
}

function ipv6(host) {
  if (host.includes(".")) {
    const last = host.lastIndexOf(":"), v4 = ipv4(host.slice(last + 1));
    if (last < 0 || v4 === null) return null;
    host = host.slice(0, last + 1) + (v4 >> 16n).toString(16) + ":" + (v4 & 65535n).toString(16);
  }
  const halves = host.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = [...left, ...Array(missing).fill("0"), ...right];
  if (all.some(x => !/^[a-f0-9]{1,4}$/i.test(x))) return null;
  return all.reduce((n, x) => (n << 16n) | BigInt("0x" + x), 0n);
}

export function createParser(ref) {
  const u = ref.unicode;
  const suffix = ref.psl?.map(list => new Set(list));
  const ipRanges = Object.fromEntries(Object.entries(ref.ip).map(([bits, sets]) => [bits, sets.map(
    ranges => ranges.map(([value, prefix]) => [BigInt(value), BigInt(+bits - prefix)]))]));
  const any = (text, ranges) => [...text].some(c => inRanges(point(c), ranges));
  const lower = text => {
    if (ascii(text)) return text.toLowerCase();
    const chars = [...text];
    const adjacent = (i, step) => {
      while ((i += step) >= 0 && i < chars.length) {
        const cp = point(chars[i]);
        if (!inRanges(cp, u.ignorable)) return inRanges(cp, u.cased);
      }
      return false;
    };
    return chars.map((c, i) => c === "\u03a3" && adjacent(i, -1) && !adjacent(i, 1)
      ? "\u03c2" : (u.low[point(c)] ?? c)).join("");
  };
  function parts(host) {
    if (!suffix) return null;
    const labels = undot(host).split(".");
    if (!labels.every(x => dns.test(x))) return null;
    let best = 0;
    for (let i = 0; i < labels.length; i++) {
      const tail = labels.slice(i).join("."), width = labels.length - i;
      if (suffix[2].has(tail)) { best = width - 1; break; }
      if (suffix[0].has(tail)) best = Math.max(best, width);
      if (i && suffix[1].has(tail)) best = Math.max(best, width + 1);
    }
    if (!best) return null;
    return {domain: labels.length > best ? labels.slice(-best - 1).join(".") : null,
      sub: labels.slice(0, -best - 1)};
  }
  function toAscii(label) {
    let out = label;
    if (!ascii(label)) {
      out = normalize([...label].map(c => u.b2[point(c)] ?? c).join(""), u.legacy, true);
      if (any(out, u.prohibited) || (any(out, u.rtl) && (any(out, u.ltr) ||
          !inRanges(point([...out][0]), u.rtl) || !inRanges(point([...out].at(-1)), u.rtl)))) throw new Error("Nameprep");
      if (!ascii(out)) {
        if (out.toLowerCase().startsWith("xn--")) throw new Error("ACE prefix");
        out = "xn--" + punyEncode(out);
      }
    }
    if (out.length < 1 || out.length > 63) throw new Error("Label length");
    return out;
  }
  function hostname(host) {
    if (/[\u3002\uff0e\uff61%]/.test(host)) throw new Error("Hostname separators");
    const a = [], d = [];
    for (const raw of undot(host).split(".")) {
      const label = normalize(lower(raw), u.nfd, true);
      if (!label || inRanges(point(label), u.marks)) throw new Error("Leading mark");
      const encoded = toAscii(label).toLowerCase();
      if (!dns.test(encoded)) throw new Error("DNS label");
      const ace = encoded.startsWith("xn--");
      const display = ace ? punyDecode(encoded.slice(4)) : encoded;
      if (!display || inRanges(point(display), u.marks) || toAscii(display).toLowerCase() !== encoded ||
          (!ascii(label) && label !== display) || (ace && ascii(display)) ||
          (!ace && encoded.slice(2, 4) === "--")) throw new Error("IDNA round trip");
      a.push(encoded); d.push(display);
    }
    const joined = a.join(".");
    if (joined.length > 253) throw new Error("Hostname length");
    const dot = host.endsWith(".") ? "." : "";
    return [joined + dot, d.join(".") + dot];
  }
  const matchIP = (n, list) => list.some(([p, shift]) => (n >> shift) === (p >> shift));
  function specialIP(n, v) {
    if (v === 6 && n >> 32n === 65535n) { n &= 0xffffffffn; v = 4; }
    const [privateNet, exceptions, special] = ipRanges[v === 4 ? 32 : 128];
    return matchIP(n, special) || (matchIP(n, privateNet) && !matchIP(n, exceptions));
  }
  function encodedControl(text) {
    const payload = bytes(text);
    try { return any(fatal.decode(payload), u.control); }
    catch {
      // Surrogateescape preserves invalid octets, and only invalid 80..9F count.
      for (let i = 0; i < payload.length; i++) {
        const b = payload[i], n = b >= 0xc2 && b <= 0xdf ? 2 : b >= 0xe0 && b <= 0xef ? 3
          : b >= 0xf0 && b <= 0xf4 ? 4 : 0;
        if (n && i + n <= payload.length) {
          let decoded;
          try { decoded = fatal.decode(payload.subarray(i, i + n)); } catch { /* invalid sequence */ }
          if (decoded) {
            if (any(decoded, u.control)) return true;
            i += n - 1; continue;
          }
        }
        if (b <= 0x1f || (b >= 0x7f && b <= 0x9f)) return true;
      }
      return false;
    }
  }
  const fail = (status, error, message) => ({status, error, message});
  function parse(raw) {
    if (typeof raw !== "string") return fail("invalid", "not_string", "Enter a URL as text.");
    if (raw.length > 16384 || (raw.length > 8192 && length(raw) > 8192))
      return fail("resource_limit", "too_long", "The URL exceeds the supported length.");
    if (!raw) return fail("invalid", "empty_url", "Enter an absolute HTTP or HTTPS URL.");
    if (any(raw, u.unsafe)) return fail("invalid", "unsafe_character", "Whitespace, control, or unsupported Unicode is not accepted.");
    if (raw.includes("\\")) return fail("ambiguous", "backslash", "Backslashes can change how a browser parses a URL.");
    if (/[<>"\x60{}|^]|%(?![a-fA-F0-9]{2})/.test(raw))
      return fail("invalid", "invalid_character_or_escape", "The URL contains an invalid character or escape.");
    if (raw.includes("%") && (encodedControl(raw) || (raw.includes("%25") && encodedControl(unquote(raw)))))
      return fail("invalid", "encoded_control", "The URL contains a percent-encoded control character.");
    const schemeText = /^[A-Za-z][A-Za-z0-9+.-]*:/.exec(raw)?.[0];
    if (!schemeText) return fail("unsupported", "missing_absolute_scheme", "Use an absolute URL starting with HTTP or HTTPS.");
    const scheme = schemeText.slice(0, -1).toLowerCase();
    if (scheme !== "http" && scheme !== "https")
      return fail("unsupported", "unsupported_scheme", "Only HTTP and HTTPS URLs are supported.");
    if (raw.slice(schemeText.length, schemeText.length + 2) !== "//")
      return fail("ambiguous", "authority_required", "HTTP and HTTPS require an explicit // authority.");
    const tail = raw.slice(schemeText.length + 2);
    const netloc = /^[^/?#]*/.exec(tail)[0];
    const pathSuffix = tail.slice(netloc.length);
    const [beforeFragment, fragment] = splitAt(pathSuffix, "#");
    const [path, query] = splitAt(beforeFragment, "?");
    function badBrackets() {
      if (!netloc.includes("[") && !netloc.includes("]")) return false;
      if (!netloc.includes("[") || !netloc.includes("]")) return true;
      const hostPort = netloc.slice(netloc.lastIndexOf("@") + 1);
      const [prefix, body, opened] = splitAt(hostPort, "[");
      const [literal, port] = splitAt(body, "]");
      if (opened && (prefix || (port && !port.startsWith(":")))) return true;
      const checked = opened ? literal : prefix.split(":")[0];
      if (checked.startsWith("v")) return !/^v[a-fA-F0-9]+\..+$/u.test(checked);
      const [address, zone, scoped] = splitAt(checked, "%");
      return (scoped && (!zone || zone.includes("%"))) || ipv6(address) === null;
    }
    const stripped = netloc.replace(/[@:#?]/g, "");
    const normalized = ascii(netloc) ? stripped : normalize(stripped, u.nfkd, true);
    if (badBrackets() || (normalized !== stripped && /[/?#@:]/.test(normalized)))
      return fail("invalid", "malformed_authority", "The URL authority is malformed.");
    const invalid = fail("invalid", "malformed_authority", "The URL requires a valid hostname and authority.");
    if (!netloc || netloc.indexOf("@") !== netloc.lastIndexOf("@")) return invalid;
    const hasUser = netloc.includes("@");
    const [user, authority] = hasUser ? splitAt(netloc, "@") : ["", netloc];
    if (hasUser && !/^[A-Za-z0-9._~!$&'()*+,;=:%-]+$/.test(user))
      return fail("invalid", "invalid_userinfo", "The URL contains unsupported user information.");
    const bracketed = authority.startsWith("[");
    const match = (bracketed ? /^\[([0-9A-Fa-f:.]+)\](?::(.*))?$/u : /^([^\[\]:]+)(?::(.*))?$/u).exec(authority);
    if (!match) return invalid;
    const [, host, portText] = match;
    if (portText !== undefined && (!/^[0-9]{1,5}$/.test(portText) || +portText < 1 || +portText > 65535))
      return fail("invalid", "invalid_port", "The port must be an integer from 1 through 65535.");
    if (host.includes("%")) return fail("ambiguous", "encoded_host", "Percent-encoded hostnames are not accepted.");
    if (path.split("/").some(x => /^(?:\.|%2e){1,2}$/i.test(x)))
      return fail("ambiguous", "dot_segment", "A browser can rewrite dot segments before navigation.");
    const ip = bracketed ? ipv6(host) : ipv4(host);
    const ipVersion = ip === null ? null : bracketed ? 6 : 4;
    let a, display;
    try {
      if (bracketed && ip === null) throw new Error("IPv6");
      [a, display] = ip === null ? hostname(host) : [host.toLowerCase(), host.toLowerCase()];
    } catch { return fail("invalid", "invalid_host", "The URL hostname is invalid or uses unsupported Unicode."); }
    if (!ipVersion && /^(?:[0-9]+|0x[0-9a-f]*)$/.test(undot(a).split(".").at(-1)))
      return fail("ambiguous", "numeric_hostname", "Non-standard numeric hostnames are not accepted.");
    const scope = ipVersion ? null : parts(a);
    const domain = scope?.domain ?? null;
    const apparent = hasUser ? unquote(user.split(":")[0]).toLowerCase() : "";
    const other = apparent.length <= 254 && ascii(apparent) ? parts(apparent)?.domain : null;
    return {status: "valid", page: {scheme, host, a, display, path, query, fragment, domain, hasUser, apparent,
      port: portText === undefined ? null : +portText, sub: scope?.sub ?? [], ipVersion,
      special: Boolean(ipVersion && specialIP(ip, ipVersion)), cross: Boolean(domain && other && domain !== other)}};
  }
  function verified(page) {
    if (page.ipVersion || (ascii(page.host) && ascii(page.display))) return true;
    if (!ref.scripts) return false;
    return [page.host, page.display].every(s => normalize(s, u.nfd, true) === s && normalize(s, u.nfkd, true) === s &&
      [...s].every(c => ascii(c) || (inRanges(point(c), u.alpha) && inRanges(point(c), ref.scripts) &&
        !inRanges(point(c), u.fold))));
  }
  const skeleton = label => normalize([...normalize(label, u.nfd, false)]
    .map(c => ref.confusables[c] ?? c).join(""), u.nfd, false);
  return {parse, parts, verified, skeleton, lower};
}

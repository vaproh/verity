#!/usr/bin/env node
// Generates internal/netrep/netrep_gen.go: offline network reputation data
// (hosting/cloud prefixes, Tor exit nodes, verified crawler IP ranges).
//
// Usage:
//   node scripts/gen-netrep.mjs            fetch public feeds, per-source fallback
//   node scripts/gen-netrep.mjs --offline  curated fallback data only
//
// No npm dependencies. Every remote source has a curated static fallback, so
// the script always succeeds offline and output is deterministic for the same
// inputs and UTC date.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "internal/netrep/netrep_gen.go");
const OFFLINE = process.argv.includes("--offline");
const TIMEOUT_MS = 30_000;

// ---------------------------------------------------------------------------
// Curated fallbacks (valid, stable examples; used offline or if a fetch fails).
// ---------------------------------------------------------------------------

const FALLBACK_HOSTING = {
  aws: ["3.5.140.0/22", "18.130.0.0/16", "54.239.0.0/18", "2406:daba:f000::/40", "2600:1f6a:c800::/46"],
  gcp: ["34.1.208.0/20", "35.184.0.0/13", "2600:1900:8000::/44"],
  azure: ["4.144.0.0/12", "4.160.0.0/11", "4.192.0.0/10", "2602:fd5e:1::/63"],
  digitalocean: ["5.101.96.0/21", "24.144.64.0/22", "2604:a880::/32"],
  hetzner: ["5.9.0.0/16", "88.99.0.0/16", "95.216.0.0/16", "116.202.0.0/16", "176.9.0.0/16", "2a01:4f8::/29"],
  ovh: ["51.38.0.0/16", "51.68.0.0/16", "91.121.0.0/16", "137.74.0.0/16", "141.94.0.0/16", "2001:41d0::/32"],
  oracle: ["40.233.0.0/19", "139.177.96.0/21", "157.137.160.0/19", "64.181.146.0/23"],
  linode: ["45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16", "139.162.0.0/16", "172.104.0.0/15", "2600:3c00::/32"],
  vultr: ["45.32.0.0/16", "108.61.0.0/16", "149.28.0.0/16", "2001:19f0::/32"],
  contabo: ["5.189.128.0/17", "144.91.64.0/18", "161.97.64.0/18", "173.212.192.0/18", "2a02:c207::/29"],
  cloudflare: ["173.245.48.0/20", "103.21.244.0/22", "141.101.64.0/18", "2400:cb00::/32", "2606:4700::/32"],
};

const FALLBACK_PROXY = {
  tor: ["171.25.193.20/32", "185.220.101.0/24", "2001:67c:2b0::/48"],
};

// Small curated verified-crawler ranges; replaced by live feeds when online.
const FALLBACK_VERIFIED = {
  googlebot: ["66.249.64.0/19", "2001:4860:4801:10::/64"],
  bingbot: ["157.55.39.0/24", "207.46.13.0/24", "40.77.167.0/24", "13.66.139.0/24"],
  gptbot: ["132.196.86.0/24", "172.182.202.0/25", "172.182.207.0/25"],
  "oai-searchbot": ["104.210.140.128/29", "135.234.64.0/24"],
  "chatgpt-user": ["104.208.184.192/28", "104.210.139.192/28"],
  perplexitybot: ["107.20.236.150/32", "18.210.92.235/32", "3.222.232.239/32"],
};

// ---------------------------------------------------------------------------
// Fetch helpers
// ---------------------------------------------------------------------------

async function fetchText(url) {
  if (OFFLINE) throw new Error("offline mode");
  const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.text();
}

async function fetchJSON(url) {
  return JSON.parse(await fetchText(url));
}

// ---------------------------------------------------------------------------
// CIDR parsing, merging and formatting (IPv4 + IPv6 via BigInt)
// ---------------------------------------------------------------------------

function ipv4ToBigInt(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) throw new Error(`bad IPv4 ${ip}`);
  let v = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) throw new Error(`bad IPv4 ${ip}`);
    const n = Number(p);
    if (n > 255) throw new Error(`bad IPv4 ${ip}`);
    v = (v << 8n) | BigInt(n);
  }
  return v;
}

function ipv6ToBigInt(ip) {
  const expandV4 = (groups) => {
    const last = groups[groups.length - 1];
    if (!last || !last.includes(".")) return groups;
    const o = last.split(".").map(Number);
    if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) throw new Error(`bad IPv6 ${ip}`);
    return [...groups.slice(0, -1), ((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16)];
  };
  const doubles = ip.split("::");
  if (doubles.length > 2) throw new Error(`bad IPv6 ${ip}`);
  let groups;
  if (doubles.length === 2) {
    const head = expandV4(doubles[0] ? doubles[0].split(":") : []);
    const tail = expandV4(doubles[1] ? doubles[1].split(":") : []);
    const missing = 8 - head.length - tail.length;
    if (missing < 1) throw new Error(`bad IPv6 ${ip}`);
    groups = [...head, ...Array(missing).fill("0"), ...tail];
  } else {
    groups = expandV4(ip.split(":"));
  }
  if (groups.length !== 8) throw new Error(`bad IPv6 ${ip}`);
  let v = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new Error(`bad IPv6 ${ip}`);
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}

function formatIPv4(v) {
  return [24, 16, 8, 0].map((shift) => Number((v >> BigInt(shift)) & 255n)).join(".");
}

function formatIPv6(v) {
  const groups = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestLen = j - i;
      bestStart = i;
    }
    i = j;
  }
  const hex = (g) => g.toString(16);
  if (bestLen < 2) return groups.map(hex).join(":");
  const left = groups.slice(0, bestStart).map(hex).join(":");
  const right = groups.slice(bestStart + bestLen).map(hex).join(":");
  return `${left}::${right}`;
}

function parseCidr(raw) {
  const s = raw.trim();
  const slash = s.indexOf("/");
  const ip = slash === -1 ? s : s.slice(0, slash);
  const bitsRaw = slash === -1 ? null : s.slice(slash + 1);
  const isV6 = ip.includes(":");
  const max = isV6 ? 128 : 32;
  const bits = bitsRaw === null ? max : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > max) throw new Error(`bad CIDR ${s}`);
  const value = isV6 ? ipv6ToBigInt(ip) : ipv4ToBigInt(ip);
  const shift = BigInt(max - bits);
  const start = (value >> shift) << shift;
  const end = start + (1n << shift) - 1n;
  return { v6: isV6, start, end };
}

// Merges overlapping and adjacent ranges per family, then emits minimal CIDRs.
// Reduces generated size and speeds up lookups (disjoint sorted ranges).
function mergeCidrs(list, label) {
  const parsed = list.map(parseCidr);
  const out = { v4: [], v6: [] };
  for (const isV6 of [false, true]) {
    const max = isV6 ? 128 : 32;
    const ranges = parsed
      .filter((r) => r.v6 === isV6)
      .sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.end > b.end ? -1 : a.end < b.end ? 1 : 0));
    const merged = [];
    for (const r of ranges) {
      const last = merged[merged.length - 1];
      if (last && r.start <= last.end + 1n) {
        if (r.end > last.end) last.end = r.end;
      } else {
        merged.push({ start: r.start, end: r.end });
      }
    }
    const cidrs = [];
    let expected = 0n;
    for (const r of merged) {
      expected += r.end - r.start + 1n;
      let s = r.start;
      while (s <= r.end) {
        let tz = 0;
        if (s === 0n) {
          tz = max;
        } else {
          let x = s;
          while (tz < max && (x & 1n) === 0n) {
            x >>= 1n;
            tz++;
          }
        }
        const rem = r.end - s + 1n;
        let fl = 0;
        let tmp = rem;
        while (tmp > 1n) {
          tmp >>= 1n;
          fl++;
        }
        const hostBits = Math.min(tz, fl);
        const ip = isV6 ? formatIPv6(s) : formatIPv4(s);
        cidrs.push(`${ip}/${max - hostBits}`);
        s += 1n << BigInt(hostBits);
      }
    }
    // Self-check: emitted CIDRs cover exactly the merged ranges.
    let actual = 0n;
    for (const c of cidrs) {
      const r = parseCidr(c);
      if (r.v6 !== isV6) throw new Error(`${label}: family mismatch in ${c}`);
      actual += r.end - r.start + 1n;
    }
    if (actual !== expected) throw new Error(`${label}: CIDR coverage mismatch`);
    if (isV6) out.v6.push(...cidrs);
    else out.v4.push(...cidrs);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

async function loadAws() {
  const data = await fetchJSON("https://ip-ranges.amazonaws.com/ip-ranges.json");
  return [...data.prefixes.map((p) => p.ip_prefix), ...(data.ipv6_prefixes ?? []).map((p) => p.ipv6_prefix)];
}

async function loadGcp() {
  const data = await fetchJSON("https://www.gstatic.com/ipranges/cloud.json");
  return data.prefixes.map((p) => p.ipv4Prefix ?? p.ipv6Prefix).filter(Boolean);
}

async function loadAzure() {
  const page = await fetchText("https://www.microsoft.com/en-us/download/details.aspx?id=56519");
  const m = page.match(/https:\/\/download\.microsoft\.com\/download\/[^"'\s]*ServiceTags_Public_\d+\.json/i);
  if (!m) throw new Error("Azure ServiceTags JSON link not found");
  const data = await fetchJSON(m[0]);
  const cloud = (data.values ?? []).find((v) => v.name === "AzureCloud");
  if (!cloud) throw new Error("AzureCloud service tag missing");
  return cloud.properties.addressPrefixes ?? [];
}

async function loadDigitalOcean() {
  const text = await fetchText("https://digitalocean.com/geo/google.csv");
  return text
    .split(/\r?\n/)
    .map((l) => l.trim().split(",")[0])
    .filter((l) => l && !l.startsWith("#"));
}

async function loadLinode() {
  const text = await fetchText("https://geoip.linode.com/");
  return text
    .split(/\r?\n/)
    .map((l) => l.trim().split(",")[0])
    .filter((l) => l && !l.startsWith("#"));
}

async function loadOracle() {
  const data = await fetchJSON("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json");
  const out = [];
  for (const region of data.regions ?? []) for (const c of region.cidrs ?? []) if (c.cidr) out.push(c.cidr);
  return out;
}

async function loadCloudflare() {
  const [v4, v6] = await Promise.all([fetchText("https://www.cloudflare.com/ips-v4"), fetchText("https://www.cloudflare.com/ips-v6")]);
  return [...v4.split(/\s+/), ...v6.split(/\s+/)].filter(Boolean);
}

async function loadTor() {
  const text = await fetchText("https://check.torproject.org/torbulkexitlist");
  return text
    .split(/\s+/)
    .filter((l) => /^\d{1,3}(\.\d{1,3}){3}$/.test(l))
    .map((ip) => `${ip}/32`);
}

function loadPrefixList(url) {
  return async () => {
    const data = await fetchJSON(url);
    return (data.prefixes ?? []).map((p) => p.ipv4Prefix ?? p.ipv6Prefix).filter(Boolean);
  };
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

const HOSTING = [
  { name: "aws", fallback: FALLBACK_HOSTING.aws, load: loadAws },
  { name: "gcp", fallback: FALLBACK_HOSTING.gcp, load: loadGcp },
  { name: "azure", fallback: FALLBACK_HOSTING.azure, load: loadAzure },
  { name: "digitalocean", fallback: FALLBACK_HOSTING.digitalocean, load: loadDigitalOcean },
  { name: "hetzner", fallback: FALLBACK_HOSTING.hetzner, load: null },
  { name: "ovh", fallback: FALLBACK_HOSTING.ovh, load: null },
  { name: "oracle", fallback: FALLBACK_HOSTING.oracle, load: loadOracle },
  { name: "linode", fallback: FALLBACK_HOSTING.linode, load: loadLinode },
  { name: "vultr", fallback: FALLBACK_HOSTING.vultr, load: null },
  { name: "contabo", fallback: FALLBACK_HOSTING.contabo, load: null },
  { name: "cloudflare", fallback: FALLBACK_HOSTING.cloudflare, load: loadCloudflare },
];

const PROXY = [{ name: "tor", fallback: FALLBACK_PROXY.tor, load: loadTor, source: "https://check.torproject.org/torbulkexitlist" }];

const VERIFIED = [
  {
    name: "googlebot",
    fallback: FALLBACK_VERIFIED.googlebot,
    load: loadPrefixList("https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
    source: "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
  },
  {
    name: "bingbot",
    fallback: FALLBACK_VERIFIED.bingbot,
    load: loadPrefixList("https://www.bing.com/toolbox/bingbot.json"),
    source: "https://www.bing.com/toolbox/bingbot.json",
  },
  {
    name: "gptbot",
    fallback: FALLBACK_VERIFIED.gptbot,
    load: loadPrefixList("https://openai.com/gptbot.json"),
    source: "https://openai.com/gptbot.json",
  },
  {
    name: "oai-searchbot",
    fallback: FALLBACK_VERIFIED["oai-searchbot"],
    load: loadPrefixList("https://openai.com/searchbot.json"),
    source: "https://openai.com/searchbot.json",
  },
  {
    name: "chatgpt-user",
    fallback: FALLBACK_VERIFIED["chatgpt-user"],
    load: loadPrefixList("https://openai.com/chatgpt-user.json"),
    source: "https://openai.com/chatgpt-user.json",
  },
  {
    name: "perplexitybot",
    fallback: FALLBACK_VERIFIED.perplexitybot,
    load: loadPrefixList("https://www.perplexity.ai/perplexitybot.json"),
    source: "https://www.perplexity.ai/perplexitybot.json",
  },
];

const SOURCE_LABELS = {
  aws: "https://ip-ranges.amazonaws.com/ip-ranges.json",
  gcp: "https://www.gstatic.com/ipranges/cloud.json",
  azure: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
  digitalocean: "https://digitalocean.com/geo/google.csv",
  oracle: "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
  linode: "https://geoip.linode.com/",
  cloudflare: "https://www.cloudflare.com/ips-v4 + ips-v6",
};

const provenance = [];
const warnings = [];

async function collect(group, entry) {
  const source = entry.source ?? SOURCE_LABELS[entry.name] ?? "(curated; no free public feed)";
  let raw;
  let status;
  if (!entry.load) {
    raw = entry.fallback;
    status = "curated fallback";
  } else if (OFFLINE) {
    raw = entry.fallback;
    status = "curated fallback (offline)";
  } else {
    try {
      raw = await entry.load();
      if (!raw.length) throw new Error("empty feed");
      status = "live";
    } catch (err) {
      raw = entry.fallback;
      status = "curated fallback";
      warnings.push(`${group}/${entry.name}: fetch failed (${err.message}); using curated fallback`);
    }
  }
  const merged = mergeCidrs(raw, `${group}/${entry.name}`);
  const count = merged.v4.length + merged.v6.length;
  provenance.push({ group, name: entry.name, source, status, count, v4: merged.v4.length, v6: merged.v6.length });
  return { name: entry.name, ...merged };
}

function goRaw(lines) {
  if (!lines.length) return '""';
  return "`\n" + lines.join("\n") + "\n`";
}

function emitGroup(varName, entries) {
  const parts = entries.map((e) => `\t{name: ${JSON.stringify(e.name)}, v4: ${goRaw(e.v4)}, v6: ${goRaw(e.v6)}},`);
  return `var ${varName} = []sourceRanges{\n${parts.join("\n")}\n}\n`;
}

async function main() {
  const hosting = [];
  for (const entry of HOSTING) hosting.push(await collect("hosting", entry));
  const proxy = [];
  for (const entry of PROXY) proxy.push(await collect("proxy", entry));
  const verified = [];
  for (const entry of VERIFIED) verified.push(await collect("verified", entry));

  const date = new Date().toISOString().slice(0, 10);
  const header = [
    "// Code generated by scripts/gen-netrep.mjs; DO NOT EDIT.",
    "//",
    "// Offline network reputation data embedded in the binary. Regenerate with:",
    "//   node scripts/gen-netrep.mjs            (fetch public feeds, per-source fallback)",
    "//   node scripts/gen-netrep.mjs --offline  (curated fallback data only)",
    "//",
    `// Generated (UTC): ${date}`,
    ...(OFFLINE ? ["// Mode: --offline (curated fallback data only)"] : []),
    "//",
    "// Sources (prefix counts after merging adjacent/overlapping ranges):",
    ...provenance.map(
      (p) => `//   ${p.group}/${p.name}: ${p.v4} IPv4 + ${p.v6} IPv6 = ${p.count} prefixes -- ${p.source} [${p.status}]`,
    ),
    "",
    "package netrep",
    "",
    "// sourceRanges holds whitespace-separated CIDR blocks for one named source.",
    "type sourceRanges struct {",
    "\tname string",
    "\tv4   string",
    "\tv6   string",
    "}",
    "",
    "",
  ].join("\n");

  const body = [
    emitGroup("genHosting", hosting),
    emitGroup("genProxy", proxy),
    emitGroup("genVerified", verified),
  ].join("\n");

  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, header + body);

  for (const w of warnings) console.warn(`warning: ${w}`);
  for (const p of provenance) console.log(`${p.group}/${p.name}: ${p.v4} v4 + ${p.v6} v6 (${p.status})`);
  console.log(`wrote ${OUT}`);
}

await main();

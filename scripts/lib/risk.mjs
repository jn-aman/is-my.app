// Decides whether a valid claim should wait for a maintainer instead of merging automatically.
import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP, isIPv4, isIPv6 } from 'node:net';
import { isPublicIPv4, isPublicIPv6, isHostname, isTopLevel, normHost } from './domains.mjs';

// Matched anywhere, after removing "-" and ".".
const DISTINCT_WORDS = [
  'paypal', 'binance', 'coinbase', 'metamask', 'trustwallet', 'walletconnect', 'netflix', 'whatsapp', 'instagram',
  'facebook', 'linkedin', 'microsoft', 'office365', 'onedrive', 'sharepoint', 'docusign', 'icloud', 'appleid',
  'amazon', 'steamcommunity', 'roblox', 'mygov', 'centrelink', 'medicare', 'auspost', 'expressplus', 'hmrc', 'usps',
  'fedex', 'royalmail', 'wellsfargo', 'bankofamerica', 'santander', 'airdrop', 'giveaway', 'megadavirada',
];
// Short or ambiguous, matched only as whole words.
const TOKEN_WORDS = [
  'gov', 'irs', 'bank', 'banking', 'dhl', 'ups', 'apple', 'google', 'steam', 'ebay', 'login', 'signin', 'verify',
  'secure', 'wallet', 'kyc', 'otp', 'recovery', 'checkout', 'support',
];
// Hosting providers' own domains say nothing about the claim; only what is in front of them does.
const INFRA = [
  'github.io', 'googlehosted.com', 'googleusercontent.com', 'ghs.google.com', 'amazonses.com', 'amazonaws.com',
  'cloudfront.net', 'azurewebsites.net', 'azurestaticapps.net', 'azureedge.net', 'web.app', 'firebaseapp.com',
  'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'onrender.com', 'forge.rmta.net',
];
const VERCEL_DNS = /(^|\.)vercel-dns(-\d+)?\.com$/;

const MAX_HOPS = 5;
const MAX_BODY = 256 * 1024;
// No new request starts after this, so one change takes about 60s at worst.
const BUDGET = 50_000;

const inDomain = (host, domain) => host === domain || host.endsWith(`.${domain}`);

function ownPart(host, zone) {
  const h = normHost(host);
  if (VERCEL_DNS.test(h)) return h.replace(VERCEL_DNS, '');
  const suffix = [...INFRA, zone].find((s) => inDomain(h, s));
  return suffix ? h.slice(0, -suffix.length) : h;
}

function suspiciousWords(text) {
  const lower = String(text).toLowerCase();
  const joined = lower.replace(/[-.]/g, '');
  const tokens = new Set(lower.split(/[^a-z0-9]+/));
  return [...DISTINCT_WORDS.filter((w) => joined.includes(w)), ...TOKEN_WORDS.filter((w) => tokens.has(w))];
}

export function riskReasons({ change, base, zone, site, accountAgeDays }) {
  const { name, status, data } = change;
  if (status === 'removed') return [];
  const reasons = new Set();
  const words = (where, text) => {
    for (const w of suspiciousWords(text)) reasons.add(`${where} contains "${w}"`);
  };
  words('the name', name);
  if (typeof data?.records?.CNAME === 'string') words('the CNAME target', ownPart(data.records.CNAME, zone));
  for (const host of site?.hosts ?? []) words('a host the site uses', ownPart(host, zone));
  words('the page title', site?.title ?? '');

  if (isTopLevel(name)) {
    if (status === 'added' && !base.has(name)) {
      if (!String(data?.description ?? '').trim()) reasons.add('the new domain has no description');
      if (data?.records?.MX) reasons.add('the new domain sets up mail (MX), which could be used for spam');
    }
    if ((name.match(/[a-z]\d/g) ?? []).length >= 3) reasons.add('the name looks random');
  }

  if (site?.redirectsTo) reasons.add(`the site redirects to ${site.redirectsTo}`);
  for (const what of site?.sensitive ?? []) reasons.add(`the page asks for ${what}`);
  // Nested names are often mail or verification records with no website behind them.
  if (site?.error && isTopLevel(name) && !(Number.isFinite(accountAgeDays) && accountAgeDays >= 365)) {
    reasons.add(`the site could not be checked (${site.error})`);
  }
  return [...reasons];
}

export function bulkReason(changes) {
  const count = changes.filter((c) => c.status === 'added' && isTopLevel(c.name)).length;
  return count >= 3 ? `this PR claims ${count} new domains at once` : null;
}

// The HTML is hostile: every pattern is applied in linear time (tags are split apart first).
const chunks = (html, tag) => html.split(new RegExp(`<(?=${tag}\\b)`, 'i')).slice(1);
const REFRESH = /\bhttp-equiv\s*=\s*["']?\s*refresh\b/i;
const REFRESH_URL = /\bcontent\s*=\s*["']?\s*(?:[\d.]+\s*)?[;,]\s*(?:url\s*=\s*)?["']?\s*(https?:\/\/[^"'\s<>]+)/i;
const SCRIPT_URL = /\blocation(?:(?:\.href)?\s*=|\.(?:replace|assign)\s*\()\s*["'`](https?:\/\/[^"'`\s<>\\]+)/i;
const SENSITIVE = [
  ['a password', /\btype\s*=\s*["']?password\b/i],
  ['card details', /\bcc-(?:number|csc)\b|\bcvv\b|\bcvc\b|\bcard[\s_-]?number\b/i],
  ['a wallet recovery phrase', /\b(?:seed|recovery|mnemonic|secret)[\s_-]?phrase\b/i],
];

export function scanHtml(html) {
  const title = (html.match(/<title\b[^<>]*>([^<]*)/i)?.[1] ?? '').replace(/\s+/g, ' ').trim().slice(0, 200);
  const sensitive = SENSITIVE.filter(([, re]) => re.test(html)).map(([what]) => what);
  let redirect;
  for (const tag of chunks(html, 'meta')) {
    const t = tag.slice(0, 2000);
    if (REFRESH.test(t)) redirect ??= t.match(REFRESH_URL)?.[1];
  }
  for (const script of chunks(html, 'script')) redirect ??= script.split(/<\/script/i)[0].match(SCRIPT_URL)?.[1];
  return { title, sensitive, redirect };
}

const lookupAll = async (host) => (await lookup(host, { all: true })).map((a) => a.address);
const hostOf = (url) => normHost(url.hostname.replace(/^\[|\]$/g, ''));

// GET url from `address`, which the caller has already checked, while naming url's host.
export function request(url, address, timeout = 8000) {
  const u = new URL(url);
  const host = hostOf(u);
  const secure = u.protocol === 'https:';
  return new Promise((resolve, reject) => {
    const req = (secure ? https : http).request({
      host: address,
      port: u.port || (secure ? 443 : 80),
      path: u.pathname + u.search,
      agent: false,
      servername: isIP(host) ? '' : host,
      // Nothing secret is sent, the page is only scanned, and the claimed name has no certificate yet.
      rejectUnauthorized: false,
      headers: { Host: u.host, 'User-Agent': 'Mozilla/5.0 (compatible; link-checker)', 'Accept-Encoding': 'identity' },
    });
    const fail = (e) => {
      reject(e);
      req.destroy();
    };
    const signal = AbortSignal.timeout(timeout);
    signal.addEventListener('abort', () => fail(signal.reason));
    req.on('error', fail);
    req.on('response', (res) => {
      const status = res.statusCode;
      const parts = [];
      let size = 0;
      const done = (location) => {
        resolve({ status, location, body: Buffer.concat(parts).subarray(0, MAX_BODY).toString('utf8') });
        req.destroy();
      };
      res.on('error', fail);
      if (status >= 300 && status < 400 && res.headers.location) return done(res.headers.location);
      // A browser would decode this, the scan cannot: do not pass it off as a clean page.
      if (!['identity', undefined].includes(res.headers['content-encoding'])) return fail(new Error('compressed response'));
      res.on('end', () => done());
      res.on('data', (part) => {
        parts.push(part);
        size += part.length;
        if (size >= MAX_BODY) done();
      });
    });
    req.end();
  });
}

// The address to connect to for url, or a throw if the URL or any of its addresses is unsafe.
async function addressFor(url, resolve) {
  const host = hostOf(url);
  let addresses = [];
  if (isIP(host)) addresses = [host];
  else if (isHostname(host)) addresses = await resolve(host);
  if (!addresses.length || !addresses.every((a) => (isIPv4(a) ? isPublicIPv4(a) : isPublicIPv6(a)))) throw new Error('blocked address');
  return addresses.find(isIPv4) ?? addresses[0];
}

const safeUrl = (url) => ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.port;

// Follows redirects from startUrl. The claimed name (and the first hop) go to `target`, never to real DNS.
async function follow(startUrl, { zone, fqdn, target, send, resolve, deadline }) {
  const pass = { hosts: [], title: '', sensitive: [], reached: false };
  try {
    let url = new URL(startUrl);
    for (let hop = 0; ; hop++) {
      const host = hostOf(url);
      if (host) pass.hosts.push(host);
      if (hop > 0 && host !== fqdn && inDomain(host, zone)) break;
      if (hop > MAX_HOPS) throw new Error('too many redirects');
      if (!safeUrl(url)) throw new Error('blocked address');
      const address = hop === 0 || host === fqdn ? target : await addressFor(url, resolve);
      if (Date.now() > deadline) throw new DOMException('out of time', 'TimeoutError');
      const res = await send(url.href, address);
      let next = res.status >= 300 && res.status < 400 ? res.location : null;
      if (!next) {
        if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}`);
        const found = scanHtml(res.body);
        pass.title = found.title;
        pass.sensitive = found.sensitive;
        next = found.redirect;
        pass.reached = !next;
      }
      if (!next) break;
      url = new URL(next, url);
    }
  } catch (e) {
    pass.error = describe(e);
  }
  return pass;
}

const describe = (e) =>
  e.name === 'TimeoutError' ? 'timed out'
    : /^(too many redirects|blocked address|compressed response|HTTP \d+)$/.test(e.message) ? e.message : 'network failure';

// What visitors of fqdn will see: first ask the target for fqdn, and only if that shows no page, ask it directly.
export async function inspectSite(startUrl, { zone, fqdn, request: send = request, resolve = lookupAll }) {
  const start = new URL(startUrl);
  const startHost = hostOf(start);
  let target;
  try {
    target = await addressFor(start, resolve);
  } catch (e) {
    return { hosts: [startHost], title: '', sensitive: [], error: describe(e) };
  }
  const options = { zone, fqdn, target, send, resolve, deadline: Date.now() + BUDGET };
  const bare = (h) => h.replace(/^www\./, '');
  const offSite = ({ hosts }) => {
    const last = hosts.at(-1);
    return last && !inDomain(last, zone) && !inDomain(bare(last), bare(startHost)) ? last : undefined;
  };
  const first = await follow(`http://${fqdn}/`, options);
  const second = first.error || !first.reached ? await follow(start, options) : null;
  const best = second && (first.error || second.reached) ? second : first;
  const site = {
    hosts: [...new Set([startHost, ...first.hosts, ...(second?.hosts ?? [])])].filter((h) => h !== fqdn),
    title: best.title,
    sensitive: best.sensitive,
  };
  const redirectsTo = offSite(best) ?? offSite(first);
  if (redirectsTo) site.redirectsTo = redirectsTo;
  if (best.error) site.error = best.error;
  return site;
}

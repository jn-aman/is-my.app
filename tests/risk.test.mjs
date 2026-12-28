import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { riskReasons, bulkReason, scanHtml, inspectSite, request } from '../scripts/lib/risk.mjs';
import { renderReport } from '../scripts/check-pr.mjs';

const zone = 'is-my.app';
const added = (name, records = { CNAME: 'alice.github.io' }, description = 'My portfolio') =>
  ({ name, status: 'added', data: { owner: { github: 'alice' }, description, records } });
const reasons = (change, site = null, accountAgeDays = 1000, base = new Map()) => riskReasons({ change, base, zone, site, accountAgeDays });
const clean = { hosts: ['alice.github.io'], title: 'Alice', sensitive: [] };

const fqdn = 'claim.is-my.app';
const ADDRESS = '93.184.216.34';
const page = (body = '', status = 200) => () => ({ status, body });
const to = (location, status = 301) => () => ({ status, location, body: '' });
function inspect(routes, start = 'https://alice.github.io/', resolve = async () => [ADDRESS]) {
  const calls = [];
  const fake = async (url, address) => {
    calls.push({ url, address });
    if (!routes[url]) throw new Error('ECONNREFUSED');
    return routes[url]();
  };
  return inspectSite(start, { zone, fqdn, request: fake, resolve }).then((site) => ({ ...site, calls }));
}

test('the au-expressplus phishing PR is held', async () => {
  const site = await inspect({
    'https://alice.github.io/': to('https://my.gov.au-expressplusapp.us.ci/'),
    'https://my.gov.au-expressplusapp.us.ci/': page('<title>myGov sign in</title><input type="password">'),
  });
  assert.equal(site.redirectsTo, 'my.gov.au-expressplusapp.us.ci');
  const out = reasons(added('au-expressplus', undefined, undefined), site).join('\n');
  assert.match(out, /name contains "expressplus"/);
  assert.match(out, /redirects to my\.gov\.au-expressplusapp\.us\.ci/);
  assert.match(out, /asks for a password/);
  assert.match(out, /"gov"/);
  const noDescription = added('au-expressplus');
  delete noDescription.data.description;
  assert.ok(reasons(noDescription).some((r) => /no description/.test(r)));
});

test('clean site, brand in description only, and removals pass', () => {
  assert.deepEqual(reasons(added('alice'), clean), []);
  assert.deepEqual(reasons(added('alice', undefined, 'A PayPal and Google login helper'), clean), []);
  assert.deepEqual(reasons({ name: 'paypal', status: 'removed' }), []);
  for (const name of ['s2p-procure', 'mp3-to-mp4', 'upstream', 'pineapple']) assert.deepEqual(reasons(added(name)), [], name);
});

test('hosting infrastructure does not hold, a brand in front of it does', () => {
  for (const host of ['a.github.io', 'ghs.googlehosted.com', 'ghs.google.com', 'amazonses.com', 'a.web.app', 'x.vercel-dns-017.com',
    'send.forge.rmta.net', 's3.amazonaws.com', 'a.azurewebsites.net']) {
    assert.deepEqual(reasons(added('alice', { CNAME: host }), { hosts: [host], title: '', sensitive: [] }), [], host);
  }
  assert.match(reasons(added('alice', { CNAME: 'pay-pal.github.io' }))[0], /CNAME target contains "paypal"/);
});

test('random names, MX, missing description, bulk', () => {
  for (const name of ['v8kq3m7x2p', 'qrenq2ude7i2xgvemowtzk']) assert.match(reasons(added(name))[0], /random/);
  assert.match(reasons(added('alice', { MX: ['mx.example.com'] }))[0], /mail/);
  assert.match(reasons(added('alice', undefined, '  '))[0], /no description/);
  assert.deepEqual(reasons(added('mail.alice', { MX: ['mx.example.com'] }, '')), []);
  assert.deepEqual(reasons({ ...added('alice', { MX: ['mx.example.com'] }, ''), status: 'modified' }), []);
  assert.equal(bulkReason([added('a'), added('b'), added('x.a')]), null);
  assert.match(bulkReason([added('a'), added('b'), added('c')]), /3 new/);
});

test('an uncheckable site holds only new or unknown-age accounts on top-level names', () => {
  const site = { hosts: [], sensitive: [], error: 'HTTP 404' };
  assert.match(reasons(added('alice'), site, 30)[0], /could not be checked \(HTTP 404\)/);
  assert.equal(reasons(added('alice'), site, NaN).length, 1);
  assert.equal(riskReasons({ change: added('alice'), base: new Map(), zone, site }).length, 1);
  assert.deepEqual(reasons(added('alice'), site, 365), []);
  assert.deepEqual(reasons(added('send.alice'), site, 30), []);
});

test('scanHtml finds titles, sensitive fields and redirects', () => {
  assert.deepEqual(scanHtml('<title> Hi\n there </title>'), { title: 'Hi there', sensitive: [], redirect: undefined });
  assert.deepEqual(scanHtml('<input autocomplete=cc-number><p>Enter your recovery phrase</p><input type=password>').sensitive,
    ['a password', 'card details', 'a wallet recovery phrase']);
  assert.equal(scanHtml('<meta http-equiv="refresh" content="0; url=https://evil.test/a">').redirect, 'https://evil.test/a');
  assert.equal(scanHtml("<meta content='0;URL=https://evil.test/' http-equiv=Refresh>").redirect, 'https://evil.test/');
  for (const js of ['location = "https://evil.test/"', 'window.location.href="https://evil.test/"', "location.replace('https://evil.test/')", 'location.assign(`https://evil.test/`)']) {
    assert.equal(scanHtml(`<script>${js}</script>`).redirect, 'https://evil.test/', js);
  }
  assert.equal(scanHtml('<script>location.href = "/local"</script><a href="https://x.test/">location = "https://x.test/"</a>').redirect, undefined);
});

test('scanHtml stays fast on hostile input', () => {
  const start = Date.now();
  for (const s of ['<title', '<meta ', '<script', 'location ', 'type ', '<meta content=0 ', ' ']) {
    scanHtml(s.repeat(Math.ceil(262144 / s.length)));
  }
  scanHtml(`<meta http-equiv=refresh content="${' '.repeat(262144)}"><script>location${' '.repeat(262144)}`);
  assert.ok(Date.now() - start < 3000);
});

test('inspectSite follows script and meta redirects', async () => {
  const site = await inspect({
    'https://alice.github.io/': page('<script>location.replace("https://b.test/")</script>'),
    'https://b.test/': page('<meta http-equiv="refresh" content="0;url=https://c.test/">'),
    'https://c.test/': page('<title>End</title>'),
  });
  assert.deepEqual(site.hosts, ['alice.github.io', 'b.test', 'c.test']);
  assert.equal(site.redirectsTo, 'c.test');
  assert.equal(site.title, 'End');
  assert.equal(site.error, undefined);
});

test('a GitHub Pages custom domain serving a password page at the claimed name is held', async () => {
  const site = await inspect({ [`http://${fqdn}/`]: page('<input type="password">') });
  assert.deepEqual(site.calls, [{ url: `http://${fqdn}/`, address: ADDRESS }]);
  assert.match(reasons(added('claim'), site).join(), /asks for a password/);
});

test('http then https on the claimed name stays on the pinned address', async () => {
  const resolved = [];
  const site = await inspect(
    { [`http://${fqdn}/`]: to(`https://${fqdn}/`), [`https://${fqdn}/`]: page('<title>Mine</title>') },
    undefined,
    async (h) => (resolved.push(h), [ADDRESS]),
  );
  assert.equal(site.title, 'Mine');
  assert.equal(site.error, undefined);
  assert.equal(site.redirectsTo, undefined);
  assert.deepEqual(site.calls.map((c) => c.address), [ADDRESS, ADDRESS]);
  assert.deepEqual(resolved, ['alice.github.io']);
  assert.deepEqual(site.hosts, ['alice.github.io']);
});

test('a 404 at the claimed name falls back to the target itself', async () => {
  const site = await inspect({
    [`http://${fqdn}/`]: page('no', 404),
    'https://alice.github.io/': to(`http://${fqdn}/x`),
    [`http://${fqdn}/x`]: page('<title>Ok</title>'),
  });
  assert.equal(site.error, undefined);
  assert.equal(site.title, 'Ok');
  assert.deepEqual(reasons(added('claim'), site, 1), []);
});

test('an off-site redirect seen at the claimed name is kept when that pass fails', async () => {
  const site = await inspect({ [`http://${fqdn}/`]: to('https://paypal.test/'), 'https://alice.github.io/': page('ok') });
  assert.equal(site.redirectsTo, 'paypal.test');
  assert.deepEqual(site.hosts, ['alice.github.io', 'paypal.test']);
  assert.equal(site.error, undefined);
});

test('inspectSite: www, subdomains, the claimed name and the zone are not off-site redirects', async () => {
  for (const target of ['https://www.alice.github.io/', 'https://app.alice.github.io/', `https://www.${fqdn}/`]) {
    const site = await inspect({ 'https://alice.github.io/': to(target), [target]: page('ok') });
    assert.equal(site.redirectsTo, undefined, target);
  }
  const zoned = await inspect({ 'https://alice.github.io/': to('http://alice.is-my.app/') });
  assert.equal(zoned.redirectsTo, undefined);
  assert.equal(zoned.error, undefined);
  assert.equal(zoned.calls.length, 2);
});

test('a private address for the target is blocked before any request', async () => {
  for (const [start, addresses] of [['http://10.0.0.1/', [ADDRESS]], ['https://a.test/', ['10.0.0.1']],
    ['https://a.test/', [ADDRESS, '127.0.0.1']], ['https://a.test/', ['2606:4700::1', 'fd00::1']], ['https://a.test/', []]]) {
    const site = await inspect({}, start, async () => addresses);
    assert.equal(site.error, 'blocked address', `${start} ${addresses}`);
    assert.equal(site.calls.length, 0);
  }
  const v4 = await inspect({}, undefined, async () => ['2606:4700::1', ADDRESS]);
  assert.equal(v4.calls[0].address, ADDRESS);
});

test('inspectSite blocks private and unsafe redirect targets before fetching them', async () => {
  for (const target of ['http://127.0.0.1/', 'http://0x7f000001/', 'http://[::1]/', 'http://169.254.169.254/', 'http://localhost/',
    'http://u:p@b.test/', 'http://b.test:8080/', 'ftp://b.test/', 'https://internal.test/']) {
    const site = await inspect({ 'https://alice.github.io/': to(target) }, undefined, async (h) => [h === 'internal.test' ? '10.0.0.1' : ADDRESS]);
    assert.equal(site.error, 'blocked address', target);
    assert.equal(site.calls.length, 2, target);
  }
});

test('inspectSite: hop limit, bad status and network errors never throw', async () => {
  const routes = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`https://h${i}.test/`, to(`https://h${i + 1}.test/`)]));
  const loop = await inspect(routes, 'https://h0.test/');
  assert.equal(loop.error, 'too many redirects');
  assert.equal(loop.calls.length, 7);
  assert.equal(loop.redirectsTo, 'h6.test');
  assert.equal((await inspect({ 'https://alice.github.io/': page('no', 404) })).error, 'HTTP 404');
  const down = await inspect({ 'https://alice.github.io/': to('https://gone.test/') });
  assert.equal(down.error, 'network failure');
  assert.equal(down.redirectsTo, 'gone.test');
  const slow = await inspect({ 'https://alice.github.io/': () => { throw new DOMException('t', 'TimeoutError'); } });
  assert.equal(slow.error, 'timed out');
});

test('request sends Host to the given address, caps the body and times out', async (t) => {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push(req.headers);
    if (req.url === '/moved') return res.writeHead(301, { location: 'https://x.test/' }).end('ignored');
    if (req.url === '/slow') return res.write('a');
    if (req.url === '/gzip') return res.writeHead(200, { 'content-encoding': 'gzip' }).end('x');
    res.writeHead(200);
    const more = () => { while (!res.destroyed && res.write('x'.repeat(65536))); };
    res.on('drain', more);
    more();
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const base = `http://${fqdn}:${server.address().port}`;
  const big = await request(`${base}/`, '127.0.0.1');
  assert.equal(big.status, 200);
  assert.equal(big.body.length, 262144);
  assert.equal(seen[0].host, `${fqdn}:${server.address().port}`);
  assert.equal(seen[0]['accept-encoding'], 'identity');
  assert.ok(!seen[0].authorization && !seen[0].cookie);
  assert.deepEqual(await request(`${base}/moved`, '127.0.0.1'), { status: 301, location: 'https://x.test/', body: '' });
  await assert.rejects(request(`${base}/slow`, '127.0.0.1', 200), { name: 'TimeoutError' });
  await assert.rejects(request(`${base}/gzip`, '127.0.0.1'), /compressed response/);
});

test('report lists holds safely and only when valid', () => {
  const base = { mode: 'records', errors: [], warnings: [], changes: [], author: 'alice', sha: 'abcdef1234567', zone, autoMerge: true };
  const holds = [{ name: 'x', message: 'the site redirects to @someone<img>' }];
  const held = renderReport({ ...base, valid: true, holds });
  assert.match(held, /### Validation passed/);
  assert.match(held, /\*\*Needs a manual look\*\*/);
  assert.match(held, /maintainer will review this PR before it is merged\.$/);
  assert.ok(!held.includes('merges automatically'));
  assert.ok(!held.includes('@someone') && !held.includes('<img'));
  assert.ok(!renderReport({ ...base, valid: false, holds }).includes('manual look'));
  assert.match(renderReport({ ...base, valid: true }), /merges automatically/);
});

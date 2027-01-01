/* RadarC8 – pomocník pre webovú stránku (Cloudflare Worker).
   Otvorí verejnú úvodnú stránku domény ako bežný návštevník a vráti len to,
   čo o sebe prezradila. Obsah stránky neposiela a nič neukladá. */
const SITE = ['https://sevcikjaroslav1-commits.github.io'];
const AGENT = 'Mozilla/5.0 (compatible; RadarC8; +https://sevcikjaroslav1-commits.github.io/c8-radar/)';
const MAX = 700000;

const isHost = h => h.length < 254 && /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(h) && !/\.(local|internal|localhost|lan|home|arpa)$/.test(h);

/* jedna stránka, presmerovanie nenasleduje */
async function page(url, body) {
  const u = new URL(url);
  if (!/^https?:$/.test(u.protocol) || u.port || u.username || !isHost(u.hostname)) throw new Error('adresa');
  const r = await fetch(u.href, { redirect: 'manual', headers: { 'User-Agent': AGENT, Accept: 'text/html,*/*;q=0.5' }, signal: AbortSignal.timeout(12000) });
  let text = '';
  if (body && r.body && r.status >= 200 && r.status < 300) {
    const rd = r.body.getReader(), dec = new TextDecoder();
    let n = 0;
    try {
      while (n < MAX) { const { done, value } = await rd.read(); if (done) break; n += value.length; text += dec.decode(value, { stream: true }); }
    } catch (e) { if (!text) throw e; }
    rd.cancel().catch(() => {});
  } else if (r.body) r.body.cancel().catch(() => {});
  return { code: r.status, url: u.href, h: r.headers, body: text };
}
async function open(url) {
  let p;
  for (let i = 0; i < 6; i++) {
    p = await page(url, true);
    const to = p.h.get('location');
    if (p.code < 300 || p.code >= 400 || !to) return p;
    url = new URL(to, url).href;
    if (!url.startsWith('https://')) { p.url = url; return p; }
  }
  return p;
}

const V = '(\\d+\\.\\d+(?:\\.\\d+)?)';
function detect(p) {
  const get = (s, re) => (s.match(new RegExp(re, 'i')) || [])[1];
  const gh = p.h.get('x-generator') || '', b = p.body;
  const head = [p.h.get('server'), p.h.get('x-powered-by'), gh].join(' ');
  const gen = get(b, '<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)') || get(b, '<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']') || '';
  const list = [
    ['php', 'PHP', get(head, '\\bPHP/' + V)],
    ['apache-http-server', 'Apache', get(head, '\\bApache/' + V), true],
    ['nginx', 'nginx', get(head, '\\bnginx/' + V), true],
    ['openssl', 'OpenSSL', get(head, '\\bOpenSSL/' + V), true],
    ['iis', 'Microsoft IIS', get(head, '\\bMicrosoft-IIS/(\\d+\\.\\d+)')],
    ['wordpress', 'WordPress', get(gen, 'WordPress ' + V) || get(b, '/wp-includes/js/(?:wp-embed|wp-emoji-release)(?:\\.min)?\\.js\\?ver=' + V)],
    ['drupal', 'Drupal', get(gen + ' ' + gh, 'Drupal (\\d+(?:\\.\\d+)*)')],
    ['joomla', 'Joomla', get(gen, 'Joomla!? ' + V)],
    ['jquery', 'jQuery', get(b, 'jquery[-.]' + V + '(?:\\.slim)?(?:\\.min)?\\.js') || get(b, '/jquery/' + V + '/jquery(?:\\.slim)?(?:\\.min)?\\.js') || get(b, '/jquery(?:\\.min)?\\.js\\?ver=' + V)]
  ];
  return list.filter(x => x[2]).map(([slug, name, version, distro]) => ({ slug, name, version, distro: !!distro }));
}

function compare(a, b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; }
  return 0;
}
/* 1 = bez podpory, 0 = podporovaná, -1 = nevieme (endoflife.date, licencia MIT) */
async function outdated(s) {
  if (s.slug === 'jquery') return compare(s.version, '3.5.0') < 0 ? 1 : 0;
  if (s.slug === 'iis') return compare(s.version, '10.0') < 0 ? 1 : 0;
  for (let i = 0; i < 2; i++) {
    try {
      const r = await fetch(`https://endoflife.date/api/${s.slug}.json`, { signal: AbortSignal.timeout(8000), cf: { cacheTtl: 86400, cacheEverything: true } });
      if (!r.ok) { if (r.status === 404) return -1; continue; }
      let best = null;
      for (const o of await r.json()) { const c = String(o.cycle); if ((s.version === c || s.version.startsWith(c + '.')) && (!best || c.length > String(best.cycle).length)) best = o; }
      if (!best) return -1;
      if (typeof best.eol === 'boolean') return best.eol ? 1 : 0;
      const t = Date.parse(best.eol);
      return isNaN(t) ? -1 : t < Date.now() ? 1 : 0;
    } catch { /* skúsime ešte raz */ }
  }
  return -1;
}

async function inspect(domain) {
  let p = null, badCert = false;
  for (const host of [domain, 'www.' + domain]) {
    try {
      const x = await open(`https://${host}/`);
      if (x.code === 526 || x.code === 525) { badCert = true; continue; }
      if (x.code >= 520 && x.code <= 530 && x.h.get('server') === 'cloudflare' && p) continue;
      p = x;
      if (p.code >= 200 && p.code < 300) break;
    } catch { /* skúsime www */ }
  }
  if (!p) return { web: false, badCert };
  const out = { web: true, url: p.url, code: p.code };
  if (p.url.startsWith('http://')) return { ...out, insecure: true };
  if (p.code < 200 || p.code >= 300) return out;
  out.plain = '';
  try {
    let h = await page(`http://${domain}/`, false);
    for (let i = 0; i < 3 && h.code >= 300 && h.code < 400 && /^http:\/\//i.test(h.h.get('location') || ''); i++) h = await page(h.h.get('location'), false);
    if (h.code >= 300 && h.code < 400 && /^https:\/\//i.test(h.h.get('location') || '')) out.plain = 'redirect';
    else if (h.code >= 200 && h.code < 300) out.plain = 'open';
  } catch { /* port 80 je zatvorený */ }
  const csp = p.h.get('content-security-policy') || '';
  out.hsts = !!p.h.get('strict-transport-security');
  out.csp = !!csp;
  out.frame = !!p.h.get('x-frame-options') || /frame-ancestors/i.test(csp);
  out.nosniff = /nosniff/i.test(p.h.get('x-content-type-options') || '');
  out.cookies = [];
  for (const c of p.h.getSetCookie()) {
    const n = c.split('=', 1)[0].trim().slice(0, 60);
    if (/sess|sid$|auth|token|login/i.test(n) && !/csrf|xsrf/i.test(n) && (!/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c)) && !out.cookies.includes(n)) out.cookies.push(n);
  }
  out.badForm = /<form[^>]+action=["']http:\/\//i.test(p.body);
  out.badContent = /<(script|iframe)[^>]+src=["']http:\/\//i.test(p.body);
  out.software = await Promise.all(detect(p).map(async s => ({ ...s, old: await outdated(s) })));
  return out;
}

export default {
  async fetch(req) {
    const origin = req.headers.get('Origin') || '';
    const head = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', Vary: 'Origin' };
    const say = (o, status) => new Response(JSON.stringify(o), { status: status || 200, headers: head });
    const url = new URL(req.url);
    if (req.method !== 'GET') return say({ error: 'metóda' }, 405);
    if (!url.searchParams.has('d')) return say({ ok: 'Pomocník RadarC8 beží.' });
    if (!SITE.includes(origin)) return say({ error: 'prístup len zo stránky RadarC8' }, 403);
    head['Access-Control-Allow-Origin'] = origin;
    const d = (url.searchParams.get('d') || '').toLowerCase();
    if (!isHost(d)) return say({ error: 'doména' }, 400);
    try { return say(await inspect(d)); } catch { return say({ error: 'kontrola zlyhala' }, 502); }
  }
};

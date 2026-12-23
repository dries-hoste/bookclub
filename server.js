require('dotenv').config();
const express = require('express');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Password protection ────────────────────────────────────────────────────

const password = process.env.BOOKCLUB_PASSWORD;
if (!password) {
  console.warn('⚠️  BOOKCLUB_PASSWORD not set — using default password "changeme".');
  console.warn('   Set it in .env before sharing with others.\n');
}

const members = (process.env.BOOKCLUB_MEMBERS || '')
  .split(',').map(m => m.trim()).filter(Boolean);

if (!members.length) {
  console.warn('⚠️  BOOKCLUB_MEMBERS not set — falling back to single "bookclub" user.\n');
}

const authUsers = members.length
  ? Object.fromEntries(members.map(m => [m, password || 'changeme']))
  : { bookclub: password || 'changeme' };

// ── Session cookies ────────────────────────────────────────────────────────

const SESSION_COOKIE = 'bc_session';
const SESSION_TTL_MS = 60 * 24 * 60 * 60 * 1000; // 60 days

const sessionSecret = process.env.BOOKCLUB_SESSION_SECRET
  || crypto.createHash('sha256').update('bc-session:' + (password || 'changeme')).digest('hex');
if (!process.env.BOOKCLUB_SESSION_SECRET) {
  console.warn('⚠️  BOOKCLUB_SESSION_SECRET not set — derived from BOOKCLUB_PASSWORD.');
  console.warn('   Set a stable random value so sessions survive password changes.\n');
}

function sign(value) {
  return crypto.createHmac('sha256', sessionSecret).update(value).digest('base64url');
}

function createSessionToken(user) {
  const expires = Date.now() + SESSION_TTL_MS;
  const payload = `${encodeURIComponent(user)}.${expires}`;
  return `${payload}.${sign(payload)}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const lastDot = token.lastIndexOf('.');
  if (lastDot < 0) return null;
  const payload = token.slice(0, lastDot);
  const sig = token.slice(lastDot + 1);
  const expected = sign(payload);
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  const sep = payload.indexOf('.');
  if (sep < 0) return null;
  const expires = parseInt(payload.slice(sep + 1), 10);
  if (!expires || expires < Date.now()) return null;
  let user;
  try { user = decodeURIComponent(payload.slice(0, sep)); } catch { return null; }
  if (!authUsers[user]) return null;
  return { user };
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(';').forEach(p => {
    const idx = p.indexOf('=');
    if (idx < 0) return;
    const k = p.slice(0, idx).trim();
    const v = p.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  });
  return out;
}

function setSessionCookie(res, user) {
  res.cookie(SESSION_COOKIE, createSessionToken(user), {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
}

function requireAuth(req, res, next) {
  const cookies = parseCookies(req.headers.cookie);
  const session = verifySessionToken(cookies[SESSION_COOKIE]);
  if (session) {
    req.auth = { user: session.user };
    return next();
  }
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Not authenticated' });
  return res.redirect('/login');
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const loginForm = (errorMsg) => `<!doctype html>
<html lang="en"><head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Inloggen — Read Between The Wines</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&family=Inter:wght@400;500&display=swap" rel="stylesheet" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Inter', system-ui, sans-serif; background: #faf7f0; color: #2c1810; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; }
  .card { background: #fff; border: 1px solid #ddd3c0; border-radius: 12px; padding: 2rem 2rem 1.75rem; box-shadow: 0 4px 20px rgba(44,24,16,0.11); width: 100%; max-width: 360px; }
  h1 { font-family: 'Playfair Display', Georgia, serif; font-size: 1.35rem; margin-bottom: 0.35rem; font-weight: 700; }
  .subtitle { color: #7a6655; font-size: 0.9rem; margin-bottom: 1.5rem; }
  label { display: block; font-size: 0.85rem; color: #5c3d2e; margin-bottom: 0.35rem; }
  input { width: 100%; padding: 0.65rem 0.75rem; border: 1px solid #ddd3c0; border-radius: 6px; font-family: inherit; font-size: 0.95rem; margin-bottom: 1rem; background: #faf7f0; color: #2c1810; }
  input:focus { outline: none; border-color: #c9973a; }
  button { width: 100%; padding: 0.75rem; background: #2c1810; color: #f0e0b0; border: none; border-radius: 6px; font-family: inherit; font-size: 0.95rem; font-weight: 500; cursor: pointer; letter-spacing: 0.02em; margin-top: 0.25rem; }
  button:hover { background: #3d2215; }
  .error { background: #fde8e8; border: 1px solid #f5b5b5; color: #8a2020; padding: 0.6rem 0.75rem; border-radius: 6px; font-size: 0.85rem; margin-bottom: 1rem; }
</style></head>
<body>
  <form class="card" method="POST" action="/login" autocomplete="on">
    <h1>📚 Read Between The Wines</h1>
    <div class="subtitle">Log in om verder te gaan</div>
    ${errorMsg ? `<div class="error">${escapeHtml(errorMsg)}</div>` : ''}
    <label for="username">Naam</label>
    <input id="username" name="username" type="text" autocomplete="username" autofocus required />
    <label for="password">Wachtwoord</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required />
    <button type="submit">Inloggen</button>
  </form>
</body></html>`;

app.get('/login', (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  if (verifySessionToken(cookies[SESSION_COOKIE])) return res.redirect('/');
  res.type('html').send(loginForm(req.query.error ? 'Onjuiste naam of wachtwoord.' : ''));
});

app.post('/login', express.urlencoded({ extended: false }), (req, res) => {
  const username = (req.body.username || '').trim();
  const pwd = req.body.password || '';
  const expected = authUsers[username];
  if (!expected || expected !== pwd) return res.redirect('/login?error=1');
  setSessionCookie(res, username);
  res.redirect('/');
});

app.post('/logout', (req, res) => {
  res.clearCookie(SESSION_COOKIE, { path: '/' });
  res.json({ success: true });
});

// Everything below requires a valid session
app.use(requireAuth);
app.use(express.json());
app.use(express.static('public'));

// ── Storage ────────────────────────────────────────────────────────────────

function defaultState() {
  return { books: [], expectedVoters: 0, votes: {}, alreadyRead: {}, phase: 'setup', organizer: null, wishlist: [], history: [], ranking: [], lastWheel: null, publicationYearsMigrated: false, concludedAt: null, tieResolved: false, chosenBook: null, meeting: null, revealed: false };
}

function sortHistoryForDisplay(history) {
  return (history || []).slice().sort((a, b) => (b.date || '').localeCompare(a.date || ''));
}

// Every history entry except the newest one (the current book) is ranked.
function eligibleHistoryIdsFor(history) {
  return sortHistoryForDisplay(history).slice(1).filter(e => e && e.id).map(e => e.id);
}

// Reconcile ranking with history. Entries that newly become eligible
// (previous current book, or an older entry added/edited later) go to the top.
function syncRankingFor(data, beforeEligible) {
  const eligible = eligibleHistoryIdsFor(data.history);
  const eligibleSet = new Set(eligible);
  const prev = Array.isArray(data.ranking) ? data.ranking : [];
  const kept = [];
  prev.forEach(id => {
    if (eligibleSet.has(id) && !kept.includes(id)) kept.push(id);
  });

  let result;
  if (Array.isArray(beforeEligible)) {
    const beforeSet = new Set(beforeEligible);
    const newly = eligible.filter(id => !beforeSet.has(id));
    const newlySet = new Set(newly);
    const prevSet = new Set(prev);
    const keptWithoutNew = kept.filter(id => !newlySet.has(id));
    const leftovers = eligible.filter(id => !newlySet.has(id) && !prevSet.has(id));
    result = [...newly, ...keptWithoutNew, ...leftovers];
  } else {
    const missing = eligible.filter(id => !kept.includes(id));
    result = [...kept, ...missing];
  }
  data.ranking = result;
  return result;
}

function migrate(data) {
  if (!data.alreadyRead) data.alreadyRead = {};
  if (!data.wishlist) data.wishlist = [];
  if (!data.history) data.history = [];
  if (!Array.isArray(data.ranking)) data.ranking = [];
  if (!('lastWheel' in data)) data.lastWheel = null;
  if (!('publicationYearsMigrated' in data)) data.publicationYearsMigrated = false;
  if (!('concludedAt' in data)) data.concludedAt = null;
  if (!('tieResolved' in data)) data.tieResolved = false;
  if (!('chosenBook' in data)) data.chosenBook = null;
  if (!('meeting' in data)) data.meeting = null;
  if (!('revealed' in data)) data.revealed = false;
  data.history.forEach(e => {
    if (!e.ratings) e.ratings = {};
    if (e.book) {
      e.book.genres = cleanGenres(e.book.genres);
      e.book.publicationYear = cleanPublicationYear(e.book.publicationYear);
      e.book.originalLanguage = String(e.book.originalLanguage || '').trim();
      e.book.authorNationality = String(e.book.authorNationality || '').trim();
      e.book.authorGender = cleanAuthorGender(e.book.authorGender);
    }
  });
  syncRankingFor(data);
  return data;
}

let storage;

if (process.env.DATABASE_URL) {
  // PostgreSQL — used in production (Railway, Render, etc.)
  const { Pool } = require('pg');
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  });

  storage = {
    async load() {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS app_state (
          id    INTEGER PRIMARY KEY,
          data  JSONB NOT NULL
        )
      `);
      const { rows } = await pool.query('SELECT data FROM app_state WHERE id = 1');
      return rows.length ? migrate(rows[0].data) : defaultState();
    },
    async save(s) {
      await pool.query(`
        INSERT INTO app_state (id, data) VALUES (1, $1)
        ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data
      `, [s]);
    },
  };
  console.log('Storage: PostgreSQL');
} else {
  const DATA_FILE = process.env.DATA_FILE || './data.json';
  storage = {
    async load() {
      try {
        if (fs.existsSync(DATA_FILE)) {
          const data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
          return migrate(data);
        }
      } catch (e) {
        console.error('Failed to load data file:', e.message);
      }
      return defaultState();
    },
    async save(s) {
      fs.writeFileSync(DATA_FILE, JSON.stringify(s, null, 2));
    },
  };
  console.log(`Storage: file (${DATA_FILE})`);
  if (process.env.NODE_ENV === 'production') {
    console.warn('⚠️  Running in production without DATABASE_URL — data will be lost on restart.');
    console.warn('   Set DATABASE_URL to a PostgreSQL connection string, or set DATA_FILE to a');
    console.warn('   path on a persistent volume (e.g. DATA_FILE=/data/data.json).\n');
  }
}

let state;
let metadataEnriching = false;
async function saveState() { await storage.save(state); }

function todayLocal() {
  return new Date().toLocaleDateString('en-CA'); // YYYY-MM-DD in server-local TZ
}

// The organizer does not vote; every other club member is expected to.
function expectedVoterNames() {
  if (!members.length) return null;
  const others = members.filter(m => m !== state.organizer);
  return others.length ? others : members.slice(0, 1);
}

function expectedVoterCount() {
  const expected = expectedVoterNames();
  return expected ? expected.length : state.expectedVoters;
}

function voterNamesNow() {
  const names = Object.keys(state.votes);
  const expected = expectedVoterNames();
  return expected ? names.filter(n => expected.includes(n)) : names;
}

// Count only votes from eligible voters so duplicate/stale names can't make
// the round look finished while somebody still has to vote.
function allVotedNow() {
  if (state.phase !== 'voting') return false;
  const expected = expectedVoterNames();
  if (expected) return expected.every(n => state.votes[n] !== undefined);
  return state.expectedVoters > 0 && Object.keys(state.votes).length >= state.expectedVoters;
}

// ── Book lookup ────────────────────────────────────────────────────────────

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'bookclub-app/1.0' } }, res => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => {
        try { resolve(JSON.parse(body)); }
        catch { reject(new Error('Invalid JSON')); }
      });
    }).on('error', reject);
  });
}

function fetchJsonWithRetry(url, { retries = 4, baseDelay = 800, timeout = 10000 } = {}) {
  const headers = { 'User-Agent': 'bookclub-app/1.0 (https://github.com/dries-hoste/bookclub)' };
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, value) => { if (settled) return; settled = true; fn(value); };
    const attempt = n => {
      const req = https.get(url, { headers, timeout }, res => {
        let body = '';
        res.on('data', c => body += c);
        res.on('end', () => {
          const status = res.statusCode || 0;
          if ((status === 429 || status >= 500) && n < retries) {
            const retryAfter = parseInt(res.headers['retry-after'] || '0', 10);
            const delay = Math.max(baseDelay * Math.pow(2, n), retryAfter * 1000);
            setTimeout(() => attempt(n + 1), delay);
            return;
          }
          try { done(resolve, JSON.parse(body)); }
          catch { done(reject, new Error(`Invalid JSON (${status})`)); }
        });
      });
      req.on('timeout', () => req.destroy(new Error('Request timeout')));
      req.on('error', err => {
        if (n < retries) setTimeout(() => attempt(n + 1), baseDelay * Math.pow(2, n));
        else done(reject, err);
      });
    };
    attempt(0);
  });
}

async function fetchOpenLibrary(title, author) {
  const params = new URLSearchParams({ title, limit: '3' });
  if (author) params.set('author', author);
  const search = await fetchJson(`https://openlibrary.org/search.json?${params}`);
  const doc = search.docs?.[0];
  if (!doc) return null;

  let description = null;
  if (doc.key) {
    try {
      const work = await fetchJson(`https://openlibrary.org${doc.key}.json`);
      const desc = work.description;
      description = desc ? (typeof desc === 'string' ? desc : desc.value || null) : null;
    } catch {}
  }

  return {
    title: doc.title,
    author: doc.author_name?.[0] || '',
    pageCount: doc.number_of_pages_median || null,
    coverUrl: doc.cover_i ? `https://covers.openlibrary.org/b/id/${doc.cover_i}-M.jpg` : null,
    description,
    publicationYear: doc.first_publish_year || null,
    originalLanguage: null,
    authorNationality: null,
    authorGender: null,
  };
}

function googleBooksSearch(title, author, langRestrict) {
  const parts = [`intitle:${title}`, author ? `inauthor:${author}` : ''].filter(Boolean);
  const q = encodeURIComponent(parts.join(' '));
  const apiKey = process.env.GOOGLE_BOOKS_API_KEY ? `&key=${process.env.GOOGLE_BOOKS_API_KEY}` : '';
  const lang = langRestrict ? `&langRestrict=${langRestrict}` : '';
  return fetchJson(`https://www.googleapis.com/books/v1/volumes?q=${q}&maxResults=10&printType=books${lang}${apiKey}`);
}

const LANGUAGE_NAMES = {
  en: 'Engels', nl: 'Nederlands', fr: 'Frans', de: 'Duits', es: 'Spaans',
  it: 'Italiaans', pt: 'Portugees', ja: 'Japans', zh: 'Chinees', ru: 'Russisch',
  ar: 'Arabisch', ko: 'Koreaans', sv: 'Zweeds', no: 'Noors', nb: 'Noors',
  nn: 'Noors', da: 'Deens', fi: 'Fins', pl: 'Pools', cs: 'Tsjechisch',
  tr: 'Turks', el: 'Grieks', he: 'Hebreeuws', hi: 'Hindi', id: 'Indonesisch',
  ro: 'Roemeens', hu: 'Hongaars', uk: 'Oekraïens', vi: 'Vietnamees', th: 'Thai',
  ca: 'Catalaans', sl: 'Sloveens', sk: 'Slowaaks', hr: 'Kroatisch', sr: 'Servisch',
  bg: 'Bulgaars', lt: 'Litouws', lv: 'Lets', et: 'Ests', is: 'IJslands',
  fa: 'Perzisch', ur: 'Urdu', bn: 'Bengaals', ta: 'Tamil', af: 'Afrikaans',
  sw: 'Swahili', la: 'Latijn', ga: 'Iers', cy: 'Welsh', eu: 'Baskisch',
};

function languageDisplayName(code) {
  if (!code) return null;
  const c = String(code).trim().toLowerCase();
  return LANGUAGE_NAMES[c] || c.toUpperCase();
}

function parsePublicationYear(value) {
  const m = String(value || '').match(/\b(1[0-9]{3}|20[0-9]{2}|2100)\b/);
  return m ? parseInt(m[0], 10) : null;
}

function earliestYearFromGoogleItems(items, title, author) {
  const norm = s => (s || '').toLowerCase().trim();
  const wantTitle = norm(title);
  const wantAuthor = norm(author);
  const relevant = (items || []).filter(it => {
    const vi = it.volumeInfo || {};
    const t = norm(vi.title);
    const a = norm(vi.authors?.[0]);
    const titleMatch = t && (t === wantTitle || t.includes(wantTitle) || wantTitle.includes(t));
    const authorMatch = wantAuthor ? a && (a.includes(wantAuthor) || wantAuthor.includes(a)) : true;
    return titleMatch && authorMatch;
  });
  const pool = relevant.length ? relevant : (items || []);
  const years = pool.map(it => parsePublicationYear(it.volumeInfo?.publishedDate)).filter(Boolean);
  return years.length ? Math.min(...years) : null;
}

async function fetchOpenLibraryFirstYear(title, author) {
  try {
    const params = new URLSearchParams({ title, limit: '3' });
    if (author) params.set('author', author);
    const search = await fetchJson(`https://openlibrary.org/search.json?${params}`);
    const doc = search.docs?.[0];
    const year = parsePublicationYear(doc?.first_publish_year);
    return year || null;
  } catch {
    return null;
  }
}

function cleanGenres(value) {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? [value] : [];
  const split = raw.flatMap(s => String(s).split(/[/,;]/).map(part => part.trim()).filter(Boolean));
  const seen = new Set();
  const out = [];
  split.forEach(genre => {
    const key = genre.toLowerCase();
    if (key === 'general' || seen.has(key)) return;
    seen.add(key);
    out.push(genre);
  });
  return out.slice(0, 30);
}

function cleanPublicationYear(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) && n > 0 && n <= 3000 ? Math.trunc(n) : null;
}

function cleanAuthorGender(value) {
  const v = String(value || '').trim().toLowerCase();
  return ['male', 'female', 'non-binary', 'other'].includes(v) ? v : '';
}

function cleanHistoryBook(book) {
  return {
    title: book.title.trim(),
    author: (book.author || '').trim(),
    pageCount: book.pageCount || null,
    coverUrl: book.coverUrl || null,
    genres: cleanGenres(book.genres),
    publicationYear: cleanPublicationYear(book.publicationYear),
    originalLanguage: (book.originalLanguage || '').trim(),
    authorNationality: (book.authorNationality || '').trim(),
    authorGender: cleanAuthorGender(book.authorGender),
  };
}

const authorMetaCache = new Map();

const NATIONALITY_ADJECTIVES = [
  ['american', 'US'], ['british', 'GB'], ['english', 'GB'], ['scottish', 'GB'],
  ['welsh', 'GB'], ['irish', 'IE'], ['dutch', 'NL'], ['belgian', 'BE'],
  ['french', 'FR'], ['german', 'DE'], ['spanish', 'ES'], ['italian', 'IT'],
  ['portuguese', 'PT'], ['swedish', 'SE'], ['norwegian', 'NO'], ['danish', 'DK'],
  ['finnish', 'FI'], ['icelandic', 'IS'], ['polish', 'PL'], ['russian', 'RU'],
  ['ukrainian', 'UA'], ['czech', 'CZ'], ['turkish', 'TR'], ['greek', 'GR'],
  ['swiss', 'CH'], ['austrian', 'AT'], ['canadian', 'CA'], ['australian', 'AU'],
  ['new zealand', 'NZ'], ['japanese', 'JP'], ['chinese', 'CN'], ['korean', 'KR'],
  ['indian', 'IN'], ['nigerian', 'NG'], ['ghanaian', 'GH'], ['south african', 'ZA'],
  ['brazilian', 'BR'], ['mexican', 'MX'], ['argentine', 'AR'], ['argentinian', 'AR'],
  ['colombian', 'CO'], ['chilean', 'CL'], ['peruvian', 'PE'], ['israeli', 'IL'],
  ['lebanese', 'LB'], ['egyptian', 'EG'], ['moroccan', 'MA'], ['kenyan', 'KE'],
  ['ethiopian', 'ET'], ['indonesian', 'ID'], ['filipino', 'PH'], ['vietnamese', 'VN'],
  ['thai', 'TH'], ['pakistani', 'PK'], ['bangladeshi', 'BD'],
];

function countryFromDescription(description) {
  const text = ` ${String(description || '').toLowerCase()} `;
  if (!text.trim()) return null;
  for (const [adj, code] of NATIONALITY_ADJECTIVES) {
    if (text.includes(` ${adj} `)) return code;
  }
  return null;
}

async function fetchWikidataAuthor(author) {
  const key = (author || '').trim().toLowerCase();
  if (!key) return {};
  if (authorMetaCache.has(key)) return authorMetaCache.get(key);
  const result = {};
  let cacheable = false;
  try {
    const search = await fetchJsonWithRetry(`https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(author)}&language=en&uselang=en&format=json&limit=5&type=item`);
    cacheable = true;
    const candidates = search.search || [];
    const norm = s => (s || '').toLowerCase().trim();
    const writerRe = /(writer|author|novelist|poet|essayist|journalist|playwright|screenwriter|schrijver|auteur|dichter|romanschrijver)/i;
    const pick = candidates.find(c => norm(c.label) === key && writerRe.test(c.description || ''))
      || candidates.find(c => norm(c.label) === key)
      || candidates.find(c => writerRe.test(c.description || ''))
      || candidates[0];
    if (pick) {
      const ent = await fetchJsonWithRetry(`https://www.wikidata.org/w/api.php?action=wbgetentities&ids=${pick.id}&props=claims|descriptions&languages=en|nl&format=json`);
      const entity = ent.entities?.[pick.id] || {};
      const claims = entity.claims || {};
      const claimIds = prop => (claims[prop] || []).map(c => c.mainsnak?.datavalue?.value?.id).filter(Boolean);
      const genderId = claimIds('P21')[0];
      const countryIds = claimIds('P27');
      const refIds = [...new Set([genderId, ...countryIds].filter(Boolean))];
      if (refIds.length) {
        const refs = await fetchJsonWithRetry(`https://www.wikidata.org/w/api.php?action=wbgetentities&ids=${refIds.join('|')}&props=labels|claims&languages=en|nl&format=json`);
        if (genderId) {
          if (genderId === 'Q6581097') result.authorGender = 'male';
          else if (genderId === 'Q6581072') result.authorGender = 'female';
          else if (genderId === 'Q48270') result.authorGender = 'non-binary';
          else {
            const ge = refs.entities?.[genderId];
            if (ge?.labels?.en?.value || ge?.labels?.nl?.value) result.authorGender = 'other';
          }
        }
        for (const cid of countryIds) {
          const ce = refs.entities?.[cid];
          if (!ce) continue;
          const code = ce.claims?.P297?.[0]?.mainsnak?.datavalue?.value;
          if (typeof code === 'string' && /^[A-Za-z]{2}$/.test(code)) {
            result.authorNationality = code.toUpperCase();
            break;
          }
          const label = ce.labels?.nl?.value || ce.labels?.en?.value;
          if (label) {
            result.authorNationality = label;
            break;
          }
        }
      }
      if (!result.authorNationality) {
        const description = entity.descriptions?.en?.value || entity.descriptions?.nl?.value || pick.description || '';
        const guessed = countryFromDescription(description);
        if (guessed) result.authorNationality = guessed;
      }
    }
  } catch {}
  if (cacheable) authorMetaCache.set(key, result);
  return result;
}

async function enrichAuthorMetadata(results) {
  const authors = [...new Set((results || []).map(r => r.author).filter(Boolean))];
  if (!authors.length) return;
  const metas = new Map();
  await Promise.allSettled(authors.map(async name => {
    metas.set(name, await fetchWikidataAuthor(name));
  }));
  (results || []).forEach(r => {
    const meta = metas.get(r.author);
    if (!meta) return;
    if (!r.authorNationality && meta.authorNationality) r.authorNationality = meta.authorNationality;
    if (!r.authorGender && meta.authorGender) r.authorGender = meta.authorGender;
  });
}

async function mapLimit(items, limit, fn) {
  let idx = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) {
      const item = items[idx++];
      try { await fn(item); } catch {}
    }
  });
  await Promise.all(workers);
}

async function fetchGoogleBookMeta(title, author) {
  try {
    const [data, olYear] = await Promise.all([
      googleBooksSearch(title, author).catch(() => null),
      fetchOpenLibraryFirstYear(title, author),
    ]);
    const items = data?.items || [];
    const norm = s => (s || '').toLowerCase().trim();
    const wantTitle = norm(title);
    const wantAuthor = norm(author);
    const scored = items
      .filter(it => it.volumeInfo?.language || it.volumeInfo?.publishedDate)
      .map(it => {
        const vi = it.volumeInfo || {};
        const t = norm(vi.title);
        const a = norm(vi.authors?.[0]);
        let score = 0;
        if (t === wantTitle) score += 100;
        else if (t.startsWith(wantTitle) || t.includes(wantTitle)) score += 30;
        if (wantAuthor && a.includes(wantAuthor)) score += 20;
        const lang = (vi.language || '').toLowerCase();
        if (lang === 'en' || lang === 'nl') score += 10;
        return { vi, score };
      })
      .sort((a, b) => b.score - a.score);
    const best = scored[0]?.vi;
    const googleYear = earliestYearFromGoogleItems(items, title, author);
    const years = [googleYear, olYear].filter(Boolean);
    if (!best && !years.length) return {};
    return {
      originalLanguage: best ? languageDisplayName(best.language) : null,
      publicationYear: years.length ? Math.min(...years) : null,
    };
  } catch {
    return {};
  }
}

async function enrichMissingHistoryMetadata() {
  const history = state.history || [];
  const replaceYears = !state.publicationYearsMigrated;
  const authorEntries = history.filter(e => e.book && (!e.book.authorNationality || !e.book.authorGender));
  const bookMetaEntries = history.filter(e => e.book && e.book.title && (
    replaceYears || !e.book.originalLanguage || !e.book.publicationYear
  ));
  if (!authorEntries.length && !bookMetaEntries.length && !replaceYears) return;

  console.log(`Metadata enrichment: filling metadata for ${Math.max(authorEntries.length, bookMetaEntries.length)} history entries...`);

  const authorNames = [...new Set(authorEntries.map(e => (e.book.author || '').trim()).filter(Boolean))];
  const authorMetas = new Map();
  await mapLimit(authorNames, 2, async author => {
    authorMetas.set(author, await fetchWikidataAuthor(author));
  });

  const bookMetaToFind = new Map();
  bookMetaEntries.forEach(e => {
    const key = `${e.book.title.trim().toLowerCase()}|${(e.book.author || '').trim().toLowerCase()}`;
    if (!bookMetaToFind.has(key)) {
      bookMetaToFind.set(key, { title: e.book.title.trim(), author: (e.book.author || '').trim() });
    }
  });
  const bookMetaResults = new Map();
  await mapLimit([...bookMetaToFind.entries()], 3, async ([key, book]) => {
    bookMetaResults.set(key, await fetchGoogleBookMeta(book.title, book.author));
  });

  let changed = replaceYears;
  authorEntries.forEach(e => {
    const b = e.book;
    const meta = authorMetas.get((b.author || '').trim()) || {};
    if (!b.authorNationality && meta.authorNationality) {
      b.authorNationality = meta.authorNationality;
      changed = true;
    }
    if (!b.authorGender && meta.authorGender) {
      b.authorGender = meta.authorGender;
      changed = true;
    }
  });
  bookMetaEntries.forEach(e => {
    const b = e.book;
    const key = `${b.title.trim().toLowerCase()}|${(b.author || '').trim().toLowerCase()}`;
    const bookMeta = bookMetaResults.get(key) || {};
    if (!b.originalLanguage && bookMeta.originalLanguage) {
      b.originalLanguage = bookMeta.originalLanguage;
      changed = true;
    }
    if (bookMeta.publicationYear && (replaceYears || !b.publicationYear) && b.publicationYear !== bookMeta.publicationYear) {
      b.publicationYear = bookMeta.publicationYear;
      changed = true;
    }
  });

  if (replaceYears) state.publicationYearsMigrated = true;
  if (changed) {
    await saveState();
    console.log('Metadata enrichment: saved updated history metadata.');
  }
}

// Lightweight language check for description text. Metadata language can be
// misleading (e.g. an English blurb on a foreign-language edition), so look
// at the text itself first and fall back to the edition language.
function detectTextLanguage(text) {
  if (!text) return null;
  const sample = ` ${String(text).toLowerCase().slice(0, 1200)} `;
  const nlWords = [' het ', ' een ', ' van ', ' dat ', ' niet ', ' zijn ', ' voor ', ' met ', ' werd ', ' wordt ', ' naar ', ' door ', ' over ', ' maar ', ' ook ', ' als ', ' hij ', ' zij ', ' deze ', ' dit ', ' uit ', ' bij ', ' zich ', ' heeft ', ' hebben ', ' kan ', ' om ', ' te '];
  const enWords = [' the ', ' and ', ' of ', ' to ', ' in ', ' is ', ' that ', ' with ', ' for ', ' as ', ' by ', ' this ', ' from ', ' his ', ' her ', ' it ', ' was ', ' are ', ' be ', ' an ', ' on ', ' at ', ' or ', ' he ', ' she ', ' they ', ' their ', ' have ', ' has ', ' not ', ' but ', ' which ', ' when ', ' what ', ' who '];
  let nl = 0, en = 0;
  nlWords.forEach(w => { if (sample.includes(w)) nl++; });
  enWords.forEach(w => { if (sample.includes(w)) en++; });
  if (nl === en) return null;
  return nl > en ? 'nl' : 'en';
}

function normalizeDescriptionLang(metaLang, text) {
  const detected = detectTextLanguage(text);
  if (detected) return detected;
  const lang = (metaLang || '').toLowerCase();
  if (lang === 'nl' || lang === 'dut' || lang === 'nld') return 'nl';
  if (lang === 'en' || lang === 'eng') return 'en';
  return 'other';
}

function languageRank(lang) {
  return lang === 'nl' ? 0 : lang === 'en' ? 1 : 2;
}

// Pick a description, preferring Dutch, then English, then any other language.
async function resolveDescription(title, author, items) {
  const candidates = [];
  const addCandidate = (text, metaLang) => {
    if (text) candidates.push({ text, lang: normalizeDescriptionLang(metaLang, text) });
  };
  (items || []).forEach(it => {
    const vi = it.volumeInfo || {};
    addCandidate(vi.description, vi.language);
  });

  const hasLang = lang => candidates.some(c => c.lang === lang);
  const tasks = [];
  if (!hasLang('nl')) {
    tasks.push(googleBooksSearch(title, author, 'nl').then(data => {
      (data.items || []).forEach(it => {
        const vi = it.volumeInfo || {};
        addCandidate(vi.description, vi.language);
      });
    }).catch(() => {}));
    if (!hasLang('en')) {
      tasks.push(googleBooksSearch(title, author, 'en').then(data => {
        (data.items || []).forEach(it => {
          const vi = it.volumeInfo || {};
          addCandidate(vi.description, vi.language);
        });
      }).catch(() => {}));
    }
  }
  await Promise.allSettled(tasks);

  if (!candidates.some(c => c.lang === 'nl' || c.lang === 'en')) {
    try {
      const ol = await fetchOpenLibrary(title, author);
      if (ol?.description) addCandidate(ol.description, null);
    } catch {}
  }

  if (!candidates.length) return null;
  candidates.sort((a, b) => languageRank(a.lang) - languageRank(b.lang));
  return candidates[0].text;
}

app.get('/api/me', (req, res) => {
  res.json({ name: req.auth.user });
});

// ── Wrapped (private per member) ───────────────────────────────────────────

function wrappedAverage(values) {
  const nums = values.filter(v => Number.isFinite(v));
  return nums.length ? nums.reduce((a, b) => a + b, 0) / nums.length : null;
}

function wrappedRound(value, digits = 2) {
  if (value == null || !Number.isFinite(value)) return null;
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function historyEntryYear(entry) {
  const m = String(entry?.date || '').match(/^(\d{4})/);
  return m ? Number(m[1]) : null;
}

function wrappedStyleLabel(myAvg, clubAvg, ratedCount) {
  if (!ratedCount) return 'Nog niet aan het beoordelen';
  if (myAvg == null || clubAvg == null) return 'Eigen smaak';
  const diff = myAvg - clubAvg;
  if (diff >= 0.4) return 'De gulle gever';
  if (diff >= 0.15) return 'Iets milder dan de rest';
  if (diff <= -0.4) return 'De strenge criticus';
  if (diff <= -0.15) return 'Iets kritischer dan de rest';
  return 'De consensuszoeker';
}

function wrappedDataForUser(user, requestedYear) {
  const finished = sortHistoryForDisplay(state.history || []).slice(1);
  const availableYears = [...new Set(finished.map(historyEntryYear).filter(Boolean))].sort((a, b) => b - a);
  const latestYear = availableYears[0] || new Date().getFullYear();
  const requested = Number(requestedYear);
  const year = availableYears.includes(requested) ? requested : latestYear;
  const previousYears = availableYears.filter(y => y < year);

  const yearBooks = finished.filter(e => historyEntryYear(e) === year);
  const positiveRating = value => {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? n : null;
  };
  const myRating = entry => positiveRating(entry?.ratings?.[user]);
  const ratingsFrom = (entry, excludeUser) => Object.entries(entry?.ratings || {})
    .filter(([name]) => name !== excludeUser)
    .map(([, value]) => positiveRating(value))
    .filter(v => v != null);

  const myRated = yearBooks
    .map(entry => ({ entry, rating: myRating(entry) }))
    .filter(item => item.rating != null);
  const myRatings = myRated.map(item => item.rating);
  const myAvg = wrappedAverage(myRatings);

  const othersRatings = [];
  yearBooks.forEach(entry => othersRatings.push(...ratingsFrom(entry, user)));
  const clubAvg = wrappedAverage(othersRatings);
  const difference = myAvg != null && clubAvg != null ? myAvg - clubAvg : null;

  const ratingValues = new Map();
  myRatings.forEach(r => ratingValues.set(r, (ratingValues.get(r) || 0) + 1));
  const mostCommon = [...ratingValues.entries()]
    .sort((a, b) => b[1] - a[1] || b[0] - a[0])[0]?.[0] ?? null;

  let highest = null;
  let lowest = null;
  myRated.forEach(({ entry, rating }) => {
    const item = { title: entry.book?.title || '', author: entry.book?.author || '', rating };
    if (!highest || rating > highest.rating) highest = item;
    if (!lowest || rating < lowest.rating) lowest = item;
  });

  let outlier = null;
  myRated.forEach(({ entry, rating }) => {
    const others = ratingsFrom(entry, user);
    if (!others.length) return;
    const othersAvg = wrappedAverage(others);
    const diff = rating - othersAvg;
    if (!outlier || Math.abs(diff) > Math.abs(outlier.diff)) {
      outlier = {
        title: entry.book?.title || '',
        author: entry.book?.author || '',
        rating,
        othersAverage: wrappedRound(othersAvg),
        diff: wrappedRound(diff),
      };
    }
  });

  // Compare with every member who rated at least one book this year.
  const memberRatings = new Map();
  yearBooks.forEach(entry => {
    Object.entries(entry.ratings || {}).forEach(([name, value]) => {
      const rating = positiveRating(value);
      if (rating == null) return;
      if (!memberRatings.has(name)) memberRatings.set(name, []);
      memberRatings.get(name).push(rating);
    });
  });
  const rankedMembers = [...memberRatings.entries()]
    .map(([name, values]) => ({ name, average: wrappedAverage(values), count: values.length }))
    .sort((a, b) => b.average - a.average || a.name.localeCompare(b.name));
  const myRankIdx = rankedMembers.findIndex(m => m.name === user);

  const likes = [];
  if (myRated.length) {
    for (const member of rankedMembers) {
      if (member.name === user) continue;
      const diffs = [];
      yearBooks.forEach(entry => {
        const mine = myRating(entry);
        if (mine == null) return;
        const theirs = positiveRating(entry.ratings?.[member.name]);
        if (theirs == null) return;
        diffs.push(Math.abs(mine - theirs));
      });
      if (!diffs.length) continue;
      const mae = wrappedAverage(diffs);
      likes.push({
        name: member.name,
        similarity: Math.max(0, Math.round((1 - mae / 5) * 100)),
        overlap: diffs.length,
      });
    }
  }
  likes.sort((a, b) => b.similarity - a.similarity || a.name.localeCompare(b.name));

  // Picks-related stats are all-time and only shown in the latest/current Wrapped.
  const isLatestYear = year === latestYear;
  const picks = isLatestYear
    ? (state.history || []).filter(e => (e.organizer || '').trim() === user)
    : [];
  const pickBooks = picks.map(e => e.book || {});
  const pickPages = pickBooks
    .map(b => Number(b.pageCount))
    .filter(n => Number.isFinite(n) && n > 0);

  let longestPick = null;
  let shortestPick = null;
  picks.forEach(entry => {
    const pages = Number(entry.book?.pageCount);
    if (!Number.isFinite(pages) || pages <= 0) return;
    const item = { title: entry.book?.title || '', author: entry.book?.author || '', pages };
    if (!longestPick || pages > longestPick.pages) longestPick = item;
    if (!shortestPick || pages < shortestPick.pages) shortestPick = item;
  });

  const genreCounts = new Map();
  const nationalityCounts = new Map();
  pickBooks.forEach(book => {
    const seenGenres = new Set();
    (Array.isArray(book.genres) ? book.genres : []).forEach(raw => {
      const label = String(raw || '').trim();
      if (!label) return;
      const key = label.toLowerCase();
      if (seenGenres.has(key)) return;
      seenGenres.add(key);
      if (!genreCounts.has(key)) genreCounts.set(key, { label, count: 0 });
      genreCounts.get(key).count++;
    });
    const nationality = String(book.authorNationality || '').trim();
    if (nationality) {
      const key = /^[A-Za-z]{2}$/.test(nationality) ? nationality.toUpperCase() : nationality.toLowerCase();
      if (!nationalityCounts.has(key)) nationalityCounts.set(key, { label: /^[A-Za-z]{2}$/.test(nationality) ? nationality.toUpperCase() : nationality, count: 0 });
      nationalityCounts.get(key).count++;
    }
  });

  const pickRatingAvgs = picks
    .map(entry => {
      const vals = Object.entries(entry.ratings || {})
        .map(([, value]) => positiveRating(value))
        .filter(v => v != null);
      return vals.length ? wrappedAverage(vals) : null;
    })
    .filter(v => v != null);

  return {
    year,
    latestYear,
    isLatestYear,
    availableYears,
    previousYears,
    booksCount: yearBooks.length,
    ratings: {
      ratedCount: myRatings.length,
      average: wrappedRound(myAvg),
      clubAverage: wrappedRound(clubAvg),
      difference: wrappedRound(difference),
      mostCommon,
      styleLabel: wrappedStyleLabel(myAvg, clubAvg, myRatings.length),
      highest,
      lowest,
      outlier,
    },
    comparison: {
      rank: myRankIdx >= 0 ? { position: myRankIdx + 1, total: rankedMembers.length } : null,
      tasteTwin: likes[0] || null,
      ratingRival: likes.length > 1 ? likes[likes.length - 1] : null,
    },
    picks: {
      count: picks.length,
      averagePages: pickPages.length ? wrappedRound(wrappedAverage(pickPages), 1) : null,
      totalPages: pickPages.length ? pickPages.reduce((a, b) => a + b, 0) : 0,
      longest: longestPick,
      shortest: shortestPick,
      genres: [...genreCounts.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label, 'nl')),
      nationalities: [...nationalityCounts.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label)),
      averageClubRating: pickRatingAvgs.length ? wrappedRound(wrappedAverage(pickRatingAvgs)) : null,
    },
  };
}

app.get('/api/wrapped', (req, res) => {
  res.json(wrappedDataForUser(req.auth.user, req.query.year));
});

app.get('/api/lookup', async (req, res) => {
  const { title, author } = req.query;
  if (!title) return res.status(400).json({ error: 'Title required' });
  try {
    const data = await googleBooksSearch(title, author);

    if (data.items?.length) {
      const norm = s => (s || '').toLowerCase().trim();
      const wantTitle = norm(title);
      const wantAuthor = norm(author);

      // Relevance score for title/author match (used as a tiebreaker).
      const score = it => {
        const vi = it.volumeInfo || {};
        const t = norm(vi.title);
        const a = norm(vi.authors?.[0]);
        let s = 0;
        if (t === wantTitle) s += 100;
        else if (t.startsWith(wantTitle)) s += 50;
        else if (t.includes(wantTitle)) s += 25;
        if (wantAuthor && a.includes(wantAuthor)) s += 20;
        return s;
      };
      // Exact title match (case/space-insensitive). Highest priority: if the
      // user's title matches a result exactly, surface it first regardless of
      // pageCount/language. The loose `intitle:` query still finds it.
      const exactTitle = it => (norm(it.volumeInfo?.title) === wantTitle ? 1 : 0);
      const hasPages = it => (it.volumeInfo?.pageCount ? 1 : 0);

      // Prefer English/Dutch editions (readable for the bookclub) over other
      // languages, e.g. transliterated foreign editions that happen to be an
      // exact title match.
      const preferredLang = it => {
        const lang = (it.volumeInfo?.language || '').toLowerCase();
        return (lang === 'en' || lang === 'nl') ? 1 : 0;
      };

      // Rank by: exact title match; then edition has a pageCount; then an
      // English/Dutch edition; then partial title/author relevance; then
      // stable volume id. Google's ordering isn't stable across calls, so we
      // return the top few and let the user pick.
      const ranked = data.items
        .slice()
        .sort((x, y) =>
          exactTitle(y) - exactTitle(x) ||
          hasPages(y) - hasPages(x) ||
          preferredLang(y) - preferredLang(x) ||
          score(y) - score(x) ||
          (x.id < y.id ? -1 : 1)
        );

      const earliestYear = earliestYearFromGoogleItems(data.items, title, author);
      const results = ranked.slice(0, 5).map(it => {
        const vi = it.volumeInfo || {};
        return {
          title: vi.title,
          author: vi.authors?.[0] || '',
          pageCount: vi.pageCount || null,
          coverUrl: vi.imageLinks?.thumbnail?.replace('http:', 'https:') || null,
          description: vi.description || null,
          publicationYear: earliestYear,
          originalLanguage: languageDisplayName(vi.language),
          authorNationality: null,
          authorGender: null,
        };
      });

      // Top-level fields describe the best match (used by the book-detail
      // modal); `results` carries the choices for the lookup picker.
      const best = results[0];
      const [, description] = await Promise.all([
        enrichAuthorMetadata(results),
        resolveDescription(best.title, best.author, data.items),
      ]);
      if (results[0]) results[0].description = description;
      return res.json({ found: true, ...best, description, results });
    }

    // Google Books found nothing — fall back to Open Library entirely
    const ol = await fetchOpenLibrary(title, author);
    if (!ol) return res.json({ found: false });
    await enrichAuthorMetadata([ol]);
    return res.json({ found: true, ...ol, results: [ol] });
  } catch (e) {
    console.error('Lookup error:', e.message);
    res.status(500).json({ error: 'Lookup failed' });
  }
});

// ── API ───────────────────────────────────────────────────────────────────

app.get('/api/state', (req, res) => {
  const voterNames = voterNamesNow();
  const voteCount  = voterNames.length;
  const allVoted   = allVotedNow();

  const alreadyReadCounts = {};
  const alreadyReadNames  = {};
  state.books.forEach(b => { alreadyReadCounts[b.title] = 0; alreadyReadNames[b.title] = []; });
  Object.entries(state.alreadyRead || {}).forEach(([name, titles]) => {
    titles.forEach(title => {
      if (alreadyReadCounts[title] !== undefined) {
        alreadyReadCounts[title]++;
        alreadyReadNames[title].push(name);
      }
    });
  });

  const me = req.auth?.user;
  const myVote = me && state.votes[me] ? state.votes[me] : null;
  const myAlreadyRead = me && state.alreadyRead[me] ? state.alreadyRead[me] : [];

  const response = { phase: state.phase, books: state.books, expectedVoters: expectedVoterCount(), voteCount, voterNames, allVoted, alreadyReadCounts, alreadyReadNames, organizer: state.organizer || null, wishlist: state.wishlist || [], history: state.history || [], ranking: state.ranking || [], lastWheel: state.lastWheel || null, members, tieResolved: state.tieResolved, chosenBook: state.chosenBook, concludedAt: state.concludedAt, meeting: state.meeting || null, myVote, myAlreadyRead, revealed: !!state.revealed, metadataEnriching };

  if (allVoted && state.revealed) {
    const voteCounts = {};
    state.books.forEach(b => { voteCounts[b.title] = 0; });
    voterNamesNow().forEach(n => { const t = state.votes[n]; voteCounts[t] = (voteCounts[t] || 0) + 1; });
    response.voteCounts  = voteCounts;
    response.voteDetails = state.votes;
  }

  res.json(response);
});

function cleanBooks(books) {
  return books
    .filter(b => b?.title?.trim())
    .map(b => ({ title: b.title.trim(), author: (b.author || '').trim(), pageCount: b.pageCount || null, coverUrl: b.coverUrl || null }));
}

app.post('/api/setup', async (req, res) => {
  const { books } = req.body;
  if (!Array.isArray(books) || books.length < 2) return res.status(400).json({ error: 'Please provide at least 2 books.' });
  const clean = cleanBooks(books);
  if (clean.length < 2) return res.status(400).json({ error: 'Please provide at least 2 valid book titles.' });
  const expectedVoters = Math.max(1, members.length - 1);
  state = { books: clean, expectedVoters, votes: {}, alreadyRead: {}, phase: 'voting', organizer: state.organizer, wishlist: state.wishlist, history: state.history || [], ranking: state.ranking || [], lastWheel: state.lastWheel || null, publicationYearsMigrated: state.publicationYearsMigrated || false, concludedAt: null, tieResolved: false, chosenBook: null, revealed: false };
  await saveState();
  res.json({ success: true });
});

app.post('/api/edit-books', async (req, res) => {
  const { books } = req.body;
  if (!Array.isArray(books) || books.length < 2) return res.status(400).json({ error: 'Please provide at least 2 books.' });
  const clean = cleanBooks(books);
  if (clean.length < 2) return res.status(400).json({ error: 'Please provide at least 2 valid book titles.' });
  state.books = clean;
  state.votes = {};
  state.alreadyRead = {};
  state.revealed = false;
  await saveState();
  res.json({ success: true });
});

app.post('/api/vote', async (req, res) => {
  const { bookTitle, alreadyRead } = req.body;
  if (!bookTitle)     return res.status(400).json({ error: 'Please select a book.' });
  if (state.phase !== 'voting') return res.status(400).json({ error: 'Voting is not open.' });

  const normalizedName = req.auth.user;
  if (allVotedNow()) return res.status(400).json({ error: 'Voting is closed — everyone has voted.' });
  if (!state.books.some(b => b.title === bookTitle)) return res.status(400).json({ error: 'Invalid book selection.' });

  state.votes[normalizedName] = bookTitle;
  if (Array.isArray(alreadyRead)) {
    const valid = alreadyRead.filter(t => state.books.some(b => b.title === t));
    if (valid.length > 0) state.alreadyRead[normalizedName] = valid;
    else delete state.alreadyRead[normalizedName];
  }

  const allVoted = allVotedNow();

  await saveState();
  res.json({ success: true, allVoted });
});

app.post('/api/report-read', async (req, res) => {
  const { alreadyRead } = req.body;
  if (state.phase !== 'voting') return res.status(400).json({ error: 'Voting is not open.' });
  if (!Array.isArray(alreadyRead)) return res.status(400).json({ error: 'Invalid selection.' });

  if (allVotedNow()) return res.status(400).json({ error: 'Voting is closed — everyone has voted.' });

  const normalizedName = req.auth.user;
  const valid = alreadyRead.filter(t => state.books.some(b => b.title === t));
  if (valid.length > 0) state.alreadyRead[normalizedName] = valid;
  else delete state.alreadyRead[normalizedName];
  await saveState();
  res.json({ success: true });
});

app.post('/api/reveal', async (req, res) => {
  if (req.auth.user !== state.organizer) return res.status(403).json({ error: 'Alleen de organisator kan het resultaat onthullen.' });
  if (state.phase !== 'voting') return res.status(400).json({ error: 'Voting is not open.' });
  if (!allVotedNow()) {
    return res.status(400).json({ error: 'Nog niet iedereen heeft gestemd.' });
  }
  const voteCounts = {};
  state.books.forEach(b => { voteCounts[b.title] = 0; });
  voterNamesNow().forEach(n => { const t = state.votes[n]; voteCounts[t] = (voteCounts[t] || 0) + 1; });
  const maxVotes = Math.max(...Object.values(voteCounts));
  const winners = state.books.filter(b => voteCounts[b.title] === maxVotes);
  winners.forEach(winner => {
    if (!state.wishlist.some(w => w.title === winner.title)) {
      state.wishlist.push({ title: winner.title, author: winner.author, pageCount: winner.pageCount, coverUrl: winner.coverUrl, addedBy: null, fromVote: true });
    }
  });
  state.concludedAt = new Date().toISOString().split('T')[0];
  const beforeRanking = eligibleHistoryIdsFor(state.history);
  if (winners.length === 1) {
    if (!state.history) state.history = [];
    const winner = winners[0];
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    state.history.push({ id, date: state.concludedAt, organizer: state.organizer || '', book: { title: winner.title, author: winner.author, pageCount: winner.pageCount, coverUrl: winner.coverUrl } });
  }
  syncRankingFor(state, beforeRanking);

  state.revealed = true;
  await saveState();
  res.json({ success: true });
});

app.delete('/api/wishlist', async (req, res) => {
  const title = req.query.title;
  if (!title) return res.status(400).json({ error: 'Title required.' });
  const before = state.wishlist.length;
  state.wishlist = state.wishlist.filter(w => w.title !== title);
  if (state.wishlist.length === before) return res.status(404).json({ error: 'Not found.' });
  await saveState();
  res.json({ success: true });
});

app.post('/api/wishlist', async (req, res) => {
  const { title, author, pageCount, coverUrl } = req.body;
  if (!title?.trim()) return res.status(400).json({ error: 'Please enter a title.' });
  if (state.wishlist.some(w => w.title.toLowerCase() === title.trim().toLowerCase())) {
    return res.status(409).json({ error: 'This book is already on the wishlist.' });
  }
  state.wishlist.push({ title: title.trim(), author: (author || '').trim(), pageCount: pageCount || null, coverUrl: coverUrl || null, addedBy: req.auth.user, fromVote: false });
  await saveState();
  res.json({ success: true });
});

app.post('/api/resolve-tie', async (req, res) => {
  if (req.auth.user !== state.organizer) return res.status(403).json({ error: 'Alleen de organisator kan een gelijkspel oplossen.' });
  const { bookTitle } = req.body;
  if (!bookTitle) return res.status(400).json({ error: 'Boektitel vereist.' });

  const voteCounts = {};
  state.books.forEach(b => { voteCounts[b.title] = 0; });
  voterNamesNow().forEach(n => { const t = state.votes[n]; voteCounts[t] = (voteCounts[t] || 0) + 1; });
  const maxVotes = Math.max(...Object.values(voteCounts));
  const tiedBooks = state.books.filter(b => voteCounts[b.title] === maxVotes);

  if (tiedBooks.length <= 1) return res.status(400).json({ error: 'Er is geen gelijkspel.' });
  const chosen = tiedBooks.find(b => b.title === bookTitle);
  if (!chosen) return res.status(400).json({ error: 'Ongeldig boek.' });

  state.tieResolved = true;
  state.chosenBook = { title: chosen.title, author: chosen.author, pageCount: chosen.pageCount, coverUrl: chosen.coverUrl };
  const beforeRanking = eligibleHistoryIdsFor(state.history);
  if (!state.history) state.history = [];
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  state.history.push({ id, date: state.concludedAt || new Date().toISOString().split('T')[0], organizer: state.organizer || '', book: state.chosenBook });
  syncRankingFor(state, beforeRanking);
  await saveState();
  res.json({ success: true });
});

app.post('/api/history', async (req, res) => {
  const { date, organizer, book } = req.body;
  if (!date) return res.status(400).json({ error: 'Date is required.' });
  if (!organizer?.trim()) return res.status(400).json({ error: 'Organizer is required.' });
  if (!book?.title?.trim()) return res.status(400).json({ error: 'Book title is required.' });
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const entry = { id, date, organizer: organizer.trim(), book: cleanHistoryBook(book) };
  if (!state.history) state.history = [];
  const beforeRanking = eligibleHistoryIdsFor(state.history);
  state.history.push(entry);
  syncRankingFor(state, beforeRanking);
  await saveState();
  res.json({ success: true, entry });
});

app.put('/api/history/:id', async (req, res) => {
  const { id } = req.params;
  const { date, organizer, book } = req.body;
  if (!state.history) return res.status(404).json({ error: 'Not found.' });
  const idx = state.history.findIndex(h => h.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Not found.' });
  if (!date) return res.status(400).json({ error: 'Date is required.' });
  if (!organizer?.trim()) return res.status(400).json({ error: 'Organizer is required.' });
  if (!book?.title?.trim()) return res.status(400).json({ error: 'Book title is required.' });
  const existingRatings = state.history[idx].ratings || {};
  const beforeRanking = eligibleHistoryIdsFor(state.history);
  state.history[idx] = { id, date, organizer: organizer.trim(), book: cleanHistoryBook(book), ratings: existingRatings };
  syncRankingFor(state, beforeRanking);
  await saveState();
  res.json({ success: true });
});

app.delete('/api/history/:id', async (req, res) => {
  const { id } = req.params;
  if (!state.history) return res.status(404).json({ error: 'Not found.' });
  const before = state.history.length;
  const beforeRanking = eligibleHistoryIdsFor(state.history);
  state.history = state.history.filter(h => h.id !== id);
  if (state.history.length === before) return res.status(404).json({ error: 'Not found.' });
  syncRankingFor(state, beforeRanking);
  await saveState();
  res.json({ success: true });
});

app.put('/api/ranking', async (req, res) => {
  const { order } = req.body;
  if (!Array.isArray(order)) return res.status(400).json({ error: 'Ongeldige volgorde.' });
  const eligible = eligibleHistoryIdsFor(state.history);
  const eligibleSet = new Set(eligible);
  const cleaned = [];
  order.forEach(id => {
    if (typeof id === 'string' && eligibleSet.has(id) && !cleaned.includes(id)) cleaned.push(id);
  });
  eligible.forEach(id => { if (!cleaned.includes(id)) cleaned.push(id); });
  state.ranking = cleaned;
  await saveState();
  res.json({ success: true, ranking: state.ranking });
});

function csvEscape(value) {
  const s = value == null ? '' : String(value);
  return /[";\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function csvNumber(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '';
  return String(Math.round(n * 100) / 100).replace('.', ',');
}

app.get('/api/history/export', (req, res) => {
  const history = (state.history || [])
    .slice()
    .sort((a, b) => (b.date || '').localeCompare(a.date || ''));

  const names = [...members];
  const seen = new Set(names);
  const addName = name => {
    if (name && !seen.has(name)) { seen.add(name); names.push(name); }
  };
  history.forEach(entry => {
    Object.keys(entry.ratings || {}).forEach(addName);
    addName(entry.organizer);
  });

  const header = ['Datum', 'Organisator', 'Titel', 'Auteur', "Pagina's", ...names, 'Gemiddelde'];
  const rows = history.map(entry => {
    const book = entry.book || {};
    const ratings = entry.ratings || {};
    const values = Object.values(ratings).map(Number).filter(Number.isFinite);
    const avg = values.length ? values.reduce((a, b) => a + b, 0) / values.length : null;
    return [
      entry.date || '',
      entry.organizer || '',
      book.title || '',
      book.author || '',
      book.pageCount == null ? '' : book.pageCount,
      ...names.map(name => ratings[name] == null ? '' : csvNumber(ratings[name])),
      avg == null ? '' : csvNumber(avg),
    ];
  });

  const csv = '\uFEFF' + [header, ...rows].map(row => row.map(csvEscape).join(';')).join('\r\n') + '\r\n';
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="bookclub-geschiedenis.csv"');
  res.send(csv);
});

app.post('/api/history/:id/metadata', async (req, res) => {
  const { id } = req.params;
  if (!state.history) return res.status(404).json({ error: 'Not found.' });
  const entry = state.history.find(h => h.id === id);
  if (!entry || !entry.book) return res.status(404).json({ error: 'Not found.' });
  const meta = req.body || {};
  let changed = false;
  if (!entry.book.publicationYear && meta.publicationYear) {
    const year = cleanPublicationYear(meta.publicationYear);
    if (year) { entry.book.publicationYear = year; changed = true; }
  }
  if (!entry.book.originalLanguage && meta.originalLanguage) {
    entry.book.originalLanguage = String(meta.originalLanguage).trim();
    changed = true;
  }
  if (!entry.book.authorNationality && meta.authorNationality) {
    entry.book.authorNationality = String(meta.authorNationality).trim();
    changed = true;
  }
  if (!entry.book.authorGender && meta.authorGender) {
    const gender = cleanAuthorGender(meta.authorGender);
    if (gender) { entry.book.authorGender = gender; changed = true; }
  }
  if (changed) await saveState();
  res.json({ success: true });
});

app.post('/api/history/:id/rate', async (req, res) => {
  const { id } = req.params;
  const { stars } = req.body;
  if (!state.history) return res.status(404).json({ error: 'Not found.' });
  const entry = state.history.find(h => h.id === id);
  if (!entry) return res.status(404).json({ error: 'Not found.' });
  const value = typeof stars === 'number' ? stars : NaN;
  if (!Number.isFinite(value) || value < 0 || value > 5 || Math.abs(value * 4 - Math.round(value * 4)) > 1e-9) {
    return res.status(400).json({ error: 'Geef 0 tot 5 sterren in stappen van een kwart.' });
  }
  if (!entry.ratings) entry.ratings = {};
  const rounded = Math.round(value * 4) / 4;
  if (rounded === 0) delete entry.ratings[req.auth.user];
  else entry.ratings[req.auth.user] = rounded;
  await saveState();
  res.json({ success: true });
});

app.post('/api/wheel-last', async (req, res) => {
  const { members: names } = req.body;
  if (!Array.isArray(names)) return res.status(400).json({ error: 'Ongeldige deelnemerslijst.' });
  const allowed = members.length ? new Set(members) : null;
  const seen = new Set();
  const clean = [];
  names.forEach(raw => {
    const name = typeof raw === 'string' ? raw.trim() : '';
    if (!name || seen.has(name)) return;
    if (allowed && !allowed.has(name)) return;
    seen.add(name);
    clean.push(name);
  });
  if (!clean.length) return res.status(400).json({ error: 'Geen geldige deelnemers.' });
  state.lastWheel = { members: clean, at: new Date().toISOString() };
  await saveState();
  res.json({ success: true, lastWheel: state.lastWheel });
});

app.post('/api/claim-organizer', async (req, res) => {
  if (state.organizer && state.organizer !== req.auth.user) {
    return res.status(409).json({ error: 'An organizer is already assigned.' });
  }
  state.organizer = req.auth.user;
  await saveState();
  res.json({ success: true });
});

app.post('/api/take-organizer', async (req, res) => {
  const { wishlist, history, ranking, lastWheel, publicationYearsMigrated } = state;
  state = defaultState();
  state.organizer = req.auth.user;
  state.wishlist = wishlist;
  state.history = history;
  state.ranking = ranking || [];
  state.lastWheel = lastWheel || null;
  state.publicationYearsMigrated = publicationYearsMigrated || false;
  await saveState();
  res.json({ success: true });
});

app.post('/api/reset', async (req, res) => {
  const { organizer, wishlist, history, ranking, lastWheel, publicationYearsMigrated } = state;
  state = defaultState();
  state.organizer = organizer;
  state.wishlist = wishlist;
  state.history = history;
  state.ranking = ranking || [];
  state.lastWheel = lastWheel || null;
  state.publicationYearsMigrated = publicationYearsMigrated || false;
  await saveState();
  res.json({ success: true });
});

// ── Meeting ───────────────────────────────────────────────────────────────

app.post('/api/meeting', async (req, res) => {
  const { place, datetime } = req.body;
  if (datetime && datetime.slice(0, 10) < todayLocal()) {
    return res.status(400).json({ error: 'De meetingdatum kan niet in het verleden liggen.' });
  }
  state.meeting = { place: (place || '').trim(), datetime: datetime || null };
  await saveState();
  res.json({ success: true });
});

// ── Export / import ───────────────────────────────────────────────────────

app.get('/api/export', (req, res) => {
  res.setHeader('Content-Disposition', 'attachment; filename="bookclub-backup.json"');
  res.json(state);
});

app.post('/api/import', async (req, res) => {
  const data = req.body;
  if (!data || typeof data !== 'object') return res.status(400).json({ error: 'Invalid data' });
  state = migrate(data);
  await saveState();
  res.json({ success: true });
});

// ── Start ─────────────────────────────────────────────────────────────────

async function start() {
  state = await storage.load();
  const historyCount = state.history?.length ?? 0;
  const wishlistCount = state.wishlist?.length ?? 0;
  console.log(`State loaded: phase=${state.phase}, history=${historyCount}, wishlist=${wishlistCount}`);
  if (process.env.BOOKCLUB_DISABLE_ENRICHMENT !== '1') {
    metadataEnriching = true;
    enrichMissingHistoryMetadata()
      .catch(err => console.error('Metadata enrichment error:', err.message))
      .finally(() => { metadataEnriching = false; });
  }
  const server = app.listen(PORT, () => {
    console.log(`\nBookclub app → http://localhost:${PORT}`);
    if (members.length) {
      console.log(`Members: ${members.join(', ')}`);
    } else {
      console.log(`Username: bookclub`);
    }
    console.log(`Password: ${password || 'changeme'}\n`);
  });

  const shutdown = signal => {
    console.log(`Received ${signal}, shutting down.`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

start().catch(err => { console.error('Failed to start:', err); process.exit(1); });

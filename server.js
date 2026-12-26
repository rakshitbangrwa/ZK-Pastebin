const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync(path.join(__dirname, 'pastes.db'));
db.exec(`PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS pastes (
  id TEXT PRIMARY KEY, ct TEXT NOT NULL, iv TEXT NOT NULL,
  salt TEXT, burn INTEGER NOT NULL, expires INTEGER NOT NULL)`);

const insert = db.prepare('INSERT INTO pastes VALUES (?,?,?,?,?,?)');
const meta = db.prepare('SELECT burn, salt IS NOT NULL AS locked FROM pastes WHERE id=? AND expires>?');
// One statement deletes AND returns the row, so only one request can ever win.
const burnRead = db.prepare('DELETE FROM pastes WHERE id=? AND burn=1 AND expires>? RETURNING ct, iv, salt');
const read = db.prepare('SELECT ct, iv, salt FROM pastes WHERE id=? AND burn=0 AND expires>?');
const purge = db.prepare('DELETE FROM pastes WHERE expires<=?');
setInterval(() => purge.run(Date.now()), 60_000).unref();

const TTL = { '10m': 6e5, '1h': 36e5, '1d': 864e5, '7d': 6048e5 };
const hl = path.join(__dirname, 'node_modules/@highlightjs/cdn-assets');
const files = {
  '/app.js': ['public/app.js', 'text/javascript'],
  '/style.css': ['public/style.css', 'text/css'],
  '/hljs.js': [hl + '/highlight.min.js', 'text/javascript'],
  '/hljs.css': [hl + '/styles/github-dark.min.css', 'text/css'],
};
const b64 = (s, max) => typeof s === 'string' && s.length <= max && /^[A-Za-z0-9+/]+=*$/.test(s);

function send(res, code, body, type = 'application/json') {
  res.writeHead(code, {
    'Content-Type': type + '; charset=utf-8',
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
  });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}

http.createServer(async (req, res) => {
  try {
    const url = req.url.split('?')[0];

    if (req.method === 'POST' && url === '/api/pastes') {
      if (!req.headers['content-type']?.startsWith('application/json')) return send(res, 415, {});
      let raw = '';
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 500_000) return send(res, 413, {});
      }
      const { ct, iv, salt, burn, ttl } = JSON.parse(raw);
      if (!b64(ct, 400_000) || !b64(iv, 16) || (salt !== null && !b64(salt, 24)) || !Object.hasOwn(TTL, ttl))
        return send(res, 400, {});
      const id = randomBytes(12).toString('base64url');
      insert.run(id, ct, iv, salt, burn ? 1 : 0, Date.now() + TTL[ttl]);
      return send(res, 201, { id });
    }

    const api = url.match(/^\/api\/pastes\/([\w-]{16})(\/read)?$/);
    if (api) {
      const [, id, isRead] = api;
      let row;
      if (req.method === 'GET' && !isRead) row = meta.get(id, Date.now());
      // POST, so link previewers and prefetchers can't burn a paste.
      else if (req.method === 'POST' && isRead) row = burnRead.get(id, Date.now()) || read.get(id, Date.now());
      return send(res, row ? 200 : 404, row || {});
    }

    if (req.method === 'GET') {
      if (url === '/' || url.startsWith('/p/'))
        return send(res, 200, fs.readFileSync(path.join(__dirname, 'public/index.html')), 'text/html');
      if (files[url]) {
        const [file, type] = files[url];
        return send(res, 200, fs.readFileSync(path.resolve(__dirname, file)), type);
      }
    }
    send(res, 404, {});
  } catch {
    send(res, 400, {});
  }
}).listen(process.env.PORT || 3000, () => console.log('http://localhost:' + (process.env.PORT || 3000)));

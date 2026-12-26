const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const say = msg => { $('status').textContent = msg; };
const random = n => crypto.getRandomValues(new Uint8Array(n));

function toB64(buf) {
  let s = '';
  for (const byte of new Uint8Array(buf)) s += String.fromCharCode(byte);
  return btoa(s);
}
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const toUrl = buf => toB64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromUrl = s => fromB64(s.replace(/-/g, '+').replace(/_/g, '/'));

// No password: the URL key is the AES key.
// Password: PBKDF2 over (URL key + password), so both are needed.
async function getKey(secret, password, salt) {
  if (!salt) return crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const material = new Uint8Array([...secret, ...enc.encode(password)]);
  const base = await crypto.subtle.importKey('raw', material, 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function api(path, options) {
  const res = await fetch('/api/pastes' + path, options);
  if (!res.ok) throw new Error(res.status === 404 ? 'This paste has expired, been burned, or never existed.' : 'The server rejected the request. Try again.');
  return res.json();
}

$('create').onsubmit = async e => {
  e.preventDefault();
  const button = e.submitter;
  button.disabled = true;
  say('Encrypting…');
  try {
    const secret = random(32), iv = random(12);
    const password = $('password').value;
    const salt = password ? random(16) : null;
    const key = await getKey(secret, password, salt);
    // Language sits inside the ciphertext, so the server can't see it either.
    const plain = enc.encode(JSON.stringify({ text: $('text').value, lang: $('lang').value }));
    const ct = toB64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
    if (ct.length > 400000) throw new Error('That paste is too large. Keep it under about 250 KB.');
    const { id } = await api('', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ct, iv: toB64(iv), salt: salt && toB64(salt), burn: $('burn').checked, ttl: $('ttl').value })
    });
    $('link').value = `${location.origin}/p/${id}#${toUrl(secret)}`;
    $('create').reset();
    $('create').hidden = true;
    $('share').hidden = false;
    say('');
  } catch (err) { say(err.message); }
  button.disabled = false;
};

$('copy').onclick = async () => {
  try { await navigator.clipboard.writeText($('link').value); say('Link copied.'); }
  catch { $('link').select(); say('Press Ctrl+C or Cmd+C to copy.'); }
};

async function view(id) {
  const fragment = location.hash.slice(1);
  if (!/^[\w-]{43}$/.test(fragment)) return say('The key after # is missing or cut off. Ask for the full link.');
  const info = await api('/' + id);
  $('gate').hidden = false;
  $('pwrow').hidden = !info.locked;
  $('openpw').required = !!info.locked;
  $('warning').textContent = info.burn ? 'This can be opened only once. It is deleted from the server when you open it, so keep this tab open.' : '';

  let data; // Kept in memory so a wrong password can be retried after a burn.
  $('open').onsubmit = async e => {
    e.preventDefault();
    const button = e.submitter;
    button.disabled = true;
    say('Decrypting…');
    try {
      data ??= await api(`/${id}/read`, { method: 'POST' });
      const key = await getKey(fromUrl(fragment), $('openpw').value, data.salt && fromB64(data.salt));
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(data.iv) }, key, fromB64(data.ct));
      const { text, lang } = JSON.parse(dec.decode(plain));
      if (lang !== 'plaintext' && hljs.getLanguage(lang)) $('output').innerHTML = hljs.highlight(text, { language: lang }).value;
      else $('output').textContent = text;
      $('gate').hidden = true;
      $('view').hidden = false;
      say('');
    } catch (err) {
      say(err.name === 'OperationError' ? 'Could not decrypt. Check the password and the link.' : err.message);
    }
    button.disabled = false;
  };
}

const match = location.pathname.match(/^\/p\/([\w-]+)$/);
if (!window.crypto?.subtle) say('Encryption needs HTTPS or localhost.');
else if (match) view(match[1]).catch(err => say(err.message));
else $('create').hidden = false;
window.onhashchange = () => location.reload();

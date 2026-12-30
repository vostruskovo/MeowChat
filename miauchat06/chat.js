const CHUNK = 1900000; // ntfy.sh accepts 2 MB per attachment
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = u => btoa(String.fromCharCode(...u));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

let session = null;

// Password + room name -> AES key and a secret channel id. Neither leaves this device in clear.
async function derive(room, pass) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('miauchat:v1:' + room), iterations: 600000 }, base, 512));
  const key = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const topic = 'mc' + [...bits.slice(32, 56)].map(b => b.toString(16).padStart(2, '0')).join('');
  return { key, topic };
}

async function seal(s, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(s.topic) },
    s.key, enc.encode(JSON.stringify(data)));
  return b64(iv) + '.' + b64(new Uint8Array(ct));
}

async function open(s, payload) {
  const [iv, ct] = payload.split('.');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(s.topic) },
    s.key, unb64(ct));
  return JSON.parse(dec.decode(pt));
}

async function publish(s, type, text = '', file) {
  const body = await seal(s, { type, text, file, nick: s.nick, from: s.me, id: crypto.randomUUID(), ts: Date.now() });
  if (body.length > 4000) throw new Error('Message too long');
  const res = await fetch(`https://${s.server}/${s.topic}?cache=no&firebase=no`, { method: 'POST', body });
  if (!res.ok) throw new Error(res.status === 429 ? 'Relay limit reached, wait a moment' : 'Send failed: ' + res.status);
}

function line(text, info) {
  const li = document.createElement('li');
  li.textContent = text;
  if (info) li.className = 'info';
  $('log').append(li);
  li.scrollIntoView();
}

function showPeople() {
  $('people').textContent = 'Online: ' + [session.nick + ' (you)', ...session.people.values()].join(', ');
}

async function receive(s, payload) {
  let m;
  try { m = await open(s, payload); } catch { return; }          // wrong key or tampered
  if (s !== session || s.seen.has(m.id) || Math.abs(Date.now() - m.ts) > 600000) return; // replay
  s.seen.add(m.id);
  if (m.from === s.me) { if (m.type === 'msg') line(`${m.nick}: ${m.text}`); if (m.type === 'file') fileLine(s, m); $('log').lastChild?.classList.add('me'); return; }
  if (m.type === 'leave') {
    s.people.delete(m.from);
    line(m.nick + ' left', true);
  } else {
    if (!s.people.has(m.from)) line(m.nick + (m.type === 'join' ? ' joined' : ' is here'), true);
    s.people.set(m.from, m.nick);
    if (m.type === 'msg') line(`${m.nick}: ${m.text}`);
    if (m.type === 'file') fileLine(s, m);
    if (m.type === 'join') publish(s, 'here').catch(e => line(e.message, true));
  }
  showPeople();
}

const aad = (s, id, i, total) => enc.encode([s.topic, id, i, total].join('|'));
const mb = n => (n / 1048576).toFixed(1) + ' MB';

// Redraw photos so location and camera data (EXIF) are not sent.
async function clean(file) {
  if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) return file;
  const img = await createImageBitmap(file);
  const canvas = new OffscreenCanvas(img.width, img.height);
  canvas.getContext('2d').drawImage(img, 0, 0);
  const blob = await canvas.convertToBlob({ type: file.type, quality: 0.92 });
  return new File([blob], file.name, { type: file.type });
}

async function sendFile(s, original) {
  const max = (s.server === 'ntfy.sh' ? 18 : 100) * 1048576;
  const file = await clean(original);
  if (file.size > max) throw new Error(`File too big (limit ${mb(max)} on this relay)`);
  const id = crypto.randomUUID(), total = Math.max(1, Math.ceil(file.size / CHUNK)), urls = [];
  for (let i = 0; i < total; i++) {
    $('status').textContent = `uploading ${i + 1}/${total}…`;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(s, id, i, total) },
      s.key, await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer());
    // No cache=no here: the relay only serves attachments whose message it has stored.
    const res = await fetch(`https://${s.server}/${s.topic}?firebase=no&filename=part.bin`,
      { method: 'PUT', body: new Blob([iv, ct]) });
    if (!res.ok) throw new Error([413, 429].includes(res.status) ? 'Relay file quota reached, try later' : 'Upload failed: ' + res.status);
    urls.push((await res.json()).attachment.url);
  }
  if (s !== session) return;
  await publish(s, 'file', '', { id, name: file.name.slice(-100), size: file.size, urls });
}

async function download(s, f) {
  const parts = [];
  for (let i = 0; i < f.urls.length; i++) {
    // Only fetch from our relay, so a member cannot point others at a server that logs IPs.
    const url = new URL(f.urls[i]);
    if (url.protocol !== 'https:' || url.host !== s.server || !url.pathname.startsWith('/file/')) throw new Error('Blocked unsafe link');
    const res = await fetch(url, { redirect: 'error', credentials: 'omit' });
    if (!res.ok) throw new Error('File expired or unavailable');
    const data = new Uint8Array(await res.arrayBuffer());
    parts.push(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: data.slice(0, 12), additionalData: aad(s, f.id, i, f.urls.length) }, s.key, data.slice(12)));
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
  a.download = f.name.replace(/[\\/:*?"<>|\x00-\x1f\u202a-\u202e\u2066-\u2069]/g, '_');
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

function fileLine(s, m) {
  line(`${m.nick} sent ${m.file.name} (${mb(m.file.size)})`);
  const button = document.createElement('button');
  button.textContent = 'Download';
  button.onclick = async () => {
    button.disabled = true;
    try { await download(s, m.file); }
    catch (err) { line(err.message || 'Could not decrypt file', true); }
    button.disabled = false;
  };
  $('log').lastChild.append(button);
}

function connect(s) {
  $('status').textContent = 'connecting…';
  const ws = s.ws = new WebSocket(`wss://${s.server}/${s.topic}/ws`);
  ws.onopen = () => {
    $('status').textContent = s.tor ? 'encrypted · Tor' : 'encrypted';
    publish(s, 'join').catch(e => line(e.message, true));
  };
  ws.onmessage = e => {
    const data = JSON.parse(e.data);
    if (data.event === 'message') receive(s, data.message);
  };
  ws.onclose = () => {
    if (s !== session) return;
    $('status').textContent = 'offline, retrying…';
    setTimeout(() => s === session && connect(s), 5000);
  };
}

// Route the relay through the local Tor proxy. "mandatory" and no DIRECT fallback: if Tor fails, nothing is sent.
async function setTor(port, server) {
  if (!port) return chrome.proxy.settings.clear({ scope: 'regular' });
  const hosts = JSON.stringify([server.split(':')[0], 'check.torproject.org']);
  await chrome.proxy.settings.set({ scope: 'regular', value: { mode: 'pac_script', pacScript: { mandatory: true,
    data: `function FindProxyForURL(url, host) { return ${hosts}.includes(host) ? "SOCKS5 127.0.0.1:${port}" : "DIRECT"; }` } } });
  const { levelOfControl } = await chrome.proxy.settings.get({});
  if (levelOfControl !== 'controlled_by_this_extension') throw new Error('Another extension controls the proxy. Disable it to use Tor');
  let check;
  try {
    check = await (await fetch('https://check.torproject.org/api/ip', { cache: 'no-store', signal: AbortSignal.timeout(30000) })).json();
  } catch { throw new Error('Tor not reachable. Is it running on port ' + port + '?'); }
  if (check.IsTor !== true) throw new Error('Connection is not going through Tor');
}

// Tabs share one browser proxy, so all open chats must use the same connection settings.
function lockChat(mode) {
  return navigator.locks.request('miauchat-gate', async () => {
    const { held } = await navigator.locks.query();
    if (held.some(l => l.name.startsWith('miauchat:') && l.name !== mode)) return false;
    await new Promise(done => navigator.locks.request(mode, { mode: 'shared' }, () => {
      done();
      return new Promise(release => { unlock = release; });
    }));
    return true;
  });
}
let unlock = () => {};

$('join').onsubmit = async e => {
  e.preventDefault();
  const button = e.target.querySelector('button');
  button.disabled = true;
  $('error').textContent = '';
  try {
    const room = $('room').value.trim().toLowerCase(), nick = $('nick').value.trim();
    if (!room || !nick) throw new Error('Fill in room and nickname');
    const server = $('server').value.trim().toLowerCase().replace(/^https:\/\//, '').replace(/\/$/, '');
    if (!/^[a-z0-9.-]+(:\d+)?$/.test(server)) throw new Error('Invalid relay server');
    const keys = await derive(room, $('pass').value);
    const tor = $('tor').value;
    const mode = tor ? `miauchat:tor:${tor}:${server.split(':')[0]}` : 'miauchat:direct';
    if (!await lockChat(mode)) throw new Error('Other chat tabs use a different Tor setting or relay. Match it or close them');
    button.textContent = tor ? 'Checking Tor…' : 'Join';
    await setTor(tor, server);
    session = { ...keys, server, tor, nick, me: crypto.randomUUID(), people: new Map(), seen: new Set() };
    $('pass').value = '';
    $('title').textContent = room;
    $('log').replaceChildren();
    $('join').hidden = true;
    $('chat').hidden = false;
    showPeople();
    connect(session);
    $('text').focus();
  } catch (err) {
    unlock();
    $('error').textContent = err.message;
  } finally {
    button.disabled = false;
    button.textContent = 'Join';
  }
};

$('send').onsubmit = async e => {
  e.preventDefault();
  const text = $('text').value.trim();
  if (!text) return;
  $('text').value = '';
  try { await publish(session, 'msg', text); }
  catch (err) { line(err.message, true); $('text').value = text; }
};

$('attach').onclick = () => $('file').click();
$('file').onchange = async () => {
  const s = session, file = $('file').files[0];
  $('file').value = '';
  if (!file) return;
  $('attach').disabled = true;
  try { await sendFile(s, file); }
  catch (err) { line(err.message, true); }
  $('attach').disabled = false;
  if (s === session) $('status').textContent = s.tor ? 'encrypted · Tor' : 'encrypted';
};

// Reloading stops every transfer still running, so nothing can leave outside Tor later.
$('leave').onclick = async () => {
  const s = session;
  session = null;
  $('leave').disabled = true;
  await publish(s, 'leave').catch(() => {});
  s.ws.close();
  location.reload();
};

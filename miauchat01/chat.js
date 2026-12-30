const SERVER = 'ntfy.sh';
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

async function publish(s, type, text = '') {
  const body = await seal(s, { type, text, nick: s.nick, from: s.me, id: crypto.randomUUID(), ts: Date.now() });
  if (body.length > 4000) throw new Error('Message too long');
  const res = await fetch(`https://${SERVER}/${s.topic}?cache=no&firebase=no`, { method: 'POST', body });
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
  if (m.from === s.me) { if (m.type === 'msg') line(`${m.nick}: ${m.text}`); return; }
  if (m.type === 'leave') {
    s.people.delete(m.from);
    line(m.nick + ' left', true);
  } else {
    if (!s.people.has(m.from)) line(m.nick + (m.type === 'join' ? ' joined' : ' is here'), true);
    s.people.set(m.from, m.nick);
    if (m.type === 'msg') line(`${m.nick}: ${m.text}`);
    if (m.type === 'join') publish(s, 'here').catch(e => line(e.message, true));
  }
  showPeople();
}

function connect(s) {
  $('status').textContent = 'connecting…';
  const ws = s.ws = new WebSocket(`wss://${SERVER}/${s.topic}/ws`);
  ws.onopen = () => {
    $('status').textContent = 'encrypted';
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

$('join').onsubmit = async e => {
  e.preventDefault();
  const button = e.target.querySelector('button');
  button.disabled = true;
  $('error').textContent = '';
  try {
    const room = $('room').value.trim().toLowerCase(), nick = $('nick').value.trim();
    if (!room || !nick) throw new Error('Fill in room and nickname');
    const keys = await derive(room, $('pass').value);
    session = { ...keys, nick, me: crypto.randomUUID(), people: new Map(), seen: new Set() };
    $('pass').value = '';
    $('title').textContent = room;
    $('log').replaceChildren();
    $('join').hidden = true;
    $('chat').hidden = false;
    showPeople();
    connect(session);
    $('text').focus();
  } catch (err) {
    $('error').textContent = err.message;
  } finally {
    button.disabled = false;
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

$('leave').onclick = () => {
  const s = session;
  session = null;
  publish(s, 'leave').catch(() => {});
  s.ws.close();
  $('log').replaceChildren();
  $('chat').hidden = true;
  $('join').hidden = false;
};

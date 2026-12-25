// SideStore compatibility proxy for anisette-server-rs. No dependencies (Node >= 22).
//
// SideStore 0.7 (SideSign) sends the anisette identifier as 32 lowercase hex
// characters instead of Base64. Dadoum/anisette-v3-server accepted that because it
// Base64-decodes the string and keeps the first 16 bytes; anisette-server-rs only
// accepts Base64 that decodes to exactly 16 bytes and answers "InvalidIdentifier".
// This proxy applies Dadoum's rule to the identifier in the provisioning WebSocket
// and in /v3/get_headers.
//
// SideStore clears a stale adi.pb and provisions again only when the error contains
// "-45061" (what Dadoum reports for state it cannot use). anisette-server-rs answers
// "state restoration or OTP generation failed" instead, so a phone holding adi.pb from
// another server (it survives reinstalls in the Keychain) can never recover. The proxy
// adds the code to that error.
//
// anisette-server-rs gives a client only 3 seconds for each provisioning step, and in the
// last one the phone has to ask Apple and come back. The proxy talks to the phone itself
// and is patient; if the backend gave up meanwhile, the phone gets an identity made here.
//
// Apple refuses about half of all new identities with -29004. Before the phone gets a
// new adi.pb, usableIdentity() checks it and replaces it if needed. Everything else is
// forwarded unchanged.
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

const BACKEND = (process.env.BACKEND || 'http://anisette:6969').replace(/\/$/, '');
const PORT = Number(process.env.PORT || 6969);

// Dadoum: Base64.decode(identifier)[0..16]. Already-valid identifiers are unchanged.
export function normalizeIdentifier(value) {
  if (typeof value !== 'string') return value;
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < 16) return value; // let the backend reject it
  return bytes.subarray(0, 16).toString('base64');
}

function fixIdentifier(text) {
  try {
    const msg = JSON.parse(text);
    if (msg && typeof msg === 'object' && 'identifier' in msg) {
      msg.identifier = normalizeIdentifier(msg.identifier);
      return JSON.stringify(msg);
    }
  } catch {}
  return text;
}

const RESTORE_ERROR = 'state restoration or OTP generation failed';

function isRestoreError(buf) {
  try {
    const msg = JSON.parse(buf.toString('utf8'));
    return msg.result === 'GetHeadersError' && msg.message === RESTORE_ERROR;
  } catch { return false; }
}

// ---- plain HTTP: forward, rewriting the get_headers body ----
async function forward(req, res) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  let body = chunks.length ? Buffer.concat(chunks) : undefined;
  const path = req.url.split('?')[0];
  const getHeaders = body && req.method === 'POST' && path.endsWith('/v3/get_headers');
  if (getHeaders) {
    body = Buffer.from(fixIdentifier(body.toString('utf8')));
  }
  const headers = { ...req.headers };
  delete headers.host; delete headers['content-length']; delete headers.connection;
  try {
    const send = () => fetch(BACKEND + req.url, { method: req.method, headers, body });
    let r = await send();
    let out = Buffer.from(await r.arrayBuffer());
    if (getHeaders && isRestoreError(out)) {
      // The backend uses the same text when it times out, so retry once before telling
      // the client to throw its state away.
      r = await send();
      out = Buffer.from(await r.arrayBuffer());
      if (isRestoreError(out)) {
        out = Buffer.from(JSON.stringify({
          result: 'GetHeadersError',
          message: `not provisioned for this server (-45061); reprovision required: ${RESTORE_ERROR}`,
        }));
      }
    }
    const h = {};
    r.headers.forEach((v, k) => { if (!['content-encoding', 'transfer-encoding', 'connection', 'content-length'].includes(k)) h[k] = v; });
    res.writeHead(r.status, h).end(out);
  } catch (e) {
    res.writeHead(502, { 'content-type': 'text/plain' }).end('backend unreachable: ' + e.message);
  }
}

// ---- identities Apple accepts ----
// Since 2026-12-22 Apple refuses about half of all freshly provisioned machine
// identities: provisioning succeeds, but the first sign-in request answers -29004
// ("possible environment mismatch"). The verdict belongs to the adi.pb: it does not
// change on retry and does not depend on the account. A second provisioning with the
// same device ID is a new, independent draw.
//
// usableIdentity() asks Apple about a new adi.pb with a made-up account and, when it is
// refused, provisions again until one is accepted.
const GSA = (process.env.GSA || 'https://gsa.apple.com').replace(/\/$/, '');
const ATTEMPTS = Number(process.env.IDENTITY_ATTEMPTS ?? 6); // 0 turns the check off
const BUDGET_MS = Number(process.env.IDENTITY_BUDGET_MS || 30000); // the phone waits 60 s
const REFUSED = '-29004';
const ACCEPTED = '-20970'; // "account information was entered incorrectly": the identity passed

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function pl(v) {
  if (typeof v === 'boolean') return v ? '<true/>' : '<false/>';
  if (Buffer.isBuffer(v)) return `<data>${v.toString('base64')}</data>`;
  if (Array.isArray(v)) return `<array>${v.map(pl).join('')}</array>`;
  if (typeof v === 'object') return `<dict>${Object.entries(v).map(([k, x]) => `<key>${esc(k)}</key>${pl(x)}`).join('')}</dict>`;
  return `<string>${esc(v)}</string>`;
}
const plist = (v) => '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' +
  `"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">${pl(v)}</plist>`;
const grab = (xml, key) => xml.match(new RegExp(`<key>${key}</key>\\s*<(string|integer|data)>([^<]*)<`))?.[2].replace(/\s+/g, '');
const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

// The device ID and local user ID the phone sends to Apple, derived from the identifier
// it sends here. SideStore 0.7: hex UUID, fixed local user. Older: 16 bytes in Base64.
export function deviceOf(rawIdentifier) {
  const hex = /^[0-9a-f]{32}$/i.test(rawIdentifier)
    ? rawIdentifier.toUpperCase()
    : Buffer.from(rawIdentifier, 'base64').subarray(0, 16).toString('hex').toUpperCase();
  if (hex.length !== 32) return null;
  const lu = /^[0-9a-f]{32}$/i.test(rawIdentifier)
    ? '1'.padStart(64, '0')
    : crypto.createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  return { id: hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5'), lu };
}

// gsa.apple.com is signed by Apple's own root, which Node does not ship. Public certificate
// "Apple Root CA", SHA-256 B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024.
const APPLE_ROOT_CA = `-----BEGIN CERTIFICATE-----
MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET
MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv
biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0
MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw
bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx
FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+
+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1
XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w
tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW
q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM
aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E
BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3
R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE
ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93
d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl
IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0
YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj
b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp
Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc
NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP
y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7
R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg
xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP
IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX
UKqK1drk/NAJBzewdXUh
-----END CERTIFICATE-----`;
const appleAgent = new https.Agent({ ca: APPLE_ROOT_CA, keepAlive: true });

export function askApple(url, { method = 'GET', headers, body }, ms) {
  return new Promise((resolve, reject) => {
    const tls = url.startsWith('https:');
    const req = (tls ? https : http).request(url, {
      method, headers: { ...headers, 'Content-Length': Buffer.byteLength(body ?? '') },
      agent: tls ? appleAgent : undefined, signal: AbortSignal.timeout(ms),
    }, async (res) => {
      try {
        const chunks = [];
        for await (const c of res) chunks.push(c);
        resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') });
      } catch (e) { reject(e); }
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function askBackend(url, init, ms) {
  const r = await fetch(url, { ...init, signal: AbortSignal.timeout(ms) });
  if (r.status === 503) throw new Error('backend busy');
  return { status: r.status, text: await r.text() };
}

// Apple drops some of these connections and the backend answers 503 when it is busy, so
// both are tried again, but only a little: Apple drops everything for a while after too many.
async function request(send, url, init, deadline) {
  for (let n = 0; ; n++) {
    const left = deadline - Date.now();
    if (left <= 0) throw new Error('out of time');
    try {
      return await send(url, init, Math.min(left, 10000));
    } catch (e) {
      if (n >= 2) throw e;
      await new Promise((done) => setTimeout(done, 500 * (n + 1)));
    }
  }
}

function session(ctx) {
  const headers = () => ({
    'User-Agent': ctx.userAgent, 'Content-Type': 'text/x-xml-plist', Accept: '*/*',
    'X-Mme-Client-Info': ctx.clientInfo, 'X-Mme-Device-Id': ctx.device.id, 'X-Apple-I-MD-LU': ctx.device.lu,
    'X-Apple-I-SRL-NO': '0', 'X-Apple-I-Client-Time': now(), 'X-Apple-I-TimeZone': 'UTC', 'X-Apple-Locale': 'en_US',
  });
  const post = (url, Request) => request(askApple, url, { method: 'POST', headers: headers(), body: plist({ Header: {}, Request }) }, ctx.deadline);
  return { headers, post };
}

// true = Apple refuses this identity, false = Apple accepts it. Throws on any other answer.
async function refused(ctx, adi_pb) {
  const gh = JSON.parse((await request(askBackend, ctx.api('get_headers'), {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ identifier: ctx.identifier, adi_pb }),
  }, ctx.deadline)).text);
  if (gh.result !== 'Headers') throw new Error('get_headers: ' + (gh.message || gh.result));
  const cpd = {
    'X-Apple-I-Client-Time': now(), 'X-Apple-I-MD': gh['X-Apple-I-MD'], 'X-Apple-I-MD-M': gh['X-Apple-I-MD-M'],
    'X-Apple-I-MD-RINFO': String(gh['X-Apple-I-MD-RINFO']), 'X-Apple-I-MD-LU': ctx.device.lu, 'X-Mme-Device-Id': ctx.device.id,
    'X-Apple-I-SRL-NO': '0', 'X-Apple-I-TimeZone': 'UTC', 'X-Apple-Locale': 'en_US',
    loc: 'en_US', bootstrap: true, icscrec: true, pbe: false, prkgen: true, svct: 'iCloud',
  };
  // Only the first step of a sign-in, for a random name nobody has; no password is involved.
  // It has to be an iCloud address: others are turned down (-1) before the identity is looked at.
  const u = `zq${crypto.randomBytes(12).toString('hex')}@icloud.com`;
  const A2k = crypto.randomBytes(256); A2k[0] &= 0x7f;
  const r = await request(askApple, `${GSA}/grandslam/GsService2`, {
    method: 'POST',
    headers: { 'Content-Type': 'text/x-xml-plist', Accept: '*/*', 'User-Agent': ctx.userAgent, 'X-Mme-Client-Info': ctx.clientInfo },
    body: plist({ Header: { Version: '1.0.1' }, Request: { A2k, cpd, o: 'init', ps: ['s2k', 's2k_fo'], u } }),
  }, ctx.deadline);
  const ec = grab(r.text, 'ec');
  if (ec !== REFUSED && ec !== ACCEPTED) throw new Error(`Apple answered HTTP ${r.status}, code ${ec}`);
  return ec === REFUSED;
}

async function provision(ctx) {
  const { headers, post } = session(ctx);
  ctx.urls ??= await request(askApple, `${GSA}/grandslam/GsService2/lookup`, { headers: headers() }, ctx.deadline)
    .then(({ text }) => ({ start: grab(text, 'midStartProvisioning'), finish: grab(text, 'midFinishProvisioning') }));
  const need = (value, what) => { if (!value) throw new Error('Apple gave no ' + what); return value; };
  // Before the session is opened, as the backend gives it only a few seconds.
  const spim = need(grab((await post(need(ctx.urls.start, 'start URL'), {})).text, 'spim'), 'spim');
  const backend = await backendSession(ctx.api, ctx.identifier, spim);
  try {
    const { text } = await post(need(ctx.urls.finish, 'finish URL'), { cpim: backend.cpim });
    return await backend.finish(need(grab(text, 'ptm'), 'ptm'), need(grab(text, 'tk'), 'tk'));
  } finally { backend.close(); }
}

// Runs a provisioning session on the backend up to the cpim. finish() completes it;
// expired resolves when the backend has given up waiting for that.
class BackendRefusal extends Error {
  constructor(answer) { super(`backend: ${answer.message || answer.result}`); this.answer = answer; }
}
function backendSession(api, identifier, spim) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(api('provisioning_session').replace(/^http/, 'ws'));
    let over = false, expire, finished = { resolve() {}, reject() {} };
    const expired = new Promise((r) => { expire = r; });
    const end = (e) => { if (over) return; over = true; clearTimeout(timer); reject(e); finished.reject(e); expire(); try { ws.close(); } catch {} };
    const timer = setTimeout(() => end(new Error('backend did not answer')), 45000);
    ws.onclose = ws.onerror = () => end(new Error('backend closed the provisioning session'));
    ws.onmessage = (ev) => {
      let m; try { m = JSON.parse(ev.data); } catch { return end(new Error('backend sent no JSON')); }
      if (m.result === 'GiveIdentifier') ws.send(JSON.stringify({ identifier }));
      else if (m.result === 'GiveStartProvisioningData') ws.send(JSON.stringify({ spim }));
      else if (m.result === 'GiveEndProvisioningData') resolve({
        cpim: m.cpim, expired, isOver: () => over, close: () => end(new Error('closed')),
        finish: (ptm, tk) => new Promise((res, rej) => {
          if (over) return rej(new Error('backend session expired'));
          finished = { resolve: res, reject: rej };
          ws.send(JSON.stringify({ ptm, tk }));
        }),
      });
      else if (m.result === 'ProvisioningSuccess') { finished.resolve(m.adi_pb); end(new Error('done')); }
      else end(new BackendRefusal(m));
    };
  });
}

// api(name) gives the backend URL of a v3 endpoint. Never throws: when Apple or the
// backend cannot be asked, the phone gets the adi.pb it made itself, as before. Without an
// adi_pb it makes one first, and gives null if that fails.
export async function usableIdentity({ api, rawIdentifier, identifier, adi_pb = null, log = console.log }) {
  if (!ATTEMPTS && adi_pb) return adi_pb;
  const device = deviceOf(rawIdentifier);
  if (!device) return adi_pb;
  const ctx = { api, identifier, device, deadline: Date.now() + BUDGET_MS };
  let current = adi_pb;
  try {
    const info = JSON.parse((await request(askBackend, api('client_info'), {}, ctx.deadline)).text);
    ctx.clientInfo = info.client_info; ctx.userAgent = info.user_agent;
    current ??= await provision(ctx);
    for (let n = 0; ATTEMPTS; n++) {
      if (!(await refused(ctx, current))) { log(`identity accepted by Apple after ${n} replacement(s)`); return current; }
      if (n >= ATTEMPTS) { log(`identity still refused (${REFUSED}) after ${n} replacement(s)`); return current; }
      current = await provision(ctx);
    }
    return current;
  } catch (e) {
    log('identity check stopped: ' + e.message);
    return current;
  }
}

// ---- minimal WebSocket server side (RFC 6455, text frames) ----
function frame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) head = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}

const PHONE_WAIT_MS = 50000;

// One provisioning session with a phone. The log says how far it came, without identifiers.
async function provisionPhone(phone, api, log = console.log) {
  const started = Date.now();
  let step = 'waiting for the identifier';
  const at = () => `${((Date.now() - started) / 1000).toFixed(1)}s`;
  try {
    phone.send({ result: 'GiveIdentifier' });
    const rawIdentifier = (await phone.next()).identifier;
    const identifier = normalizeIdentifier(rawIdentifier);
    if (typeof identifier !== 'string' || Buffer.from(identifier, 'base64').length !== 16) {
      phone.send({ result: 'InvalidIdentifier' });
      return log('provisioning: invalid identifier');
    }
    step = "waiting for Apple's start data (spim) from the phone";
    phone.send({ result: 'GiveStartProvisioningData' });
    const { spim } = await phone.next();
    step = 'asking the backend';
    const backend = await backendSession(api, identifier, spim);
    step = "waiting for Apple's end data (ptm, tk) from the phone";
    // If the backend gives up first, start on an identity of our own right away.
    let spare;
    backend.expired.then(() => { if (step.startsWith('waiting')) spare = usableIdentity({ api, rawIdentifier, identifier, log }); });
    phone.send({ result: 'GiveEndProvisioningData', cpim: backend.cpim });
    const { ptm, tk } = await phone.next();
    log(`provisioning: the phone finished with Apple after ${at()}${backend.isOver() ? ', too late for the backend' : ''}`);
    step = 'finishing';
    let adi_pb = null;
    if (!backend.isOver()) {
      adi_pb = await backend.finish(ptm, tk).catch((e) => { log(`provisioning: ${e.message}, making an identity here`); return null; });
    }
    if (adi_pb || !spare) adi_pb = await usableIdentity({ api, rawIdentifier, identifier, adi_pb, log });
    else adi_pb = await spare;
    if (!adi_pb) { phone.send({ result: 'Timeout' }); return log('provisioning: no identity could be made here either'); }
    phone.send({ result: 'ProvisioningSuccess', adi_pb });
    log(`provisioning: done after ${at()}`);
  } catch (e) {
    log(`provisioning stopped after ${at()} while ${step}: ${e.message}`);
    phone.send(e.answer ?? { result: 'Timeout' });
  }
}

function upgrade(req, socket) {
  const path = req.url.split('?')[0];
  if (!path.endsWith('/v3/provisioning_session')) return socket.destroy();
  const key = req.headers['sec-websocket-key'];
  if (!key) return socket.destroy();
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);

  let closed = false;
  const inbox = [], waiting = [];
  const close = () => {
    if (closed) return; closed = true;
    try { socket.end(frame(0x8, Buffer.alloc(0))); } catch {}
    for (const w of waiting.splice(0)) w.reject(new Error('the phone closed the connection'));
  };
  const received = (text) => {
    let m; try { m = JSON.parse(text); } catch { m = {}; }
    if (waiting.length) waiting.shift().resolve(m ?? {}); else inbox.push(m ?? {});
  };
  const phone = {
    send: (o) => { if (!closed) socket.write(frame(0x1, Buffer.from(JSON.stringify(o)))); },
    next: () => new Promise((resolve, reject) => {
      if (inbox.length) return resolve(inbox.shift());
      if (closed) return reject(new Error('the phone closed the connection'));
      const timer = setTimeout(() => reject(new Error('the phone did not answer')), PHONE_WAIT_MS);
      waiting.push({ resolve: (m) => { clearTimeout(timer); resolve(m); }, reject: (e) => { clearTimeout(timer); reject(e); } });
    }),
  };
  provisionPhone(phone, (name) => BACKEND + path.replace(/provisioning_session$/, name)).finally(close);

  let buf = Buffer.alloc(0);
  let fragments = [];
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = buf[0] & 0x80, op = buf[0] & 0x0f, masked = buf[1] & 0x80;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      if (len > 4 * 1024 * 1024) return close();
      const maskOff = off; if (masked) off += 4;
      if (buf.length < off + len) return;
      const payload = Buffer.from(buf.subarray(off, off + len));
      if (masked) for (let i = 0; i < len; i++) payload[i] ^= buf[maskOff + (i & 3)];
      buf = buf.subarray(off + len);
      if (op === 0x8) return close();
      if (op === 0x9) { socket.write(frame(0xA, payload)); continue; }
      if (op === 0xA) continue;
      if (op === 0x1 || op === 0x2 || op === 0x0) {
        fragments.push(payload);
        if (fin) { received(Buffer.concat(fragments).toString('utf8')); fragments = []; }
      }
    }
  });
  socket.on('close', close);
  socket.on('error', close);
}

const server = http.createServer(forward);
server.on('upgrade', upgrade);
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop())) {
  server.listen(PORT, () => console.log(`SideStore compat proxy on :${PORT} -> ${BACKEND}`));
}
export default server;

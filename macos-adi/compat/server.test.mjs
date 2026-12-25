// node --test compat/server.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';

const ERR = { result: 'GetHeadersError', message: 'state restoration or OTP generation failed' };
let replies = [], bodies = [];
let verdicts = [], apple = [], made = 0, dropStart = false, impatient = false;
const backend = http.createServer(async (req, res) => {
  let b = ''; for await (const c of req) b += c;
  if (req.url.startsWith('/grandslam/')) return fakeApple(req, res, b);
  if (req.url === '/v3/client_info') return res.end(JSON.stringify({ client_info: 'CI', user_agent: 'UA' }));
  bodies.push(b);
  if (made && req.url === '/v3/get_headers') {
    return res.end(JSON.stringify({ result: 'Headers', 'X-Apple-I-MD': 'otp', 'X-Apple-I-MD-M': JSON.parse(b).adi_pb, 'X-Apple-I-MD-RINFO': '1' }));
  }
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify(replies.length > 1 ? replies.shift() : replies[0]));
});
// Apple: the verdict belongs to the adi.pb ("pb1" gets verdicts[0], and so on).
function fakeApple(req, res, b) {
  const base = `http://127.0.0.1:${backend.address().port}/grandslam`;
  apple.push({ url: req.url, device: req.headers['x-mme-device-id'], body: b });
  if (req.url.endsWith('/lookup')) return res.end(`<key>midStartProvisioning</key><string>${base}/start</string><key>midFinishProvisioning</key><string>${base}/finish</string>`);
  if (req.url.endsWith('/start')) return dropStart ? req.socket.destroy() : res.end('<key>spim</key><string>c3BpbQ==</string>');
  if (req.url.endsWith('/finish')) return res.end('<key>ptm</key><string>cHRt</string><key>tk</key><string>dGs=</string>');
  const pb = Number(b.match(/pb(\d+)/)[1]);
  res.end(`<key>ec</key><integer>${verdicts[pb - 1]}</integer>`);
}
// The backend's provisioning session. Test messages are short, so one frame per read and
// a 7-bit or 16-bit length are enough.
backend.on('upgrade', (req, socket) => {
  const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  const send = (o) => { const p = Buffer.from(JSON.stringify(o)); socket.write(Buffer.concat([Buffer.from([0x81, p.length]), p])); };
  const steps = [() => send({ result: 'GiveStartProvisioningData' }), () => {
    send({ result: 'GiveEndProvisioningData', cpim: 'Y3BpbQ==' });
    // Only the phone's own session (the first) runs into the backend's time limit.
    if (impatient) { impatient = false; steps.length = 0; setTimeout(() => { send({ result: 'Timeout' }); socket.end(Buffer.from([0x88, 0])); }, 50); }
  },
    () => { send({ result: 'ProvisioningSuccess', adi_pb: `pb${++made}` }); socket.end(Buffer.from([0x88, 0])); }];
  socket.on('data', (d) => { if ((d[0] & 0x0f) === 1) steps.shift()?.(); });
  socket.on('error', () => {});
  send({ result: 'GiveIdentifier' });
});
await new Promise((r) => backend.listen(0, '127.0.0.1', r));
process.env.BACKEND = process.env.GSA = `http://127.0.0.1:${backend.address().port}`;
const { default: proxy, deviceOf } = await import('./server.mjs');
await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${proxy.address().port}`;
test.after(() => { proxy.close(); backend.close(); });

async function getHeaders(r, identifier = Buffer.alloc(16, 1).toString('base64')) {
  replies = r; bodies = [];
  return (await fetch(`${url}/v3/get_headers`, { method: 'POST', body: JSON.stringify({ identifier, adi_pb: 'AA==' }) })).json();
}

test('persistent restore error tells the client to reprovision', async () => {
  const out = await getHeaders([ERR]);
  assert.equal(out.result, 'GetHeadersError');
  assert.match(out.message, /-45061/);
  assert.equal(bodies.length, 2);
});
test('transient restore error is retried and hidden', async () => {
  const ok = { result: 'Headers', 'X-Apple-I-MD': 'x' };
  assert.deepEqual(await getHeaders([ERR, ok]), ok);
});
test('other errors and success pass through once', async () => {
  for (const msg of [{ result: 'GetHeadersError', message: 'invalid identifier or state' }, { result: 'Headers' }]) {
    assert.deepEqual(await getHeaders([msg]), msg);
    assert.equal(bodies.length, 1);
  }
});
test('hex identifier is normalized', async () => {
  const hex = '00112233445566778899aabbccddeeff';
  await getHeaders([{ result: 'Headers' }], hex);
  assert.equal(JSON.parse(bodies[0]).identifier, Buffer.from(hex, 'base64').subarray(0, 16).toString('base64'));
});

// The phone's side of a provisioning session through the proxy.
const HEX = '00112233445566778899aabbccddeeff';
function phone(v, { drop = false, slow = 0 } = {}) {
  verdicts = v; apple = []; made = 0; dropStart = drop; impatient = slow > 0;
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url.replace('http', 'ws') + '/v3/provisioning_session');
    ws.onclose = ws.onerror = () => reject(new Error('closed without an adi.pb'));
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.result === 'GiveIdentifier') ws.send(JSON.stringify({ identifier: HEX }));
      else if (m.result === 'GiveStartProvisioningData') ws.send(JSON.stringify({ spim: 'x' }));
      else if (m.result === 'GiveEndProvisioningData') setTimeout(() => ws.send(JSON.stringify({ ptm: 'x', tk: 'x' })), slow);
      else resolve(m.adi_pb ?? m.result);
    };
  });
}
const starts = () => apple.filter((a) => a.url.endsWith('/start')).length;

test('an accepted identity reaches the phone unchanged', async () => {
  assert.equal(await phone([-20970]), 'pb1');
  assert.equal(starts(), 0);
});
test('refused identities are replaced, for the device ID of the phone', async () => {
  assert.equal(await phone([-29004, -29004, -20970]), 'pb3');
  const device = '00112233-4455-6677-8899-AABBCCDDEEFF';
  for (const a of apple.filter((x) => /start|finish/.test(x.url))) assert.equal(a.device, device);
  assert.ok(apple.filter((x) => x.url.endsWith('GsService2')).every((x) => x.body.includes(device)));
});
test('replacing stops after six', async () => {
  assert.equal(await phone(Array(20).fill(-29004)), 'pb7');
});
test('an unknown answer from Apple leaves the identity alone', async () => {
  assert.equal(await phone([-1]), 'pb1');
  assert.equal(starts(), 0);
});
test('when Apple drops connections the phone still gets its identity, after three tries', async () => {
  assert.equal(await phone([-29004], { drop: true }), 'pb1');
  assert.equal(starts(), 3);
});
test('device ID of older SideStore versions comes from the Base64 bytes', () => {
  const d = deviceOf(Buffer.from(HEX, 'hex').toString('base64'));
  assert.equal(d.id, '00112233-4455-6677-8899-AABBCCDDEEFF');
  assert.equal(d.lu, crypto.createHash('sha256').update(Buffer.from(HEX, 'hex')).digest('hex'));
});

test('a phone too slow for the backend gets a checked identity made here', async () => {
  assert.equal(await phone([-29004, -20970], { slow: 400 }), 'pb2');
  assert.equal(starts(), 2);
});
test('a slow phone is told so when no identity can be made here', async () => {
  assert.equal(await phone([-20970], { slow: 200, drop: true }), 'Timeout');
});
test('an unusable identifier is refused', async () => {
  const answer = await new Promise((resolve) => {
    const ws = new WebSocket(url.replace('http', 'ws') + '/v3/provisioning_session'); let n = 0;
    ws.onmessage = (ev) => (n++ ? resolve(JSON.parse(ev.data).result) : ws.send(JSON.stringify({ identifier: 'short' })));
  });
  assert.equal(answer, 'InvalidIdentifier');
});

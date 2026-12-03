import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import http from 'node:http';
import { describe, test } from 'node:test';
import {
  DNS_TYPE,
  OAST_SCAN_MODE_OPTIONS,
  OastDnsServer,
  OastProviderManager,
  buildDnsResponsePacket,
  isLocalOrPrivateTarget,
  parseDnsQueryPacket,
  resolveAutoOastMode,
  withOastProvider
} from '../../core/oast-server.js';

function buildRawDnsQuery({
  id = 0x1337,
  flags = 0x0100,
  qdcount = 1,
  qname = 'example.com',
  qtype = DNS_TYPE.A,
  qclass = 1
} = {}) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(qdcount, 4);

  const labelChunks = [];
  for (const label of String(qname).split('.').filter(Boolean)) {
    const lb = Buffer.from(label, 'ascii');
    labelChunks.push(Buffer.from([lb.length]), lb);
  }
  labelChunks.push(Buffer.from([0]));

  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(qtype, 0);
  tail.writeUInt16BE(qclass, 2);

  return Buffer.concat([header, ...labelChunks, tail]);
}

function parseDnsResponseBasic(buf) {
  assert.ok(Buffer.isBuffer(buf));
  assert.ok(buf.length >= 12);
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qr = (flags >>> 15) & 1;
  const rcode = flags & 0x0f;
  const qdcount = buf.readUInt16BE(4);
  const ancount = buf.readUInt16BE(6);

  // Skip question QNAME
  let pos = 12;
  while (pos < buf.length) {
    const len = buf[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      pos += 2;
      break;
    }
    pos += 1 + len;
  }
  pos += 4; // QTYPE + QCLASS

  const answers = [];
  for (let i = 0; i < ancount && pos + 12 <= buf.length; i++) {
    if ((buf[pos] & 0xc0) === 0xc0) {
      pos += 2;
    } else {
      while (pos < buf.length && buf[pos] !== 0) pos += 1 + buf[pos];
      pos += 1;
    }
    const type = buf.readUInt16BE(pos);
    const cls = buf.readUInt16BE(pos + 2);
    const ttl = buf.readUInt32BE(pos + 4);
    const rdlen = buf.readUInt16BE(pos + 8);
    pos += 10;
    const rdata = buf.subarray(pos, pos + rdlen);
    pos += rdlen;
    answers.push({ type, cls, ttl, rdata });
  }

  return { id, flags, qr, rcode, qdcount, ancount, answers };
}

async function sendUdpDnsQuery(host, port, packetBuf, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      try {
        sock.close();
      } catch {}
      reject(new Error(`UDP DNS query timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    sock.once('error', err => {
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      reject(err);
    });

    sock.once('message', msg => {
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      resolve(msg);
    });

    sock.send(packetBuf, port, host);
  });
}

async function localHttpRequest(url, options = {}) {
  const parsed = new URL(url);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname + parsed.search,
        method: options.method || 'GET',
        headers: options.headers || {}
      },
      res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            text: Buffer.concat(chunks).toString('utf8')
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

describe('DNS Wire Parser & Response Builder Hardening', () => {
  test('parses valid A, AAAA, TXT, and CNAME queries with lowercased QNAME', () => {
    for (const [qtype, qname] of [
      [DNS_TYPE.A, 'TokenABC.Sig123.OAST.Local'],
      [DNS_TYPE.AAAA, 'ipv6.OAST.Local'],
      [DNS_TYPE.TXT, '_verify.Token.OAST.Local'],
      [DNS_TYPE.CNAME, 'alias.example.org']
    ]) {
      const pkt = buildRawDnsQuery({ id: 0xabcd, qname, qtype });
      const parsed = parseDnsQueryPacket(pkt);
      assert.ok(parsed, `Expected valid parse for qtype=${qtype}`);
      assert.equal(parsed.id, 0xabcd);
      assert.equal(parsed.qname, qname.toLowerCase());
      assert.equal(parsed.qtype, qtype);
      assert.equal(parsed.qclass, 1);
      assert.deepEqual(parsed.labels, qname.toLowerCase().split('.'));
    }
  });

  test('decodes valid DNS compression pointers and multi-hop pointer chains <= 16 jumps', () => {
    // Header (12 bytes): id=0x4242, flags=0x0100, qdcount=1
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x4242, 0);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);

    // Offset 12: label "sub" (4 bytes) + pointer to offset 22 (0xC0 0x16, 2 bytes) + QTYPE A + QCLASS IN (4 bytes) => ends at 22
    const q1 = Buffer.from([
      3, 0x73, 0x75, 0x62, // "sub"
      0xc0, 0x16,          // pointer -> offset 22
      0x00, 0x01,          // QTYPE=A
      0x00, 0x01           // QCLASS=IN
    ]);
    // Offset 22: "oast" + pointer to offset 29 (0xC0 0x1D)
    const hop1 = Buffer.from([4, 0x6f, 0x61, 0x73, 0x74, 0xc0, 0x1d]);
    // Offset 29: "local" + 0x00
    const hop2 = Buffer.from([5, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x00]);

    const pkt = Buffer.concat([header, q1, hop1, hop2]);
    const parsed = parseDnsQueryPacket(pkt);
    assert.ok(parsed);
    assert.equal(parsed.id, 0x4242);
    assert.equal(parsed.qname, 'sub.oast.local');
    assert.equal(parsed.qtype, DNS_TYPE.A);
    assert.equal(parsed.questionEndOffset, 22);
  });

  test('rejects circular compression pointer loops (0xC0 0x0C, mutual cycles, >16 hops) safely without throwing', () => {
    // 1. Direct self-loop at offset 12: 0xC0 0x0C
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x1111, 0);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);

    const directLoop = Buffer.concat([header, Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01])]);
    assert.equal(parseDnsQueryPacket(directLoop), null);

    // 2. Label followed by backward loop to offset 12: \x03foo\xC0\x0C
    const backLoop = Buffer.concat([
      header,
      Buffer.from([3, 0x66, 0x6f, 0x6f, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01])
    ]);
    assert.equal(parseDnsQueryPacket(backLoop), null);

    // 3. Mutual 2-node cycle: offset 12 -> 18, offset 18 -> 12
    const mutualLoop = Buffer.concat([
      header,
      Buffer.from([0xc0, 0x12, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c])
    ]);
    assert.equal(parseDnsQueryPacket(mutualLoop), null);

    // 4. Excessive jump chain (> 16 jumps: 18 pointers in sequence)
    const chainStart = Buffer.from([0xc0, 0x12, 0x00, 0x01, 0x00, 0x01]);
    const hops = [];
    for (let i = 0; i < 18; i++) {
      const nextOff = 18 + (i + 1) * 2;
      hops.push(Buffer.from([0xc0, nextOff]));
    }
    hops.push(Buffer.from([1, 0x61, 0x00]));
    const deepChain = Buffer.concat([header, chainStart, ...hops]);
    assert.equal(parseDnsQueryPacket(deepChain), null);
  });

  test('rejects malformed, truncated, oversized (>512B), invalid-label, and non-Buffer inputs cleanly', () => {
    assert.equal(parseDnsQueryPacket(null), null);
    assert.equal(parseDnsQueryPacket('not-a-buffer'), null);
    assert.equal(parseDnsQueryPacket(Buffer.alloc(0)), null);
    assert.equal(parseDnsQueryPacket(Buffer.alloc(11)), null);
    assert.equal(parseDnsQueryPacket(Buffer.alloc(513)), null);

    // Response packet (QR = 1) rejected
    const responsePkt = buildRawDnsQuery({ flags: 0x8180, qname: 'a.b' });
    assert.equal(parseDnsQueryPacket(responsePkt), null);

    // QDCOUNT = 0 rejected
    const zeroQd = buildRawDnsQuery({ qdcount: 0, qname: 'a.b' });
    assert.equal(parseDnsQueryPacket(zeroQd), null);

    // Out-of-bounds pointer & header pointer rejected
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);
    assert.equal(parseDnsQueryPacket(Buffer.concat([header, Buffer.from([0xc0, 0xff, 0, 1, 0, 1])])), null);
    assert.equal(parseDnsQueryPacket(Buffer.concat([header, Buffer.from([0xc0, 0x04, 0, 1, 0, 1])])), null);

    // Label length >= 64 (0x40 = 64 bytes) rejected
    const oversizedLabel = Buffer.concat([
      header,
      Buffer.from([64]),
      Buffer.alloc(64, 0x61),
      Buffer.from([0, 0, 1, 0, 1])
    ]);
    assert.equal(parseDnsQueryPacket(oversizedLabel), null);

    // Total QNAME > 253 chars rejected (4 labels x 63 chars + 3 dots = 255 chars)
    const longName = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}`;
    assert.equal(parseDnsQueryPacket(buildRawDnsQuery({ qname: longName })), null);

    // Control byte or literal dot inside a single wire label rejected
    const dotInLabel = Buffer.concat([
      header,
      Buffer.from([5, 0x61, 0x2e, 0x62, 0x63, 0x64, 0, 0, 1, 0, 1])
    ]);
    assert.equal(parseDnsQueryPacket(dotInLabel), null);

    // Truncated QTYPE/QCLASS rejected
    const valid = buildRawDnsQuery({ qname: 'ok.example' });
    assert.equal(parseDnsQueryPacket(valid.subarray(0, valid.length - 2)), null);
  });

  test('buildDnsResponsePacket generates valid A, AAAA, TXT, and NXDOMAIN responses', () => {
    const aQuery = buildRawDnsQuery({ id: 0x2222, qname: 'tok.sig.oast.local', qtype: DNS_TYPE.A });
    const aParsed = parseDnsQueryPacket(aQuery);
    const aResp = parseDnsResponseBasic(buildDnsResponsePacket(aQuery, aParsed, { answerIp: '127.0.0.1' }));
    assert.equal(aResp.id, 0x2222);
    assert.equal(aResp.qr, 1);
    assert.equal(aResp.rcode, 0);
    assert.equal(aResp.ancount, 1);
    assert.equal(aResp.answers[0].type, DNS_TYPE.A);
    assert.deepEqual([...aResp.answers[0].rdata], [127, 0, 0, 1]);

    const txtQuery = buildRawDnsQuery({ id: 0x3333, qname: 'tok.sig.oast.local', qtype: DNS_TYPE.TXT });
    const txtResp = parseDnsResponseBasic(
      buildDnsResponsePacket(txtQuery, parseDnsQueryPacket(txtQuery), { txtValue: 'oast_ack_tok' })
    );
    assert.equal(txtResp.answers[0].type, DNS_TYPE.TXT);
    const txtLen = txtResp.answers[0].rdata[0];
    assert.equal(txtResp.answers[0].rdata.subarray(1, 1 + txtLen).toString('utf8'), 'oast_ack_tok');

    const aaaaQuery = buildRawDnsQuery({ id: 0x4444, qname: 'tok.sig.oast.local', qtype: DNS_TYPE.AAAA });
    const aaaaResp = parseDnsResponseBasic(
      buildDnsResponsePacket(aaaaQuery, parseDnsQueryPacket(aaaaQuery), { answerIpv6: '::1' })
    );
    assert.equal(aaaaResp.answers[0].type, DNS_TYPE.AAAA);
    assert.equal(aaaaResp.answers[0].rdata.length, 16);
    assert.equal(aaaaResp.answers[0].rdata[15], 1);
  });
});

describe('OastDnsServer Live UDP Callback Verification', () => {
  test('validates HMAC DNS queries over UDP, rejects spoofed/unsigned queries, and survives malformed packets', async () => {
    const dnsServer = new OastDnsServer({
      host: '127.0.0.1',
      port: 0,
      baseDomain: 'oast.local',
      maxInteractions: 10
    });
    const status = await dnsServer.start();
    try {
      assert.equal(status.running, true);
      assert.ok(status.port > 0);
      assert.equal(status.baseDomain, 'oast.local');
      assert.equal('secret' in status, false);

      const probe = dnsServer.issueProbe({
        checkId: 'blind-xxe',
        target: 'https://target.example.com/xml'
      });
      assert.equal(probe.dnsHost, `${probe.tokenId}.${probe.hmacSig}.oast.local`);

      // 1. Spoofed / tampered HMAC query must be rejected (NXDOMAIN, not recorded)
      const tamperedSig = probe.hmacSig.slice(0, -1) + (probe.hmacSig.endsWith('0') ? '1' : '0');
      const spoofedQuery = buildRawDnsQuery({
        id: 0x0101,
        qname: `${probe.tokenId}.${tamperedSig}.oast.local`,
        qtype: DNS_TYPE.A
      });
      const spoofedReply = parseDnsResponseBasic(
        await sendUdpDnsQuery('127.0.0.1', status.port, spoofedQuery)
      );
      assert.equal(spoofedReply.rcode, 3);
      assert.equal(spoofedReply.ancount, 0);
      assert.equal(dnsServer.getInteractions(probe.tokenId).length, 0);

      // 2. Unsigned <tokenId>.<baseDomain> without HMAC tag must be rejected
      const unsignedQuery = buildRawDnsQuery({
        id: 0x0102,
        qname: `${probe.tokenId}.oast.local`,
        qtype: DNS_TYPE.A
      });
      const unsignedReply = parseDnsResponseBasic(
        await sendUdpDnsQuery('127.0.0.1', status.port, unsignedQuery)
      );
      assert.equal(unsignedReply.rcode, 3);
      assert.equal(dnsServer.getInteractions(probe.tokenId).length, 0);

      // 3. Malformed circular pointer packet sent over UDP must NOT crash server
      const badSock = dgram.createSocket('udp4');
      const malformedLoop = Buffer.from([
        0x99, 0x99, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01
      ]);
      await new Promise(resolve => badSock.send(malformedLoop, status.port, '127.0.0.1', () => {
        badSock.close();
        resolve();
      }));

      // 4. Valid HMAC-signed DNS A query succeeds and wakes waitForInteraction
      const waitPromise = dnsServer.waitForInteraction(probe.tokenId, 2000);
      const validQuery = buildRawDnsQuery({
        id: 0x0202,
        qname: probe.dnsHost,
        qtype: DNS_TYPE.A
      });
      const validReply = parseDnsResponseBasic(
        await sendUdpDnsQuery('127.0.0.1', status.port, validQuery)
      );
      assert.equal(validReply.id, 0x0202);
      assert.equal(validReply.rcode, 0);
      assert.equal(validReply.ancount, 1);
      assert.deepEqual([...validReply.answers[0].rdata], [127, 0, 0, 1]);

      const interaction = await waitPromise;
      assert.ok(interaction);
      assert.equal(interaction.protocol, 'dns');
      assert.equal(interaction.tokenId, probe.tokenId);
      assert.equal(interaction.qname, probe.dnsHost);
      assert.equal(interaction.qtype, DNS_TYPE.A);
      assert.equal(interaction.remoteAddress, '127.0.0.1');
      assert.equal(interaction.verified, true);
      assert.equal(dnsServer.getInteractions(probe.tokenId).length, 1);

      // 5. Valid TXT query with subdomain prefix correlates to same tokenId
      const txtQuery = buildRawDnsQuery({
        id: 0x0203,
        qname: `exfil-data.${probe.dnsHost}`,
        qtype: DNS_TYPE.TXT
      });
      const txtReply = parseDnsResponseBasic(
        await sendUdpDnsQuery('127.0.0.1', status.port, txtQuery)
      );
      assert.equal(txtReply.rcode, 0);
      assert.equal(txtReply.ancount, 1);
      assert.equal(txtReply.answers[0].type, DNS_TYPE.TXT);
      assert.equal(dnsServer.getInteractions(probe.tokenId).length, 2);
    } finally {
      await dnsServer.stop();
    }
    assert.equal(dnsServer.getStatus().running, false);
  });
});

describe('OastProviderManager Multi-Protocol Modes & SSRF Hardening', () => {
  test('local-dns-http mode correlates HTTP and UDP DNS callbacks for the same probe token and stops cleanly', async () => {
    const manager = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      httpPort: 0,
      dnsPort: 0,
      baseDomain: 'oast.local'
    });

    const started = await manager.start();
    try {
      assert.equal(started.mode, 'local-dns-http');
      assert.equal(started.running, true);
      assert.ok(started.httpBaseUrl.startsWith('http://127.0.0.1:'));
      assert.ok(started.httpPort > 0);
      assert.ok(started.dnsPort > 0);
      assert.equal(started.baseDomain, 'oast.local');

      const probe = manager.generateProbe({
        checkId: 'ssrf-surface',
        target: 'https://target.example.com/webhook'
      });
      assert.ok(probe.tokenId);
      assert.ok(probe.httpUrl.startsWith(started.httpBaseUrl));
      assert.equal(probe.dnsHost, `${probe.tokenId}.${probe.hmacSig}.oast.local`);
      assert.ok(probe.expiresAt > Date.now());

      // Trigger HTTP callback
      const httpWait = manager.waitForCallback(probe.tokenId, { timeoutMs: 2000, protocol: 'http' });
      const httpRes = await localHttpRequest(probe.httpUrl);
      assert.equal(httpRes.status, 200);
      assert.equal(httpRes.text, `oast_ack_${probe.tokenId}`);
      const httpHit = await httpWait;
      assert.ok(httpHit);
      assert.equal(httpHit.protocol, 'http');
      assert.equal(httpHit.tokenId, probe.tokenId);

      // Trigger correlated DNS callback for the SAME probe token
      const dnsWait = manager.waitForCallback(probe.tokenId, { timeoutMs: 2000, protocol: 'dns' });
      const dnsQuery = buildRawDnsQuery({ id: 0x5555, qname: probe.dnsHost, qtype: DNS_TYPE.A });
      const dnsResp = parseDnsResponseBasic(
        await sendUdpDnsQuery('127.0.0.1', started.dnsPort, dnsQuery)
      );
      assert.equal(dnsResp.rcode, 0);
      const dnsHit = await dnsWait;
      assert.ok(dnsHit);
      assert.equal(dnsHit.protocol, 'dns');
      assert.equal(dnsHit.tokenId, probe.tokenId);
      assert.equal(dnsHit.qname, probe.dnsHost);

      // Both HTTP and DNS callbacks are correlated under the single tokenId
      const correlated = manager.getInteractions(probe.tokenId);
      assert.equal(correlated.length, 2);
      assert.deepEqual(correlated.map(i => i.protocol).sort(), ['dns', 'http']);
      assert.equal(manager.getStatus().verifiedInteractionsCount, 2);
    } finally {
      await manager.stop();
    }

    const stopped = manager.getStatus();
    assert.equal(stopped.running, false);
    assert.equal(stopped.httpBaseUrl, null);
  });

  test('interactsh / remote-relay mode enforces SSRF policy, HTTPS, redirect: manual, bounded poll size, and secret masking', async () => {
    let fetchCalls = 0;
    const neverCalledFetcher = async () => {
      fetchCalls += 1;
      return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
    };

    // 1. Block cloud metadata http://169.254.169.254
    const metaMgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'http://169.254.169.254/latest/meta-data',
      fetcher: neverCalledFetcher
    });
    await assert.rejects(() => metaMgr.start(), /SSRF|metadata|forbidden/i);
    assert.equal(fetchCalls, 0);

    // 2. Block loopback http://127.0.0.1 when !allowPrivate
    const loopbackMgr = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'http://127.0.0.1:8080/relay',
      allowPrivate: false,
      fetcher: neverCalledFetcher
    });
    await assert.rejects(() => loopbackMgr.start(), /SSRF|private|loopback|https/i);
    assert.equal(fetchCalls, 0);

    // 3. Block plain HTTP even on public domain when !allowPrivate
    const plainHttpMgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'http://oast.example.com',
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: neverCalledFetcher
    });
    await assert.rejects(() => plainHttpMgr.start(), /https/i);
    assert.equal(fetchCalls, 0);

    // 4. Block DNS rebinding to 169.254.169.254
    const rebindMgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://rebind-relay.example.com',
      dnsResolver: async () => ['169.254.169.254'],
      fetcher: neverCalledFetcher
    });
    await assert.rejects(() => rebindMgr.start(), /SSRF|metadata|forbidden/i);
    assert.equal(fetchCalls, 0);

    // 5. Block 3xx redirect returned by relay
    const redirectMgr = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'https://relay.example.com',
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async (_url, init) => {
        assert.equal(init.redirect, 'manual');
        return { ok: false, status: 302, headers: new Headers({ location: 'http://169.254.169.254/' }), text: async () => '' };
      }
    });
    await assert.rejects(() => redirectMgr.start(), /redirect.*SSRF/i);

    // 6. Valid HTTPS relay lifecycle: register, probe generation, poll & correlate DNS/HTTP, dedupe, mask secrets
    const bearerSecret = 'super-secret-bearer-token-987654';
    const requestsSeen = [];
    let pollStep = 0;
    let probeRef = null;

    const validMgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://relay.oast.example/api?access_token=querySecretVal123',
      publicDomain: 'oast.public.example',
      bearerToken: bearerSecret,
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async (url, init) => {
        requestsSeen.push({ url, method: init.method, headers: init.headers, redirect: init.redirect });
        assert.equal(init.redirect, 'manual');
        assert.equal(init.headers.Authorization, `Bearer ${bearerSecret}`);

        if (url.includes('/register')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ correlationId: 'corr-abc-123', publicDomain: 'oast.public.example' })
          };
        }
        if (url.includes('/poll')) {
          pollStep += 1;
          if (pollStep === 1) {
            return {
              ok: true,
              status: 200,
              headers: new Headers(),
              text: async () => JSON.stringify({
                data: [
                  // Valid DNS callback
                  {
                    id: 'evt-dns-1',
                    protocol: 'dns',
                    qname: `${probeRef.tokenId}.oast.public.example`,
                    qtype: 1,
                    remoteAddress: '198.51.100.10',
                    timestamp: Date.now()
                  },
                  // Valid HTTP callback
                  {
                    id: 'evt-http-1',
                    protocol: 'http',
                    method: 'POST',
                    path: `/oast/${probeRef.tokenId}/${probeRef.hmacSig}`,
                    remoteAddress: '198.51.100.11',
                    timestamp: Date.now()
                  },
                  // Tampered HMAC HTTP callback (must be rejected!)
                  {
                    id: 'evt-http-forged',
                    protocol: 'http',
                    method: 'GET',
                    path: `/oast/${probeRef.tokenId}/00000000000000000000`,
                    remoteAddress: '198.51.100.99',
                    timestamp: Date.now()
                  }
                ]
              })
            };
          }
          // Second poll returns duplicate evt-dns-1 (must be deduplicated)
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({
              data: [
                {
                  id: 'evt-dns-1',
                  protocol: 'dns',
                  qname: `${probeRef.tokenId}.oast.public.example`,
                  qtype: 1,
                  remoteAddress: '198.51.100.10',
                  timestamp: Date.now()
                }
              ]
            })
          };
        }
        return { ok: true, status: 200, headers: new Headers(), text: async () => '{"ok":true}' };
      }
    });

    const statusBefore = validMgr.getStatus();
    assert.equal(statusBefore.bearerToken, '__masked__');
    assert.equal(statusBefore.hasBearerToken, true);
    assert.ok(!JSON.stringify(statusBefore).includes(bearerSecret));
    assert.ok(!JSON.stringify(statusBefore).includes('querySecretVal123'));

    const started = await validMgr.start();
    try {
      assert.equal(started.running, true);
      assert.equal(started.correlationId, 'corr-abc-123');
      assert.equal(started.publicDomain, 'oast.public.example');

      probeRef = validMgr.generateProbe({
        checkId: 'ssrf-surface',
        target: 'https://cloud.target.example/fetch'
      });
      assert.equal(probeRef.dnsHost, `${probeRef.tokenId}.${probeRef.hmacSig}.oast.public.example`);
      assert.equal(probeRef.httpUrl, `https://oast.public.example/oast/${probeRef.tokenId}/${probeRef.hmacSig}`);
      assert.equal(probeRef.correlationId, 'corr-abc-123');

      const firstPoll = await validMgr.pollRemote();
      assert.equal(firstPoll.length, 2);
      assert.deepEqual(firstPoll.map(e => e.protocol).sort(), ['dns', 'http']);

      // Second poll deduplicates evt-dns-1
      const secondPoll = await validMgr.pollRemote();
      assert.equal(secondPoll.length, 0);

      const interactions = validMgr.getInteractions(probeRef.tokenId);
      assert.equal(interactions.length, 2);
      assert.ok(!JSON.stringify(interactions).includes(bearerSecret));

      const waited = await validMgr.waitForCallback(probeRef.tokenId, { timeoutMs: 200 });
      assert.ok(waited);
    } finally {
      await validMgr.stop();
    }

    assert.ok(requestsSeen.some(r => r.url.includes('/deregister')));
    const statusAfter = validMgr.getStatus();
    assert.equal(statusAfter.running, false);
    assert.ok(!JSON.stringify(statusAfter).includes(bearerSecret));
    assert.ok(!JSON.stringify(statusAfter).includes('querySecretVal123'));
  });

  test('remote-relay rejects oversized poll responses > 256 KiB and supports withOastProvider', async () => {
    const oversizedMgr = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'https://relay.oast.example',
      autoRegister: false,
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => 'x'.repeat(256 * 1024 + 64)
      })
    });

    await oversizedMgr.start();
    try {
      await assert.rejects(() => oversizedMgr.pollRemote(), /exceeded maximum size|262144/i);
    } finally {
      await oversizedMgr.stop();
    }

    await withOastProvider({ mode: 'local-http', host: '127.0.0.1', port: 0 }, async provider => {
      const status = provider.getStatus();
      assert.equal(status.mode, 'local-http');
      assert.equal(status.running, true);
      const probe = provider.generateProbe({ checkId: 'xxe', target: 'https://app.example' });
      assert.equal(probe.dnsHost, null);
      assert.ok(probe.httpUrl.startsWith('http://127.0.0.1:'));
    });

    assert.throws(() => new OastProviderManager({ mode: 'invalid-mode' }), /Unsupported OAST provider mode/);
  });

  test('fuzzing parseDnsQueryPacket never throws, OastDnsServer caps interactions/TTL, and waitForCallback polls remote relay', async () => {
    // 1. Fuzz 120 random byte payloads of lengths 0..600
    for (let i = 0; i < 120; i++) {
      const randLen = (i * 17) % 601;
      const buf = crypto.randomBytes(randLen);
      assert.doesNotThrow(() => {
        const res = parseDnsQueryPacket(buf);
        assert.ok(res === null || typeof res.qname === 'string');
      });
    }

    // 2. OastDnsServer enforces maxInteractions cap and tokenTtlMs expiry
    const cappedDns = new OastDnsServer({
      host: '127.0.0.1',
      port: 0,
      baseDomain: 'oast.local',
      maxInteractions: 3,
      maxInteractionsPerToken: 3,
      tokenTtlMs: 30000
    });
    const cappedStatus = await cappedDns.start();
    try {
      const probe = cappedDns.issueProbe({ checkId: 'dns-cap', target: 'https://cap.example' });
      for (let i = 0; i < 5; i++) {
        const q = buildRawDnsQuery({ id: 0x7000 + i, qname: `n${i}.${probe.dnsHost}`, qtype: DNS_TYPE.A });
        const reply = parseDnsResponseBasic(await sendUdpDnsQuery('127.0.0.1', cappedStatus.port, q));
        assert.equal(reply.rcode, 0);
      }
      assert.equal(cappedDns.getInteractions(probe.tokenId).length, 3);
      assert.equal(cappedDns.getInteractions().length, 3);
    } finally {
      await cappedDns.stop();
    }

    // 3. Even with allowPrivate: true, cloud metadata 169.254.169.254 remains strictly blocked
    let blockedFetchCount = 0;
    const metaAllowPrivateMgr = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'http://169.254.169.254/latest',
      allowPrivate: true,
      fetcher: async () => {
        blockedFetchCount += 1;
        return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
      }
    });
    await assert.rejects(() => metaAllowPrivateMgr.start(), /SSRF|metadata|forbidden/i);
    assert.equal(blockedFetchCount, 0);

    // 4. waitForCallback actively polls remote relay until callback arrives on subsequent poll
    let activePollCount = 0;
    let activeProbe = null;
    const pollingMgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://active.relay.example',
      autoRegister: false,
      pollIntervalMs: 25,
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async () => {
        activePollCount += 1;
        if (activePollCount < 2) {
          return { ok: true, status: 200, headers: new Headers(), text: async () => '{"data":[]}' };
        }
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          text: async () => JSON.stringify({
            data: [{
              id: 'delayed-dns-hit',
              protocol: 'dns',
              qname: `${activeProbe.tokenId}.active.relay.example`,
              qtype: 1,
              remoteAddress: '203.0.113.5',
              timestamp: Date.now()
            }]
          })
        };
      }
    });
    await pollingMgr.start();
    try {
      activeProbe = pollingMgr.generateProbe({ checkId: 'blind-ssrf', target: 'https://target.example' });
      const hit = await pollingMgr.waitForCallback(activeProbe.tokenId, { timeoutMs: 1000, pollIntervalMs: 25 });
      assert.ok(hit);
      assert.equal(hit.protocol, 'dns');
      assert.equal(hit.tokenId, activeProbe.tokenId);
      assert.ok(activePollCount >= 2);
    } finally {
      await pollingMgr.stop();
    }
  });

  test('FINDING-2: remote HTTP correlation strictly requires matching HMAC (no tokenId/uniqueId exemption) and remote DNS probes embed HMAC', async () => {
    const mgr = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://relay.oast.example',
      publicDomain: 'oast.public.example',
      autoRegister: false,
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({
          data: [
            // Forged HTTP callbacks supplying tokenId/uniqueId/unique-id without hmacSig MUST be rejected
            {
              id: 'http-no-hmac-tokenid',
              protocol: 'http',
              method: 'GET',
              path: '/unrelated',
              tokenId: probeA.tokenId,
              remoteAddress: '198.51.100.1'
            },
            {
              id: 'http-no-hmac-uniqueid',
              protocol: 'http',
              method: 'POST',
              uniqueId: probeA.tokenId,
              remoteAddress: '198.51.100.2'
            },
            {
              id: 'http-no-hmac-kebab',
              protocol: 'http',
              method: 'GET',
              'unique-id': probeA.tokenId,
              remoteAddress: '198.51.100.3'
            },
            {
              id: 'http-wrong-hmac-tokenid',
              protocol: 'http',
              method: 'GET',
              tokenId: probeA.tokenId,
              hmacSig: 'ffffffffffffffffffff',
              remoteAddress: '198.51.100.4'
            },
            // Forged DNS callback with wrong 20-hex HMAC label MUST be rejected
            {
              id: 'dns-wrong-hmac',
              protocol: 'dns',
              qname: `${probeA.tokenId}.00000000000000000000.oast.public.example`,
              qtype: 1,
              remoteAddress: '198.51.100.5'
            },
            // Valid signed DNS callback MUST be verified
            {
              id: 'dns-signed-ok',
              protocol: 'dns',
              qname: probeA.dnsHost,
              qtype: 1,
              remoteAddress: '198.51.100.6'
            },
            // Valid signed HTTP callback via tokenId + hmacSig MUST be verified
            {
              id: 'http-signed-ok',
              protocol: 'http',
              method: 'POST',
              tokenId: probeA.tokenId,
              hmacSig: probeA.hmacSig,
              remoteAddress: '198.51.100.7'
            }
          ]
        })
      })
    });

    let probeA;
    await mgr.start();
    try {
      probeA = mgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' });
      assert.equal(probeA.dnsHost, `${probeA.tokenId}.${probeA.hmacSig}.oast.public.example`);

      // When domain length would push signed DNS host past 253 chars, falls back to tokenId.domain
      const longDomain = `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}.${'d'.repeat(55)}.example`;
      const longMgr = new OastProviderManager({
        mode: 'remote-relay',
        relayUrl: 'https://relay.oast.example',
        publicDomain: longDomain,
        autoRegister: false
      });
      const longProbe = longMgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' });
      assert.ok(longProbe.dnsHost.length <= 253);
      assert.equal(longProbe.dnsHost, `${longProbe.tokenId}.${longDomain}`);

      const hits = await mgr.pollRemote();
      assert.equal(hits.length, 2);
      assert.deepEqual(hits.map(h => h.id).sort(), ['dns-signed-ok', 'http-signed-ok']);
      assert.ok(hits.every(h => h.verified === true && h.hmacSig === probeA.hmacSig));
    } finally {
      await mgr.stop();
    }
  });

  test('FINDING-8: remote OAST relay uses pinnedDialer / dialPinnedSourceIpRequest when no custom fetcher is supplied and never calls globalThis.fetch unpinned', async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      throw new Error('globalThis.fetch must not be called when using pinned IP dialing');
    };

    try {
      // 1. Injected pinnedDialer verifies exact options passed (resolvedIps, tlsRejectUnauthorized: true, etc.)
      const dialCalls = [];
      let probeRef = null;
      const mgr = new OastProviderManager({
        mode: 'interactsh',
        relayUrl: 'https://relay.oast.example/v1',
        publicDomain: 'oast.public.example',
        bearerToken: 'tok_pin_test_123',
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        pinnedDialer: async (url, opts) => {
          dialCalls.push({ url, opts });
          assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
          assert.equal(opts.pinnedIp, '93.184.216.34');
          assert.equal(opts.tlsRejectUnauthorized, true);
          assert.equal(opts.headers.Authorization, 'Bearer tok_pin_test_123');
          if (url.includes('/register')) {
            return {
              status: 200,
              headers: { 'content-type': 'application/json' },
              text: JSON.stringify({ correlationId: 'pinned-corr-1' })
            };
          }
          if (url.includes('/poll')) {
            return {
              status: 200,
              headers: { 'content-type': 'application/json' },
              text: JSON.stringify({
                data: [{
                  id: 'pinned-http-1',
                  protocol: 'http',
                  method: 'GET',
                  path: `/oast/${probeRef.tokenId}/${probeRef.hmacSig}`,
                  remoteAddress: '198.51.100.77'
                }]
              })
            };
          }
          return { status: 200, headers: {}, text: '{"ok":true}' };
        }
      });

      await mgr.start();
      try {
        probeRef = mgr.generateProbe({ checkId: 'ssrf', target: 'https://target.example' });
        const hits = await mgr.pollRemote();
        assert.equal(hits.length, 1);
        assert.equal(hits[0].id, 'pinned-http-1');
      } finally {
        await mgr.stop();
      }
      assert.ok(dialCalls.length >= 3);

      // 2. Real dialPinnedSourceIpRequest (no fetcher, no pinnedDialer) against live local HTTP server
      let serverMode = 'ok';
      let observedHostHeader = '';
      const server = http.createServer((req, res) => {
        observedHostHeader = req.headers.host || '';
        if (serverMode === 'redirect') {
          res.writeHead(302, { Location: 'http://169.254.169.254/latest' });
          res.end();
          return;
        }
        if (serverMode === 'oversized') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ data: 'x'.repeat(256 * 1024 + 512) }));
          return;
        }
        if (req.url.includes('/register')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ correlationId: 'live-pinned-corr' }));
          return;
        }
        if (req.url.includes('/poll')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ data: [] }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });

      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const { port } = server.address();
      try {
        const liveMgr = new OastProviderManager({
          mode: 'remote-relay',
          relayUrl: `http://pinned-relay.local:${port}`,
          allowPrivate: true,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        });
        await liveMgr.start();
        try {
          assert.equal(observedHostHeader, `pinned-relay.local:${port}`);
          const emptyPoll = await liveMgr.pollRemote();
          assert.deepEqual(emptyPoll, []);

          serverMode = 'redirect';
          await assert.rejects(() => liveMgr.pollRemote(), /redirect.*SSRF/i);

          serverMode = 'oversized';
          await assert.rejects(() => liveMgr.pollRemote(), /exceeded maximum size/i);
        } finally {
          serverMode = 'ok';
          await liveMgr.stop();
        }
      } finally {
        await new Promise(resolve => server.close(resolve));
      }
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe('Smart Auto OAST Mode Resolution', () => {
  test('isLocalOrPrivateTarget classifies loopback/RFC1918/local hosts and rejects public & metadata hosts', () => {
    assert.equal(isLocalOrPrivateTarget('http://127.0.0.1:3000'), true);
    assert.equal(isLocalOrPrivateTarget('http://localhost:8080/api'), true);
    assert.equal(isLocalOrPrivateTarget('http://app.localhost:3000'), true);
    assert.equal(isLocalOrPrivateTarget('http://[::1]:8080'), true);
    assert.equal(isLocalOrPrivateTarget('http://192.168.1.50'), true);
    assert.equal(isLocalOrPrivateTarget('http://10.0.0.12:8443'), true);
    assert.equal(isLocalOrPrivateTarget('http://172.16.5.10'), true);
    assert.equal(isLocalOrPrivateTarget('http://lab.local'), true);
    assert.equal(isLocalOrPrivateTarget('http://host.docker.internal:5000'), true);

    // Public hosts and cloud metadata must NOT be classified as local OAST targets
    assert.equal(isLocalOrPrivateTarget('https://example.com'), false);
    assert.equal(isLocalOrPrivateTarget('https://93.184.216.34'), false);
    assert.equal(isLocalOrPrivateTarget('http://169.254.169.254/latest/meta-data'), false);
    assert.equal(isLocalOrPrivateTarget('http://100.100.100.200'), false);
    assert.equal(isLocalOrPrivateTarget('http://metadata.google.internal'), false);
    assert.equal(isLocalOrPrivateTarget('http://instance-data.ec2.internal'), false);
    assert.equal(isLocalOrPrivateTarget(''), false);
  });

  test('resolveAutoOastMode selects local-http for local/private targets, off for public targets, and remote-relay when relayUrl is set', () => {
    assert.deepEqual(OAST_SCAN_MODE_OPTIONS, [
      'auto',
      'off',
      'local-http',
      'local-dns-http',
      'interactsh',
      'remote-relay'
    ]);

    const localAuto = resolveAutoOastMode({
      requestedMode: 'auto',
      targets: ['http://127.0.0.1:4000']
    });
    assert.equal(localAuto.enabled, true);
    assert.equal(localAuto.effectiveMode, 'local-http');
    assert.equal(localAuto.autoResolved, true);

    const lanAuto = resolveAutoOastMode({
      requestedMode: 'auto',
      targets: ['http://192.168.10.25:8080']
    });
    assert.equal(lanAuto.enabled, true);
    assert.equal(lanAuto.effectiveMode, 'local-http');

    const publicAuto = resolveAutoOastMode({
      requestedMode: 'auto',
      targets: ['https://app.example.com']
    });
    assert.equal(publicAuto.enabled, false);
    assert.equal(publicAuto.effectiveMode, null);
    assert.equal(publicAuto.autoResolved, true);

    const relayAuto = resolveAutoOastMode({
      requestedMode: 'auto',
      targets: ['https://app.example.com'],
      relayUrl: 'https://oast.example.com'
    });
    assert.equal(relayAuto.enabled, true);
    assert.equal(relayAuto.effectiveMode, 'remote-relay');
    assert.equal(relayAuto.autoResolved, true);

    const explicitOff = resolveAutoOastMode({
      requestedMode: 'off',
      targets: ['http://127.0.0.1:4000']
    });
    assert.equal(explicitOff.enabled, false);
    assert.equal(explicitOff.effectiveMode, null);

    const explicitDns = resolveAutoOastMode({
      requestedMode: 'local-dns-http',
      targets: ['https://app.example.com']
    });
    assert.equal(explicitDns.enabled, true);
    assert.equal(explicitDns.effectiveMode, 'local-dns-http');
    assert.equal(explicitDns.autoResolved, false);

    assert.throws(
      () => resolveAutoOastMode({ requestedMode: 'invalid-mode', targets: ['http://localhost'] }),
      /Unsupported OAST mode/
    );
  });
});

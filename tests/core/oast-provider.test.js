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
  maskOastHmacSig,
  maskRelayUrlSecrets,
  parseDnsQueryPacket,
  redactOastCallbackSignaturesInText,
  resolveAutoOastMode,
  serializeOastInteractionForUi,
  validateRemotePublicDomain,
  withOastProvider
} from '../../core/oast-server.js';
import { isForbiddenMetadataHost, validateTargetUrl } from '../../core/validator.js';
import { redactEndpointQuery } from '../../core/ai-advisor.js';
import { createTrackedFetch, buildReproductionContext } from '../../core/reproduction.js';
import { buildProofBasedArtifact } from '../../core/compliance-proof.js';
import runSsrfCheck from '../../checks/ssrf-surface.js';
import runXxeCheck from '../../checks/xxe-injection.js';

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
                  // Valid signed DNS callback
                  {
                    id: 'evt-dns-1',
                    protocol: 'dns',
                    qname: `${probeRef.tokenId}.${probeRef.hmacSig}.oast.public.example`,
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
                  qname: `${probeRef.tokenId}.${probeRef.hmacSig}.oast.public.example`,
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
              qname: `${activeProbe.tokenId}.${activeProbe.hmacSig}.active.relay.example`,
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
            // Unsigned DNS callback (<tokenId>.<domain>) MUST be rejected
            {
              id: 'dns-unsigned-qname',
              protocol: 'dns',
              qname: `${probeA.tokenId}.oast.public.example`,
              qtype: 1,
              remoteAddress: '198.51.100.51'
            },
            // Unsigned DNS callback with uniqueId only MUST be rejected
            {
              id: 'dns-uniqueid-only',
              protocol: 'dns',
              uniqueId: probeA.tokenId,
              qtype: 1,
              remoteAddress: '198.51.100.52'
            },
            // Forged DNS callback with non-20-hex label MUST be rejected
            {
              id: 'dns-nonhex-label',
              protocol: 'dns',
              qname: `${probeA.tokenId}.forgednonhexlabel0000.oast.public.example`,
              qtype: 1,
              remoteAddress: '198.51.100.53'
            },
            // Unsigned DNS callback with unique-id + unsigned qname MUST be rejected
            {
              id: 'dns-kebab-unsigned',
              protocol: 'dns',
              'unique-id': probeA.tokenId,
              qname: `${probeA.tokenId}.oast.public.example`,
              qtype: 1,
              remoteAddress: '198.51.100.54'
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

      // When domain length would push signed DNS host past 253 chars, NEVER fall back to unsigned domain; throw explicit Error
      const longDomain = `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}.${'d'.repeat(55)}.example`;
      const longMgr = new OastProviderManager({
        mode: 'remote-relay',
        relayUrl: 'https://relay.oast.example',
        publicDomain: longDomain,
        autoRegister: false
      });
      assert.throws(
        () => longMgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' }),
        /too long to embed HMAC signature within 253-char DNS limit/i
      );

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

describe('OAST Telemetry Serialization, HMAC Masking & Callback Isolation', () => {
  test('maskOastHmacSig masks short, medium, and full HMAC signatures and handles nullish/control inputs', () => {
    assert.equal(maskOastHmacSig(null), null);
    assert.equal(maskOastHmacSig(undefined), null);
    assert.equal(maskOastHmacSig(''), null);
    assert.equal(maskOastHmacSig('  \r\n\t '), null);

    assert.equal(maskOastHmacSig('a'), '***');
    assert.equal(maskOastHmacSig('ab'), '***');
    assert.equal(maskOastHmacSig('abcdef'), 'ab...');
    assert.equal(maskOastHmacSig('12345678'), '12...');

    assert.equal(maskOastHmacSig('0123456789abcdef9999'), '0123...9999');
    assert.equal(maskOastHmacSig('  abcd\r\n1234efgh\x00wxyz  '), 'abcd...wxyz');
  });

  test('serializeOastInteractionForUi redacts raw HMAC across fields, masks sensitive headers, and caps bodyPreview at 512 chars', () => {
    const rawSig = 'a1b2c3d4e5f60718293a';
    const expectedPreview = 'a1b2...293a';
    const longBody = `prefix-${rawSig}-` + 'B'.repeat(600);

    const serialized = serializeOastInteractionForUi({
      id: 'int-1\r\n',
      tokenId: 'tok_abc123',
      hmacSig: rawSig,
      protocol: 'HTTP',
      method: 'post',
      path: `/oast/tok_abc123/${rawSig}/callback?leak=${rawSig.toUpperCase()}`,
      qname: `tok_abc123.${rawSig.toUpperCase()}.oast.local`,
      qtype: 16,
      remoteAddress: '127.0.0.1',
      userAgent: `ProbeAgent/1.0 (${rawSig})`,
      headers: {
        Authorization: 'Bearer super-secret-token',
        Cookie: 'sid=topsecret',
        'Set-Cookie': 'session=xyz',
        'Proxy-Authorization': 'Basic dXNlcjpwYXNz',
        'X-API-Key': 'api-key-secret',
        'X-Auth-Token': 'auth-tok-secret',
        'X-Custom-Header': `safe-${rawSig}-ok\r\ninjected`,
        '__proto__': 'polluted',
        constructor: 'polluted'
      },
      bodyPreview: longBody,
      timestamp: '2026-12-03T12:00:00.000Z',
      verified: 1
    });

    assert.equal(serialized.id, 'int-1');
    assert.equal(serialized.tokenId, 'tok_abc123');
    assert.equal(serialized.hmacPreview, expectedPreview);
    assert.equal(serialized.hmacSig, undefined);
    assert.equal(serialized.protocol, 'http');
    assert.equal(serialized.method, 'POST');
    assert.equal(serialized.qtype, 16);
    assert.equal(serialized.remoteAddress, '127.0.0.1');
    assert.equal(serialized.verified, true);
    assert.equal(serialized.timestamp, Date.parse('2026-12-03T12:00:00.000Z'));

    // Raw HMAC must never survive in any serialized field (case-insensitive)
    const dump = JSON.stringify(serialized).toLowerCase();
    assert.equal(dump.includes(rawSig.toLowerCase()), false, 'Raw HMAC leaked in serialized output');
    assert.ok(serialized.path.includes(expectedPreview));
    assert.ok(serialized.qname.includes(expectedPreview));
    assert.ok(serialized.userAgent.includes(expectedPreview));
    assert.ok(serialized.headers['x-custom-header'].includes(expectedPreview));

    // All 6 sensitive headers must be redacted
    for (const sensitiveKey of [
      'authorization',
      'cookie',
      'set-cookie',
      'proxy-authorization',
      'x-api-key',
      'x-auth-token'
    ]) {
      assert.equal(serialized.headers[sensitiveKey], '[REDACTED]', `Expected ${sensitiveKey} to be redacted`);
    }
    assert.equal(Object.prototype.hasOwnProperty.call(serialized.headers, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(serialized.headers, 'constructor'), false);

    // bodyPreview truncated strictly at 512 chars after HMAC redaction
    assert.equal(serialized.bodyPreview.length, 512);
    assert.ok(serialized.bodyPreview.startsWith(`prefix-${expectedPreview}-`));

    // Path regex fallback masks 16+ hex HMAC segment even when raw hmacSig is omitted
    const pathOnly = serializeOastInteractionForUi({
      path: '/oast/tok_xyz/deadbeef0123456789ab/hit'
    });
    assert.equal(pathOnly.protocol, 'http');
    assert.equal(pathOnly.path, '/oast/tok_xyz/dead...89ab/hit');

    // Nullish/non-object input degrades safely
    const empty = serializeOastInteractionForUi(null);
    assert.equal(empty.hmacPreview, null);
    assert.equal(empty.verified, false);
    assert.deepEqual(empty.headers, {});
    assert.equal(empty.bodyPreview, '');
  });

  test('OastProviderManager.getStatus().baseUrl stays in parity with httpBaseUrl across local and remote modes', async () => {
    const httpMgr = new OastProviderManager({ mode: 'local-http', host: '127.0.0.1', port: 0 });
    assert.equal(httpMgr.getStatus().baseUrl, null);
    assert.equal(httpMgr.getStatus().httpBaseUrl, null);
    await httpMgr.start();
    try {
      const runningStatus = httpMgr.getStatus();
      assert.equal(runningStatus.running, true);
      assert.ok(typeof runningStatus.httpBaseUrl === 'string' && runningStatus.httpBaseUrl.startsWith('http://127.0.0.1:'));
      assert.equal(runningStatus.baseUrl, runningStatus.httpBaseUrl);
    } finally {
      await httpMgr.stop();
    }
    assert.equal(httpMgr.getStatus().baseUrl, null);
    assert.equal(httpMgr.getStatus().httpBaseUrl, null);

    const dualMgr = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      port: 0,
      dnsHost: '127.0.0.1',
      dnsPort: 0
    });
    await dualMgr.start();
    try {
      const dualStatus = dualMgr.getStatus();
      assert.equal(dualStatus.running, true);
      assert.ok(typeof dualStatus.httpBaseUrl === 'string' && dualStatus.httpBaseUrl.startsWith('http://127.0.0.1:'));
      assert.equal(dualStatus.baseUrl, dualStatus.httpBaseUrl);
      assert.ok(Number.isInteger(dualStatus.dnsPort) && dualStatus.dnsPort > 0);
    } finally {
      await dualMgr.stop();
    }

    const remoteMgr = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'https://relay.oast.example/v1?token=secret123',
      autoRegister: false
    });
    const remoteStatus = remoteMgr.getStatus();
    assert.equal(remoteStatus.baseUrl, null);
    assert.equal(remoteStatus.httpBaseUrl, null);
  });

  test('OastProviderManager onInteraction receives verified HTTP/DNS callbacks and isolates throwing callbacks', async () => {
    const observed = [];
    let shouldThrow = true;

    const mgr = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      port: 0,
      dnsHost: '127.0.0.1',
      dnsPort: 0,
      baseDomain: 'oast.local',
      onInteraction: interaction => {
        observed.push(interaction);
        if (shouldThrow) {
          throw new Error('boom from onInteraction listener');
        }
      }
    });

    await mgr.start();
    try {
      const probe = mgr.generateProbe({ checkId: 'ssrf-cb', target: 'http://127.0.0.1:3000', parameter: 'url' });

      // Forged HTTP request with bad HMAC must return 403 and NOT trigger onInteraction
      const badHttp = await localHttpRequest(`${mgr.getStatus().httpBaseUrl}/oast/${probe.tokenId}/00000000000000000000`);
      assert.equal(badHttp.status, 403);
      assert.equal(observed.length, 0);

      // Valid HTTP callback triggers throwing onInteraction without breaking HTTP 200 ACK or recording
      const goodHttp = await localHttpRequest(probe.callbackUrl, {
        method: 'POST',
        headers: {
          'User-Agent': 'TestCallbackAgent/1.0',
          Authorization: 'Bearer raw-secret-hdr',
          'Content-Type': 'text/plain'
        },
        body: 'callback-payload-body'
      });
      assert.equal(goodHttp.status, 200);
      assert.equal(goodHttp.text, `oast_ack_${probe.tokenId}`);
      assert.equal(observed.length, 1);
      assert.equal(observed[0].protocol, 'http');

      // Valid DNS callback also invokes onInteraction and records cleanly
      shouldThrow = false;
      const dnsPort = mgr.getStatus().dnsPort;
      const dnsPkt = buildRawDnsQuery({ id: 0x5511, qname: probe.dnsHost, qtype: DNS_TYPE.A });
      const dnsRespBuf = await sendUdpDnsQuery('127.0.0.1', dnsPort, dnsPkt);
      const dnsResp = parseDnsResponseBasic(dnsRespBuf);
      assert.equal(dnsResp.rcode, 0);

      assert.equal(observed.length, 2);
      assert.equal(observed[1].protocol, 'dns');
      assert.equal(mgr.getInteractions(probe.tokenId).length, 2);
      assert.equal(mgr.getStatus().verifiedInteractionsCount, 2);

      // Serializing captured onInteraction events preserves redaction invariants
      const uiHttp = serializeOastInteractionForUi(observed[0]);
      assert.equal(uiHttp.headers.authorization, '[REDACTED]');
      assert.equal(JSON.stringify(uiHttp).includes(probe.hmacSig), false);
      const uiDns = serializeOastInteractionForUi(observed[1]);
      assert.equal(JSON.stringify(uiDns).includes(probe.hmacSig), false);
    } finally {
      await mgr.stop();
    }
  });
});

describe('Security Remediation Regressions (FINDING-1, 3, 4, 5, 8a, 9)', () => {
  test('FINDING-1: redactOastCallbackSignaturesInText, SSRF/XXE checks, reproduction, and proofArtifact never leak raw hmacSig', async () => {
    const token24 = '0123456789abcdef01234567';
    const sig20 = 'fedcba9876543210fedc';
    const masked20 = 'fedc...fedc';

    // Literal HTTP path, percent-encoded path (mixed case & percent-encoded sig), and DNS qname
    const rawInputs = [
      `http://127.0.0.1:8080/oast/${token24}/${sig20}/cb`,
      `https://target.example/api?url=http%3A%2F%2F127.0.0.1%3A8080%2Foast%2F${token24}%2F${sig20}`,
      `https://target.example/api?url=http%3a%2f%2f127.0.0.1%2foast%2f${token24}%2f%66%65dcba9876543210fedc`,
      `exfil.${token24}.${sig20}.oast.public.example`
    ];
    for (const sample of rawInputs) {
      const scrubbed = redactOastCallbackSignaturesInText(sample);
      assert.equal(scrubbed.includes(sig20), false, `Raw sig leaked in: ${scrubbed}`);
      assert.ok(scrubbed.includes(masked20), `Expected masked sig in: ${scrubbed}`);
      // Idempotency
      assert.equal(redactOastCallbackSignaturesInText(scrubbed), scrubbed);
    }

    // Live OAST + SSRF check + tracked fetch + reproduction + proofArtifact
    await withOastProvider({ mode: 'local-http', host: '127.0.0.1', port: 0 }, async provider => {
      const issuedProbes = [];
      const origIssue = provider.issueProbe.bind(provider);
      provider.issueProbe = opts => {
        const p = origIssue(opts);
        issuedProbes.push(p);
        return p;
      };

      const baseFetch = async (requestedUrl, init = {}) => {
        const parsed = new URL(requestedUrl);
        const paramUrl = parsed.searchParams.get('url');
        if (paramUrl && paramUrl.includes('/oast/')) {
          await localHttpRequest(paramUrl);
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: `fetched ${paramUrl || ''}`,
          trafficId: 'tr-f1-ssrf'
        };
      };
      const trackedSsrf = createTrackedFetch(baseFetch);
      const ssrfFinding = await runSsrfCheck(
        'https://target.example.com/proxy?url=https://example.org',
        trackedSsrf,
        { oastServer: provider, oastWaitMs: 1000 }
      );
      assert.equal(ssrfFinding.status, 'VULNERABLE');
      assert.equal(ssrfFinding.oastVerified, true);
      const ssrfProbe = issuedProbes[0];
      assert.ok(ssrfProbe?.hmacSig);

      const ssrfRepro = buildReproductionContext(ssrfFinding, {
        capturedTraces: trackedSsrf.getTraces()
      });
      const ssrfProof = buildProofBasedArtifact({ ...ssrfFinding, reproduction: ssrfRepro });

      const ssrfDump = JSON.stringify({
        ssrfFinding,
        traces: trackedSsrf.getTraces(),
        ssrfRepro,
        ssrfProof
      });
      assert.equal(ssrfDump.includes(ssrfProbe.hmacSig), false, 'SSRF raw hmacSig leaked in finding/repro/proof');
      assert.ok(ssrfDump.includes(maskOastHmacSig(ssrfProbe.hmacSig)));

      // Live OAST + XXE check + tracked fetch + reproduction + proofArtifact
      const trackedXxe = createTrackedFetch(async (_targetUrl, init = {}) => {
        const bodyStr = String(init.body || '');
        const sysMatch = /SYSTEM\s+"([^"]+)"/i.exec(bodyStr);
        if (sysMatch && sysMatch[1].includes('/oast/')) {
          await localHttpRequest(sysMatch[1]);
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/xml' },
          text: `<ok>${sysMatch ? sysMatch[1] : ''}</ok>`,
          trafficId: 'tr-f1-xxe'
        };
      });
      const xxeFinding = await runXxeCheck(
        'https://target.example.com/soap/import',
        trackedXxe,
        { oastServer: provider, oastWaitMs: 1000 }
      );
      assert.equal(xxeFinding.status, 'VULNERABLE');
      assert.equal(xxeFinding.oastVerified, true);
      const xxeProbe = issuedProbes[1];
      assert.ok(xxeProbe?.hmacSig);

      const xxeRepro = buildReproductionContext(xxeFinding, {
        capturedTraces: trackedXxe.getTraces()
      });
      const xxeProof = buildProofBasedArtifact({ ...xxeFinding, reproduction: xxeRepro });

      const xxeDump = JSON.stringify({
        xxeFinding,
        traces: trackedXxe.getTraces(),
        xxeRepro,
        xxeProof
      });
      assert.equal(xxeDump.includes(xxeProbe.hmacSig), false, 'XXE raw hmacSig leaked in finding/repro/proof');
      assert.ok(xxeDump.includes(maskOastHmacSig(xxeProbe.hmacSig)));
    });
  });

  test('FINDING-3: validateRemotePublicDomain rejects 169.254.169.254, 127.0.0.1, and metadata.google.internal in constructor, /register, and generateProbe', async () => {
    for (const badDomain of ['169.254.169.254', '127.0.0.1', 'metadata.google.internal']) {
      assert.equal(validateRemotePublicDomain(badDomain, { allowPrivate: false }).valid, false);
      assert.throws(
        () => new OastProviderManager({
          mode: 'interactsh',
          relayUrl: 'https://relay.oast.example',
          publicDomain: badDomain
        }),
        /SSRF|metadata|forbidden|blocked|private|loopback|publicDomain/i
      );

      const regMgr = new OastProviderManager({
        mode: 'interactsh',
        relayUrl: 'https://relay.oast.example',
        dnsResolver: async () => ['93.184.216.34'],
        fetcher: async url => {
          if (url.includes('/register')) {
            return {
              ok: true,
              status: 200,
              headers: new Headers(),
              text: async () => JSON.stringify({ correlationId: 'corr-bad-dom', publicDomain: badDomain })
            };
          }
          return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
        }
      });
      await assert.rejects(() => regMgr.start(), /SSRF|metadata|forbidden|blocked|private|loopback|publicDomain/i);

      const genMgr = new OastProviderManager({
        mode: 'remote-relay',
        relayUrl: 'https://relay.oast.example',
        autoRegister: false
      });
      genMgr.publicDomain = badDomain;
      assert.throws(
        () => genMgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' }),
        /SSRF|metadata|forbidden|blocked|private|loopback|publicDomain/i
      );
    }

    // Even with allowPrivate: true, metadata hosts remain strictly blocked while 127.0.0.1 is allowed
    assert.equal(validateRemotePublicDomain('169.254.169.254', { allowPrivate: true }).valid, false);
    assert.equal(validateRemotePublicDomain('metadata.google.internal', { allowPrivate: true }).valid, false);
    assert.equal(validateRemotePublicDomain('127.0.0.1', { allowPrivate: true }).valid, true);
  });

  test('FINDING-4: maskRelayUrlSecrets and redactEndpointQuery scrub broad query keys and URL fragment secrets', () => {
    const rawRelay = 'https://user:pass@relay.oast.example/api?session_id=SESS99&client_secret=CSEC1&hmac_sig=HSIG1&region=us#token=FRAGSECRET';
    const maskedRelay = maskRelayUrlSecrets(rawRelay);
    assert.ok(maskedRelay);
    assert.equal(maskedRelay.includes('user'), false);
    assert.equal(maskedRelay.includes('pass'), false);
    assert.equal(maskedRelay.includes('SESS99'), false);
    assert.equal(maskedRelay.includes('CSEC1'), false);
    assert.equal(maskedRelay.includes('HSIG1'), false);
    assert.equal(maskedRelay.includes('FRAGSECRET'), false);
    assert.equal(maskedRelay.includes('#'), false);
    assert.ok(maskedRelay.includes('region=us'));

    assert.equal(
      redactEndpointQuery('https://app.example/cb#token=FRAGSECRET&state=ok'),
      'https://app.example/cb#token=<REDACTED>&state=ok'
    );
    assert.equal(
      redactEndpointQuery('https://app.example/cb?foo=bar#/reset?access_token=SECRET123&page=2'),
      'https://app.example/cb?foo=bar#/reset?access_token=<REDACTED>&page=2'
    );
    assert.equal(
      redactEndpointQuery('https://app.example/docs#getting-started'),
      'https://app.example/docs#getting-started'
    );
  });

  test('FINDING-5: serializeOastInteractionForUi redacts broadened headers, free-text secrets, missing-hmacSig DNS qnames, and percent-encoded sigs', () => {
    const rawSig = 'a1b2c3d4e5f60718293a';
    const pctPath = `%2Foast%2Ftok_xyz%2F%611b2c3d4e5f60718293a/hit`;
    const serialized = serializeOastInteractionForUi({
      tokenId: 'tok_xyz',
      hmacSig: rawSig,
      path: pctPath,
      userAgent: `CustomAgent Bearer supersecrettoken123 (%611b2c3d4e5f60718293a)`,
      headers: {
        'X-Session-Id': 'sess-999',
        'X-CSRF-Token': 'csrf-999',
        'X-XSRF-Token': 'xsrf-999',
        'X-Amz-Security-Token': 'aws-sec-999',
        'X-Hmac-Signature': 'sig-999',
        'X-Custom-Note': 'password=mySecretPassword99 note=ok'
      },
      bodyPreview: `Authorization: Bearer bodyBearerToken9876 & ${rawSig}`
    });

    for (const h of ['x-session-id', 'x-csrf-token', 'x-xsrf-token', 'x-amz-security-token', 'x-hmac-signature']) {
      assert.equal(serialized.headers[h], '[REDACTED]', `Expected header ${h} to be redacted`);
    }
    assert.equal(serialized.headers['x-custom-note'].includes('mySecretPassword99'), false);
    assert.equal(serialized.userAgent.includes('supersecrettoken123'), false);
    assert.equal(serialized.bodyPreview.includes('bodyBearerToken9876'), false);
    const serializedDump = JSON.stringify(serialized).toLowerCase();
    assert.equal(serializedDump.includes(rawSig), false);
    assert.equal(serializedDump.includes('%611b2c3d4e5f60718293a'), false);
    assert.ok(serialized.path.includes('a1b2...293a'));

    // Missing item.hmacSig: DNS qname fallback and percent-encoded path fallback still mask
    const noSigDns = serializeOastInteractionForUi({
      qname: 'tok_xyz.deadbeef0123456789ab.oast.local',
      path: '%2Foast%2Ftok_xyz%2F%64eadbeef0123456789ab'
    });
    assert.equal(noSigDns.qname, 'tok_xyz.dead...89ab.oast.local');
    assert.equal(noSigDns.path, '%2Foast%2Ftok_xyz%2Fdead...89ab');

    const noSig24 = serializeOastInteractionForUi({
      qname: 'exfil.0123456789abcdef01234567.deadbeef0123456789ab.oast.local'
    });
    assert.equal(noSig24.qname, 'exfil.0123456789abcdef01234567.dead...89ab.oast.local');
  });

  test('FINDING-8a: isForbiddenMetadataHost, validateTargetUrl, and isLocalOrPrivateTarget block expanded metadata aliases and local suffixes consistently', () => {
    const metadataAliases = [
      'metadata.internal',
      'sub.metadata.internal',
      'sub.instance-data.ec2.internal',
      'instance-data.internal',
      'sub.instance-data.internal',
      'metadata.local',
      'sub.metadata.local',
      'instance-data.local',
      'sub.instance-data.local',
      'metadata.lan',
      'sub.metadata.lan'
    ];
    for (const host of metadataAliases) {
      assert.equal(isForbiddenMetadataHost(host), true, `Expected isForbiddenMetadataHost(${host}) true`);
      assert.equal(isLocalOrPrivateTarget(`http://${host}`), false, `Expected isLocalOrPrivateTarget(${host}) false`);
      assert.equal(validateTargetUrl(`http://${host}`, { allowPrivate: true }).valid, false, `Expected validateTargetUrl(${host}, allowPrivate:true) false`);
    }

    for (const localDomain of ['nas.lan', 'host.localdomain', 'router.home.arpa']) {
      assert.equal(validateTargetUrl(`http://${localDomain}`, { allowPrivate: false }).valid, false);
      assert.equal(validateTargetUrl(`http://${localDomain}`, { allowPrivate: true }).valid, true);
      assert.equal(isLocalOrPrivateTarget(`http://${localDomain}`), true);
    }
  });

  test('FINDING-9 part 1: OastDnsServer enforces maxInteractionsPerToken even when tokens are owned by httpServer in local-dns-http mode', async () => {
    const manager = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      httpPort: 0,
      dnsHost: '127.0.0.1',
      dnsPort: 0,
      baseDomain: 'oast.local',
      maxInteractions: 100,
      maxInteractionsPerToken: 3
    });
    const started = await manager.start();
    try {
      const probe = manager.generateProbe({ checkId: 'dns-cap-shared', target: 'https://app.example' });
      assert.equal(manager.dnsServer.tokens.size, 0);

      for (let i = 0; i < 8; i++) {
        const pkt = buildRawDnsQuery({
          id: 0x8100 + i,
          qname: `q${i}.${probe.dnsHost}`,
          qtype: DNS_TYPE.A
        });
        const resp = parseDnsResponseBasic(await sendUdpDnsQuery('127.0.0.1', started.dnsPort, pkt));
        assert.equal(resp.rcode, 0);
      }

      assert.equal(manager.dnsServer.interactions.length, 3);
      assert.equal(manager.dnsServer.getInteractions(probe.tokenId).length, 3);
      assert.equal(manager.getInteractions(probe.tokenId).length, 3);
      assert.ok(manager.dnsServer.interactions[0].qname.startsWith('q5.'));
      assert.ok(manager.dnsServer.interactions[2].qname.startsWith('q7.'));
    } finally {
      await manager.stop();
    }
  });
});

describe('Security Remediation Regressions Cycle 2 (FINDING-11, 12, 13)', () => {
  test('FINDING-11: start() async DNS-resolves and scope-checks constructor and /register publicDomain', async () => {
    // 1. Reject /register returning 169.254.169.254.nip.io resolving to metadata IP 169.254.169.254 (both allowPrivate false & true)
    for (const allowPrivate of [false, true]) {
      const mgrMeta = new OastProviderManager({
        mode: 'interactsh',
        relayUrl: 'https://relay.oast.example',
        allowPrivate,
        dnsResolver: async host => {
          if (host === '169.254.169.254.nip.io') return ['169.254.169.254'];
          return ['93.184.216.34'];
        },
        fetcher: async url => {
          if (url.includes('/register')) {
            return {
              ok: true,
              status: 200,
              headers: new Headers(),
              text: async () => JSON.stringify({ correlationId: 'corr-meta-rebind', publicDomain: '169.254.169.254.nip.io' })
            };
          }
          return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
        }
      });
      await assert.rejects(() => mgrMeta.start(), /metadata|forbidden|SSRF|DNS/i);
      assert.equal(mgrMeta.running, false);
      assert.equal(mgrMeta._validatedPublicDomain, null);
    }

    // 2. Reject /register returning rebind.attacker.example resolving to 127.0.0.1 when allowPrivate: false
    const mgrLoopback = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'https://relay.oast.example',
      allowPrivate: false,
      dnsResolver: async host => {
        if (host === 'rebind.attacker.example') return ['127.0.0.1'];
        return ['93.184.216.34'];
      },
      fetcher: async url => {
        if (url.includes('/register')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ correlationId: 'corr-lb-rebind', domain: 'rebind.attacker.example' })
          };
        }
        return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
      }
    });
    await assert.rejects(() => mgrLoopback.start(), /private|reserved|DNS|SSRF/i);
    assert.equal(mgrLoopback.running, false);

    // 3. Reject constructor-supplied publicDomain resolving to 127.0.0.1 when allowPrivate: false
    const mgrCtorRebind = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://relay.oast.example',
      publicDomain: 'rebind-ctor.example',
      autoRegister: false,
      allowPrivate: false,
      dnsResolver: async host => {
        if (host === 'rebind-ctor.example') return ['127.0.0.1'];
        return ['93.184.216.34'];
      },
      fetcher: async () => ({ ok: true, status: 200, headers: new Headers(), text: async () => '{}' })
    });
    await assert.rejects(() => mgrCtorRebind.start(), /private|reserved|DNS|SSRF/i);
    assert.equal(mgrCtorRebind.running, false);

    // 4. Reject /register publicDomain resolving to scopeRules-denied CIDR post-DNS
    const mgrScopeDeny = new OastProviderManager({
      mode: 'remote-relay',
      relayUrl: 'https://relay.oast.example',
      allowPrivate: false,
      scopeRules: [{ ruleType: 'cidr', pattern: '198.51.100.0/24', action: 'deny' }],
      dnsResolver: async host => {
        if (host === 'denied-cb.example') return ['198.51.100.42'];
        return ['93.184.216.34'];
      },
      fetcher: async url => {
        if (url.includes('/register')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ correlationId: 'corr-scope-1', publicDomain: 'denied-cb.example' })
          };
        }
        return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
      }
    });
    await assert.rejects(() => mgrScopeDeny.start(), err => err.code === 'TARGET_RULE_BLOCKED');

    // 5. Valid public domain passes DNS + scope checks and populates _validatedPublicDomain
    const mgrValid = new OastProviderManager({
      mode: 'interactsh',
      relayUrl: 'https://relay.oast.example',
      allowPrivate: false,
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async url => {
        if (url.includes('/register')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ correlationId: 'corr-ok-1', publicDomain: 'cb.oast.example' })
          };
        }
        return { ok: true, status: 200, headers: new Headers(), text: async () => '{}' };
      }
    });
    await mgrValid.start();
    try {
      assert.equal(mgrValid.publicDomain, 'cb.oast.example');
      assert.equal(mgrValid._validatedPublicDomain, 'cb.oast.example');
    } finally {
      await mgrValid.stop();
    }
  });

  test('FINDING-12: serializeOastInteractionForUi redacts path query secrets & X-Auth/X-Bearer/X-JWT headers, and redactOastCallbackSignaturesInText handles double-percent encoding', async () => {
    const rawSig = 'a1b2c3d4e5f60718293a';
    const token24 = '0123456789abcdef01234567';
    const expectedPreview = 'a1b2...293a';

    // 1. Double-percent-encoded OAST path and mixed double/single encoding
    const dblEncodedSamples = [
      `https://target.example/proxy?next=%252Foast%252F${token24}%252F%25611b2c3d4e5f60718293a`,
      `%252foast%252f${token24}%252f%2561%2531%2562%2532c3d4e5f60718293a%252fhit`,
      `%252Foast%252Ftok_xyz%252F%25411b2c3d4e5f60718293a`
    ];
    for (const sample of dblEncodedSamples) {
      const scrubbed = redactOastCallbackSignaturesInText(sample);
      assert.equal(scrubbed.toLowerCase().includes(rawSig), false, `Raw sig leaked in: ${scrubbed}`);
      assert.equal(scrubbed.toLowerCase().includes('%2561'), false, `Double-encoded sig leaked in: ${scrubbed}`);
      assert.equal(scrubbed.toLowerCase().includes('%2541'), false, `Double-encoded uppercase sig leaked in: ${scrubbed}`);
      assert.ok(scrubbed.toLowerCase().includes(expectedPreview), `Expected preview in: ${scrubbed}`);
      assert.equal(redactOastCallbackSignaturesInText(scrubbed), scrubbed);
    }

    // 2. serializeOastInteractionForUi: path query secrets, X-Auth/X-Bearer/X-JWT headers, and double-encoded path
    const serialized = serializeOastInteractionForUi({
      tokenId: token24,
      path: `/oast/${token24}/${rawSig}/sub?access_token=topQuerySecret99&jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123&safe=1`,
      headers: {
        'X-Auth': 'secret-x-auth',
        'X-Bearer': 'secret-x-bearer',
        'X-JWT': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
        'X-Auth-Id': 'auth-id-secret',
        'X-JWT-Assertion': 'jwt-assertion-secret',
        'X-Author': 'alice-author'
      },
      bodyPreview: `callback=%252Foast%252F${token24}%252F%25611b2c3d4e5f60718293a`
    });

    assert.equal(serialized.path.includes('topQuerySecret99'), false);
    assert.equal(serialized.path.includes('eyJhbGciOiJIUzI1NiJ9'), false);
    assert.equal(serialized.path.includes(rawSig), false);
    assert.ok(serialized.path.includes(expectedPreview));
    assert.ok(serialized.path.includes('safe=1'));
    assert.equal(serialized.headers['x-auth'], '[REDACTED]');
    assert.equal(serialized.headers['x-bearer'], '[REDACTED]');
    assert.equal(serialized.headers['x-jwt'], '[REDACTED]');
    assert.equal(serialized.headers['x-auth-id'], '[REDACTED]');
    assert.equal(serialized.headers['x-jwt-assertion'], '[REDACTED]');
    assert.equal(serialized.headers['x-author'], 'alice-author');
    assert.equal(serialized.bodyPreview.includes('%2561'), false);
    assert.ok(serialized.bodyPreview.includes(expectedPreview));

    // 3. _correlateRemoteItem / pollRemote supports /oast/<id>/<sig>/sub?query & /oast/<id>/<sig>?query while keeping path clean
    let probeRef = null;
    const mgr = new OastProviderManager({
      mode: 'remote-relay',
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
            {
              id: 'evt-sub-query',
              protocol: 'http',
              method: 'GET',
              path: `/oast/${probeRef.tokenId}/${probeRef.hmacSig}/sub?access_token=LEAKED_QUERY_TOK`
            },
            {
              id: 'evt-root-query',
              protocol: 'http',
              method: 'POST',
              path: `/oast/${probeRef.tokenId}/${probeRef.hmacSig}?secret=LEAKED_ROOT_SECRET`
            }
          ]
        })
      })
    });
    await mgr.start();
    try {
      probeRef = mgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' });
      const hits = await mgr.pollRemote();
      assert.equal(hits.length, 2);
      assert.equal(hits[0].path, `/oast/${probeRef.tokenId}/${probeRef.hmacSig}/sub`);
      assert.equal(hits[1].path, `/oast/${probeRef.tokenId}/${probeRef.hmacSig}`);
      assert.equal(JSON.stringify(hits).includes('LEAKED_QUERY_TOK'), false);
      assert.equal(JSON.stringify(hits).includes('LEAKED_ROOT_SECRET'), false);
    } finally {
      await mgr.stop();
    }
  });

  test('FINDING-13: local-dns-http and OastDnsServer enforce 253-char DNS limit on baseDomain and generateProbe', async () => {
    const domain209 = `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}.${'d'.repeat(50)}.local`;
    assert.equal(domain209.length, 209);

    assert.throws(
      () => new OastDnsServer({ baseDomain: domain209 }),
      /207|253|too long/i
    );

    assert.throws(
      () => new OastProviderManager({ mode: 'local-dns-http', baseDomain: domain209 }),
      /207|253|too long/i
    );

    // Mutated baseDomain after construction is also rejected by issueProbe() and generateProbe()
    const dnsSrv = new OastDnsServer({ baseDomain: 'oast.local' });
    dnsSrv.baseDomain = domain209;
    assert.throws(
      () => dnsSrv.issueProbe({ checkId: 'xxe', target: 'https://app.example' }),
      /253-char DNS limit|too long/i
    );

    const localMgr = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      httpPort: 0,
      dnsPort: 0,
      baseDomain: 'oast.local'
    });
    await localMgr.start();
    try {
      localMgr.dnsServer.baseDomain = domain209;
      assert.throws(
        () => localMgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' }),
        /253-char DNS limit|too long/i
      );
      assert.equal(localMgr.httpServer.tokens.size, 0, 'Failed generateProbe must not leak orphaned httpServer token');
    } finally {
      await localMgr.stop();
    }

    // Boundary: exact 207-char baseDomain succeeds and yields <= 253-char dnsHost
    const domain207 = `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}.${'d'.repeat(48)}.local`;
    assert.equal(domain207.length, 207);
    const maxMgr = new OastProviderManager({
      mode: 'local-dns-http',
      host: '127.0.0.1',
      httpPort: 0,
      dnsPort: 0,
      baseDomain: domain207
    });
    await maxMgr.start();
    try {
      const probe = maxMgr.generateProbe({ checkId: 'ssrf', target: 'https://app.example' });
      assert.equal(probe.dnsHost.length, 253);
    } finally {
      await maxMgr.stop();
    }
  });
});

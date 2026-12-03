import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';

import {
  AdvisoryFeedSyncError,
  MAX_FEED_RESPONSE_BYTES,
  syncAdvisoryFeeds
} from '../../core/cve-feed-sync.js';

describe('FINDING-8: cve-feed-sync DNS pinning via pinnedDialer / dialPinnedSourceIpRequest', () => {
  test('uses pinnedDialer with validated resolvedIps when no custom fetcher is supplied and never calls globalThis.fetch unpinned', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sync-pin-'));
    const cachePath = path.join(tmpDir, 'advisory-cache.json');
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      throw new Error('globalThis.fetch must not be called when using pinned IP dialing');
    };

    try {
      const dialCalls = [];
      const res = await syncAdvisoryFeeds({
        providers: ['custom'],
        customUrl: 'https://feeds.example.com/advisories.json',
        cachePath,
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        pinnedDialer: async (url, opts) => {
          dialCalls.push({ url, opts });
          assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
          assert.equal(opts.pinnedIp, '93.184.216.34');
          assert.equal(opts.tlsRejectUnauthorized, true);
          assert.equal(opts.method, 'GET');
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            text: JSON.stringify({
              advisories: [
                {
                  cveId: 'CVE-2026-77701',
                  packageName: 'django',
                  ecosystem: 'pypi',
                  severity: 'HIGH',
                  cvssScore: 8.2,
                  summary: 'Pinned feed advisory sample'
                }
              ]
            })
          };
        }
      });

      assert.equal(dialCalls.length, 1);
      assert.equal(res.advisories.length, 1);
      assert.equal(res.advisories[0].cveId, 'CVE-2026-77701');

      // Explicit fetcher: globalThis.fetch also routes through pinnedDialer rather than calling globalThis.fetch
      await syncAdvisoryFeeds({
        providers: ['custom'],
        customUrl: 'https://feeds.example.com/advisories.json',
        fetcher: globalThis.fetch,
        saveCache: false,
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        pinnedDialer: async (_url, opts) => {
          assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
          return {
            status: 200,
            headers: {},
            text: JSON.stringify({ advisories: [] })
          };
        }
      });

      // DNS rebinding to private IP blocks BEFORE pinnedDialer is invoked
      let dialerInvokedOnRebind = false;
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'https://rebind.example.com/advisories.json',
          saveCache: false,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }],
          pinnedDialer: async () => {
            dialerInvokedOnRebind = true;
            return { status: 200, headers: {}, text: '[]' };
          }
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'DNS_REBIND_OR_PRIVATE_IP'
      );
      assert.equal(dialerInvokedOnRebind, false);
    } finally {
      globalThis.fetch = origFetch;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('dials real dialPinnedSourceIpRequest against local server, blocks 3xx redirects and > maxBytes payloads', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sync-live-pin-'));
    const cachePath = path.join(tmpDir, 'advisory-cache.json');
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      throw new Error('globalThis.fetch must not be called when using real dialPinnedSourceIpRequest');
    };

    let mode = 'ok';
    let observedHost = '';
    const server = http.createServer((req, res) => {
      observedHost = req.headers.host || '';
      if (mode === 'redirect') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest' });
        res.end();
        return;
      }
      if (mode === 'oversized') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ advisories: [{ summary: 'x'.repeat(8192) }] }));
        return;
      }
      if (mode === 'proto') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"advisories":[],"__proto__":{"polluted":true}}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        advisories: [
          {
            cveId: 'CVE-2026-77702',
            packageName: 'next',
            ecosystem: 'npm',
            severity: 'CRITICAL',
            cvssScore: 9.4,
            summary: 'Live pinned dialer advisory'
          }
        ]
      }));
    });

    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const feedUrl = `http://advisory-pin.local:${port}/feed.json`;
      const result = await syncAdvisoryFeeds({
        providers: ['custom'],
        customUrl: feedUrl,
        allowPrivate: true,
        cachePath,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });

      assert.equal(observedHost, `advisory-pin.local:${port}`);
      assert.equal(result.advisories.length, 1);
      assert.equal(result.advisories[0].cveId, 'CVE-2026-77702');

      mode = 'redirect';
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: feedUrl,
          allowPrivate: true,
          saveCache: false,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'REDIRECT_BLOCKED' && err.statusCode === 403
      );

      mode = 'oversized';
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: feedUrl,
          allowPrivate: true,
          saveCache: false,
          maxBytes: Math.min(2048, MAX_FEED_RESPONSE_BYTES),
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'FEED_TOO_LARGE' && err.statusCode === 413
      );

      mode = 'proto';
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: feedUrl,
          allowPrivate: true,
          saveCache: false,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'UNSAFE_FEED_PAYLOAD'
      );
    } finally {
      globalThis.fetch = origFetch;
      await new Promise(resolve => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { TrafficStore } from '../../core/traffic.js';
import {
  MAX_BUNDLES,
  DEFAULT_MAX_SCRIPT_BYTES,
  SpaCrawler,
  detectBrowserBackend,
  extractSpaRoutesFromScripts,
  crawlSpaWithBrowser
} from '../../core/spa-crawler.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

describe('SPA Crawler: Backend Detection & CDP Validation', () => {
  test('detectBrowserBackend returns injected-driver when options.driver is provided and falls back cleanly without Playwright', async () => {
    const mockDriver = {
      chromium: {
        launch: async () => ({ close: async () => {} })
      }
    };

    const injected = await detectBrowserBackend({ driver: mockDriver });
    assert.equal(injected.backend, 'injected-driver');
    assert.equal(injected.available, true);
    assert.equal(injected.driver, mockDriver);

    // Without driver, cdpEndpoint, or installed playwright, falls back cleanly without throwing
    const fallback = await detectBrowserBackend({
      importer: async () => {
        const err = new Error('Cannot find package playwright');
        err.code = 'ERR_MODULE_NOT_FOUND';
        throw err;
      }
    });
    assert.equal(fallback.backend, 'node-spa-fallback');
    assert.equal(fallback.available, false);
    assert.equal(fallback.driver, null);

    // Default environment check (no playwright installed in repo)
    const defaultBackend = await detectBrowserBackend();
    assert.equal(defaultBackend.backend, 'node-spa-fallback');
    assert.equal(defaultBackend.available, false);
  });

  test('detectBrowserBackend dynamically resolves optional playwright / playwright-core when available', async () => {
    const pwCoreMod = { chromium: { launch: async () => ({}) } };
    const detected = await detectBrowserBackend({
      importer: async (pkg) => {
        if (pkg === 'playwright') throw new Error('not installed');
        if (pkg === 'playwright-core') return { default: pwCoreMod };
        throw new Error('unexpected package');
      }
    });
    assert.equal(detected.backend, 'playwright-core');
    assert.equal(detected.available, true);
    assert.equal(detected.driver, pwCoreMod);
  });

  test('detectBrowserBackend validates options.cdpEndpoint strictly against SSRF and protocol abuse', async () => {
    const localHttp = await detectBrowserBackend({
      cdpEndpoint: 'http://127.0.0.1:9222',
      importer: async () => { throw new Error('absent'); }
    });
    assert.equal(localHttp.backend, 'cdp');
    assert.equal(localHttp.cdpEndpoint, 'http://127.0.0.1:9222');

    const localWs = await detectBrowserBackend({
      cdpEndpoint: 'ws://127.0.0.1:9222/devtools/browser/abc',
      importer: async () => { throw new Error('absent'); }
    });
    assert.equal(localWs.backend, 'cdp');

    const remoteWss = await detectBrowserBackend({
      cdpEndpoint: 'wss://chrome.example.com:9222/cdp',
      importer: async () => { throw new Error('absent'); }
    });
    assert.equal(remoteWss.backend, 'cdp');

    // Non-127.0.0.1 http:// and private ws:// blocked when !allowPrivate
    for (const bad of [
      'http://example.com:9222',
      'http://10.0.0.5:9222',
      'ws://10.0.0.5:9222',
      'ws://192.168.1.20:9222',
      'file:///etc/passwd',
      'javascript:alert(1)'
    ]) {
      await assert.rejects(
        () => detectBrowserBackend({ cdpEndpoint: bad }),
        (err) => err.code === 'SSRF_POLICY_BLOCKED' && err.isGovernanceBlock === true,
        `Expected ${bad} to be blocked`
      );
    }

    // Private CDP allowed when allowPrivate: true
    const privateAllowed = await detectBrowserBackend({
      cdpEndpoint: 'http://10.0.0.5:9222',
      allowPrivate: true,
      importer: async () => { throw new Error('absent'); }
    });
    assert.equal(privateAllowed.backend, 'cdp');

    // Cloud metadata & obfuscated IPs ALWAYS blocked even when allowPrivate: true
    for (const alwaysBad of [
      'http://169.254.169.254/latest/meta-data/',
      'ws://169.254.169.254/devtools',
      'ws://metadata.google.internal/cdp',
      'http://0x7f000001:9222'
    ]) {
      await assert.rejects(
        () => detectBrowserBackend({ cdpEndpoint: alwaysBad, allowPrivate: true }),
        (err) => err.code === 'SSRF_POLICY_BLOCKED'
      );
    }
  });
});

describe('SPA Crawler: ReDoS-Safe Script Route & API Extractor', () => {
  test('extractSpaRoutesFromScripts extracts React Router, Vue Router, Next.js, Angular, hash routes, fetch/axios APIs, and GraphQL ops', () => {
    const scriptText = `
      // React Router
      const r1 = <Route path="/dashboard" element={<Dashboard />} />;
      const r2 = <Link to="/billing/invoices">Invoices</Link>;
      const router = createBrowserRouter([{ path: "/settings/security", element: <Sec /> }]);
      navigate('/checkout/summary');

      // Vue Router
      const vueRoutes = [
        { path: '/admin/users', component: AdminUsers },
        { path: '/analytics', name: 'analytics' }
      ];
      const vLink = '<router-link to="/team/members">Team</router-link>';
      this.$router.push('/invoices/history');

      // Next.js
      router.push('/account/api-keys');
      const nextLink = <Link href="/reports/export">Export</Link>;
      self.__BUILD_MANIFEST = { sortedPages: ["/", "/projects", "/workspaces"] };
      fetch('/_next/data/build_42/metrics/overview.json');

      // Angular
      const ngRoutes = [
        { path: 'customers/:id', loadChildren: () => import('./cust.module') },
        { path: 'orders/list', canActivate: [AuthGuard] }
      ];
      this.router.navigate(['/support/tickets']);
      this.router.navigateByUrl('/audit-logs');
      $routeProvider.when('/legacy-panel', { templateUrl: '/views/legacy.html' });
      this.httpClient.post<Customer>('/api/v1/customers', payload);

      // Hash routes
      const hashNav = '#/profile/notifications';
      const hashBang = '#!/admin/queue';

      // Fetch & Axios APIs (including nested options and template literals)
      fetch('/api/v2/orders', { headers: { 'Content-Type': 'application/json' }, method: 'POST', body: JSON.stringify(x) });
      fetch(\`/api/users/\${userId}/activity\`);
      axios.get('/api/v1/health');
      axios.put('/api/v1/profile', { name: 'Alice' });
      axios({ method: 'PATCH', url: '/api/v1/preferences' });
      fetch('/api/auth/me?access_token=super_secret_token_999&role=admin');

      // GraphQL
      fetch('/graphql', { method: 'POST', body: JSON.stringify({ query: 'query GetPortfolio($id: ID!) { portfolio(id: $id) { id } }' }) });
      const m = gql\`mutation UpdateProfile($input: ProfileInput!) { updateProfile(input: $input) { ok } }\`;
      const s = \`subscription OnAlertAdded { alertAdded { id } }\`;
      axios.post('/api/graphql', { operationName: 'ListAuditEvents', query: '...' });

      // Unsafe / cross-origin URLs that must be blocked
      fetch('https://attacker.evil.example/exfil');
      fetch('http://169.254.169.254/latest/meta-data/');
      navigate('javascript:alert(1)');
    `;

    const extracted = extractSpaRoutesFromScripts(scriptText, 'https://app.example.com/');
    const routePaths = new Set(extracted.routes.map((r) => r.path));

    // React Router
    assert.ok(routePaths.has('/dashboard'));
    assert.ok(routePaths.has('/billing/invoices'));
    assert.ok(routePaths.has('/settings/security'));
    assert.ok(routePaths.has('/checkout/summary'));

    // Vue Router
    assert.ok(routePaths.has('/admin/users'));
    assert.ok(routePaths.has('/analytics'));
    assert.ok(routePaths.has('/team/members'));
    assert.ok(routePaths.has('/invoices/history'));

    // Next.js
    assert.ok(routePaths.has('/account/api-keys'));
    assert.ok(routePaths.has('/reports/export'));
    assert.ok(routePaths.has('/projects'));
    assert.ok(routePaths.has('/workspaces'));
    assert.ok(routePaths.has('/metrics/overview'));

    // Angular
    assert.ok(routePaths.has('/customers/:id'));
    assert.ok(routePaths.has('/orders/list'));
    assert.ok(routePaths.has('/support/tickets'));
    assert.ok(routePaths.has('/audit-logs'));
    assert.ok(routePaths.has('/legacy-panel'));

    // Hash routes
    assert.ok(routePaths.has('#/profile/notifications'));
    assert.ok(routePaths.has('#!/admin/queue'));

    // API endpoints
    const apiMap = new Map(extracted.apiEndpoints.map((e) => [`${e.method} ${e.path}`, e]));
    assert.ok(apiMap.has('POST /api/v2/orders'));
    assert.ok(apiMap.has('GET /api/users/{param}/activity'));
    assert.ok(apiMap.has('GET /api/v1/health'));
    assert.ok(apiMap.has('PUT /api/v1/profile'));
    assert.ok(apiMap.has('PATCH /api/v1/preferences'));
    assert.ok(apiMap.has('POST /api/v1/customers'));
    assert.ok(apiMap.has('POST /graphql'));
    assert.ok(apiMap.has('POST /api/graphql'));

    // Token redaction on extracted API URL
    const serialized = JSON.stringify(extracted);
    assert.equal(serialized.includes('super_secret_token_999'), false);
    assert.ok(serialized.includes('<REDACTED>'));

    // GraphQL operations
    const gqlNames = new Set(extracted.graphqlOperations.map((g) => `${g.operationType}:${g.operationName}`));
    assert.ok(gqlNames.has('query:GetPortfolio'));
    assert.ok(gqlNames.has('mutation:UpdateProfile'));
    assert.ok(gqlNames.has('subscription:OnAlertAdded'));
    assert.ok(gqlNames.has('query:ListAuditEvents'));

    // Blocked cross-origin / SSRF / javascript URLs
    assert.ok(extracted.blockedUrls.some((b) => b.url.includes('attacker.evil.example') && b.category === 'cross-origin'));
    assert.ok(extracted.blockedUrls.some((b) => b.url.includes('169.254.169.254') && b.category === 'ssrf'));
    assert.ok(extracted.blockedUrls.some((b) => b.url.includes('javascript:') && b.category === 'protocol'));
  });

  test('extractSpaRoutesFromScripts resists ReDoS on pathological inputs in < 50 ms', () => {
    const evilInputs = [
      `<Route ${'path='.repeat(10000)} "${'a/'.repeat(30000)}`,
      `fetch("${'x'.repeat(80000)}`,
      `axios.post('${'/api'.repeat(20000)}`,
      `{ path: "${'a'.repeat(80000)}`,
      `query ${'OpName'.repeat(15000)} (${'x'.repeat(20000)}`,
      `sortedPages = [${'"/a",'.repeat(10000)}`,
      `#/hash/${'a'.repeat(80000)}`
    ].join('\n');

    const start = performance.now();
    const res = extractSpaRoutesFromScripts(evilInputs, 'https://app.example.com/');
    const elapsedMs = performance.now() - start;

    assert.ok(elapsedMs < 50, `Expected < 50ms on pathological inputs, took ${elapsedMs.toFixed(2)}ms`);
    assert.ok(Array.isArray(res.routes));
    assert.ok(Array.isArray(res.apiEndpoints));
  });
});

describe('SPA Crawler: Mock Playwright Driver Mode', () => {
  function createMockPlaywrightDriver({ pagesByUrl = {}, onPageClose, onContextClose, onBrowserClose, throwOnGotoUrl = null, throwOnNewPage = false } = {}) {
    return {
      chromium: {
        launch: async () => ({
          newContext: async () => ({
            newPage: async () => {
              if (throwOnNewPage) {
                throw new Error('Failed to allocate browser page');
              }
              const listeners = { request: [], response: [] };
              let routeHandler = null;
              let currentUrl = 'about:blank';

              return {
                addInitScript: async () => {},
                route: async (_pattern, handler) => {
                  routeHandler = handler;
                },
                on: (evt, cb) => {
                  if (listeners[evt]) listeners[evt].push(cb);
                },
                goto: async (url) => {
                  if (throwOnGotoUrl && url.includes(throwOnGotoUrl)) {
                    throw new Error(`Navigation error on ${url}`);
                  }
                  currentUrl = url;
                  const spec = pagesByUrl[url] || {};

                  // Simulate subresource requests routed through page.route
                  if (routeHandler && Array.isArray(spec.subRequests)) {
                    for (const sr of spec.subRequests) {
                      let aborted = false;
                      await routeHandler(
                        {
                          abort: async () => { aborted = true; },
                          continue: async () => {}
                        },
                        {
                          url: () => sr.url,
                          resourceType: () => sr.resourceType || 'xhr',
                          method: () => sr.method || 'GET',
                          headers: () => sr.reqHeaders || {},
                          postData: () => sr.reqBody || ''
                        }
                      );
                      if (aborted) continue;
                    }
                  }

                  // Simulate captured network responses (XHR / GraphQL / document)
                  if (Array.isArray(spec.responses)) {
                    for (const netRes of spec.responses) {
                      const reqObj = {
                        url: () => netRes.url,
                        method: () => netRes.method || 'GET',
                        headers: () => netRes.reqHeaders || {},
                        postData: () => netRes.reqBody || '',
                        resourceType: () => netRes.resourceType || 'xhr'
                      };
                      for (const cb of listeners.request) {
                        cb(reqObj);
                      }
                      const resObj = {
                        url: () => netRes.url,
                        status: () => netRes.status ?? 200,
                        headers: () => netRes.resHeaders || { 'content-type': 'application/json' },
                        text: async () => netRes.resBody || '',
                        request: () => reqObj
                      };
                      for (const cb of listeners.response) {
                        await cb(resObj);
                      }
                    }
                  }

                  return {
                    status: () => spec.status ?? 200,
                    url: () => url
                  };
                },
                url: () => currentUrl,
                evaluate: async () => {
                  const spec = pagesByUrl[currentUrl] || {};
                  return spec.evalData || {
                    title: spec.title || 'SPA Page',
                    url: currentUrl,
                    links: [],
                    ariaRoutes: [],
                    forms: [],
                    inlineScripts: spec.inlineScripts || '',
                    runtimeRoutes: spec.runtimeRoutes || [],
                    runtimeDomSinks: spec.runtimeDomSinks || []
                  };
                },
                content: async () => (pagesByUrl[currentUrl]?.html || '<html><body></body></html>'),
                close: async () => {
                  if (onPageClose) onPageClose();
                }
              };
            },
            close: async () => {
              if (onContextClose) onContextClose();
            }
          }),
          close: async () => {
            if (onBrowserClose) onBrowserClose();
          }
        })
      }
    };
  }

  test('crawls same-origin SPA routes, captures HAR & GraphQL, records TrafficStore, blocks SSRF/cross-origin/logout, and redacts tokens', async () => {
    const visitedInBrowser = [];
    let pageClosed = false;
    let contextClosed = false;
    let browserClosed = false;

    const rawSecretAuth = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_secret_999';
    const rawCookie = 'sid=secret_cookie_value_xyz';
    const rawApiKey = 'sk-live-secret-api-key-987654';
    const rawUrlToken = 'access_token_leak_555444';
    const rawBodySecret = 'my_super_secret_token_888777';

    const baseDriver = createMockPlaywrightDriver({
      onPageClose: () => { pageClosed = true; },
      onContextClose: () => { contextClosed = true; },
      onBrowserClose: () => { browserClosed = true; },
      pagesByUrl: {
        'https://spa.example.com': {
          title: 'Home SPA',
          subRequests: [
            { url: 'http://169.254.169.254/latest/meta-data/', resourceType: 'xhr' },
            { url: 'https://thirdparty-tracker.evil/collect', resourceType: 'fetch' },
            { url: 'file:///etc/passwd', resourceType: 'document' },
            { url: 'data:text/html,<script>alert(1)</script>', resourceType: 'document' }
          ],
          responses: [
            {
              url: `https://spa.example.com/api/v1/session?access_token=${rawUrlToken}&tab=main`,
              method: 'GET',
              status: 200,
              resourceType: 'fetch',
              reqHeaders: {
                authorization: rawSecretAuth,
                cookie: rawCookie,
                'x-api-key': rawApiKey,
                accept: 'application/json'
              },
              resHeaders: {
                'content-type': 'application/json',
                'set-cookie': rawCookie
              },
              resBody: JSON.stringify({ ok: true, token: rawBodySecret, user: 'alice' })
            },
            {
              url: 'https://spa.example.com/graphql',
              method: 'POST',
              status: 200,
              resourceType: 'xhr',
              reqHeaders: { 'content-type': 'application/json', authorization: rawSecretAuth },
              reqBody: JSON.stringify({
                operationName: 'GetDashboardData',
                query: 'query GetDashboardData { stats { total } }',
                variables: { secret: rawBodySecret }
              }),
              resHeaders: { 'content-type': 'application/json' },
              resBody: JSON.stringify({ data: { stats: { total: 42 } } })
            }
          ],
          evalData: {
            title: 'Home SPA',
            links: [
              { url: '/dashboard', label: 'Dashboard' },
              { url: 'https://evil-cross-origin.example/phish', label: 'External' },
              { url: 'http://10.0.0.5/internal-admin', label: 'Internal' },
              { url: 'javascript:alert(1)', label: 'XSS' },
              { url: '/logout', label: 'Log Out' },
              { url: '/signout', label: 'Sign Out' },
              { url: '/users/delete/42', label: 'Delete User' },
              { url: '/admin/purge', label: 'Purge Cache' },
              { url: '/db/drop', label: 'Drop DB' },
              { url: '/session/destroy', label: 'Destroy Session' }
            ],
            ariaRoutes: [
              { tag: 'button', role: 'tab', label: 'Reports', target: '/reports' },
              { tag: 'button', role: 'menuitem', label: 'Delete Account', target: '/account/action?id=1' }
            ],
            forms: [
              {
                action: '/api/v1/search',
                method: 'POST',
                fields: [
                  { name: 'q', type: 'text', value: 'orders' },
                  { name: 'password', type: 'password', value: 'hunter2' }
                ]
              }
            ],
            runtimeRoutes: [
              { url: 'https://spa.example.com/workspace/overview', trigger: 'pushState' },
              { url: 'https://spa.example.com/#/settings', trigger: 'hashchange' }
            ],
            runtimeDomSinks: [
              { sink: 'innerHTML', preview: '<div>rendered</div>', url: 'https://spa.example.com', sourceType: 'runtime' }
            ],
            inlineScripts: `
              const q = new URLSearchParams(location.search).get('q');
              document.getElementById('app').innerHTML = q;
            `
          },
          html: `<html><head><title>Home SPA</title></head><body><script>const q = new URLSearchParams(location.search).get('q'); document.getElementById('app').innerHTML = q;</script></body></html>`
        },
        'https://spa.example.com/dashboard': {
          title: 'Dashboard',
          evalData: {
            title: 'Dashboard',
            links: [{ url: '/reports', label: 'Reports' }]
          }
        },
        'https://spa.example.com/reports': {
          title: 'Reports',
          evalData: { title: 'Reports', links: [] }
        },
        'https://spa.example.com/workspace/overview': {
          title: 'Workspace Overview',
          evalData: { title: 'Workspace Overview', links: [] }
        }
      }
    });

    // Spy on navigated URLs
    const trackingDriver = {
      chromium: {
        launch: async () => {
          const browser = await baseDriver.chromium.launch();
          const origNewContext = browser.newContext.bind(browser);
          browser.newContext = async (ctxOpts) => {
            const ctx = await origNewContext(ctxOpts);
            const origNewPage = ctx.newPage.bind(ctx);
            ctx.newPage = async () => {
              const p = await origNewPage();
              const origGoto = p.goto.bind(p);
              p.goto = async (url, navOpts) => {
                visitedInBrowser.push(url);
                return origGoto(url, navOpts);
              };
              return p;
            };
            return ctx;
          };
          return browser;
        }
      }
    };

    const trafficStore = new TrafficStore({ dbPath: ':memory:' });
    try {
      const result = await crawlSpaWithBrowser('https://spa.example.com', {
        driver: trackingDriver,
        trafficStore,
        taskId: 'spa-test-1',
        enforceDnsValidation: false
      });

      assert.equal(result.backend, 'injected-driver');
      assert.equal(pageClosed, true);
      assert.equal(contextClosed, true);
      assert.equal(browserClosed, true);

      // Visited same-origin SPA routes, never visited destructive/logout/SSRF/cross-origin
      assert.ok(visitedInBrowser.includes('https://spa.example.com'));
      assert.ok(visitedInBrowser.includes('https://spa.example.com/dashboard'));
      assert.ok(visitedInBrowser.includes('https://spa.example.com/reports'));
      assert.ok(visitedInBrowser.includes('https://spa.example.com/workspace/overview'));
      assert.equal(visitedInBrowser.some((u) => /logout|signout|delete|purge|drop|destroy|10\.0\.0\.5|169\.254|evil|javascript:|file:|data:/i.test(u)), false);

      // Hash route discovered
      assert.ok(result.routes.some((r) => r.path === '#/settings'));

      // Forms extracted with password redacted
      assert.equal(result.forms.length, 1);
      assert.equal(result.forms[0].fields.find((f) => f.name === 'password')?.value, '<REDACTED>');

      // HAR & GraphQL captured
      assert.ok(result.stats.harCount >= 2);
      assert.ok(result.apiEndpoints.some((e) => e.path.startsWith('/api/v1/session')));
      assert.ok(result.apiEndpoints.some((e) => e.path === '/graphql' && e.method === 'POST'));
      assert.ok(result.graphqlOperations.some((g) => g.operationName === 'GetDashboardData' && g.operationType === 'query'));

      // DOM findings collected (runtime + sandbox verified)
      assert.ok(result.domFindings.some((d) => d.sink === 'innerHTML'));

      // Blocked URLs include SSRF, cross-origin, protocol, and destructive/logout
      assert.ok(result.blockedUrls.some((b) => b.url.includes('169.254.169.254')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('evil-cross-origin.example')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('10.0.0.5')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('javascript:')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('/logout')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('/users/delete/42')));
      assert.ok(result.blockedUrls.some((b) => b.url.includes('/admin/purge')));

      // Sensitive headers stripped & tokens redacted across ENTIRE result
      for (const har of result.harEntries) {
        assert.equal(har.request.headers.authorization, undefined);
        assert.equal(har.request.headers.cookie, undefined);
        assert.equal(har.request.headers['x-api-key'], undefined);
        assert.equal(har.response.headers['set-cookie'], undefined);
      }
      const serializedResult = JSON.stringify(result);
      assert.equal(serializedResult.includes(rawSecretAuth), false);
      assert.equal(serializedResult.includes(rawCookie), false);
      assert.equal(serializedResult.includes(rawApiKey), false);
      assert.equal(serializedResult.includes(rawUrlToken), false);
      assert.equal(serializedResult.includes(rawBodySecret), false);

      // TrafficStore recorded captured XHR/GraphQL exchanges
      const stored = trafficStore.queryExchanges({ taskId: 'spa-test-1' });
      assert.ok(stored.total >= 2);
    } finally {
      trafficStore.close();
    }
  });

  test('enforces maxPages and allowedOrigins in mock Playwright mode', async () => {
    const driver = createMockPlaywrightDriver({
      pagesByUrl: {
        'https://spa.example.com': {
          evalData: {
            title: 'Root',
            links: [
              { url: '/p1', label: 'P1' },
              { url: '/p2', label: 'P2' },
              { url: '/p3', label: 'P3' },
              { url: '/p4', label: 'P4' },
              { url: 'https://partner.example.com/shared', label: 'Partner' },
              { url: 'https://blocked.example.com/nope', label: 'Blocked' }
            ]
          }
        },
        'https://spa.example.com/p1': { evalData: { title: 'P1', links: [] } },
        'https://spa.example.com/p2': { evalData: { title: 'P2', links: [] } },
        'https://spa.example.com/p3': { evalData: { title: 'P3', links: [] } },
        'https://partner.example.com/shared': { evalData: { title: 'Partner', links: [] } }
      }
    });

    const bounded = await crawlSpaWithBrowser('https://spa.example.com', {
      driver,
      maxPages: 2,
      enforceDnsValidation: false
    });
    assert.equal(bounded.stats.pagesVisited, 2);
    assert.equal(bounded.pages.length, 2);

    const withAllowedOrigin = await crawlSpaWithBrowser('https://spa.example.com', {
      driver,
      maxPages: 10,
      allowedOrigins: ['https://partner.example.com'],
      enforceDnsValidation: false
    });
    assert.ok(withAllowedOrigin.pages.some((p) => p.url === 'https://partner.example.com/shared'));
    assert.ok(withAllowedOrigin.blockedUrls.some((b) => b.url.includes('blocked.example.com')));
  });

  test('guarantees page/context/browser close() in finally when page.goto or newPage throws', async () => {
    let pageClosed1 = false;
    let contextClosed1 = false;
    let browserClosed1 = false;

    const gotoThrowingDriver = createMockPlaywrightDriver({
      throwOnGotoUrl: 'https://spa.example.com',
      onPageClose: () => { pageClosed1 = true; },
      onContextClose: () => { contextClosed1 = true; },
      onBrowserClose: () => { browserClosed1 = true; }
    });

    const res = await crawlSpaWithBrowser('https://spa.example.com', {
      driver: gotoThrowingDriver,
      enforceDnsValidation: false
    });
    assert.equal(pageClosed1, true);
    assert.equal(contextClosed1, true);
    assert.equal(browserClosed1, true);
    assert.ok(res.errors?.length >= 1);

    let contextClosed2 = false;
    let browserClosed2 = false;
    const fatalDriver = createMockPlaywrightDriver({
      throwOnNewPage: true,
      onContextClose: () => { contextClosed2 = true; },
      onBrowserClose: () => { browserClosed2 = true; }
    });

    await assert.rejects(
      () => crawlSpaWithBrowser('https://spa.example.com', { driver: fatalDriver, enforceDnsValidation: false }),
      /Failed to allocate browser page/
    );
    assert.equal(contextClosed2, true);
    assert.equal(browserClosed2, true);
  });
});

describe('SPA Crawler: Pure-Node SPA Fallback Mode', () => {
  test('fetches HTML and bounded JS bundles (<= MAX_BUNDLES), extracts SPA routes & APIs, and runs DOM sink sandbox', async () => {
    const fetchedUrls = [];
    const manyBundleTags = Array.from({ length: 18 }, (_, idx) => `<script src="/assets/chunk-${idx}.js"></script>`).join('\n');

    const mockFetcher = async (url) => {
      fetchedUrls.push(url);

      if (url === 'https://spa-fallback.example.com') {
        return {
          status: 200,
          headers: { 'content-type': 'text/html', 'set-cookie': 'sess=secret_cookie_99' },
          text: async () => `
            <!doctype html>
            <html>
              <head>
                <title>Fallback SPA</title>
                <script src="/assets/app.main.js"></script>
                <script src="https://cdn.evil-thirdparty.example/tracker.js"></script>
                ${manyBundleTags}
              </head>
              <body>
                <a href="/about">About</a>
                <a href="/logout">Logout</a>
                <a href="/items/delete/1">Delete</a>
                <a href="https://external.example.org/out">External</a>
                <a href="javascript:alert(1)">Bad JS</a>
                <form action="/api/contact" method="POST">
                  <input name="email" type="email" value="test@example.com" />
                  <input name="api_token" type="text" value="tok_secret_123" />
                </form>
                <script>
                  const q = new URLSearchParams(location.search).get('q');
                  document.getElementById('out').innerHTML = q;
                  window.addEventListener('message', (ev) => {
                    document.body.innerHTML = ev.data;
                  });
                </script>
              </body>
            </html>
          `
        };
      }

      if (url === 'https://spa-fallback.example.com/assets/app.main.js') {
        return {
          status: 200,
          headers: { 'content-type': 'application/javascript' },
          text: async () => `
            const routes = [
              { path: '/billing', component: Billing },
              { path: '/settings', element: Settings }
            ];
            fetch('/api/v1/billing/summary');
            axios.post('/api/v1/billing/upgrade?token=secret_query_val', { plan: 'pro' });
            const gql = \`query GetBillingAccount { billingAccount { id } }\`;
            fetch('/graphql', { method: 'POST', body: gql });
          `
        };
      }

      if (url.includes('/assets/chunk-')) {
        return {
          status: 200,
          headers: { 'content-type': 'application/javascript' },
          text: async () => `const r = <Route path="/chunk-route" element={<X />} />;`
        };
      }

      if (url === 'https://spa-fallback.example.com/about') {
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          text: async () => '<html><head><title>About</title></head><body><h1>About</h1></body></html>'
        };
      }

      return { status: 404, headers: {}, text: async () => '' };
    };

    const crawler = new SpaCrawler({
      fetcher: mockFetcher,
      headers: { Authorization: 'Bearer fallback_secret_jwt_111' },
      enforceDnsValidation: false
    });
    const result = await crawler.crawl('https://spa-fallback.example.com');

    assert.equal(result.backend, 'node-spa-fallback');
    // Strictly bounded to MAX_BUNDLES = 12 even though 19 same-origin script tags exist
    assert.equal(result.stats.bundlesScanned, MAX_BUNDLES);
    assert.equal(MAX_BUNDLES, 12);
    assert.equal(DEFAULT_MAX_SCRIPT_BYTES, 512 * 1024);

    // Cross-origin CDN script was never fetched and recorded in blockedUrls
    assert.equal(fetchedUrls.some((u) => u.includes('cdn.evil-thirdparty.example')), false);
    assert.ok(result.blockedUrls.some((b) => b.url.includes('cdn.evil-thirdparty.example')));
    assert.ok(result.blockedUrls.some((b) => b.url.includes('/logout')));
    assert.ok(result.blockedUrls.some((b) => b.url.includes('/items/delete/1')));
    assert.ok(result.blockedUrls.some((b) => b.url.includes('javascript:')));

    // Discovered routes & APIs from HTML + app.main.js bundle
    const routePaths = new Set(result.routes.map((r) => r.path));
    assert.ok(routePaths.has('/about'));
    assert.ok(routePaths.has('/billing'));
    assert.ok(routePaths.has('/settings'));
    assert.ok(result.apiEndpoints.some((e) => e.path === '/api/v1/billing/summary'));
    assert.ok(result.apiEndpoints.some((e) => e.path === '/graphql'));
    assert.ok(result.graphqlOperations.some((g) => g.operationName === 'GetBillingAccount'));

    // DOM sandbox verification caught both direct_dom and postmessage innerHTML sinks
    assert.ok(result.domFindings.some((d) => d.sink === 'innerHTML' && d.sourceType === 'direct_dom' && d.runtimeVerified === true));
    assert.ok(result.domFindings.some((d) => d.sink === 'innerHTML' && d.sourceType === 'postmessage' && d.runtimeVerified === true));

    // Secret redaction in forms, HAR, and entire summary
    assert.equal(result.forms[0].fields.find((f) => f.name === 'api_token')?.value, '<REDACTED>');
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes('fallback_secret_jwt_111'), false);
    assert.equal(serialized.includes('secret_cookie_99'), false);
    assert.equal(serialized.includes('secret_query_val'), false);
    assert.equal(serialized.includes('tok_secret_123'), false);
  });

  test('blocks SSRF start URLs, private IPs when !allowPrivate, and governance guard denials', async () => {
    for (const badTarget of [
      'http://127.0.0.1:3000/app',
      'http://169.254.169.254/latest/meta-data/',
      'http://192.168.1.10/admin',
      'file:///etc/passwd',
      'javascript:alert(1)'
    ]) {
      await assert.rejects(
        () => crawlSpaWithBrowser(badTarget, { fetcher: async () => ({ status: 200, text: async () => '' }) }),
        (err) => err.code === 'SSRF_POLICY_BLOCKED' && err.isGovernanceBlock === true,
        `Expected ${badTarget} to be blocked`
      );
    }

    // Governance guard block on target
    await assert.rejects(
      () => crawlSpaWithBrowser('https://blocked.gov/portal', {
        guard: [],
        fetcher: async () => ({ status: 200, text: async () => '' })
      }),
      (err) => err.isGovernanceBlock === true
    );

    // Cross-origin redirect blocked in fallback mode
    const redirectRes = await crawlSpaWithBrowser('https://app.example.com/start', {
      enforceDnsValidation: false,
      fetcher: async () => ({
        status: 302,
        headers: { location: 'https://evil-redirect.example/trap' },
        text: async () => ''
      })
    });
    assert.equal(redirectRes.stats.pagesVisited, 0);
    assert.ok(redirectRes.blockedUrls.some((b) => b.url.includes('evil-redirect.example') || b.category === 'cross-origin'));
  });

  test('enforces maxDepth, maxHarEntries, maxScriptBytes truncation, and rejects SSRF entries in allowedOrigins', async () => {
    const oversizedTail = `const lateRoute = <Route path="/should-be-truncated" element={<X />} />;`;
    const bigBundle = `const earlyRoute = <Route path="/within-512k" element={<A />} />;\n${' '.repeat(DEFAULT_MAX_SCRIPT_BYTES)}${oversizedTail}`;

    const depthRes = await crawlSpaWithBrowser('https://depth.example.com', {
      maxDepth: 1,
      maxHarEntries: 2,
      allowedOrigins: ['http://169.254.169.254', 'file://'],
      enforceDnsValidation: false,
      fetcher: async (url) => {
        if (url === 'https://depth.example.com') {
          return {
            status: 200,
            headers: { 'content-type': 'text/html' },
            text: async () => `
              <html><body>
                <script src="/bundle.js"></script>
                <a href="/d1">D1</a>
                <a href="http://169.254.169.254/latest">Meta</a>
              </body></html>
            `
          };
        }
        if (url === 'https://depth.example.com/bundle.js') {
          return { status: 200, headers: { 'content-type': 'application/javascript' }, text: async () => bigBundle };
        }
        if (url === 'https://depth.example.com/d1') {
          return {
            status: 200,
            headers: { 'content-type': 'text/html' },
            text: async () => `<html><body><a href="/d2">D2</a></body></html>`
          };
        }
        if (url === 'https://depth.example.com/d2') {
          return { status: 200, headers: { 'content-type': 'text/html' }, text: async () => '<html><body>D2</body></html>' };
        }
        return { status: 404, text: async () => '' };
      }
    });

    // maxDepth: 1 visits root (0) and /d1 (1), does NOT visit /d2 (2)
    assert.ok(depthRes.pages.some((p) => p.url === 'https://depth.example.com'));
    assert.ok(depthRes.pages.some((p) => p.url === 'https://depth.example.com/d1'));
    assert.equal(depthRes.pages.some((p) => p.url === 'https://depth.example.com/d2'), false);

    // maxHarEntries: 2 strictly capped
    assert.equal(depthRes.harEntries.length, 2);
    assert.equal(depthRes.stats.harCount, 2);

    // maxScriptBytes (512 KiB) truncates bundle before oversizedTail
    assert.ok(depthRes.routes.some((r) => r.path === '/within-512k'));
    assert.equal(depthRes.routes.some((r) => r.path === '/should-be-truncated'), false);

    // SSRF entries in allowedOrigins were ignored so metadata URL stays blocked
    assert.ok(depthRes.blockedUrls.some((b) => b.url.includes('169.254.169.254')));
  });
});

describe('FINDING-1: DNS Rebinding, Cross-Origin Subresources, and Governed Combined --spa CLI', () => {
  test('crawl() validates initial target DNS by default and even when enforceDnsValidation:false if dnsResolver is provided', async () => {
    let driverLaunched = false;
    const spyDriver = {
      chromium: {
        launch: async () => {
          driverLaunched = true;
          return { close: async () => {} };
        }
      }
    };

    // 1. Default mode (enforceDnsValidation omitted): DNS resolving to 127.0.0.1 is blocked before driver launch
    await assert.rejects(
      () => crawlSpaWithBrowser('https://rebind-start.example.com', {
        driver: spyDriver,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      }),
      (err) => err.code === 'DNS_REBIND_OR_PRIVATE_IP' && err.isGovernanceBlock === true
    );
    assert.equal(driverLaunched, false);

    // 2. Even with allowPrivate: true, cloud metadata DNS resolution (169.254.169.254) is always blocked
    await assert.rejects(
      () => crawlSpaWithBrowser('https://metadata-rebind.example.com', {
        driver: spyDriver,
        allowPrivate: true,
        dnsResolver: async () => [{ address: '169.254.169.254', family: 4 }]
      }),
      (err) => err.code === 'DNS_REBIND_OR_PRIVATE_IP' && err.isGovernanceBlock === true
    );
    assert.equal(driverLaunched, false);

    // 3. Even if enforceDnsValidation: false is passed, providing dnsResolver still enforces DNS SSRF validation
    await assert.rejects(
      () => crawlSpaWithBrowser('https://forced-resolver.example.com', {
        driver: spyDriver,
        enforceDnsValidation: false,
        dnsResolver: async () => [{ address: '10.0.0.5', family: 4 }]
      }),
      (err) => err.code === 'DNS_REBIND_OR_PRIVATE_IP' && err.isGovernanceBlock === true
    );
    assert.equal(driverLaunched, false);
  });

  test('_crawlWithDriver() page.route aborts ALL cross-origin resource types and DNS-rebound subrequests', async () => {
    const abortedRequests = [];
    const continuedRequests = [];
    let dnsCallCount = 0;

    const subRequests = [
      { url: 'https://evil-cdn.example/pixel.png', resourceType: 'image' },
      { url: 'https://evil-cdn.example/theme.css', resourceType: 'stylesheet' },
      { url: 'https://evil-cdn.example/font.woff2', resourceType: 'font' },
      { url: 'https://evil-cdn.example/intro.mp4', resourceType: 'media' },
      { url: 'https://evil-cdn.example/beacon', resourceType: 'ping' },
      { url: 'https://evil-cdn.example/blob.bin', resourceType: 'other' },
      { url: 'https://rebind-sub.example.com/assets/logo.png', resourceType: 'image' },
      { url: 'https://rebind-sub.example.com/assets/secret-rebind.png', resourceType: 'image' },
      { url: 'https://rebind-sub.example.com/api/data', resourceType: 'fetch' }
    ];

    const driver = {
      chromium: {
        launch: async () => ({
          newContext: async () => ({
            newPage: async () => {
              let routeHandler = null;
              return {
                addInitScript: async () => {},
                route: async (_pat, handler) => { routeHandler = handler; },
                on: () => {},
                goto: async () => {
                  for (const sr of subRequests) {
                    await routeHandler(
                      {
                        abort: async () => { abortedRequests.push(sr); },
                        continue: async () => { continuedRequests.push(sr); }
                      },
                      {
                        url: () => sr.url,
                        resourceType: () => sr.resourceType
                      }
                    );
                  }
                  return { status: () => 200, url: () => 'https://rebind-sub.example.com' };
                },
                url: () => 'https://rebind-sub.example.com',
                evaluate: async () => ({ title: 'Rebind Test', links: [], forms: [], ariaRoutes: [] }),
                content: async () => '<html><body>ok</body></html>',
                close: async () => {}
              };
            },
            close: async () => {}
          }),
          close: async () => {}
        })
      }
    };

    const result = await crawlSpaWithBrowser('https://rebind-sub.example.com', {
      driver,
      dnsResolver: async () => {
        dnsCallCount++;
        // Call 1 = initial crawl() target check -> public IP
        // Call 2 = /assets/logo.png -> public IP (allowed!)
        // Call 3 = /assets/secret-rebind.png -> rebound to 127.0.0.1 (blocked!)
        // Call 4 = /api/data -> rebound to 169.254.169.254 (blocked!)
        if (dnsCallCount <= 2) {
          return [{ address: '93.184.216.34', family: 4 }];
        }
        if (dnsCallCount === 3) {
          return [{ address: '127.0.0.1', family: 4 }];
        }
        return [{ address: '169.254.169.254', family: 4 }];
      }
    });

    // Cross-origin passive/other types must all be aborted and logged in blockedUrls
    for (const rType of ['image', 'stylesheet', 'font', 'media', 'ping', 'other']) {
      assert.ok(
        abortedRequests.some((r) => r.resourceType === rType && r.url.includes('evil-cdn.example')),
        `Expected cross-origin ${rType} request to be aborted`
      );
    }
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/pixel.png' && b.category === 'cross-origin'));
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/theme.css' && b.category === 'cross-origin'));
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/font.woff2' && b.category === 'cross-origin'));
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/intro.mp4' && b.category === 'cross-origin'));
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/beacon' && b.category === 'cross-origin'));
    assert.ok(result.blockedUrls.some((b) => b.url === 'https://evil-cdn.example/blob.bin' && b.category === 'cross-origin'));

    // DNS-rebound same-origin image & fetch requests must be aborted and logged as ssrf
    assert.ok(abortedRequests.some((r) => r.url.endsWith('/assets/secret-rebind.png')));
    assert.ok(abortedRequests.some((r) => r.url.endsWith('/api/data')));
    assert.ok(result.blockedUrls.some((b) => b.url.endsWith('/assets/secret-rebind.png') && b.category === 'ssrf'));
    assert.ok(result.blockedUrls.some((b) => b.url.endsWith('/api/data') && b.category === 'ssrf'));

    // Only the non-rebound same-origin public image was continued
    assert.deepEqual(continuedRequests.map((r) => r.url), ['https://rebind-sub.example.com/assets/logo.png']);
  });

  test('_crawlNodeFallback() defaults enforceDnsValidation to !allowPrivate and blocks DNS-rebound bundles', async () => {
    const fetchedUrls = [];
    let dnsCount = 0;

    const result = await crawlSpaWithBrowser('https://fallback-rebind.example.com', {
      dnsResolver: async () => {
        dnsCount++;
        // Call 1 (crawl initial target) & Call 2 (fetchWithRetry root page) -> public IP
        // Call 3 (fetchWithRetry /rebound-bundle.js) -> rebound to 127.0.0.1
        if (dnsCount <= 2) {
          return [{ address: '93.184.216.34', family: 4 }];
        }
        return [{ address: '127.0.0.1', family: 4 }];
      },
      fetcher: async (url) => {
        fetchedUrls.push(url);
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          text: async () => '<html><body><script src="/rebound-bundle.js"></script></body></html>'
        };
      }
    });

    assert.equal(fetchedUrls.includes('https://fallback-rebind.example.com/rebound-bundle.js'), false);
    assert.ok(result.blockedUrls.some((b) => b.url.includes('/rebound-bundle.js') && b.category === 'governance'));
  });

  test('CYCLE2-FINDING-3: allowPrivate: true still enforces DNS validation + post-DNS scopeRules CIDR deny in Node fallback, and page.route fulfills via pinnedDialer when route.fulfill is present', async () => {
    // (a) Node fallback: allowPrivate: true + scopeRules: ['deny:10.0.0.0/8'] blocks crawled link resolving to 10.0.0.42
    const fetchedUrls = [];
    const fallbackResult = await crawlSpaWithBrowser('https://app.internal.example', {
      allowPrivate: true,
      allowedOrigins: ['https://secret.internal.example'],
      scopeRules: ['deny:10.0.0.0/8'],
      dnsResolver: async (hostname) => {
        if (hostname === 'secret.internal.example') {
          return [{ address: '10.0.0.42', family: 4 }];
        }
        return [{ address: '192.168.10.5', family: 4 }];
      },
      fetcher: async (url) => {
        fetchedUrls.push(url);
        return {
          status: 200,
          headers: { 'content-type': 'text/html' },
          text: async () => '<html><body><a href="https://secret.internal.example/admin">Internal Admin</a></body></html>'
        };
      }
    });

    assert.equal(fetchedUrls.includes('https://app.internal.example'), true);
    assert.equal(fetchedUrls.includes('https://secret.internal.example/admin'), false);
    assert.ok(
      fallbackResult.blockedUrls.some((b) => b.url.includes('secret.internal.example/admin') && b.category === 'governance'),
      'Expected crawled link resolving to 10.0.0.42 to be blocked by deny:10.0.0.0/8 even with allowPrivate: true'
    );

    // (b) Driver mode: page.route fulfills allowed http(s) requests via pinnedDialer with validated resolvedIps instead of route.continue()
    const dialCalls = [];
    const fulfilledPayloads = [];
    let continueCount = 0;

    const createFulfillDriver = () => ({
      chromium: {
        launch: async () => ({
          newContext: async () => ({
            newPage: async () => {
              let routeHandler = null;
              return {
                addInitScript: async () => {},
                route: async (_pat, handler) => { routeHandler = handler; },
                on: () => {},
                goto: async () => {
                  await routeHandler(
                    {
                      abort: async () => { throw new Error('Allowed pinned request should not abort'); },
                      continue: async () => { continueCount++; },
                      fulfill: async (payload) => { fulfilledPayloads.push(payload); }
                    },
                    {
                      url: () => 'https://pinned-spa.example.com/api/profile',
                      resourceType: () => 'fetch',
                      method: () => 'POST',
                      headers: () => ({ 'x-client': 'spa-test' }),
                      postData: () => '{"hello":"world"}'
                    }
                  );
                  return { status: () => 200, url: () => 'https://pinned-spa.example.com' };
                },
                url: () => 'https://pinned-spa.example.com',
                evaluate: async () => ({ title: 'Pinned SPA', links: [], forms: [], ariaRoutes: [] }),
                content: async () => '<html><body>pinned</body></html>',
                close: async () => {}
              };
            },
            close: async () => {}
          }),
          close: async () => {}
        })
      }
    });

    await crawlSpaWithBrowser('https://pinned-spa.example.com', {
      driver: createFulfillDriver(),
      dnsResolver: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '93.184.216.35', family: 4 }
      ],
      pinnedDialer: async (targetUrl, opts) => {
        dialCalls.push({ targetUrl, opts });
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: '{"pinned":true}'
        };
      }
    });

    assert.equal(continueCount, 0, 'Expected route.continue() NOT to be called when pinnedDialer fulfills route');
    assert.equal(dialCalls.length, 1);
    assert.equal(dialCalls[0].targetUrl, 'https://pinned-spa.example.com/api/profile');
    assert.deepEqual(dialCalls[0].opts.resolvedIps, ['93.184.216.34', '93.184.216.35']);
    assert.equal(dialCalls[0].opts.method, 'POST');
    assert.equal(dialCalls[0].opts.body, '{"hello":"world"}');
    assert.equal(dialCalls[0].opts.followRedirects, false);
    assert.equal(dialCalls[0].opts.tlsRejectUnauthorized, true);
    assert.deepEqual(fulfilledPayloads, [{
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"pinned":true}'
    }]);

    // When pinBrowserRequests: false, falls back cleanly to route.continue()
    dialCalls.length = 0;
    fulfilledPayloads.length = 0;
    await crawlSpaWithBrowser('https://pinned-spa.example.com', {
      driver: createFulfillDriver(),
      pinBrowserRequests: false,
      dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
      pinnedDialer: async () => {
        throw new Error('pinnedDialer must not run when pinBrowserRequests: false');
      }
    });
    assert.equal(continueCount, 1);
    assert.equal(fulfilledPayloads.length, 0);
  });

  test('CYCLE3-FINDING-3: custom options.driver without pinnedDialer or pinBrowserRequests:true pins via dialPinnedSourceIpRequest + route.fulfill instead of route.continue()', async () => {
    const serverRequests = [];
    const server = http.createServer((req, res) => {
      serverRequests.push({ url: req.url, method: req.method, host: req.headers.host });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ pinned: true, host: req.headers.host || null }));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const livePort = server.address().port;

    // Reserve and immediately close a second ephemeral port for fail-closed ECONNREFUSED verification
    const closedServer = http.createServer(() => {});
    await new Promise((resolve) => closedServer.listen(0, '127.0.0.1', resolve));
    const closedPort = closedServer.address().port;
    await new Promise((resolve) => closedServer.close(resolve));

    const createDriverWithFulfillAndContinue = (subRequestUrl) => {
      const state = { continueCount: 0, abortCount: 0, fulfilledPayloads: [] };
      const driver = {
        chromium: {
          launch: async () => ({
            newContext: async () => ({
              newPage: async () => {
                let routeHandler = null;
                return {
                  addInitScript: async () => {},
                  route: async (_pat, handler) => { routeHandler = handler; },
                  on: () => {},
                  goto: async (navUrl) => {
                    await routeHandler(
                      {
                        abort: async () => { state.abortCount++; },
                        continue: async () => { state.continueCount++; },
                        fulfill: async (payload) => { state.fulfilledPayloads.push(payload); }
                      },
                      {
                        url: () => subRequestUrl,
                        resourceType: () => 'fetch',
                        method: () => 'GET',
                        headers: () => ({ accept: 'application/json' })
                      }
                    );
                    return { status: () => 200, url: () => navUrl };
                  },
                  url: () => `http://custom-driver.example:${livePort}`,
                  evaluate: async () => ({ title: 'Custom Driver Pin Test', links: [], forms: [], ariaRoutes: [] }),
                  content: async () => '<html><body>ok</body></html>',
                  close: async () => {}
                };
              },
              close: async () => {}
            }),
            close: async () => {}
          })
        }
      };
      return { driver, state };
    };

    try {
      // 1. Live loopback server: custom driver WITHOUT pinnedDialer or pinBrowserRequests:true uses dialPinnedSourceIpRequest + route.fulfill
      const liveCase = createDriverWithFulfillAndContinue(`http://custom-driver.example:${livePort}/api/driver-pinned`);
      const liveCrawler = new SpaCrawler({
        driver: liveCase.driver,
        allowPrivate: true,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });
      await liveCrawler.crawl(`http://custom-driver.example:${livePort}`);

      assert.equal(liveCase.state.continueCount, 0, 'Expected route.continue() NOT to be called when route.fulfill + dnsRes.resolvedIps are present');
      assert.equal(liveCase.state.abortCount, 0);
      assert.equal(liveCase.state.fulfilledPayloads.length, 1);
      assert.equal(liveCase.state.fulfilledPayloads[0].status, 200);
      assert.deepEqual(JSON.parse(liveCase.state.fulfilledPayloads[0].body), {
        pinned: true,
        host: `custom-driver.example:${livePort}`
      });
      assert.equal(serverRequests.length, 1);
      assert.equal(serverRequests[0].url, '/api/driver-pinned');
      assert.equal(serverRequests[0].host, `custom-driver.example:${livePort}`);

      // 2. Closed port: pinned dialing is still attempted (never falls back to unpinned route.continue()) and aborts fail-closed
      const closedCase = createDriverWithFulfillAndContinue(`http://custom-driver.example:${closedPort}/api/driver-pinned`);
      const closedCrawler = new SpaCrawler({
        driver: closedCase.driver,
        allowPrivate: true,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });
      const closedRes = await closedCrawler.crawl(`http://custom-driver.example:${closedPort}`);

      assert.equal(closedCase.state.continueCount, 0, 'Expected failed pinned dial to abort instead of falling back to route.continue()');
      assert.equal(closedCase.state.abortCount, 1);
      assert.equal(closedCase.state.fulfilledPayloads.length, 0);
      assert.ok(Array.isArray(closedRes.errors) && closedRes.errors.length >= 1);

      // 3. Explicit opt-out (pinBrowserRequests: false) still falls back to route.continue()
      const optOutCase = createDriverWithFulfillAndContinue(`http://custom-driver.example:${livePort}/api/driver-pinned`);
      const optOutCrawler = new SpaCrawler({
        driver: optOutCase.driver,
        allowPrivate: true,
        pinBrowserRequests: false,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });
      await optOutCrawler.crawl(`http://custom-driver.example:${livePort}`);

      assert.equal(optOutCase.state.continueCount, 1);
      assert.equal(optOutCase.state.fulfilledPayloads.length, 0);
      assert.equal(serverRequests.length, 1);
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('bin/cli.js combined --spa scan mode uses governedFetch + TargetPinStore parity with standalone --spa', async () => {
    const cliSource = fs.readFileSync(path.join(REPO_ROOT, 'bin', 'cli.js'), 'utf8');
    assert.match(cliSource, /createCliSpaContext\s*\(/);
    assert.match(cliSource, /enforceDnsValidation:\s*!allowPrivateFlag/);
    assert.match(cliSource, /targetPinStore/);

    // Exercise combined --spa --checks headers --allow-private --no-history against a local HTTP server in a temp cwd
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cli-spa-'));
    const server = http.createServer((req, res) => {
      if (req.url === '/app.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(`const routes = [{ path: '/cli-spa-ok', component: Ok }];`);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><title>CLI SPA</title><script src="/app.js"></script></head><body><h1>OK</h1></body></html>');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    try {
      const { stdout } = await execFileAsync(
        process.execPath,
        [path.join(REPO_ROOT, 'bin', 'cli.js'), `http://127.0.0.1:${port}`, '--allow-private', '--spa', '--checks', 'headers', '--no-history', '--output', 'cli-spa-report'],
        { cwd: tmpDir, timeout: 15000 }
      );
      assert.ok(stdout.includes('/cli-spa-ok'), `Expected combined --spa summary to include /cli-spa-ok, got:\n${stdout}`);
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

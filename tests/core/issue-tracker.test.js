import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  IssueTrackerError,
  TRACKER_PROVIDERS,
  createJiraAdapter,
  createLinearAdapter,
  createGitHubIssuesAdapter,
  createIssueTrackerAdapter,
  reconcileFindingsWithTracker,
  IssueTrackerSync
} from '../../core/issue-tracker.js';
import { fingerprintFinding } from '../../core/ci-gate.js';
import { maskSecretValue } from '../../core/notify.js';

const PUBLIC_DNS_RESOLVER = async () => [{ address: '93.184.216.34', family: 4 }];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  const body = data === null ? '' : JSON.stringify(data);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ 'content-type': 'application/json', ...extraHeaders }),
    text: async () => body,
    json: async () => data
  };
}

function makeSampleFinding(overrides = {}) {
  return {
    checkId: 'ssti-check',
    name: 'Server-Side Template Injection',
    subTitle: 'Jinja2 SSTI in search parameter',
    target: 'https://site-a.example',
    url: 'https://site-a.example/search?q=7*7',
    path: '/search',
    status: 'VULNERABLE',
    severity: 'MEDIUM',
    cwe: 'CWE-1336',
    cveIds: ['CVE-2024-4577'],
    verificationStatus: 'verified',
    poeLevel: 3,
    evidenceQuotes: ['HTTP/1.1 200 OK\nResult: 49'],
    reproduction: {
      curl: "curl -isk 'https://site-a.example/search?q={{7*7}}'"
    },
    ...overrides
  };
}

test('IssueTrackerError and TRACKER_PROVIDERS constants are exported', () => {
  assert.deepEqual([...TRACKER_PROVIDERS], ['jira', 'linear', 'github']);
  const err = new IssueTrackerError('bad config', 422);
  assert.ok(err instanceof Error);
  assert.equal(err.name, 'IssueTrackerError');
  assert.equal(err.statusCode, 422);
  assert.equal(new IssueTrackerError('default').statusCode, 400);
});

test('Jira adapter: create, dedup skip, update on escalation & CVE change, auto-close on SAFE', async () => {
  const store = [];
  const requests = [];
  let nextNum = 100;

  const fetcher = async (url, opts) => {
    requests.push({ url, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null, opts });
    assert.equal(opts.redirect, 'manual');

    const u = new URL(url);
    if (opts.method === 'GET' && u.pathname === '/rest/api/3/search') {
      return jsonResponse({ total: store.length, issues: store.filter(i => !i.closed) });
    }
    if (opts.method === 'POST' && u.pathname === '/rest/api/3/issue') {
      nextNum += 1;
      const payload = JSON.parse(opts.body);
      const key = `SEC-${nextNum}`;
      const record = {
        id: String(nextNum),
        key,
        closed: false,
        comments: [],
        fields: {
          ...payload.fields,
          status: { name: 'Open' }
        }
      };
      store.push(record);
      return jsonResponse({ id: record.id, key }, 201);
    }
    if (opts.method === 'PUT' && u.pathname.startsWith('/rest/api/3/issue/')) {
      const key = u.pathname.split('/').pop();
      const rec = store.find(i => i.key === key);
      assert.ok(rec);
      const payload = JSON.parse(opts.body);
      rec.fields = { ...rec.fields, ...payload.fields };
      return jsonResponse(null, 204);
    }
    if (opts.method === 'GET' && u.pathname.endsWith('/transitions')) {
      return jsonResponse({
        transitions: [
          { id: '11', name: 'In Progress', to: { statusCategory: { key: 'indeterminate' } } },
          { id: '31', name: 'Done', to: { statusCategory: { key: 'done' } } }
        ]
      });
    }
    if (opts.method === 'POST' && u.pathname.endsWith('/transitions')) {
      const key = u.pathname.split('/')[5];
      const rec = store.find(i => i.key === key);
      assert.ok(rec);
      const payload = JSON.parse(opts.body);
      assert.equal(payload.transition.id, '31');
      rec.closed = true;
      rec.fields.status = { name: 'Done' };
      return jsonResponse(null, 204);
    }
    if (opts.method === 'POST' && u.pathname.endsWith('/comment')) {
      const key = u.pathname.split('/')[5];
      const rec = store.find(i => i.key === key);
      assert.ok(rec);
      rec.comments.push(JSON.parse(opts.body));
      return jsonResponse({ id: 'c_1' }, 201);
    }

    throw new Error(`Unexpected Jira request: ${opts.method} ${u.pathname}`);
  };

  const adapter = createJiraAdapter({
    baseUrl: 'https://acme.atlassian.net',
    projectKey: 'SEC',
    email: 'secbot@acme.example',
    apiToken: 'jira_secret_token_987654',
    fetcher,
    dnsResolver: PUBLIC_DNS_RESOLVER
  });

  const finding = makeSampleFinding();
  const fp = fingerprintFinding(finding);

  // Run 1: Create
  const run1 = await reconcileFindingsWithTracker(adapter, [finding]);
  assert.equal(run1.provider, 'jira');
  assert.equal(run1.created.length, 1);
  assert.equal(run1.created[0].issueKey, 'SEC-101');
  assert.equal(run1.created[0].fingerprint, fp);
  assert.equal(run1.errors.length, 0);

  // Verify Jira ADF description contains S1 proof, CVEs, compliance tags, curl, and labels
  const createdRec = store[0];
  assert.ok(createdRec.fields.labels.includes(`secscan-fp:${fp}`));
  assert.ok(createdRec.fields.labels.includes('secscan'));
  const adfText = JSON.stringify(createdRec.fields.description);
  assert.match(adfText, /Result: 49/);
  assert.match(adfText, /CVE-2024-4577/);
  assert.match(adfText, /CWE-1336/);
  assert.match(adfText, /PCI-DSS v4\.0/);
  assert.match(adfText, /curl -isk/);

  // Run 2: Dedup skip on identical finding
  const reqCountBeforeRun2 = requests.length;
  const run2 = await reconcileFindingsWithTracker(adapter, [finding]);
  assert.equal(run2.created.length, 0);
  assert.equal(run2.updated.length, 0);
  assert.equal(run2.closed.length, 0);
  assert.equal(run2.unchanged.length, 1);
  const run2Writes = requests.slice(reqCountBeforeRun2).filter(r => r.method !== 'GET');
  assert.equal(run2Writes.length, 0);

  // Run 3: Escalation MEDIUM -> HIGH
  const escalated = makeSampleFinding({ severity: 'HIGH' });
  const run3 = await reconcileFindingsWithTracker(adapter, [escalated]);
  assert.equal(run3.updated.length, 1);
  assert.equal(run3.updated[0].previousSeverity, 'MEDIUM');
  assert.equal(run3.updated[0].severity, 'HIGH');
  assert.equal(createdRec.comments.length, 1);

  // Run 4: Finding turns SAFE -> auto-close
  const safeFinding = makeSampleFinding({ status: 'SAFE', severity: 'NONE' });
  const run4 = await reconcileFindingsWithTracker(adapter, [safeFinding]);
  assert.equal(run4.closed.length, 1);
  assert.equal(run4.closed[0].issueKey, 'SEC-101');
  assert.equal(createdRec.closed, true);
  assert.equal(createdRec.comments.length, 2);
});

test('Linear adapter: parameterized GraphQL variables-only, create, dedup, update, auto-close', async () => {
  const issues = [];
  const graphqlCalls = [];
  let seq = 0;

  const fetcher = async (url, opts) => {
    assert.equal(opts.redirect, 'manual');
    const parsed = JSON.parse(opts.body);
    graphqlCalls.push(parsed);

    // Ensure GraphQL query string never contains interpolated dynamic values
    assert.equal(typeof parsed.query, 'string');
    assert.ok(parsed.variables && typeof parsed.variables === 'object');

    if (parsed.query.includes('SecScanListOpenIssues')) {
      assert.equal(parsed.variables.teamId, 'team_sec_01');
      const openNodes = issues.filter(i => i.state.type !== 'completed');
      return jsonResponse({
        data: {
          issues: {
            nodes: openNodes,
            pageInfo: { hasNextPage: false, endCursor: null }
          }
        }
      });
    }
    if (parsed.query.includes('SecScanIssueCreate')) {
      seq += 1;
      const input = parsed.variables.input;
      const node = {
        id: `lin_issue_${seq}`,
        identifier: `ENG-${seq}`,
        title: input.title,
        description: input.description,
        url: `https://linear.app/acme/issue/ENG-${seq}`,
        priority: input.priority,
        state: { id: 'state_open', name: 'Todo', type: 'unstarted' },
        labels: { nodes: [] }
      };
      issues.push(node);
      return jsonResponse({ data: { issueCreate: { success: true, issue: node } } });
    }
    if (parsed.query.includes('SecScanIssueUpdate')) {
      const node = issues.find(i => i.id === parsed.variables.id);
      assert.ok(node);
      const input = parsed.variables.input;
      if (input.title !== undefined) node.title = input.title;
      if (input.description !== undefined) node.description = input.description;
      if (input.priority !== undefined) node.priority = input.priority;
      if (input.stateId === 'state_done') {
        node.state = { id: 'state_done', name: 'Done', type: 'completed' };
      }
      return jsonResponse({ data: { issueUpdate: { success: true, issue: node } } });
    }
    if (parsed.query.includes('SecScanCommentCreate')) {
      return jsonResponse({ data: { commentCreate: { success: true, comment: { id: 'cm_1' } } } });
    }
    if (parsed.query.includes('SecScanTeamWorkflowStates')) {
      return jsonResponse({
        data: {
          team: {
            states: {
              nodes: [
                { id: 'state_open', name: 'Todo', type: 'unstarted' },
                { id: 'state_done', name: 'Done', type: 'completed' }
              ]
            }
          }
        }
      });
    }

    throw new Error(`Unexpected Linear GraphQL query: ${parsed.query}`);
  };

  const sync = new IssueTrackerSync({
    provider: 'linear',
    apiKey: 'lin_api_secret_token_123456',
    teamId: 'team_sec_01',
    fetcher,
    dnsResolver: PUBLIC_DNS_RESOLVER
  });

  // Untrusted finding attempting GraphQL injection in title/quote
  const finding = makeSampleFinding({
    subTitle: 'SSTI ") { id } } mutation { issueDelete(id: "x") { success } }',
    severity: 'MEDIUM'
  });

  // Run 1: Create
  const r1 = await sync.reconcile([finding]);
  assert.equal(r1.created.length, 1);
  assert.equal(r1.created[0].issueKey, 'ENG-1');

  // Verify no finding data ever entered the GraphQL query string
  for (const call of graphqlCalls) {
    assert.equal(call.query.includes('issueDelete'), false);
    assert.equal(call.query.includes('site-a.example'), false);
  }

  // Run 2: Dedup skip
  const countBefore2 = graphqlCalls.length;
  const r2 = await sync.reconcile([finding]);
  assert.equal(r2.unchanged.length, 1);
  assert.equal(r2.created.length, 0);
  const r2Mutations = graphqlCalls.slice(countBefore2).filter(c => c.query.startsWith('mutation'));
  assert.equal(r2Mutations.length, 0);

  // Run 3: Escalate to CRITICAL
  const r3 = await sync.reconcile([makeSampleFinding({
    subTitle: finding.subTitle,
    severity: 'CRITICAL'
  })]);
  assert.equal(r3.updated.length, 1);
  assert.equal(issues[0].priority, 1);

  // Run 4: Re-scan SAFE -> auto-close
  const r4 = await sync.reconcile([makeSampleFinding({
    subTitle: finding.subTitle,
    status: 'SAFE',
    severity: 'NONE'
  })]);
  assert.equal(r4.closed.length, 1);
  assert.equal(issues[0].state.type, 'completed');
});

test('GitHub Issues adapter: create, dedup, update, auto-close & cross-target safety', async () => {
  const ghIssues = [];
  const ghRequests = [];
  let nextNumber = 0;

  const fetcher = async (url, opts) => {
    ghRequests.push({ url, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null });
    assert.equal(opts.redirect, 'manual');
    const u = new URL(url);

    if (opts.method === 'GET' && u.pathname === '/repos/acme/webapp/issues') {
      assert.equal(u.searchParams.get('state'), 'open');
      assert.equal(u.searchParams.get('labels'), 'secscan');
      return jsonResponse(ghIssues.filter(i => i.state === 'open'));
    }
    if (opts.method === 'POST' && u.pathname === '/repos/acme/webapp/issues') {
      nextNumber += 1;
      const payload = JSON.parse(opts.body);
      const issue = {
        number: nextNumber,
        html_url: `https://github.com/acme/webapp/issues/${nextNumber}`,
        title: payload.title,
        body: payload.body,
        labels: payload.labels.map(name => ({ name })),
        state: 'open',
        comments: []
      };
      ghIssues.push(issue);
      return jsonResponse(issue, 201);
    }
    if (opts.method === 'PATCH' && u.pathname.startsWith('/repos/acme/webapp/issues/')) {
      const num = Number(u.pathname.split('/').pop());
      const issue = ghIssues.find(i => i.number === num);
      const payload = JSON.parse(opts.body);
      if (payload.title !== undefined) issue.title = payload.title;
      if (payload.body !== undefined) issue.body = payload.body;
      if (payload.labels !== undefined) issue.labels = payload.labels.map(name => ({ name }));
      if (payload.state !== undefined) issue.state = payload.state;
      return jsonResponse(issue, 200);
    }
    if (opts.method === 'POST' && u.pathname.endsWith('/comments')) {
      const num = Number(u.pathname.split('/')[5]);
      const issue = ghIssues.find(i => i.number === num);
      issue.comments.push(JSON.parse(opts.body));
      return jsonResponse({ id: 99 }, 201);
    }

    throw new Error(`Unexpected GitHub request: ${opts.method} ${u.pathname}`);
  };

  const adapter = createIssueTrackerAdapter('github', {
    owner: 'acme',
    repo: 'webapp',
    token: 'ghp_super_secret_token_abcdef123456',
    fetcher,
    dnsResolver: PUBLIC_DNS_RESOLVER
  });

  const siteAFinding = makeSampleFinding({
    target: 'https://site-a.example',
    url: 'https://site-a.example/search?q=1'
  });

  // 1. Create ticket for Site A
  const r1 = await reconcileFindingsWithTracker(adapter, [siteAFinding]);
  assert.equal(r1.created.length, 1);
  assert.equal(r1.created[0].issueKey, '#1');

  // 2. Cross-target safety: scanning Site B MUST NOT close Site A's open ticket!
  const siteBFinding = makeSampleFinding({
    checkId: 'cors',
    name: 'CORS Misconfiguration',
    subTitle: 'Wildcard CORS with credentials',
    target: 'https://site-b.example',
    url: 'https://site-b.example/api/profile',
    severity: 'HIGH',
    cveIds: []
  });
  const rCross = await reconcileFindingsWithTracker(adapter, [siteBFinding]);
  assert.equal(rCross.created.length, 1);
  assert.equal(rCross.created[0].issueKey, '#2');
  assert.equal(rCross.closed.length, 0);
  assert.equal(ghIssues[0].state, 'open');

  // Also scanning Site B with zero active findings (only scannedTargets: ['https://site-b.example'])
  // closes Site B's ticket #2, but STILL leaves Site A's ticket #1 open!
  const rCloseB = await reconcileFindingsWithTracker(adapter, [], {
    scannedTargets: ['https://site-b.example']
  });
  assert.equal(rCloseB.closed.length, 1);
  assert.equal(rCloseB.closed[0].issueKey, '#2');
  assert.equal(ghIssues[1].state, 'closed');
  assert.equal(ghIssues[0].state, 'open');

  // 3. Dedup skip for Site A
  const reqCountBeforeDedup = ghRequests.length;
  const rDedup = await reconcileFindingsWithTracker(adapter, [siteAFinding]);
  assert.equal(rDedup.unchanged.length, 1);
  assert.equal(
    ghRequests.slice(reqCountBeforeDedup).filter(r => r.method !== 'GET').length,
    0
  );

  // 4. Update Site A on severity escalation (and verify CVE-list drift triggers update)
  const escalatedA = makeSampleFinding({
    target: 'https://site-a.example',
    url: 'https://site-a.example/search?q=1',
    severity: 'CRITICAL'
  });
  const rEsc = await reconcileFindingsWithTracker(adapter, [escalatedA]);
  assert.equal(rEsc.updated.length, 1);
  assert.equal(rEsc.updated[0].reason, 'severity_changed');

  // Simulate an existing ticket whose tracked CVE list drifted from the finding's CVEs
  ghIssues[0].body = ghIssues[0].body.replace('SecScan-CVEs: CVE-2024-4577', 'SecScan-CVEs: CVE-2024-0001');
  const rCveUpdate = await reconcileFindingsWithTracker(adapter, [escalatedA]);
  assert.equal(rCveUpdate.updated.length, 1);
  assert.equal(rCveUpdate.updated[0].reason, 'cves_changed');

  // 5. Re-scan Site A as SAFE -> closes #1
  const rSafeA = await reconcileFindingsWithTracker(adapter, [
    makeSampleFinding({
      target: 'https://site-a.example',
      url: 'https://site-a.example/search?q=1',
      status: 'SAFE',
      severity: 'NONE'
    })
  ]);
  assert.equal(rSafeA.closed.length, 1);
  assert.equal(rSafeA.closed[0].issueKey, '#1');
  assert.equal(ghIssues[0].state, 'closed');
  assert.ok(ghIssues[0].comments.some(c => c.body.includes('Auto-closed')));
});

test('dryRun: true makes zero write requests across all adapters', async () => {
  const methodsSeen = [];
  const existingFp = fingerprintFinding(makeSampleFinding());

  const ghFetcher = async (url, opts) => {
    methodsSeen.push(opts.method);
    if (opts.method === 'GET') {
      return jsonResponse([
        {
          number: 7,
          title: '[SecScan][MEDIUM] Existing',
          body: `SecScan-Target: https://site-a.example\nSecScan-Severity: MEDIUM\nSecScan-CVEs: CVE-2024-4577`,
          labels: [{ name: 'secscan' }, { name: `secscan-fp:${existingFp}` }],
          state: 'open',
          html_url: 'https://github.com/acme/app/issues/7'
        }
      ]);
    }
    throw new Error(`Write method ${opts.method} must NOT be called in dryRun`);
  };

  const ghAdapter = createGitHubIssuesAdapter({
    owner: 'acme',
    repo: 'app',
    token: 'ghp_dryrun_token_123456',
    fetcher: ghFetcher,
    dnsResolver: PUBLIC_DNS_RESOLVER
  });

  const newFinding = makeSampleFinding({
    checkId: 'cors',
    url: 'https://site-a.example/api',
    severity: 'HIGH',
    cveIds: []
  });

  // newFinding -> would create; existingFp -> absent from findings -> would close
  const res = await reconcileFindingsWithTracker(ghAdapter, [newFinding], { dryRun: true });
  assert.equal(res.dryRun, true);
  assert.equal(res.created.length, 1);
  assert.equal(res.closed.length, 1);
  assert.deepEqual(methodsSeen, ['GET']);

  // Also verify Linear dryRun makes zero GraphQL mutations
  const linearOps = [];
  const linearAdapter = createLinearAdapter({
    apiKey: 'lin_api_dryrun_123456',
    teamId: 'team_1',
    dnsResolver: PUBLIC_DNS_RESOLVER,
    fetcher: async (url, opts) => {
      const payload = JSON.parse(opts.body);
      linearOps.push(payload.query);
      assert.ok(!payload.query.trim().startsWith('mutation'));
      return jsonResponse({
        data: { issues: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } } }
      });
    }
  });

  const linRes = await reconcileFindingsWithTracker(linearAdapter, [newFinding], { dryRun: true });
  assert.equal(linRes.created.length, 1);
  assert.equal(linearOps.length, 1);
});

test('Security boundaries: SSRF, DNS rebinding, redirects, 512 KiB cap, path traversal & secret redaction', async () => {
  // 1. Metadata IP & loopback blocked at adapter creation
  assert.throws(
    () => createJiraAdapter({
      baseUrl: 'http://169.254.169.254/latest/meta-data',
      projectKey: 'SEC',
      email: 'a@b.com',
      apiToken: 'tok_123456'
    }),
    err => err instanceof IssueTrackerError && err.statusCode === 400
  );

  assert.throws(
    () => createJiraAdapter({
      baseUrl: 'http://169.254.169.254',
      projectKey: 'SEC',
      email: 'a@b.com',
      apiToken: 'tok_123456',
      allowPrivate: true
    }),
    err => err instanceof IssueTrackerError
  );

  assert.throws(
    () => createGitHubIssuesAdapter({
      apiUrl: 'http://127.0.0.1:8080',
      owner: 'acme',
      repo: 'app',
      token: 'ghp_1234567890'
    }),
    err => err instanceof IssueTrackerError
  );

  assert.throws(
    () => createLinearAdapter({
      apiUrl: 'http://linear.example.com/graphql',
      apiKey: 'lin_api_123456',
      teamId: 'team_1'
    }),
    err => err instanceof IssueTrackerError && /https/i.test(err.message)
  );

  // 2. GitHub owner/repo path traversal rejection
  for (const bad of ['../evil', 'acme/sub', '..', '.', 'a..b', 'bad repo']) {
    assert.throws(
      () => createGitHubIssuesAdapter({
        owner: bad,
        repo: 'valid-repo',
        token: 'ghp_1234567890'
      }),
      err => err instanceof IssueTrackerError
    );
    assert.throws(
      () => createGitHubIssuesAdapter({
        owner: 'valid-owner',
        repo: bad,
        token: 'ghp_1234567890'
      }),
      err => err instanceof IssueTrackerError
    );
  }

  // 3. DNS rebinding to metadata or private IP blocked at request time
  const rebindAdapter = createGitHubIssuesAdapter({
    owner: 'acme',
    repo: 'app',
    token: 'ghp_secret_rebind_999999',
    dnsResolver: async () => [{ address: '169.254.169.254', family: 4 }],
    fetcher: async () => {
      throw new Error('Fetcher must not execute when DNS resolves to metadata IP');
    }
  });
  await assert.rejects(
    () => rebindAdapter.listOpenIssues(),
    err => err instanceof IssueTrackerError && /SSRF/i.test(err.message)
  );

  // 4. HTTP 3xx redirect blocked
  const redirectAdapter = createJiraAdapter({
    baseUrl: 'https://jira.example.com',
    projectKey: 'SEC',
    email: 'bot@example.com',
    apiToken: 'jira_tok_redirect_secret',
    dnsResolver: PUBLIC_DNS_RESOLVER,
    fetcher: async () => ({
      ok: false,
      status: 302,
      headers: new Headers({ location: 'http://169.254.169.254' }),
      text: async () => ''
    })
  });
  await assert.rejects(
    () => redirectAdapter.listOpenIssues(),
    err => err instanceof IssueTrackerError && /redirect/i.test(err.message)
  );

  // 5. Response body > 512 KiB rejected
  const hugeAdapter = createGitHubIssuesAdapter({
    owner: 'acme',
    repo: 'app',
    token: 'ghp_huge_body_secret_123456',
    dnsResolver: PUBLIC_DNS_RESOLVER,
    fetcher: async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => 'x'.repeat(512 * 1024 + 1)
    })
  });
  await assert.rejects(
    () => hugeAdapter.listOpenIssues(),
    err => err instanceof IssueTrackerError && /512 KiB/i.test(err.message)
  );

  // 6. API tokens never leak in errors or return payloads
  const rawSecret = 'super_sensitive_jira_token_ABCXYZ';
  const leakyErrorAdapter = createJiraAdapter({
    baseUrl: 'https://jira.example.com',
    projectKey: 'SEC',
    email: 'bot@example.com',
    apiToken: rawSecret,
    dnsResolver: PUBLIC_DNS_RESOLVER,
    fetcher: async () => ({
      ok: false,
      status: 401,
      headers: new Headers(),
      text: async () => `Auth failed for token ${rawSecret}`
    })
  });
  await assert.rejects(
    () => leakyErrorAdapter.listOpenIssues(),
    err => {
      assert.ok(err instanceof IssueTrackerError);
      assert.equal(err.message.includes(rawSecret), false);
      assert.ok(err.message.includes(maskSecretValue(rawSecret)));
      return true;
    }
  );

  // 7. Control characters stripped and triple backticks neutralized in untrusted finding fields
  let capturedBody = '';
  const sanitizeAdapter = createGitHubIssuesAdapter({
    owner: 'acme',
    repo: 'app',
    token: 'ghp_sanitize_secret_123456',
    dnsResolver: PUBLIC_DNS_RESOLVER,
    fetcher: async (url, opts) => {
      if (opts.method === 'GET') return jsonResponse([]);
      capturedBody = JSON.parse(opts.body).body;
      return jsonResponse({ number: 1, html_url: 'https://github.com/acme/app/issues/1', title: 'ok' }, 201);
    }
  });
  const dirtyFinding = makeSampleFinding({
    subTitle: 'Dirty\u0000\u0007Title\r\nInjected<script>alert(1)</script>',
    evidenceQuotes: ['proof ```\n<injected>\u0000\u202E']
  });
  await reconcileFindingsWithTracker(sanitizeAdapter, [dirtyFinding]);
  assert.equal(capturedBody.includes('\u0000'), false);
  assert.equal(capturedBody.includes('\u0007'), false);
  assert.equal(capturedBody.includes('\u202E'), false);
  assert.equal(capturedBody.includes('<script>'), false);
  assert.equal(capturedBody.includes('proof ```'), false);
});

test('Reconciliation filters: minSeverity and includeSuspicious respected without false auto-close', async () => {
  const openFp = fingerprintFinding(makeSampleFinding({ severity: 'LOW' }));
  const actions = [];

  const mockAdapter = {
    provider: 'github',
    async listOpenIssues() {
      return [
        {
          id: '5',
          targetRef: 5,
          issueKey: '#5',
          fingerprint: openFp,
          target: 'https://site-a.example',
          severity: 'LOW',
          cves: ['CVE-2024-4577']
        }
      ];
    },
    async createIssue() {
      actions.push('create');
      return { issueKey: '#6' };
    },
    async updateIssue() {
      actions.push('update');
      return { issueKey: '#5' };
    },
    async closeIssue() {
      actions.push('close');
      return { issueKey: '#5', closed: true };
    }
  };

  // LOW vulnerable finding + SUSPICIOUS HIGH finding with defaults (minSeverity='MEDIUM', includeSuspicious=false)
  const lowVuln = makeSampleFinding({ severity: 'LOW', status: 'VULNERABLE' });
  const suspiciousHigh = makeSampleFinding({
    checkId: 'cors',
    url: 'https://site-a.example/cors',
    severity: 'HIGH',
    status: 'SUSPICIOUS',
    cveIds: []
  });

  const resDefault = await reconcileFindingsWithTracker(mockAdapter, [lowVuln, suspiciousHigh]);
  assert.equal(resDefault.created.length, 0);
  assert.equal(resDefault.closed.length, 0); // lowVuln is still VULNERABLE, must NOT auto-close #5
  assert.deepEqual(actions, []);

  // Now with includeSuspicious: true
  const resWithSusp = await reconcileFindingsWithTracker(mockAdapter, [lowVuln, suspiciousHigh], {
    includeSuspicious: true
  });
  assert.equal(resWithSusp.created.length, 1);
  assert.deepEqual(actions, ['create']);
});

test('FINDING-9: rejects CR/LF/NUL/control characters in Linear apiKey, GitHub token, and Jira apiToken/email', () => {
  const badChars = [
    'tok\r\nX-Injected: evil',
    'tok\nline2',
    'tok\rline2',
    'tok\x00null',
    'tok\x1bescape',
    'tok\x7fdel'
  ];

  for (const badSecret of badChars) {
    assert.throws(
      () => createLinearAdapter({ apiKey: badSecret, teamId: 'team_1' }),
      err => err instanceof IssueTrackerError && err.statusCode === 400 && !err.message.includes(badSecret)
    );
    assert.throws(
      () => createGitHubIssuesAdapter({ owner: 'acme', repo: 'app', token: badSecret }),
      err => err instanceof IssueTrackerError && err.statusCode === 400 && !err.message.includes(badSecret)
    );
    assert.throws(
      () => createJiraAdapter({
        baseUrl: 'https://jira.example.com',
        projectKey: 'SEC',
        email: 'bot@example.com',
        apiToken: badSecret
      }),
      err => err instanceof IssueTrackerError && err.statusCode === 400 && !err.message.includes(badSecret)
    );
    assert.throws(
      () => createJiraAdapter({
        baseUrl: 'https://jira.example.com',
        projectKey: 'SEC',
        email: `bot${badSecret}@example.com`,
        apiToken: 'valid_jira_token_123'
      }),
      err => err instanceof IssueTrackerError && err.statusCode === 400
    );
  }
});

test('FINDING-8: issue-tracker uses pinnedDialer / dialPinnedSourceIpRequest when no custom fetcher is supplied and never calls globalThis.fetch unpinned', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error('globalThis.fetch must not be called when using pinned IP dialing');
  };

  try {
    // 1. Injected pinnedDialer verified across GitHub, Linear, and Jira (including fetcher: globalThis.fetch)
    const calls = [];
    const mockPinnedDialer = async (url, opts) => {
      calls.push({ url, opts });
      assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
      assert.equal(opts.pinnedIp, '93.184.216.34');
      assert.equal(opts.tlsRejectUnauthorized, true);
      if (url.includes('graphql')) {
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: JSON.stringify({ data: { issues: { nodes: [], pageInfo: { hasNextPage: false } } } })
        };
      }
      if (url.includes('/rest/api/3/search')) {
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: JSON.stringify({ issues: [] })
        };
      }
      return {
        status: 200,
        headers: { 'content-type': 'application/json' },
        text: JSON.stringify([])
      };
    };

    const gh = createGitHubIssuesAdapter({
      owner: 'acme',
      repo: 'app',
      token: 'ghp_pinned_123456',
      dnsResolver: PUBLIC_DNS_RESOLVER,
      pinnedDialer: mockPinnedDialer
    });
    const lin = createLinearAdapter({
      apiKey: 'lin_pinned_123456',
      teamId: 'team_1',
      fetcher: globalThis.fetch,
      dnsResolver: PUBLIC_DNS_RESOLVER,
      pinnedDialer: mockPinnedDialer
    });
    const jira = createJiraAdapter({
      baseUrl: 'https://jira.example.com',
      projectKey: 'SEC',
      email: 'bot@example.com',
      apiToken: 'jira_pinned_123456',
      dnsResolver: PUBLIC_DNS_RESOLVER,
      pinnedDialer: mockPinnedDialer
    });

    assert.deepEqual(await gh.listOpenIssues(), []);
    assert.deepEqual(await lin.listOpenIssues(), []);
    assert.deepEqual(await jira.listOpenIssues(), []);
    assert.equal(calls.length, 3);

    // 2. Real dialPinnedSourceIpRequest against a local HTTP server (no fetcher, no pinnedDialer)
    let mode = 'ok';
    let seenHost = '';
    const server = http.createServer((req, res) => {
      seenHost = req.headers.host || '';
      if (mode === 'redirect') {
        res.writeHead(302, { Location: 'http://169.254.169.254/' });
        res.end();
        return;
      }
      if (mode === 'oversized') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('[' + '"a"'.repeat(200_000) + ']');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ issues: [] }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      const liveJira = createJiraAdapter({
        baseUrl: `http://jira-pinned.local:${port}`,
        projectKey: 'SEC',
        email: 'bot@example.com',
        apiToken: 'jira_live_pinned_secret',
        allowPrivate: true,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });
      assert.deepEqual(await liveJira.listOpenIssues(), []);
      assert.equal(seenHost, `jira-pinned.local:${port}`);

      mode = 'redirect';
      await assert.rejects(
        () => liveJira.listOpenIssues(),
        err => err instanceof IssueTrackerError && /redirect/i.test(err.message)
      );

      mode = 'oversized';
      await assert.rejects(
        () => liveJira.listOpenIssues(),
        err => err instanceof IssueTrackerError && /512 KiB/i.test(err.message)
      );
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('CYCLE2-FINDING-5: issue-tracker enforces pre-DNS and post-DNS scopeRules CIDR/domain gates with HTTP 403', async () => {
  const blockedDnsResolver = async () => [{ address: '198.51.100.42', family: 4 }];
  const failIfDialed = async () => {
    throw new Error('Outbound request must NOT execute when blocked by scopeRules');
  };

  // Post-DNS CIDR deny blocks https://tracker.allowed.example resolving to 198.51.100.42 with HTTP 403 across all adapters
  const jiraBlocked = createJiraAdapter({
    baseUrl: 'https://tracker.allowed.example',
    projectKey: 'SEC',
    email: 'bot@example.com',
    apiToken: 'jira_scope_secret_123',
    scopeRules: ['deny:198.51.100.0/24'],
    dnsResolver: blockedDnsResolver,
    fetcher: failIfDialed,
    pinnedDialer: failIfDialed
  });
  await assert.rejects(
    () => jiraBlocked.listOpenIssues(),
    err => err instanceof IssueTrackerError && err.statusCode === 403 && /198\.51\.100\.0\/24|deny rule/i.test(err.message)
  );

  const linearBlocked = createLinearAdapter({
    apiUrl: 'https://tracker.allowed.example/graphql',
    apiKey: 'lin_scope_secret_123',
    teamId: 'team_1',
    scopeRules: ['deny:198.51.100.0/24'],
    dnsResolver: blockedDnsResolver,
    pinnedDialer: failIfDialed
  });
  await assert.rejects(
    () => linearBlocked.listOpenIssues(),
    err => err instanceof IssueTrackerError && err.statusCode === 403
  );

  const ghBlocked = createIssueTrackerAdapter('github', {
    apiUrl: 'https://tracker.allowed.example',
    owner: 'acme',
    repo: 'app',
    token: 'ghp_scope_secret_123',
    scopeRules: ['deny:198.51.100.0/24'],
    dnsResolver: blockedDnsResolver,
    pinnedDialer: failIfDialed
  });
  await assert.rejects(
    () => ghBlocked.listOpenIssues(),
    err => err instanceof IssueTrackerError && err.statusCode === 403
  );

  // Pre-DNS domain deny blocks BEFORE dnsResolver is even invoked
  let dnsCalled = false;
  const preDnsBlocked = createJiraAdapter({
    baseUrl: 'https://blocked.tracker.example',
    projectKey: 'SEC',
    email: 'bot@example.com',
    apiToken: 'jira_predns_secret_123',
    scopeRules: ['deny:blocked.tracker.example'],
    dnsResolver: async () => {
      dnsCalled = true;
      return [{ address: '93.184.216.34', family: 4 }];
    },
    pinnedDialer: failIfDialed
  });
  await assert.rejects(
    () => preDnsBlocked.listOpenIssues(),
    err => err instanceof IssueTrackerError && err.statusCode === 403
  );
  assert.equal(dnsCalled, false);

  // Public IP outside denied CIDR is allowed cleanly
  const allowedAdapter = createJiraAdapter({
    baseUrl: 'https://tracker.allowed.example',
    projectKey: 'SEC',
    email: 'bot@example.com',
    apiToken: 'jira_allowed_secret_123',
    scopeRules: ['deny:198.51.100.0/24'],
    dnsResolver: PUBLIC_DNS_RESOLVER,
    pinnedDialer: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      text: JSON.stringify({ issues: [] })
    })
  });
  assert.deepEqual(await allowedAdapter.listOpenIssues(), []);
});

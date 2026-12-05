import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';

function startLiveServer(options = {}) {
  const server = createAppServer({ inMemory: true, ...options });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            server.emit('close');
            server.closeAllConnections?.();
            server.close(() => res());
          })
      });
    });
  });
}

test('FINDING-6(a): POST /api/repo/audit requires admin:manage and fails closed (403 REPO_AUDIT_ROOT_NOT_CONFIGURED) when SECSCAN_REPO_AUDIT_ROOT is unset', async (t) => {
  const prevAuditRoot = process.env.SECSCAN_REPO_AUDIT_ROOT;
  delete process.env.SECSCAN_REPO_AUDIT_ROOT;

  const tmpAuditRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-finding6-root-'));
  fs.writeFileSync(path.join(tmpAuditRoot, 'Dockerfile'), 'FROM node:latest\n', 'utf8');

  t.after(() => {
    fs.rmSync(tmpAuditRoot, { recursive: true, force: true });
    if (prevAuditRoot === undefined) {
      delete process.env.SECSCAN_REPO_AUDIT_ROOT;
    } else {
      process.env.SECSCAN_REPO_AUDIT_ROOT = prevAuditRoot;
    }
  });

  const tokenSecret = 'prod-token-secret-at-least-32-characters!!';
  const vaultKey = 'prod-vault-key-at-least-32-characters-ok!!';
  const authStore = new AuthRbacStore({ tokenSecret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'viewer_1',
    email: 'viewer@acme.test',
    password: 'ViewerPassword!123',
    role: 'viewer'
  });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst_1',
    email: 'analyst@acme.test',
    password: 'AnalystPassword!123',
    role: 'analyst'
  });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'admin_1',
    email: 'admin@acme.test',
    password: 'AdminPassword!123',
    role: 'admin'
  });

  // 1) Production server WITHOUT SECSCAN_REPO_AUDIT_ROOT / repoAuditRoot
  const liveUnconfigured = await startLiveServer({
    authEnabled: true,
    authStore,
    tokenSecret,
    vaultKey,
    nodeEnv: 'production',
    allowLocalStorageInProd: true,
    enforceProductionGuard: true,
    disableRateLimit: true
  });
  t.after(() => liveUnconfigured.close());

  const loginAs = async (email, password) => {
    const res = await fetch(`${liveUnconfigured.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'acme', email, password })
    });
    assert.equal(res.status, 200);
    return (await res.json()).accessToken;
  };

  const viewerToken = await loginAs('viewer@acme.test', 'ViewerPassword!123');
  const analystToken = await loginAs('analyst@acme.test', 'AnalystPassword!123');
  const adminToken = await loginAs('admin@acme.test', 'AdminPassword!123');

  // Viewer and analyst are rejected with 403 (requires admin:manage)
  for (const tok of [viewerToken, analystToken]) {
    const r = await fetch(`${liveUnconfigured.baseUrl}/api/repo/audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
      body: JSON.stringify({ repoPath: '.' })
    });
    assert.equal(r.status, 403);
  }

  // Even admin fails closed with 403 REPO_AUDIT_ROOT_NOT_CONFIGURED when SECSCAN_REPO_AUDIT_ROOT is unset
  const unconfAdminRes = await fetch(`${liveUnconfigured.baseUrl}/api/repo/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ repoPath: '.' })
  });
  assert.equal(unconfAdminRes.status, 403);
  assert.equal((await unconfAdminRes.json()).code, 'REPO_AUDIT_ROOT_NOT_CONFIGURED');

  // 2) Production server WITH explicit repoAuditRoot allows ONLY admin inside root
  const liveConfigured = await startLiveServer({
    authEnabled: true,
    authStore,
    tokenSecret,
    vaultKey,
    nodeEnv: 'production',
    allowLocalStorageInProd: true,
    enforceProductionGuard: true,
    disableRateLimit: true,
    repoAuditRoot: tmpAuditRoot
  });
  t.after(() => liveConfigured.close());

  for (const tok of [viewerToken, analystToken]) {
    const r = await fetch(`${liveConfigured.baseUrl}/api/repo/audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
      body: JSON.stringify({ repoPath: '.' })
    });
    assert.equal(r.status, 403);
  }

  const adminOkRes = await fetch(`${liveConfigured.baseUrl}/api/repo/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ repoPath: '.' })
  });
  assert.equal(adminOkRes.status, 200);
  const report = await adminOkRes.json();
  assert.equal(report.repoPath, path.resolve(tmpAuditRoot));
  assert.ok(report.findings.some((f) => f.id === 'iac-docker-latest-tag'));
});

test('FINDING-6(b): default dev mode (authEnabled: false, nodeEnv: development) strictly confines repoPath inside effectiveAuditRoot', async (t) => {
  const prevAuditRoot = process.env.SECSCAN_REPO_AUDIT_ROOT;
  delete process.env.SECSCAN_REPO_AUDIT_ROOT;

  const baseTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-finding6-base-'));
  const nestedWorkspace = path.join(baseTmp, 'workspace');
  const outsideParentDir = path.join(baseTmp, 'parent-host-secrets');
  fs.mkdirSync(nestedWorkspace, { recursive: true });
  fs.mkdirSync(outsideParentDir, { recursive: true });

  fs.writeFileSync(path.join(nestedWorkspace, 'Dockerfile'), 'FROM node:latest\n', 'utf8');
  const fakeAwsKey = 'AKIA' + '1234567890ABCDEF';
  fs.writeFileSync(path.join(outsideParentDir, '.env'), `AWS_ACCESS_KEY_ID=${fakeAwsKey}\n`, 'utf8');
  fs.writeFileSync(path.join(outsideParentDir, 'Dockerfile'), 'FROM node:latest\n', 'utf8');

  const live = await startLiveServer({
    authEnabled: false,
    nodeEnv: 'development',
    repoAuditRoot: nestedWorkspace,
    disableRateLimit: true
  });
  t.after(async () => {
    await live.close();
    fs.rmSync(baseTmp, { recursive: true, force: true });
    if (prevAuditRoot === undefined) {
      delete process.env.SECSCAN_REPO_AUDIT_ROOT;
    } else {
      process.env.SECSCAN_REPO_AUDIT_ROOT = prevAuditRoot;
    }
  });

  // 1) Outside parent/sibling directory MUST be rejected with 403 REPO_AUDIT_PATH_FORBIDDEN
  const outsideRes = await fetch(`${live.baseUrl}/api/repo/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repoPath: outsideParentDir })
  });
  assert.equal(outsideRes.status, 403);
  assert.equal((await outsideRes.json()).code, 'REPO_AUDIT_PATH_FORBIDDEN');

  // 2) Valid path inside configured workspace root succeeds
  const insideRes = await fetch(`${live.baseUrl}/api/repo/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repoPath: '.' })
  });
  assert.equal(insideRes.status, 200);
  const report = await insideRes.json();
  assert.equal(report.repoPath, path.resolve(nestedWorkspace));
  assert.equal(report.filesScanned, 1);
  assert.ok(report.findings.some((f) => f.id === 'iac-docker-latest-tag' && f.file === 'Dockerfile'));

  // 3) Default dev server without repoAuditRoot ALSO confines to process.cwd() (rejects temp outsideParentDir)
  const liveDefaultCwd = await startLiveServer({
    authEnabled: false,
    nodeEnv: 'development',
    disableRateLimit: true
  });
  t.after(() => liveDefaultCwd.close());
  const defaultOutsideRes = await fetch(`${liveDefaultCwd.baseUrl}/api/repo/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repoPath: outsideParentDir })
  });
  assert.equal(defaultOutsideRes.status, 403);
  assert.equal((await defaultOutsideRes.json()).code, 'REPO_AUDIT_PATH_FORBIDDEN');
});

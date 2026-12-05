import { test } from 'node:test';
import assert from 'node:assert/strict';

function createStorageMock() {
  const map = new Map();
  return {
    get length() {
      return map.size;
    },
    key(idx) {
      return Array.from(map.keys())[idx] ?? null;
    },
    getItem(k) {
      return map.has(String(k)) ? map.get(String(k)) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    }
  };
}

function createMockElement(id = '', tagName = 'DIV') {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  const childrenBySel = new Map();
  return {
    id,
    tagName,
    type: 'text',
    value: '',
    checked: false,
    disabled: false,
    textContent: '',
    innerHTML: '',
    title: '',
    placeholder: '',
    style: {},
    dataset: {},
    className: '',
    options: [],
    selectedIndex: 0,
    files: [],
    children: [],
    classList: {
      add(...cs) { cs.forEach((c) => classes.add(c)); },
      remove(...cs) { cs.forEach((c) => classes.delete(c)); },
      contains(c) { return classes.has(c); },
      toggle(c, force) {
        if (force === undefined) {
          if (classes.has(c)) { classes.delete(c); return false; }
          classes.add(c); return true;
        }
        if (force) classes.add(c); else classes.delete(c);
        return Boolean(force);
      }
    },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    removeAttribute(k) { attrs.delete(k); },
    addEventListener(evt, fn) {
      if (!listeners.has(evt)) listeners.set(evt, []);
      listeners.get(evt).push(fn);
    },
    async dispatchEvent(evt, payload = {}) {
      for (const fn of listeners.get(evt) || []) {
        await fn({ preventDefault() {}, target: this, ...payload });
      }
    },
    focus() {},
    setSelectionRange() {},
    closest() { return null; },
    querySelector(sel) {
      if (!childrenBySel.has(sel)) childrenBySel.set(sel, createMockElement('', 'DIV'));
      return childrenBySel.get(sel);
    },
    querySelectorAll() { return []; },
    appendChild() {},
    removeChild() {},
    remove() {},
    contains() { return false; },
    insertAdjacentHTML() {}
  };
}

test('FINDING-7 FIXED: localStorage holds zero plaintext secrets or auth vault artifacts under authEnabled=true and is purged on logoutSession()', async (t) => {
  const prevLocalStorage = globalThis.localStorage;
  const prevSessionStorage = globalThis.sessionStorage;
  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;

  const localStore = createStorageMock();
  const sessionStore = createStorageMock();
  const elements = new Map();
  const docListeners = new Map();

  const ensureEl = (id, tag = 'INPUT') => {
    if (!elements.has(id)) elements.set(id, createMockElement(id, tag));
    return elements.get(id);
  };

  // Pre-seed relevant UI controls for system variables, auth harvest, and auth gate
  ensureEl('sys-var-name-input', 'INPUT');
  ensureEl('sys-var-category-select', 'SELECT');
  ensureEl('sys-var-value-input', 'INPUT');
  ensureEl('btn-save-sys-var', 'BUTTON');
  ensureEl('btn-refresh-lsr-list', 'BUTTON');
  ensureEl('sys-vars-list', 'DIV');
  ensureEl('sys-vars-status', 'DIV');

  ensureEl('target-url', 'INPUT').value = 'https://target.example.com';
  ensureEl('adv-auth-method', 'SELECT').value = 'macro';
  ensureEl('adv-auth-username', 'INPUT').value = 'alice@target.example.com';
  ensureEl('adv-auth-password', 'INPUT').value = 'TargetMacroPassword!1';
  ensureEl('adv-auth-login-url', 'INPUT').value = 'https://target.example.com/login';

  const mockDocument = {
    body: createMockElement('body', 'BODY'),
    cookie: 'secscan_csrf=csrf_cookie_val',
    activeElement: null,
    getElementById(id) {
      return ensureEl(id, 'DIV');
    },
    querySelector() {
      return null;
    },
    querySelectorAll() {
      return [];
    },
    createElement(tag) {
      return createMockElement('', tag);
    },
    addEventListener(evt, fn) {
      if (!docListeners.has(evt)) docListeners.set(evt, []);
      docListeners.get(evt).push(fn);
    }
  };

  const mockWindow = {
    location: { origin: 'http://127.0.0.1:4321', hash: '', href: 'http://127.0.0.1:4321/' },
    addEventListener() {},
    history: { replaceState() {} }
  };

  const harvestedJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signature123';
  const harvestedCookie = 'session=HarvestedSecretSessionCookie999';

  const serverSavedVars = [];
  const mockFetch = async (input, init = {}) => {
    const urlStr = typeof input === 'string' ? input : (input?.url || '');
    const pathname = new URL(urlStr, 'http://127.0.0.1:4321').pathname;
    const method = String(init?.method || 'GET').toUpperCase();

    const jsonResp = (data, status = 200) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: { get: () => 'application/json' },
      async json() { return data; }
    });

    if (pathname === '/api/auth/status') {
      return jsonResp({ authEnabled: true, deployedMode: 'production' });
    }
    if (pathname === '/api/auth/me') {
      return jsonResp({
        authenticated: true,
        mode: 'multi-tenant',
        tenantId: 'acme',
        userId: 'analyst_1',
        email: 'analyst@acme.test',
        role: 'analyst'
      });
    }
    if (pathname === '/api/auth/variables') {
      if (method === 'POST') {
        const parsed = JSON.parse(init.body || '{}');
        serverSavedVars.push({
          name: parsed.name,
          category: parsed.category,
          isSecret: true,
          value: '[SECRET]'
        });
        return jsonResp({ saved: true, variables: [...serverSavedVars] });
      }
      return jsonResp({ variables: [...serverSavedVars] });
    }
    if (pathname === '/api/auth/record-session') {
      return jsonResp({
        authenticated: true,
        sessionId: 'ses_harvest_1',
        loginUrl: 'https://target.example.com/login',
        bearerToken: harvestedJwt,
        cookieHeader: harvestedCookie,
        cookies: { session: 'HarvestedSecretSessionCookie999' },
        csrfHeaderName: 'X-CSRF-Token',
        csrfHeaderValue: 'target_csrf_secret_456'
      });
    }
    if (pathname === '/api/auth/logout') {
      return jsonResp({ loggedOut: true });
    }
    if (pathname === '/api/auth/sequences') {
      return jsonResp({ sequences: [] });
    }
    if (pathname === '/api/target-systems') {
      return jsonResp({ systems: [] });
    }
    if (pathname === '/api/history') {
      return jsonResp({ history: [] });
    }
    if (pathname === '/api/meta') {
      return jsonResp({ presets: [], profiles: {}, checks: [] });
    }
    return jsonResp({}, 200);
  };

  globalThis.localStorage = localStore;
  globalThis.sessionStorage = sessionStore;
  globalThis.document = mockDocument;
  globalThis.window = mockWindow;
  globalThis.fetch = mockFetch;

  t.after(() => {
    globalThis.localStorage = prevLocalStorage;
    globalThis.sessionStorage = prevSessionStorage;
    globalThis.document = prevDocument;
    globalThis.window = prevWindow;
    globalThis.fetch = prevFetch;
  });

  const appMod = await import('../../ui/app.js');
  const authGateMod = await import('../../ui/components/auth-gate.js');

  // 1. Trigger DOMContentLoaded to wire UI handlers and initialize enterprise auth (authEnabled: true)
  for (const fn of docListeners.get('DOMContentLoaded') || []) {
    await fn();
  }
  await new Promise((resolve) => setTimeout(resolve, 10));
  const authBefore = authGateMod.getAuthState();
  assert.equal(authBefore.authEnabled, true);
  assert.equal(authBefore.authenticated, true);

  // 2. Save a secret System Variable (category: 'password') via the UI handler -> must NOT write plaintext to localStorage
  const secretVarValue = 'PlaintextSuperSecretPass!2026';
  ensureEl('sys-var-name-input').value = 'corp_db_password';
  ensureEl('sys-var-category-select').value = 'password';
  ensureEl('sys-var-value-input').value = secretVarValue;
  await ensureEl('btn-save-sys-var').dispatchEvent('click');

  const rawSysVars = localStore.getItem('secscan_system_variables_v1');
  if (rawSysVars) {
    assert.equal(rawSysVars.includes(secretVarValue), false, 'Plaintext secret must never be written to localStorage');
    const parsedSysVars = JSON.parse(rawSysVars);
    const savedVar = parsedSysVars.find((v) => v.name === 'corp_db_password');
    assert.equal(savedVar, undefined, 'Secret system variable must not be persisted in localStorage');
  }

  // Also ensure loadSystemVariables never restores stale localStorage secrets over server '[SECRET]'
  localStore.setItem(
    'secscan_system_variables_v1',
    JSON.stringify([{ name: 'corp_db_password', category: 'password', isSecret: true, value: 'StaleLocalSecret!' }])
  );
  await ensureEl('btn-refresh-lsr-list').dispatchEvent('click');
  const scrubbedAfterRefresh = localStore.getItem('secscan_system_variables_v1');
  assert.equal(scrubbedAfterRefresh, null, 'Stale secret entry in localStorage is scrubbed on refresh');

  // 3. Harvest auth tokens & cookies -> kept in memory ONLY under authEnabled=true, never persisted to localStorage
  const harvestedBundle = await appMod.harvestAuthTokensAndCookies();
  assert.ok(harvestedBundle);
  assert.equal(harvestedBundle.bearerToken, harvestedJwt);
  assert.equal(harvestedBundle.cookieHeader, harvestedCookie);
  assert.equal(
    localStore.getItem('secscan_auth_artifact_vault_v1'),
    null,
    'Harvested tokens/cookies must never be persisted to localStorage when authEnabled=true'
  );

  // 4. Sign out via logoutSession() -> clears auth-gate memory and purges all sensitive localStorage keys
  localStore.setItem('secscan_system_variables_v1', JSON.stringify([{ name: 'non_secret', category: 'username', value: 'alice' }]));
  localStore.setItem('secscan_lsr_sequences_v1', '[]');
  localStore.setItem('secscan_lsr_active_seq_v1', 'seq_1');
  localStore.setItem('secscan_saved_sequences_v1', '[]');
  localStore.setItem('secscan_active_sequence_id_v1', 'seq_1');

  await authGateMod.logoutSession();
  const authAfter = authGateMod.getAuthState();
  assert.equal(authAfter.authenticated, false);
  assert.equal(authAfter.hasToken, false);

  assert.equal(localStore.getItem('secscan_system_variables_v1'), null);
  assert.equal(localStore.getItem('secscan_auth_artifact_vault_v1'), null);
  assert.equal(localStore.getItem('secscan_lsr_sequences_v1'), null);
  assert.equal(localStore.getItem('secscan_lsr_active_seq_v1'), null);
  assert.equal(localStore.getItem('secscan_saved_sequences_v1'), null);
  assert.equal(localStore.getItem('secscan_active_sequence_id_v1'), null);
});

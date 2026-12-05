/**
 * App-Wide Authentication Gate, Global Fetch Interceptor, Session Controls,
 * and Security Admin / Domain Verification Console.
 *
 * Security invariants:
 * - Zero Web Storage token persistence (relies on HttpOnly secscan_session cookie +
 *   double-submit X-CSRF-Token from secscan_csrf cookie + optional in-memory accessToken).
 * - Zero unsafe innerHTML interpolation (all dynamic UI built via createElement + textContent).
 * - Zero eval/new Function/alert/confirm/prompt or inline on* handlers.
 */

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const AUTH_SKIP_REFRESH_PATHS = new Set([
  '/api/auth/login',
  '/api/auth/status',
  '/api/auth/refresh',
  '/api/auth/logout'
]);
const INTERCEPTOR_INSTALLED = Symbol.for('secscan.authFetchInterceptorInstalled');
const SENSITIVE_LOCAL_STORAGE_KEYS = [
  'secscan_system_variables_v1',
  'secscan_auth_artifact_vault_v1',
  'secscan_saved_sequences_v1',
  'secscan_active_sequence_id_v1',
  'secscan_lsr_sequences_v1',
  'secscan_lsr_active_seq_v1'
];

function purgeSensitiveLocalStorage() {
  try {
    if (typeof globalThis.localStorage !== 'undefined') {
      for (const key of SENSITIVE_LOCAL_STORAGE_KEYS) {
        globalThis.localStorage.removeItem(key);
      }
    }
  } catch {
    // Best-effort storage purge
  }
}

// Module-memory only — NEVER persisted to Web Storage.
let inMemoryAccessToken = '';
let inMemoryCsrfToken = '';
let activeRefreshPromise = null;
let interceptorBaseFetch = null;
let authDomWired = false;
let lastFocusedBeforeModal = null;

const DEFAULT_ROLE_PERMISSIONS = Object.freeze({
  'local-admin': ['*'],
  admin: ['*'],
  analyst: [
    'scans:read',
    'scans:write',
    'reports:read',
    'vault:read',
    'issues:sync',
    'easm:read',
    'easm:write',
    'targets:verify',
    'system:doctor',
    'apikeys:manage'
  ],
  viewer: ['scans:read', 'reports:read', 'easm:read'],
  runner: ['runners:poll', 'runners:heartbeat', 'runners:complete']
});

const authChangeListeners = new Set();

const authState = {
  initialized: false,
  authEnabled: false,
  authenticated: true,
  mode: 'local-single-user',
  deployedMode: 'local',
  requireDomainVerification: false,
  storageBackend: 'file',
  cacheBackend: 'memory',
  userId: null,
  keyId: null,
  email: null,
  role: 'local-admin',
  tenantId: 'default',
  principal: null,
  permissions: ['*'],
  allowPermissions: [],
  denyPermissions: [],
  permissionCatalog: [],
  editableRoles: ['analyst', 'viewer', 'runner'],
  defaultRolePermissions: {},
  tenantRolePolicies: {}
};

/**
 * Escapes HTML special characters for callers needing safe string serialization.
 * @param {unknown} str
 * @returns {string}
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Reads the double-submit CSRF token from the `secscan_csrf` cookie,
 * falling back to the in-memory CSRF token if cookies are unavailable.
 * @returns {string}
 */
export function getCsrfToken() {
  if (typeof document !== 'undefined' && typeof document.cookie === 'string' && document.cookie) {
    const cookies = document.cookie.split(';');
    for (const part of cookies) {
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) continue;
      const name = part.slice(0, eqIdx).trim();
      if (name === 'secscan_csrf') {
        const rawValue = part.slice(eqIdx + 1).trim();
        try {
          return decodeURIComponent(rawValue);
        } catch {
          return rawValue;
        }
      }
    }
  }
  return inMemoryCsrfToken || '';
}

/**
 * Returns a safe snapshot of the current authentication and tenant state.
 * @returns {object}
 */
export function getAuthState() {
  return {
    initialized: authState.initialized,
    authEnabled: authState.authEnabled,
    authenticated: authState.authenticated,
    mode: authState.mode,
    deployedMode: authState.deployedMode,
    requireDomainVerification: authState.requireDomainVerification,
    storageBackend: authState.storageBackend,
    cacheBackend: authState.cacheBackend,
    userId: authState.userId,
    keyId: authState.keyId,
    email: authState.email,
    role: authState.role,
    tenantId: authState.tenantId,
    principal: authState.principal ? { ...authState.principal } : null,
    permissions: [...authState.permissions],
    allowPermissions: [...authState.allowPermissions],
    denyPermissions: [...authState.denyPermissions],
    permissionCatalog: authState.permissionCatalog.map(p => ({ ...p })),
    editableRoles: [...authState.editableRoles],
    tenantRolePolicies: { ...authState.tenantRolePolicies },
    hasToken: Boolean(inMemoryAccessToken)
  };
}

/**
 * Checks whether the current principal holds a specific permission.
 * Always returns true in local single-user mode (`!authState.authEnabled`).
 * @param {string} perm
 * @returns {boolean}
 */
export function hasPermission(perm) {
  if (!authState.authEnabled) return true;
  if (!authState.authenticated) return false;
  if (!perm) return true;
  if (authState.permissions.includes('*')) return true;
  return authState.permissions.includes(String(perm));
}

/**
 * Checks whether the current principal holds at least one of the listed permissions.
 * @param {string[]|string} perms
 * @returns {boolean}
 */
export function hasAnyPermission(perms) {
  if (!authState.authEnabled) return true;
  if (!authState.authenticated) return false;
  const list = Array.isArray(perms)
    ? perms.map(p => String(p || '').trim()).filter(Boolean)
    : String(perms || '')
        .split(',')
        .map(p => p.trim())
        .filter(Boolean);
  if (list.length === 0) return true;
  return list.some(p => hasPermission(p));
}

function hasCssClass(node, className) {
  if (!node) return false;
  if (typeof node.classList?.contains === 'function') {
    return node.classList.contains(className);
  }
  if (typeof node.className === 'string') {
    return node.className.split(/\s+/).includes(className);
  }
  return false;
}

/**
 * Applies declarative RBAC visibility (`[data-require-perm]` and `[data-require-any-perm]`)
 * under `rootEl`, and switches away from a hidden active tab if needed.
 * @param {Document|HTMLElement} [rootEl=document]
 */
export function applyPermissionVisibility(rootEl = typeof document !== 'undefined' ? document : null) {
  if (!rootEl || typeof rootEl.querySelectorAll !== 'function') return;

  const isLocalMode = !authState.authEnabled;
  const reqEls = rootEl.querySelectorAll('[data-require-perm]') || [];
  for (const node of reqEls) {
    const perm = node.getAttribute?.('data-require-perm')?.trim() || '';
    const allowed = isLocalMode || (authState.authenticated && hasPermission(perm));
    node.classList?.toggle?.('hidden', !allowed);
    if (!allowed) {
      node.setAttribute?.('aria-hidden', 'true');
    } else {
      node.removeAttribute?.('aria-hidden');
    }
  }

  const reqAnyEls = rootEl.querySelectorAll('[data-require-any-perm]') || [];
  for (const node of reqAnyEls) {
    const raw = node.getAttribute?.('data-require-any-perm') || '';
    const perms = raw.split(',').map(s => s.trim()).filter(Boolean);
    const allowed = isLocalMode || (authState.authenticated && hasAnyPermission(perms));
    node.classList?.toggle?.('hidden', !allowed);
    if (!allowed) {
      node.setAttribute?.('aria-hidden', 'true');
    } else {
      node.removeAttribute?.('aria-hidden');
    }
  }

  const adminBtn =
    (typeof rootEl.getElementById === 'function' ? rootEl.getElementById('header-admin-access-btn') : null) ||
    (typeof document !== 'undefined' && typeof document.getElementById === 'function'
      ? document.getElementById('header-admin-access-btn')
      : null);
  if (adminBtn) {
    const canAdminPanel =
      isLocalMode ||
      (authState.authenticated &&
        hasAnyPermission(['targets:verify', 'apikeys:manage', 'users:manage', 'audit:read']));
    adminBtn.classList?.toggle?.('hidden', !canAdminPanel);
    if (!canAdminPanel) {
      adminBtn.setAttribute?.('aria-hidden', 'true');
    } else {
      adminBtn.removeAttribute?.('aria-hidden');
    }
  }

  // If the active tab is now hidden for this user's permissions, activate the first visible tab
  const activeTabBtn = typeof rootEl.querySelector === 'function' ? rootEl.querySelector('.tab-btn.active') : null;
  if (activeTabBtn && hasCssClass(activeTabBtn, 'hidden')) {
    const allTabs = Array.from(rootEl.querySelectorAll('.tab-btn') || []);
    const firstVisible = allTabs.find(btn => !hasCssClass(btn, 'hidden'));
    if (firstVisible) {
      if (typeof firstVisible.click === 'function') {
        firstVisible.click();
      }
      if (!hasCssClass(firstVisible, 'active')) {
        const targetTab = firstVisible.getAttribute?.('data-tab');
        for (const btn of allTabs) {
          const isMatch = btn === firstVisible;
          btn.classList?.toggle?.('active', isMatch);
          btn.setAttribute?.('aria-selected', isMatch ? 'true' : 'false');
          btn.setAttribute?.('tabindex', isMatch ? '0' : '-1');
        }
        if (targetTab) {
          const panels = rootEl.querySelectorAll('.tab-panel') || [];
          for (const panel of panels) {
            panel.classList?.toggle?.('active', panel.id === `tab-${targetTab}`);
          }
        }
      }
    }
  }
}

/**
 * Formats an actionable, human-friendly error message for `403 PERMISSION_DENIED` responses.
 * @param {unknown} errOrPayload
 * @returns {string}
 */
export function formatPermissionDeniedMessage(errOrPayload) {
  const payload =
    errOrPayload && typeof errOrPayload === 'object'
      ? (errOrPayload.payload && typeof errOrPayload.payload === 'object' ? errOrPayload.payload : errOrPayload)
      : null;
  const rawMsg =
    payload?.error ||
    (errOrPayload && typeof errOrPayload === 'object' ? errOrPayload.message : '') ||
    (typeof errOrPayload === 'string' ? errOrPayload : '');
  const code = payload?.code || errOrPayload?.code || null;
  const status = errOrPayload?.status || payload?.statusCode || null;

  let reqPerm = payload?.requiredPermission || errOrPayload?.requiredPermission || null;
  if (!reqPerm && typeof rawMsg === 'string') {
    const m = rawMsg.match(/Permission denied:\s*([A-Za-z0-9:_-]+)/i);
    if (m) reqPerm = m[1];
  }
  const role = payload?.role || errOrPayload?.role || authState.role || 'unknown';
  const hint =
    payload?.hint ||
    'Ask a tenant administrator to grant it via Access & Domains -> Roles or Users.';

  if (code === 'PERMISSION_DENIED' || status === 403 || /permission denied/i.test(String(rawMsg))) {
    if (reqPerm) {
      return `Access restricted — requires permission '${reqPerm}' (your role: ${role}). ${hint}`;
    }
    return `Access restricted — insufficient permissions (your role: ${role}). ${hint}`;
  }

  return String(rawMsg || 'Request failed.');
}

/**
 * Builds auth and CSRF headers for API calls.
 * @param {string} [method='GET']
 * @returns {Record<string, string>}
 */
export function getAuthHeaders(method = 'GET') {
  const headers = {};
  if (inMemoryAccessToken) {
    headers.Authorization = `Bearer ${inMemoryAccessToken}`;
  }
  const upperMethod = String(method || 'GET').trim().toUpperCase();
  if (STATE_CHANGING_METHODS.has(upperMethod)) {
    const csrfToken = getCsrfToken();
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
  }
  return headers;
}

/**
 * Subscribes a callback to auth state transitions.
 * @param {(state: object) => void} listener
 * @returns {() => void}
 */
export function subscribeAuthChange(listener) {
  if (typeof listener !== 'function') return () => {};
  authChangeListeners.add(listener);
  return () => {
    authChangeListeners.delete(listener);
  };
}

function notifyAuthChange() {
  const snapshot = getAuthState();
  for (const listener of authChangeListeners) {
    try {
      listener(snapshot);
    } catch {
      // Isolate listener errors
    }
  }
}

function normalizeHeadersToPlainObject(rawHeaders) {
  const out = {};
  if (!rawHeaders) return out;
  if (typeof Headers !== 'undefined' && rawHeaders instanceof Headers) {
    rawHeaders.forEach((value, key) => {
      out[key] = value;
    });
    return out;
  }
  if (Array.isArray(rawHeaders)) {
    for (const pair of rawHeaders) {
      if (Array.isArray(pair) && pair.length >= 2) {
        out[String(pair[0])] = String(pair[1]);
      }
    }
    return out;
  }
  if (typeof rawHeaders === 'object') {
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (v !== undefined && v !== null) {
        out[k] = String(v);
      }
    }
  }
  return out;
}

function hasHeaderCaseInsensitive(headersObj, targetName) {
  const lower = targetName.toLowerCase();
  return Object.keys(headersObj).some(k => k.toLowerCase() === lower);
}

function deleteHeaderCaseInsensitive(headersObj, targetName) {
  const lower = targetName.toLowerCase();
  for (const key of Object.keys(headersObj)) {
    if (key.toLowerCase() === lower) {
      delete headersObj[key];
    }
  }
}

function resolveSameOriginApiPath(input) {
  const rawUrl =
    typeof input === 'string'
      ? input
      : input instanceof URL
      ? input.href
      : input && typeof input.url === 'string'
      ? input.url
      : '';
  if (!rawUrl) return null;

  const origin =
    typeof window !== 'undefined' && window.location && window.location.origin && window.location.origin !== 'null'
      ? window.location.origin
      : 'http://127.0.0.1';

  try {
    const parsed = new URL(rawUrl, origin);
    if (parsed.origin !== origin) return null;
    if (!parsed.pathname.startsWith('/api/')) return null;
    return parsed.pathname;
  } catch {
    return null;
  }
}

function buildApiRequestInit(input, init = {}, { forceRefreshHeaders = false } = {}) {
  const method = String(init?.method || (typeof input === 'object' && input?.method) || 'GET')
    .trim()
    .toUpperCase();
  const baseHeaders = normalizeHeadersToPlainObject(
    init?.headers || (typeof input === 'object' && input?.headers) || null
  );

  if (forceRefreshHeaders) {
    deleteHeaderCaseInsensitive(baseHeaders, 'x-csrf-token');
    if (inMemoryAccessToken) {
      deleteHeaderCaseInsensitive(baseHeaders, 'authorization');
    }
  }

  if (STATE_CHANGING_METHODS.has(method) && !hasHeaderCaseInsensitive(baseHeaders, 'x-csrf-token')) {
    const csrfToken = getCsrfToken();
    if (csrfToken) {
      baseHeaders['X-CSRF-Token'] = csrfToken;
    }
  }

  if (inMemoryAccessToken && !hasHeaderCaseInsensitive(baseHeaders, 'authorization')) {
    baseHeaders.Authorization = `Bearer ${inMemoryAccessToken}`;
  }

  return {
    ...init,
    credentials: init?.credentials || 'same-origin',
    headers: baseHeaders
  };
}

/**
 * Updates module-memory session state from a login, refresh, or `/api/auth/me` response.
 * @param {object} data
 */
export function syncAuthSessionFromResponse(data) {
  if (!data || typeof data !== 'object') return getAuthState();

  if (typeof data.token === 'string' && data.token) {
    inMemoryAccessToken = data.token;
  } else if (typeof data.accessToken === 'string' && data.accessToken) {
    inMemoryAccessToken = data.accessToken;
  }
  if (typeof data.csrfToken === 'string' && data.csrfToken) {
    inMemoryCsrfToken = data.csrfToken;
  }

  const principal = data.principal && typeof data.principal === 'object' ? data.principal : null;
  const resolvedUserId = principal?.userId ?? data.userId ?? authState.userId;
  const resolvedKeyId = principal?.keyId ?? data.keyId ?? authState.keyId;
  const resolvedEmail = principal?.email ?? data.email ?? authState.email;
  const resolvedRole = principal?.role ?? data.role ?? authState.role;
  const resolvedTenant = principal?.tenantId ?? data.tenantId ?? authState.tenantId ?? 'default';

  if (data.authenticated === false) {
    authState.authenticated = false;
    authState.userId = null;
    authState.keyId = null;
    authState.email = null;
    authState.role = null;
    authState.principal = null;
    authState.permissions = [];
    authState.allowPermissions = [];
    authState.denyPermissions = [];
    authState.tenantRolePolicies = {};
    inMemoryAccessToken = '';
    inMemoryCsrfToken = '';
  } else if (data.authenticated === true || data.token || data.accessToken || resolvedUserId || resolvedKeyId) {
    authState.authenticated = true;
    authState.mode = data.mode || (authState.authEnabled ? 'multi-tenant' : 'local-single-user');
    authState.userId = resolvedUserId || null;
    authState.keyId = resolvedKeyId || null;
    authState.email = resolvedEmail || null;
    authState.role = resolvedRole || (authState.authEnabled ? 'viewer' : 'local-admin');
    authState.tenantId = resolvedTenant || 'default';

    if (!authState.authEnabled) {
      authState.permissions = ['*'];
    } else if (Array.isArray(data.permissions)) {
      authState.permissions = [...data.permissions];
    } else if (Array.isArray(principal?.permissions)) {
      authState.permissions = [...principal.permissions];
    } else if (authState.role === 'admin') {
      authState.permissions = ['*'];
    } else {
      authState.permissions = [...(DEFAULT_ROLE_PERMISSIONS[authState.role] || [])];
    }

    if (Array.isArray(data.allowPermissions)) {
      authState.allowPermissions = [...data.allowPermissions];
    } else if (Array.isArray(principal?.allowPermissions)) {
      authState.allowPermissions = [...principal.allowPermissions];
    } else if (data.permissions !== undefined) {
      authState.allowPermissions = [];
    }

    if (Array.isArray(data.denyPermissions)) {
      authState.denyPermissions = [...data.denyPermissions];
    } else if (Array.isArray(principal?.denyPermissions)) {
      authState.denyPermissions = [...principal.denyPermissions];
    } else if (data.permissions !== undefined) {
      authState.denyPermissions = [];
    }

    authState.principal = principal || {
      userId: authState.userId,
      keyId: authState.keyId,
      email: authState.email,
      role: authState.role,
      tenantId: authState.tenantId,
      permissions: [...authState.permissions],
      allowPermissions: [...authState.allowPermissions],
      denyPermissions: [...authState.denyPermissions]
    };
  }

  renderHeaderAuthControls();
  applyPermissionVisibility();
  notifyAuthChange();
  return getAuthState();
}

function clearSessionMemory({ keepAuthEnabled = true } = {}) {
  inMemoryAccessToken = '';
  inMemoryCsrfToken = '';
  if (!keepAuthEnabled) {
    authState.authEnabled = false;
  }
  authState.authenticated = !authState.authEnabled;
  authState.userId = null;
  authState.keyId = null;
  authState.email = null;
  authState.role = authState.authEnabled ? null : 'local-admin';
  authState.principal = null;
  authState.permissions = authState.authEnabled ? [] : ['*'];
  authState.allowPermissions = [];
  authState.denyPermissions = [];
  authState.tenantRolePolicies = {};
  if (authState.authEnabled) {
    purgeSensitiveLocalStorage();
  }
  renderHeaderAuthControls();
  applyPermissionVisibility();
}

/**
 * Fetches `/api/auth/permissions` (and `/api/auth/me` when authenticated) to hydrate
 * the permission catalog, tenant role policies, and exact effective user permissions.
 * @returns {Promise<object>}
 */
export async function refreshAuthPermissions() {
  if (typeof globalThis.fetch !== 'function') return getAuthState();
  if (authState.authEnabled && !authState.authenticated) return getAuthState();

  try {
    const tenantQuery = authState.authEnabled && authState.tenantId
      ? `?tenantId=${encodeURIComponent(authState.tenantId)}`
      : '';
    const permRes = await globalThis.fetch(`/api/auth/permissions${tenantQuery}`, {
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...getAuthHeaders('GET')
      }
    });
    if (permRes?.ok) {
      const permData = await permRes.json().catch(() => null);
      if (permData && typeof permData === 'object') {
        if (Array.isArray(permData.catalog)) {
          authState.permissionCatalog = permData.catalog;
        }
        if (Array.isArray(permData.editableRoles) && permData.editableRoles.length > 0) {
          authState.editableRoles = permData.editableRoles;
        }
        if (permData.defaultRolePermissions && typeof permData.defaultRolePermissions === 'object') {
          authState.defaultRolePermissions = permData.defaultRolePermissions;
        }
        if (permData.tenantRolePolicies && typeof permData.tenantRolePolicies === 'object') {
          authState.tenantRolePolicies = permData.tenantRolePolicies;
        }
        if (!authState.authEnabled) {
          authState.permissions = Array.isArray(permData.catalog) && permData.catalog.length > 0
            ? ['*', ...permData.catalog.map(p => p.id)]
            : ['*'];
        } else if (Array.isArray(permData.permissions)) {
          authState.permissions = [...permData.permissions];
          if (authState.principal) {
            authState.principal = {
              ...authState.principal,
              permissions: [...permData.permissions]
            };
          }
        }
      }
    }

    if (authState.authEnabled && authState.authenticated) {
      const meRes = await globalThis.fetch('/api/auth/me', {
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          ...getAuthHeaders('GET')
        }
      });
      if (meRes?.ok) {
        const meData = await meRes.json().catch(() => null);
        if (meData?.authenticated) {
          if (Array.isArray(meData.permissions)) {
            authState.permissions = [...meData.permissions];
          }
          if (Array.isArray(meData.allowPermissions)) {
            authState.allowPermissions = [...meData.allowPermissions];
          }
          if (Array.isArray(meData.denyPermissions)) {
            authState.denyPermissions = [...meData.denyPermissions];
          }
          if (meData.principal && typeof meData.principal === 'object') {
            authState.principal = { ...meData.principal };
          }
        }
      }
    }
  } catch {
    // Non-fatal: preserve currently resolved permissions
  }

  renderHeaderAuthControls();
  applyPermissionVisibility();
  notifyAuthChange();
  return getAuthState();
}

async function performSingleFlightRefresh(fetchImpl) {
  if (activeRefreshPromise) {
    return activeRefreshPromise;
  }
  const doFetch = fetchImpl || interceptorBaseFetch || globalThis.fetch;
  if (typeof doFetch !== 'function') return false;

  activeRefreshPromise = (async () => {
    try {
      const headers = {
        Accept: 'application/json',
        'Content-Type': 'application/json'
      };
      const csrf = getCsrfToken();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }
      const res = await doFetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'same-origin',
        headers,
        body: JSON.stringify({})
      });
      if (!res || !res.ok) {
        return false;
      }
      const data = await res.json().catch(() => null);
      if (!data || (!data.token && !data.accessToken && !data.userId)) {
        return false;
      }
      syncAuthSessionFromResponse({ ...data, authenticated: true });
      return true;
    } catch {
      return false;
    } finally {
      activeRefreshPromise = null;
    }
  })();

  return activeRefreshPromise;
}

/**
 * Installs a global `fetch` interceptor for same-origin `/api/*` requests.
 * Automatically attaches `credentials: 'same-origin'`, `X-CSRF-Token` on mutating requests,
 * optional in-memory `Authorization: Bearer` header, and transparent `401` refresh + retry.
 */
export function installGlobalAuthFetchInterceptor() {
  const currentFetch = globalThis.fetch;
  if (typeof currentFetch !== 'function') return;
  if (currentFetch[INTERCEPTOR_INSTALLED]) return;

  const baseFetch = currentFetch;
  interceptorBaseFetch = baseFetch;

  const wrappedFetch = async function secscanAuthFetch(input, init = undefined) {
    const apiPath = resolveSameOriginApiPath(input);
    if (!apiPath) {
      return baseFetch.call(this, input, init);
    }

    let retryRequestClone = null;
    if (typeof Request !== 'undefined' && input instanceof Request && typeof input.clone === 'function') {
      try {
        retryRequestClone = input.clone();
      } catch {
        retryRequestClone = null;
      }
    }

    const requestInit = buildApiRequestInit(input, init);
    const res = await baseFetch.call(this, input, requestInit);

    if (
      res &&
      res.status === 401 &&
      authState.authEnabled === true &&
      !AUTH_SKIP_REFRESH_PATHS.has(apiPath) &&
      !init?._secscanAuthRetried
    ) {
      const refreshed = await performSingleFlightRefresh(baseFetch);
      if (refreshed) {
        const retryInit = buildApiRequestInit(retryRequestClone || input, { ...(init || {}), _secscanAuthRetried: true }, { forceRefreshHeaders: true });
        return baseFetch.call(this, retryRequestClone || input, retryInit);
      }

      clearSessionMemory({ keepAuthEnabled: true });
      notifyAuthChange();
      if (apiPath !== '/api/auth/me') {
        openAuthGateModal({
          errorMessage: 'Your session has expired. Please sign in again.'
        });
      }
    }

    return res;
  };

  wrappedFetch[INTERCEPTOR_INSTALLED] = true;
  globalThis.fetch = wrappedFetch;
  if (typeof window !== 'undefined' && window !== globalThis) {
    try {
      window.fetch = wrappedFetch;
    } catch {
      // Ignore read-only window.fetch in constrained environments
    }
  }
}

function setBackgroundInert(locked) {
  if (typeof document === 'undefined') return;
  const appLayout = document.querySelector('.app-layout');
  if (locked) {
    document.body?.classList?.add('auth-locked');
    if (appLayout) {
      appLayout.setAttribute('aria-hidden', 'true');
      appLayout.setAttribute('inert', '');
    }
  } else {
    document.body?.classList?.remove('auth-locked');
    if (appLayout) {
      appLayout.removeAttribute('aria-hidden');
      appLayout.removeAttribute('inert');
    }
  }
}

/**
 * Opens the Sign-In Gate modal overlay (`#auth-gate-overlay`) and locks background interaction.
 * @param {{ errorMessage?: string }} [options]
 */
export function openAuthGateModal(options = {}) {
  if (typeof document === 'undefined') return;
  const overlay = document.getElementById('auth-gate-overlay');
  const errorEl = document.getElementById('auth-gate-error');
  const emailEl = document.getElementById('auth-gate-email');
  const tenantEl = document.getElementById('auth-gate-tenant');
  const passwordEl = document.getElementById('auth-gate-password');

  if (!overlay) return;
  closeAdminAccessModal();

  if (tenantEl && !tenantEl.value.trim()) {
    tenantEl.value = authState.tenantId || 'default';
  }
  if (passwordEl) {
    passwordEl.value = '';
  }

  if (errorEl) {
    if (options.errorMessage) {
      errorEl.textContent = options.errorMessage;
      errorEl.classList.remove('hidden');
    } else {
      errorEl.textContent = '';
      errorEl.classList.add('hidden');
    }
  }

  setBackgroundInert(true);
  overlay.classList.remove('hidden');
  overlay.setAttribute('aria-hidden', 'false');
  emailEl?.focus?.();
}

/**
 * Closes the Sign-In Gate modal overlay (`#auth-gate-overlay`) and restores background interaction.
 */
export function closeAuthGateModal() {
  if (typeof document === 'undefined') return;
  const overlay = document.getElementById('auth-gate-overlay');
  const errorEl = document.getElementById('auth-gate-error');
  if (overlay) {
    overlay.classList.add('hidden');
    overlay.setAttribute('aria-hidden', 'true');
  }
  if (errorEl) {
    errorEl.textContent = '';
    errorEl.classList.add('hidden');
  }
  setBackgroundInert(false);
}

/**
 * Updates the header auth status badge and Sign Out / Access buttons.
 */
export function renderHeaderAuthControls() {
  if (typeof document === 'undefined') return;
  const badgeEl = document.getElementById('header-auth-badge');
  const logoutBtn = document.getElementById('header-logout-btn');
  const adminBtn = document.getElementById('header-admin-access-btn');

  if (badgeEl) {
    badgeEl.classList.remove('auth-role-badge--local', 'auth-role-badge--auth', 'auth-role-badge--anon');
    if (!authState.authEnabled) {
      badgeEl.textContent = 'Local Mode';
      badgeEl.classList.add('auth-role-badge--local');
      badgeEl.setAttribute('title', 'Local single-user mode (SECSCAN_AUTH_ENABLED=0)');
    } else if (authState.authenticated) {
      const identity = authState.email || authState.userId || authState.keyId || 'operator';
      const role = authState.role || 'viewer';
      const tenant = authState.tenantId || 'default';
      badgeEl.textContent = `${identity} · ${role} @ ${tenant}`;
      badgeEl.classList.add('auth-role-badge--auth');
      badgeEl.setAttribute('title', `Authenticated principal: ${identity} (${role}) in tenant ${tenant}`);
    } else {
      badgeEl.textContent = 'Sign In Required';
      badgeEl.classList.add('auth-role-badge--anon');
      badgeEl.setAttribute('title', 'Authentication required');
    }
  }

  if (logoutBtn) {
    if (authState.authEnabled && authState.authenticated) {
      logoutBtn.classList.remove('hidden');
    } else {
      logoutBtn.classList.add('hidden');
    }
  }

  if (adminBtn) {
    const canAdminPanel =
      !authState.authEnabled ||
      (authState.authenticated &&
        hasAnyPermission(['targets:verify', 'apikeys:manage', 'users:manage', 'audit:read']));
    if (canAdminPanel) {
      adminBtn.classList.remove('hidden');
      adminBtn.removeAttribute('aria-hidden');
    } else {
      adminBtn.classList.add('hidden');
      adminBtn.setAttribute('aria-hidden', 'true');
    }
  }
}

/**
 * Signs out of the current session (`POST /api/auth/logout`), clears in-memory credentials,
 * and opens the Sign-In Gate modal when `authEnabled === true`.
 */
export async function logoutSession() {
  try {
    if (authState.authEnabled && typeof globalThis.fetch === 'function') {
      await globalThis.fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          ...getAuthHeaders('POST')
        },
        body: JSON.stringify({})
      });
    }
  } catch {
    // Best-effort server revocation
  }

  clearSessionMemory({ keepAuthEnabled: true });
  purgeSensitiveLocalStorage();
  notifyAuthChange();

  if (authState.authEnabled) {
    openAuthGateModal();
  }
}

/**
 * Opens the Admin Access & Domain Verification drawer/modal.
 */
export function openAdminAccessModal() {
  if (typeof document === 'undefined') return;
  const modal = document.getElementById('admin-access-modal');
  const body = document.getElementById('admin-access-modal-body');
  if (!modal || !body) return;

  lastFocusedBeforeModal = document.activeElement || null;
  modal.classList.remove('hidden');
  modal.setAttribute('aria-hidden', 'false');
  mountAdminAccessPanel(body);
  document.getElementById('admin-access-close-btn')?.focus?.();
}

/**
 * Closes the Admin Access & Domain Verification drawer/modal.
 */
export function closeAdminAccessModal() {
  if (typeof document === 'undefined') return;
  const modal = document.getElementById('admin-access-modal');
  if (!modal) return;
  modal.classList.add('hidden');
  modal.setAttribute('aria-hidden', 'true');
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
    lastFocusedBeforeModal.focus();
  }
  lastFocusedBeforeModal = null;
}

function wireAuthGateDom() {
  if (authDomWired || typeof document === 'undefined') return;
  authDomWired = true;

  const loginForm = document.getElementById('auth-gate-form');
  const logoutBtn = document.getElementById('header-logout-btn');
  const adminBtn = document.getElementById('header-admin-access-btn');
  const adminModal = document.getElementById('admin-access-modal');
  const adminCloseBtn = document.getElementById('admin-access-close-btn');

  loginForm?.addEventListener('submit', async e => {
    e.preventDefault();
    const tenantInput = document.getElementById('auth-gate-tenant');
    const emailInput = document.getElementById('auth-gate-email');
    const passwordInput = document.getElementById('auth-gate-password');
    const errorEl = document.getElementById('auth-gate-error');
    const submitBtn = document.getElementById('auth-gate-submit-btn');

    const tenantId = tenantInput?.value?.trim() || 'default';
    const identity = emailInput?.value?.trim() || '';
    const password = passwordInput?.value || '';
    if (passwordInput) passwordInput.value = '';

    if (errorEl) {
      errorEl.textContent = '';
      errorEl.classList.add('hidden');
    }

    if (!identity || !password) {
      if (errorEl) {
        errorEl.textContent = 'Email / User ID and Password are required.';
        errorEl.classList.remove('hidden');
      }
      return;
    }

    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Signing In...';
    }

    try {
      const payload = {
        ...(identity.includes('@') ? { email: identity } : { userId: identity }),
        password,
        ...(tenantId ? { tenantId } : {})
      };
      const res = await globalThis.fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
      });

      const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
      if (!res.ok) {
        const retryHeader = res.headers?.get?.('Retry-After');
        const retrySec = Number(data?.retryAfterSec ?? retryHeader);
        const msg =
          res.status === 429
            ? `${data?.error || 'Too many failed login attempts.'}${Number.isFinite(retrySec) && retrySec > 0 ? ` Retry after ${retrySec}s.` : ''}`
            : data?.error || `Sign-in failed (HTTP ${res.status})`;
        if (errorEl) {
          errorEl.textContent = msg;
          errorEl.classList.remove('hidden');
        }
        return;
      }

      closeAuthGateModal();
      syncAuthSessionFromResponse({ ...data, authenticated: true });
      await refreshAuthPermissions();
    } catch (err) {
      if (errorEl) {
        errorEl.textContent = `Could not reach authentication endpoint: ${err.message}`;
        errorEl.classList.remove('hidden');
      }
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = '🔐 Sign In';
      }
    }
  });

  logoutBtn?.addEventListener('click', () => {
    void logoutSession();
  });

  adminBtn?.addEventListener('click', () => {
    openAdminAccessModal();
  });

  adminCloseBtn?.addEventListener('click', () => {
    closeAdminAccessModal();
  });

  adminModal?.addEventListener('click', e => {
    if (e.target === adminModal) {
      closeAdminAccessModal();
    }
  });

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && adminModal && !adminModal.classList.contains('hidden')) {
      closeAdminAccessModal();
    }
  });
}

/**
 * Initializes the app-wide authentication gate:
 * 1. Installs the global `/api/*` fetch interceptor.
 * 2. Checks `GET /api/auth/status` to determine whether RBAC is enforced.
 * 3. In local single-user mode (`authEnabled === false`), keeps UI frictionless with `Local Mode` pill.
 * 4. In enterprise mode (`authEnabled === true`), checks `GET /api/auth/me` and opens `#auth-gate-overlay`
 *    if unauthenticated.
 *
 * @param {{ onAuthChange?: (state: object) => void }} [options]
 * @returns {Promise<object>}
 */
export async function initAuthGate({ onAuthChange } = {}) {
  installGlobalAuthFetchInterceptor();
  wireAuthGateDom();

  if (typeof onAuthChange === 'function') {
    subscribeAuthChange(onAuthChange);
  }

  try {
    const statusRes = await globalThis.fetch('/api/auth/status', {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    });
    if (statusRes.ok) {
      const statusData = await statusRes.json().catch(() => ({}));
      authState.authEnabled = Boolean(statusData?.authEnabled);
      authState.deployedMode = statusData?.deployedMode || 'local';
      authState.requireDomainVerification = Boolean(statusData?.requireDomainVerification);
      authState.storageBackend = statusData?.storageBackend || 'file';
      authState.cacheBackend = statusData?.cacheBackend || 'memory';
    }
  } catch {
    // Preserve default local fallback if server status check fails transiently
  }

  if (!authState.authEnabled) {
    authState.authenticated = true;
    authState.mode = 'local-single-user';
    authState.role = 'local-admin';
    authState.tenantId = 'default';
    authState.permissions = ['*'];
    authState.allowPermissions = [];
    authState.denyPermissions = [];
    authState.initialized = true;
    closeAuthGateModal();
    renderHeaderAuthControls();
    applyPermissionVisibility();
    await refreshAuthPermissions();
    notifyAuthChange();
    return getAuthState();
  }

  // Auth enabled: verify current HttpOnly cookie or in-memory session via /api/auth/me
  try {
    const meRes = await globalThis.fetch('/api/auth/me', {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    });
    if (meRes.ok) {
      const meData = await meRes.json().catch(() => ({}));
      if (meData?.authenticated) {
        authState.initialized = true;
        closeAuthGateModal();
        syncAuthSessionFromResponse(meData);
        return await refreshAuthPermissions();
      }
    }
  } catch {
    // Treat network/auth check failure as unauthenticated when authEnabled === true
  }

  authState.initialized = true;
  clearSessionMemory({ keepAuthEnabled: true });
  openAuthGateModal();
  notifyAuthChange();
  return getAuthState();
}

// ── DOM Helper Utilities (Strict XSS-Safe Creation) ──────────────────────────
function el(tag, className = '', text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function setBannerMessage(bannerEl, message, variant = 'info') {
  if (!bannerEl) return;
  if (!message) {
    bannerEl.textContent = '';
    bannerEl.className = 'feedback-banner hidden';
    return;
  }
  bannerEl.className = `feedback-banner ${variant}`;
  bannerEl.textContent = String(message);
}

function copyTextToClipboard(text, btnEl, defaultLabel = '📋 Copy') {
  const value = String(text || '');
  if (!value) return;
  const setCopiedFeedback = () => {
    if (!btnEl) return;
    btnEl.textContent = '✅ Copied';
    setTimeout(() => {
      btnEl.textContent = defaultLabel;
    }, 1800);
  };
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(value).then(setCopiedFeedback).catch(() => {});
  }
}

async function fetchJsonSafe(url, opts = {}) {
  const res = await globalThis.fetch(url, {
    credentials: 'same-origin',
    ...opts,
    headers: {
      Accept: 'application/json',
      ...(opts.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...getAuthHeaders(opts.method || 'GET'),
      ...(opts.headers || {})
    }
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.code = data?.code || null;
    err.payload = data;
    throw err;
  }
  return data;
}

function buildCopyRow(labelText, codeText) {
  const row = el('div', 'verify-token-row');
  const label = el('span', 'verify-token-label', labelText);
  const code = el('code', 'verify-token-code', codeText);
  const copyBtn = el('button', 'btn-secondary btn-small', '📋 Copy');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => copyTextToClipboard(codeText, copyBtn));
  row.append(label, code, copyBtn);
  return row;
}

function groupCatalogByCategory(catalog) {
  const groups = new Map();
  for (const item of Array.isArray(catalog) ? catalog : []) {
    if (!item || !item.id) continue;
    const cat = item.category || 'General';
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(item);
  }
  return Array.from(groups.entries());
}

function resolveRolePermissionsList(roleName) {
  if (roleName === 'admin') return ['*'];
  if (Array.isArray(authState.tenantRolePolicies?.[roleName])) {
    return authState.tenantRolePolicies[roleName];
  }
  if (Array.isArray(authState.defaultRolePermissions?.[roleName])) {
    return authState.defaultRolePermissions[roleName];
  }
  return DEFAULT_ROLE_PERMISSIONS[roleName] || [];
}

function formatAdminActionError(err, fallbackPrefix) {
  if (err?.code === 'CANNOT_LOCK_OUT_LAST_ADMIN') {
    return `Last-Admin Lockout Protection: ${err.message}`;
  }
  if (err?.status === 403 || err?.code === 'PERMISSION_DENIED') {
    return formatPermissionDeniedMessage(err);
  }
  return `${fallbackPrefix}: ${err?.message || 'Unknown error'}`;
}

/**
 * Mounts the Security Admin & Domain Verification console into `containerEl`.
 * Conditionally renders sections by current principal permissions:
 * 1. Domain Ownership Verification (`targets:verify`)
 * 2. Scoped Tenant API Keys Manager (`apikeys:manage`)
 * 3. Role Policy Editor (`users:manage`)
 * 4. Users & Per-User Granular Permission Overrides (`users:manage`)
 * 5. Tamper-Evident SHA-256 Audit Log (`audit:read`)
 *
 * @param {HTMLElement|null} containerEl
 */
export function mountAdminAccessPanel(containerEl) {
  if (!containerEl || typeof document === 'undefined' || typeof containerEl.replaceChildren !== 'function') {
    return;
  }

  const canVerifyDomains = hasPermission('targets:verify');
  const canManageApiKeys = hasPermission('apikeys:manage');
  const canManageUsers = hasPermission('users:manage');
  const canReadAudit = hasPermission('audit:read');

  const root = el('div', 'admin-access-shell');

  const tabDefs = [];
  if (canVerifyDomains) tabDefs.push({ id: 'domains', label: '🌐 Domain Verification' });
  if (canManageApiKeys) tabDefs.push({ id: 'api-keys', label: '🔑 API Keys' });
  if (canManageUsers) {
    tabDefs.push({ id: 'roles', label: '🛡️ Role Policies' });
    tabDefs.push({ id: 'users', label: '👥 Users & Overrides' });
  }
  if (canReadAudit) tabDefs.push({ id: 'audit', label: '📜 Audit Log' });

  if (tabDefs.length === 0) {
    const notice = el(
      'div',
      'feedback-banner info',
      'No administrative or domain verification permissions are assigned to your current role.'
    );
    root.appendChild(notice);
    containerEl.replaceChildren(root);
    return;
  }

  const tabsBar = el('div', 'admin-access-tabs');
  tabsBar.setAttribute('role', 'tablist');
  tabsBar.setAttribute('aria-label', 'Access & Domain Administration Sections');

  const panels = new Map();
  const tabButtons = new Map();
  const initialTabId = tabDefs[0].id;

  function activateSubTab(tabId) {
    for (const [id, btn] of tabButtons.entries()) {
      const active = id === tabId;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    for (const [id, panel] of panels.entries()) {
      panel.classList.toggle('hidden', id !== tabId);
    }
  }

  for (const def of tabDefs) {
    const btn = el('button', 'tab-pill', def.label);
    btn.type = 'button';
    btn.setAttribute('role', 'tab');
    const isInitial = def.id === initialTabId;
    btn.setAttribute('aria-selected', isInitial ? 'true' : 'false');
    if (isInitial) btn.classList.add('active');
    btn.addEventListener('click', () => activateSubTab(def.id));
    tabButtons.set(def.id, btn);
    tabsBar.appendChild(btn);
  }
  root.appendChild(tabsBar);

  let loadVerifiedDomains = async () => {};
  let loadApiKeys = async () => {};
  let renderKeyPermChecklist = () => {};
  let loadRolePolicies = async () => {};
  let loadUsers = async () => {};
  let loadAuditLog = async () => {};

  // ── SECTION 1: Domain Ownership Verification (`targets:verify`) ────────────
  if (canVerifyDomains) {
    const domainsPanel = el('section', `admin-access-section${initialTabId === 'domains' ? '' : ' hidden'}`);
    panels.set('domains', domainsPanel);

    const domainBanner = el('div', 'feedback-banner hidden');
    domainBanner.setAttribute('role', 'status');

    const domainForm = el('form', 'admin-inline-form');
    domainForm.noValidate = true;

    const domainInputGroup = el('div', 'form-group');
    const domainLabel = el('label', 'form-label', 'Domain to Verify');
    const domainInput = el('input', 'form-input');
    domainInput.type = 'text';
    domainInput.placeholder = 'app.example.com';
    domainInput.autocomplete = 'off';
    domainInput.spellcheck = false;
    domainInputGroup.append(domainLabel, domainInput);

    const methodGroup = el('div', 'form-group');
    const methodLabel = el('label', 'form-label', 'Verification Method');
    const methodSelect = el('select', 'form-select');
    const optDns = el('option', '', 'DNS TXT Record (_secscan-verify)');
    optDns.value = 'dns_txt';
    const optHttp = el('option', '', 'HTTP Well-Known File (/.well-known/secscan-verify.txt)');
    optHttp.value = 'http_well_known';
    methodSelect.append(optDns, optHttp);
    methodGroup.append(methodLabel, methodSelect);

    const domainActionsGroup = el('div', 'admin-form-actions');
    const createChallengeBtn = el('button', 'btn-primary btn-small', '🛡️ Generate Challenge');
    createChallengeBtn.type = 'submit';
    const refreshDomainsBtn = el('button', 'btn-secondary btn-small', '🔄 Refresh');
    refreshDomainsBtn.type = 'button';
    domainActionsGroup.append(createChallengeBtn, refreshDomainsBtn);

    domainForm.append(domainInputGroup, methodGroup, domainActionsGroup);

    const challengeBox = el('div', 'verify-token-box hidden');
    const domainsTableWrap = el('div', 'history-table-container');
    const domainsTable = el('table', 'history-table');
    const domainsHead = el('thead');
    const domainsHeadRow = el('tr');
    for (const h of ['Domain', 'Method', 'Status', 'Verified / Expires', 'Actions']) {
      domainsHeadRow.appendChild(el('th', '', h));
    }
    domainsHead.appendChild(domainsHeadRow);
    const domainsTbody = el('tbody');
    domainsTable.append(domainsHead, domainsTbody);
    domainsTableWrap.appendChild(domainsTable);

    domainsPanel.append(
      el('h3', 'admin-section-title', '🌐 Domain Ownership Verification'),
      el('p', 'form-hint', 'Verify domain ownership via DNS TXT or HTTPS .well-known challenge before running public scans when SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1.'),
      domainForm,
      domainBanner,
      challengeBox,
      domainsTableWrap
    );

    function renderChallengeBox(ch) {
      if (!ch || !ch.domain) {
        challengeBox.classList.add('hidden');
        challengeBox.replaceChildren();
        return;
      }
      const tokenVal = ch.token || ch.challengeToken || '';
      const dnsName = ch.dnsRecordName || `_secscan-verify.${ch.domain}`;
      const wellKnownUrl = ch.wellKnownUrl || `https://${ch.domain}/.well-known/secscan-verify.txt`;

      const title = el('div', 'verify-token-title', `Verification Instructions for ${ch.domain}`);
      const verifyNowBtn = el('button', 'btn-success btn-small', '✅ Verify Now');
      verifyNowBtn.type = 'button';
      verifyNowBtn.addEventListener('click', async () => {
        verifyNowBtn.disabled = true;
        verifyNowBtn.textContent = 'Verifying...';
        try {
          await fetchJsonSafe('/api/targets/verify/check', {
            method: 'POST',
            body: JSON.stringify({
              domain: ch.domain,
              method: ch.method || methodSelect.value || 'dns_txt',
              tenantId: authState.tenantId || 'default'
            })
          });
          setBannerMessage(domainBanner, `Domain "${ch.domain}" verified successfully.`, 'success');
          challengeBox.classList.add('hidden');
          await loadVerifiedDomains();
        } catch (err) {
          setBannerMessage(domainBanner, formatAdminActionError(err, 'Verification check failed'), 'error');
        } finally {
          verifyNowBtn.disabled = false;
          verifyNowBtn.textContent = '✅ Verify Now';
        }
      });

      const headerRow = el('div', 'verify-token-header');
      headerRow.append(title, verifyNowBtn);

      challengeBox.replaceChildren(
        headerRow,
        buildCopyRow('DNS TXT Host:', dnsName),
        buildCopyRow('Token / TXT Value:', tokenVal),
        buildCopyRow('Well-Known URL:', wellKnownUrl)
      );
      challengeBox.classList.remove('hidden');
    }

    loadVerifiedDomains = async () => {
      try {
        const tenantId = authState.tenantId || 'default';
        const data = await fetchJsonSafe(`/api/targets/verify?tenantId=${encodeURIComponent(tenantId)}`);
        const targets = Array.isArray(data?.targets) ? data.targets : [];
        domainsTbody.replaceChildren();
        if (targets.length === 0) {
          const tr = el('tr');
          const td = el('td', '', 'No domains registered or verified for this tenant yet.');
          td.colSpan = 5;
          tr.appendChild(td);
          domainsTbody.appendChild(tr);
          return;
        }

        for (const item of targets) {
          const tr = el('tr');
          const domainTd = el('td');
          domainTd.appendChild(el('code', '', item.domain || '—'));

          const methodTd = el('td', '', item.method || 'dns_txt');

          const statusTd = el('td');
          const stLower = String(item.status || 'pending').toLowerCase();
          const badgeCls =
            stLower === 'verified'
              ? 'badge-mini success'
              : stLower === 'expired'
              ? 'badge-mini danger'
              : 'badge-mini warning';
          statusTd.appendChild(el('span', badgeCls, stLower.toUpperCase()));

          const dateStr = item.verifiedAt
            ? `Verified: ${new Date(item.verifiedAt).toLocaleString()}`
            : item.expiresAt
            ? `Expires: ${new Date(item.expiresAt).toLocaleString()}`
            : '—';
          const dateTd = el('td', '', dateStr);

          const actionsTd = el('td', 'admin-row-actions');
          if (stLower !== 'verified') {
            const checkBtn = el('button', 'btn-success btn-small', '✅ Verify Now');
            checkBtn.type = 'button';
            checkBtn.addEventListener('click', async () => {
              try {
                await fetchJsonSafe('/api/targets/verify/check', {
                  method: 'POST',
                  body: JSON.stringify({
                    domain: item.domain,
                    method: item.method || 'dns_txt',
                    tenantId
                  })
                });
                setBannerMessage(domainBanner, `Verified "${item.domain}".`, 'success');
                await loadVerifiedDomains();
              } catch (err) {
                setBannerMessage(domainBanner, formatAdminActionError(err, `Verification failed for "${item.domain}"`), 'error');
              }
            });
            actionsTd.appendChild(checkBtn);

            if (item.challengeToken || item.token) {
              const showBtn = el('button', 'btn-secondary btn-small', '📋 Token');
              showBtn.type = 'button';
              showBtn.addEventListener('click', () => renderChallengeBox(item));
              actionsTd.appendChild(showBtn);
            }
          }

          const delBtn = el('button', 'btn-secondary btn-small', '🗑️ Delete');
          delBtn.type = 'button';
          delBtn.addEventListener('click', async () => {
            try {
              await fetchJsonSafe(
                `/api/targets/verify/${encodeURIComponent(item.domain)}?tenantId=${encodeURIComponent(tenantId)}`,
                { method: 'DELETE' }
              );
              setBannerMessage(domainBanner, `Removed domain verification record for "${item.domain}".`, 'info');
              await loadVerifiedDomains();
            } catch (err) {
              setBannerMessage(domainBanner, formatAdminActionError(err, 'Delete failed'), 'error');
            }
          });
          actionsTd.appendChild(delBtn);

          tr.append(domainTd, methodTd, statusTd, dateTd, actionsTd);
          domainsTbody.appendChild(tr);
        }
      } catch (err) {
        setBannerMessage(domainBanner, formatAdminActionError(err, 'Could not load verified domains'), 'warning');
      }
    };

    domainForm.addEventListener('submit', async e => {
      e.preventDefault();
      const rawDomain = domainInput.value.trim();
      if (!rawDomain) {
        setBannerMessage(domainBanner, 'Enter a domain name (e.g. app.example.com).', 'error');
        return;
      }
      try {
        const res = await fetchJsonSafe('/api/targets/verify/challenge', {
          method: 'POST',
          body: JSON.stringify({
            domain: rawDomain,
            method: methodSelect.value || 'dns_txt',
            tenantId: authState.tenantId || 'default'
          })
        });
        setBannerMessage(domainBanner, `Challenge generated for "${res?.challenge?.domain || rawDomain}".`, 'success');
        renderChallengeBox(res?.challenge || null);
        await loadVerifiedDomains();
      } catch (err) {
        setBannerMessage(domainBanner, formatAdminActionError(err, 'Failed to create challenge'), 'error');
      }
    });

    refreshDomainsBtn.addEventListener('click', () => {
      void loadVerifiedDomains();
    });

    root.appendChild(domainsPanel);
  }

  // ── SECTION 2: Scoped API Keys Manager (`apikeys:manage`) ──────────────────
  if (canManageApiKeys) {
    const apiKeysPanel = el('section', `admin-access-section${initialTabId === 'api-keys' ? '' : ' hidden'}`);
    panels.set('api-keys', apiKeysPanel);

    const keyBanner = el('div', 'feedback-banner hidden');
    keyBanner.setAttribute('role', 'status');
    const createdKeyBox = el('div', 'verify-token-box verify-token-box--secret hidden');

    const keyForm = el('form', 'admin-inline-form');
    keyForm.noValidate = true;

    const keyNameGroup = el('div', 'form-group');
    const keyNameInput = el('input', 'form-input');
    keyNameInput.type = 'text';
    keyNameInput.placeholder = 'ci-cd-scanner';
    keyNameInput.autocomplete = 'off';
    keyNameGroup.append(el('label', 'form-label', 'Key Name'), keyNameInput);

    const keyRoleGroup = el('div', 'form-group');
    const keyRoleSelect = el('select', 'form-select');
    const assignableKeyRoles =
      authState.role === 'admin' || !authState.authEnabled
        ? ['viewer', 'runner', 'analyst', 'admin']
        : authState.role === 'analyst'
        ? ['viewer', 'analyst']
        : [authState.role || 'viewer'];
    for (const r of assignableKeyRoles) {
      const opt = el('option', '', r);
      opt.value = r;
      keyRoleSelect.appendChild(opt);
    }
    keyRoleSelect.value = assignableKeyRoles.includes(authState.role) ? authState.role : assignableKeyRoles[0];
    keyRoleGroup.append(el('label', 'form-label', 'Role Scope'), keyRoleSelect);

    const keyExpiryGroup = el('div', 'form-group');
    const keyExpirySelect = el('select', 'form-select');
    for (const [val, label] of [
      ['', 'No Expiration'],
      [String(7 * 86400_000), '7 Days'],
      [String(30 * 86400_000), '30 Days'],
      [String(90 * 86400_000), '90 Days']
    ]) {
      const opt = el('option', '', label);
      opt.value = val;
      keyExpirySelect.appendChild(opt);
    }
    keyExpiryGroup.append(el('label', 'form-label', 'Expiration'), keyExpirySelect);

    const keyActionsGroup = el('div', 'admin-form-actions');
    const createKeyBtn = el('button', 'btn-primary btn-small', '🔑 Create API Key');
    createKeyBtn.type = 'submit';
    const refreshKeysBtn = el('button', 'btn-secondary btn-small', '🔄 Refresh');
    refreshKeysBtn.type = 'button';
    keyActionsGroup.append(createKeyBtn, refreshKeysBtn);

    keyForm.append(keyNameGroup, keyRoleGroup, keyExpiryGroup, keyActionsGroup);

    // Optional collapsible Scoped Permissions Checklist
    const scopedDetails = el('details', 'perm-scope-details');
    const scopedSummary = el('summary', 'perm-scope-summary', '🎛️ Optional: Restrict API Key to Scoped Permissions');
    const scopedBody = el('div', 'perm-scope-body');
    const scopedHint = el(
      'p',
      'form-hint',
      'Leave all unchecked to inherit the selected Role policy, or select specific permissions (capped by your own permissions).'
    );
    const scopedQuickActions = el('div', 'perm-scope-actions');
    const selectAllKeyPermsBtn = el('button', 'btn-secondary btn-small', 'Select All Permitted');
    selectAllKeyPermsBtn.type = 'button';
    const clearKeyPermsBtn = el('button', 'btn-secondary btn-small', 'Clear Selection');
    clearKeyPermsBtn.type = 'button';
    const scopedCountPill = el('span', 'badge-mini info', 'Role Default (unrestricted)');
    scopedQuickActions.append(selectAllKeyPermsBtn, clearKeyPermsBtn, scopedCountPill);

    const scopedChecklistHost = el('div', 'perm-scope-checklist');
    scopedBody.append(scopedHint, scopedQuickActions, scopedChecklistHost);
    scopedDetails.append(scopedSummary, scopedBody);

    const keyPermCheckboxes = new Map();

    function updateScopedKeyCountPill() {
      let checkedCount = 0;
      for (const cb of keyPermCheckboxes.values()) {
        if (cb.checked) checkedCount += 1;
      }
      if (checkedCount === 0) {
        scopedCountPill.className = 'badge-mini info';
        scopedCountPill.textContent = 'Role Default (unrestricted)';
      } else {
        scopedCountPill.className = 'badge-mini success';
        scopedCountPill.textContent = `${checkedCount} scoped permission${checkedCount === 1 ? '' : 's'} selected`;
      }
    }

    renderKeyPermChecklist = () => {
      keyPermCheckboxes.clear();
      scopedChecklistHost.replaceChildren();
      const groups = groupCatalogByCategory(authState.permissionCatalog);
      if (groups.length === 0) {
        scopedChecklistHost.appendChild(el('p', 'form-hint', 'Loading permission catalog...'));
        return;
      }
      for (const [category, items] of groups) {
        const permittedItems = items.filter(item => hasPermission(item.id));
        if (permittedItems.length === 0) continue;
        const groupEl = el('div', 'perm-category-group');
        groupEl.appendChild(el('div', 'perm-category-title', category));
        const gridEl = el('div', 'perm-grid');
        for (const perm of permittedItems) {
          const rowLabel = el('label', 'perm-checkbox-row');
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.value = perm.id;
          cb.addEventListener('change', updateScopedKeyCountPill);
          keyPermCheckboxes.set(perm.id, cb);

          const textWrap = el('div', 'perm-row-meta');
          const topLine = el('div', 'perm-row-head');
          topLine.append(
            el('span', 'perm-row-label', perm.label || perm.id),
            el('code', 'perm-id-code', perm.id)
          );
          if (perm.dangerous) {
            topLine.appendChild(el('span', 'perm-danger-pill', 'Elevated'));
          }
          textWrap.append(topLine, el('div', 'perm-row-desc', perm.description || ''));
          rowLabel.append(cb, textWrap);
          gridEl.appendChild(rowLabel);
        }
        groupEl.appendChild(gridEl);
        scopedChecklistHost.appendChild(groupEl);
      }
      updateScopedKeyCountPill();
    };

    selectAllKeyPermsBtn.addEventListener('click', () => {
      for (const cb of keyPermCheckboxes.values()) cb.checked = true;
      updateScopedKeyCountPill();
    });
    clearKeyPermsBtn.addEventListener('click', () => {
      for (const cb of keyPermCheckboxes.values()) cb.checked = false;
      updateScopedKeyCountPill();
    });

    const keysTableWrap = el('div', 'history-table-container');
    const keysTable = el('table', 'history-table');
    const keysHead = el('thead');
    const keysHeadRow = el('tr');
    for (const h of ['Name', 'Prefix', 'Role / Scope', 'Owner', 'Status', 'Expires', 'Actions']) {
      keysHeadRow.appendChild(el('th', '', h));
    }
    keysHead.appendChild(keysHeadRow);
    const keysTbody = el('tbody');
    keysTable.append(keysHead, keysTbody);
    keysTableWrap.appendChild(keysTable);

    apiKeysPanel.append(
      el('h3', 'admin-section-title', '🔑 Scoped Tenant API Keys'),
      el('p', 'form-hint', 'Issue least-privilege Bearer API keys for CI/CD gates and automation. Raw keys are displayed once on creation.'),
      keyForm,
      scopedDetails,
      keyBanner,
      createdKeyBox,
      keysTableWrap
    );

    loadApiKeys = async () => {
      if (!authState.authEnabled) {
        setBannerMessage(keyBanner, 'Enterprise authentication is disabled (Local Mode). Set SECSCAN_AUTH_ENABLED=1 to manage tenant API keys.', 'info');
        keysTbody.replaceChildren();
        keyForm.classList.add('hidden');
        scopedDetails.classList.add('hidden');
        return;
      }
      keyForm.classList.remove('hidden');
      scopedDetails.classList.remove('hidden');
      renderKeyPermChecklist();

      try {
        const tenantId = authState.tenantId || 'default';
        const data = await fetchJsonSafe(`/api/auth/api-keys?tenantId=${encodeURIComponent(tenantId)}`);
        const keys = Array.isArray(data?.apiKeys) ? data.apiKeys : [];
        keysTbody.replaceChildren();
        if (keys.length === 0) {
          const tr = el('tr');
          const td = el('td', '', 'No API keys issued yet.');
          td.colSpan = 7;
          tr.appendChild(td);
          keysTbody.appendChild(tr);
          return;
        }

        for (const k of keys) {
          const tr = el('tr');
          const revoked = Boolean(k.revokedAt);
          const expired = k.expiresAt && Date.parse(k.expiresAt) <= Date.now();
          const statusText = revoked ? 'REVOKED' : expired ? 'EXPIRED' : 'ACTIVE';
          const statusCls = revoked || expired ? 'badge-mini danger' : 'badge-mini success';

          const prefixTd = el('td');
          prefixTd.appendChild(el('code', '', k.prefix || k.keyId || '—'));

          const roleTd = el('td');
          const roleText = k.role || 'viewer';
          if (Array.isArray(k.permissions) && k.permissions.length > 0) {
            roleTd.append(
              el('span', '', `${roleText} `),
              el('span', 'badge-mini info', `${k.permissions.length} scoped`)
            );
            roleTd.title = k.permissions.join(', ');
          } else {
            roleTd.textContent = roleText;
          }

          const statusTd = el('td');
          statusTd.appendChild(el('span', statusCls, statusText));

          const actionsTd = el('td', 'admin-row-actions');
          const revokeBtn = el('button', 'btn-secondary btn-small', revoked ? 'Revoked' : '🚫 Revoke');
          revokeBtn.type = 'button';
          revokeBtn.disabled = revoked;
          revokeBtn.addEventListener('click', async () => {
            try {
              await fetchJsonSafe(
                `/api/auth/api-keys/${encodeURIComponent(k.keyId)}?tenantId=${encodeURIComponent(tenantId)}`,
                { method: 'DELETE' }
              );
              setBannerMessage(keyBanner, `Revoked API key "${k.name || k.keyId}".`, 'info');
              await loadApiKeys();
            } catch (err) {
              setBannerMessage(keyBanner, formatAdminActionError(err, 'Failed to revoke API key'), 'error');
            }
          });
          actionsTd.appendChild(revokeBtn);

          tr.append(
            el('td', '', k.name || 'api-key'),
            prefixTd,
            roleTd,
            el('td', '', k.userId || 'tenant-wide'),
            statusTd,
            el('td', '', k.expiresAt ? new Date(k.expiresAt).toLocaleString() : 'Never'),
            actionsTd
          );
          keysTbody.appendChild(tr);
        }
      } catch (err) {
        setBannerMessage(keyBanner, formatAdminActionError(err, 'Could not load API keys'), 'warning');
      }
    };

    keyForm.addEventListener('submit', async e => {
      e.preventDefault();
      const name = keyNameInput.value.trim() || 'api-key';
      const role = keyRoleSelect.value || 'viewer';
      const expiresMsRaw = Number(keyExpirySelect.value);
      const selectedPerms = [];
      for (const [permId, cb] of keyPermCheckboxes.entries()) {
        if (cb.checked) selectedPerms.push(permId);
      }

      const payload = {
        name,
        role,
        tenantId: authState.tenantId || 'default',
        ...(selectedPerms.length > 0 ? { permissions: selectedPerms } : {}),
        ...(Number.isFinite(expiresMsRaw) && expiresMsRaw > 0 ? { expiresInMs: expiresMsRaw } : {})
      };
      try {
        const data = await fetchJsonSafe('/api/auth/api-keys', {
          method: 'POST',
          body: JSON.stringify(payload)
        });
        const created = data?.apiKey || {};
        keyNameInput.value = '';
        for (const cb of keyPermCheckboxes.values()) cb.checked = false;
        updateScopedKeyCountPill();
        setBannerMessage(keyBanner, `Created API key "${created.name || name}" (${created.role || role}).`, 'success');
        if (created.apiKey) {
          const dismissBtn = el('button', 'btn-secondary btn-small', 'Dismiss');
          dismissBtn.type = 'button';
          dismissBtn.addEventListener('click', () => {
            createdKeyBox.classList.add('hidden');
            createdKeyBox.replaceChildren();
          });
          const hdr = el('div', 'verify-token-header');
          hdr.append(
            el('div', 'verify-token-title', 'One-Time API Key Secret — Copy Now (Will Not Be Shown Again)'),
            dismissBtn
          );
          createdKeyBox.replaceChildren(hdr, buildCopyRow('API Key:', created.apiKey));
          createdKeyBox.classList.remove('hidden');
        }
        await loadApiKeys();
      } catch (err) {
        setBannerMessage(keyBanner, formatAdminActionError(err, 'Failed to create API key'), 'error');
      }
    });

    refreshKeysBtn.addEventListener('click', () => {
      void loadApiKeys();
    });

    root.appendChild(apiKeysPanel);
  }

  // ── SECTION 3 & 4: Role Policies & Per-User Overrides (`users:manage`) ─────
  if (canManageUsers) {
    // ── SECTION 3: Role Policy Editor ────────────────────────────────────────
    const rolesPanel = el('section', `admin-access-section${initialTabId === 'roles' ? '' : ' hidden'}`);
    panels.set('roles', rolesPanel);

    const roleBanner = el('div', 'feedback-banner hidden');
    roleBanner.setAttribute('role', 'status');

    const roleTabsRow = el('div', 'role-policy-tabs');
    roleTabsRow.setAttribute('role', 'tablist');
    roleTabsRow.setAttribute('aria-label', 'Editable Role Policies');

    const rolePolicyToolbar = el('div', 'role-policy-toolbar');
    const rolePolicyStatusPill = el('span', 'badge-mini info', 'Loading...');
    const roleActionsWrap = el('div', 'admin-form-actions');
    const saveRoleBtn = el('button', 'btn-primary btn-small', '💾 Save Role Permissions');
    saveRoleBtn.type = 'button';
    const resetRoleBtn = el('button', 'btn-secondary btn-small', '↩️ Reset to Defaults');
    resetRoleBtn.type = 'button';
    const refreshRolesBtn = el('button', 'btn-secondary btn-small', '🔄 Refresh');
    refreshRolesBtn.type = 'button';
    roleActionsWrap.append(saveRoleBtn, resetRoleBtn, refreshRolesBtn);
    rolePolicyToolbar.append(rolePolicyStatusPill, roleActionsWrap);

    const roleMatrixHost = el('div', 'role-policy-matrix');
    const rolesContentWrap = el('div', 'admin-users-audit-content');
    const adminLockedNote = el(
      'p',
      'form-hint',
      'Customize default permissions for each tenant role. Note: the admin role always holds wildcard (*) access and cannot be restricted.'
    );

    rolesContentWrap.append(roleTabsRow, rolePolicyToolbar, roleMatrixHost);
    rolesPanel.append(
      el('h3', 'admin-section-title', '🛡️ Role Permission Policies'),
      adminLockedNote,
      roleBanner,
      rolesContentWrap
    );

    let selectedPolicyRole = authState.editableRoles?.[0] || 'analyst';
    const rolePoliciesByRole = new Map();
    const roleCheckboxes = new Map();

    function updateRolePolicyCountBadge() {
      const total = authState.permissionCatalog.length;
      let checked = 0;
      for (const cb of roleCheckboxes.values()) {
        if (cb.checked) checked += 1;
      }
      const policyObj = rolePoliciesByRole.get(selectedPolicyRole);
      const isCustom = Boolean(policyObj?.customized);
      rolePolicyStatusPill.className = isCustom ? 'badge-mini warning' : 'badge-mini info';
      rolePolicyStatusPill.textContent = `${selectedPolicyRole} · ${isCustom ? 'Custom Policy' : 'Factory Default'} (${checked}/${total} permissions)`;
    }

    function renderRolePolicyEditor() {
      roleTabsRow.replaceChildren();
      const editable = Array.isArray(authState.editableRoles) && authState.editableRoles.length > 0
        ? authState.editableRoles
        : ['analyst', 'viewer', 'runner'];
      if (!editable.includes(selectedPolicyRole)) {
        selectedPolicyRole = editable[0];
      }

      for (const roleName of editable) {
        const btn = el('button', 'tab-pill', roleName);
        btn.type = 'button';
        btn.setAttribute('role', 'tab');
        const active = roleName === selectedPolicyRole;
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
        if (active) btn.classList.add('active');
        btn.addEventListener('click', () => {
          selectedPolicyRole = roleName;
          renderRolePolicyEditor();
        });
        roleTabsRow.appendChild(btn);
      }

      const adminPill = el('span', 'badge-mini success', 'admin: * (Full Access Locked)');
      roleTabsRow.appendChild(adminPill);

      roleCheckboxes.clear();
      roleMatrixHost.replaceChildren();

      const policyEntry = rolePoliciesByRole.get(selectedPolicyRole);
      const activePerms = new Set(
        Array.isArray(policyEntry?.permissions)
          ? policyEntry.permissions
          : resolveRolePermissionsList(selectedPolicyRole)
      );

      const groups = groupCatalogByCategory(authState.permissionCatalog);
      if (groups.length === 0) {
        roleMatrixHost.appendChild(el('p', 'form-hint', 'Permission catalog unavailable.'));
        return;
      }

      for (const [category, items] of groups) {
        const groupEl = el('div', 'perm-category-group');
        groupEl.appendChild(el('div', 'perm-category-title', category));
        const gridEl = el('div', 'perm-grid');
        for (const perm of items) {
          const rowLabel = el('label', 'perm-checkbox-row');
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.value = perm.id;
          cb.checked = activePerms.has(perm.id);
          cb.addEventListener('change', updateRolePolicyCountBadge);
          roleCheckboxes.set(perm.id, cb);

          const metaWrap = el('div', 'perm-row-meta');
          const headLine = el('div', 'perm-row-head');
          headLine.append(
            el('span', 'perm-row-label', perm.label || perm.id),
            el('code', 'perm-id-code', perm.id)
          );
          if (perm.dangerous) {
            headLine.appendChild(el('span', 'perm-danger-pill', 'Elevated'));
          }
          metaWrap.append(headLine, el('div', 'perm-row-desc', perm.description || ''));
          rowLabel.append(cb, metaWrap);
          gridEl.appendChild(rowLabel);
        }
        groupEl.appendChild(gridEl);
        roleMatrixHost.appendChild(groupEl);
      }

      updateRolePolicyCountBadge();
    }

    loadRolePolicies = async () => {
      if (!authState.authEnabled) {
        rolesContentWrap.classList.add('hidden');
        setBannerMessage(roleBanner, 'Enterprise authentication is disabled (Local Mode). Enable SECSCAN_AUTH_ENABLED=1 to edit tenant role policies.', 'info');
        return;
      }
      rolesContentWrap.classList.remove('hidden');
      try {
        const tenantId = authState.tenantId || 'default';
        const data = await fetchJsonSafe(`/api/auth/roles?tenantId=${encodeURIComponent(tenantId)}`);
        rolePoliciesByRole.clear();
        const rolesList = Array.isArray(data?.roles) ? data.roles : [];
        for (const rp of rolesList) {
          if (rp?.role) {
            rolePoliciesByRole.set(rp.role, rp);
            authState.tenantRolePolicies[rp.role] = Array.isArray(rp.permissions) ? [...rp.permissions] : [];
          }
        }
        if (Array.isArray(data?.editableRoles) && data.editableRoles.length > 0) {
          authState.editableRoles = data.editableRoles;
        }
        renderRolePolicyEditor();
      } catch (err) {
        setBannerMessage(roleBanner, formatAdminActionError(err, 'Could not load role policies'), 'warning');
      }
    };

    saveRoleBtn.addEventListener('click', async () => {
      const tenantId = authState.tenantId || 'default';
      const selectedPerms = [];
      for (const [permId, cb] of roleCheckboxes.entries()) {
        if (cb.checked) selectedPerms.push(permId);
      }
      saveRoleBtn.disabled = true;
      try {
        const data = await fetchJsonSafe(`/api/auth/roles/${encodeURIComponent(selectedPolicyRole)}`, {
          method: 'PUT',
          body: JSON.stringify({ tenantId, permissions: selectedPerms })
        });
        const updatedPolicy = data?.rolePolicy;
        if (updatedPolicy?.role) {
          rolePoliciesByRole.set(updatedPolicy.role, updatedPolicy);
          authState.tenantRolePolicies[updatedPolicy.role] = [...(updatedPolicy.permissions || selectedPerms)];
        }
        setBannerMessage(
          roleBanner,
          `Saved "${selectedPolicyRole}" role policy (${selectedPerms.length} permission${selectedPerms.length === 1 ? '' : 's'}).`,
          'success'
        );
        renderRolePolicyEditor();
        await refreshAuthPermissions();
        await loadUsers();
      } catch (err) {
        setBannerMessage(roleBanner, formatAdminActionError(err, 'Failed to save role policy'), 'error');
      } finally {
        saveRoleBtn.disabled = false;
      }
    });

    resetRoleBtn.addEventListener('click', async () => {
      const tenantId = authState.tenantId || 'default';
      resetRoleBtn.disabled = true;
      try {
        const data = await fetchJsonSafe(
          `/api/auth/roles/${encodeURIComponent(selectedPolicyRole)}?tenantId=${encodeURIComponent(tenantId)}`,
          { method: 'DELETE' }
        );
        const resetPolicy = data?.rolePolicy;
        if (resetPolicy?.role) {
          rolePoliciesByRole.set(resetPolicy.role, resetPolicy);
          authState.tenantRolePolicies[resetPolicy.role] = [...(resetPolicy.permissions || [])];
        }
        setBannerMessage(roleBanner, `Reset "${selectedPolicyRole}" role policy to factory defaults.`, 'info');
        renderRolePolicyEditor();
        await refreshAuthPermissions();
        await loadUsers();
      } catch (err) {
        setBannerMessage(roleBanner, formatAdminActionError(err, 'Failed to reset role policy'), 'error');
      } finally {
        resetRoleBtn.disabled = false;
      }
    });

    refreshRolesBtn.addEventListener('click', () => {
      void loadRolePolicies();
    });

    root.appendChild(rolesPanel);

    // ── SECTION 4: Users & Per-User Granular Overrides ───────────────────────
    const usersPanel = el('section', `admin-access-section${initialTabId === 'users' ? '' : ' hidden'}`);
    panels.set('users', usersPanel);

    const usersBanner = el('div', 'feedback-banner hidden');
    usersBanner.setAttribute('role', 'status');

    const userForm = el('form', 'admin-inline-form');
    userForm.noValidate = true;

    const userEmailInput = el('input', 'form-input');
    userEmailInput.type = 'email';
    userEmailInput.placeholder = 'analyst@company.com';
    userEmailInput.autocomplete = 'off';
    const userEmailGroup = el('div', 'form-group');
    userEmailGroup.append(el('label', 'form-label', 'User Email'), userEmailInput);

    const userRoleSelect = el('select', 'form-select');
    for (const r of ['viewer', 'runner', 'analyst', 'admin']) {
      const opt = el('option', '', r);
      opt.value = r;
      userRoleSelect.appendChild(opt);
    }
    const userRoleGroup = el('div', 'form-group');
    userRoleGroup.append(el('label', 'form-label', 'Role'), userRoleSelect);

    const userPassInput = el('input', 'form-input');
    userPassInput.type = 'password';
    userPassInput.placeholder = 'Initial password (min 12 chars)';
    userPassInput.autocomplete = 'new-password';
    const userPassGroup = el('div', 'form-group');
    userPassGroup.append(el('label', 'form-label', 'Password'), userPassInput);

    const userActionsGroup = el('div', 'admin-form-actions');
    const createUserBtn = el('button', 'btn-primary btn-small', '👤 Create User');
    createUserBtn.type = 'submit';
    const refreshUsersBtn = el('button', 'btn-secondary btn-small', '🔄 Refresh');
    refreshUsersBtn.type = 'button';
    userActionsGroup.append(createUserBtn, refreshUsersBtn);

    userForm.append(userEmailGroup, userRoleGroup, userPassGroup, userActionsGroup);

    const usersTableWrap = el('div', 'history-table-container');
    const usersTable = el('table', 'history-table');
    const usersHead = el('thead');
    const usersHeadRow = el('tr');
    for (const h of ['User / Email', 'Role', 'Effective Perms', 'Status', 'Actions']) {
      usersHeadRow.appendChild(el('th', '', h));
    }
    usersHead.appendChild(usersHeadRow);
    const usersTbody = el('tbody');
    usersTable.append(usersHead, usersTbody);
    usersTableWrap.appendChild(usersTable);

    const usersContentWrap = el('div', 'admin-users-audit-content');
    usersContentWrap.append(userForm, usersTableWrap);

    usersPanel.append(
      el('h3', 'admin-section-title', '👥 Tenant Users & Per-User Permission Overrides'),
      el('p', 'form-hint', 'Assign base roles or expand any user to grant (+ Allow) or revoke (− Deny) individual permissions. Explicit Deny always overrides Role and Allow.'),
      usersBanner,
      usersContentWrap
    );

    let expandedOverrideUserId = null;

    function buildUserOverrideEditorRow(u, tenantId) {
      const editorRow = el('tr', 'user-perm-editor-row');
      const editorCell = el('td');
      editorCell.colSpan = 5;

      const editorBox = el('div', 'user-perm-editor');
      const editorBanner = el('div', 'feedback-banner hidden');
      editorBanner.setAttribute('role', 'status');

      const rolePerms = resolveRolePermissionsList(u.role || 'viewer');
      const roleHasWildcard = rolePerms.includes('*');
      const rolePermSet = new Set(rolePerms);

      const initialAllow = new Set(Array.isArray(u.allowPermissions) ? u.allowPermissions : []);
      const initialDeny = new Set(Array.isArray(u.denyPermissions) ? u.denyPermissions : []);
      const draftOverrides = new Map();
      const selectRefs = new Map();
      const badgeRefs = new Map();

      for (const perm of authState.permissionCatalog) {
        if (initialDeny.has(perm.id)) {
          draftOverrides.set(perm.id, 'deny');
        } else if (initialAllow.has(perm.id)) {
          draftOverrides.set(perm.id, 'allow');
        } else {
          draftOverrides.set(perm.id, 'inherit');
        }
      }

      const header = el('div', 'user-perm-editor-header');
      const titleWrap = el('div');
      titleWrap.append(
        el('strong', '', `🔐 Per-User Overrides: ${u.email || u.userId}`),
        el('span', 'form-hint', ` Base role: ${u.role || 'viewer'} (Inherit uses role policy; − Deny always wins)`)
      );
      const summaryPill = el('span', 'badge-mini info', '');
      header.append(titleWrap, summaryPill);

      function updateOverrideSummaryAndRow(permId) {
        if (permId) {
          const mode = draftOverrides.get(permId) || 'inherit';
          const badgeEl = badgeRefs.get(permId);
          if (badgeEl) {
            const inRole = roleHasWildcard || rolePermSet.has(permId);
            if (mode === 'allow') {
              badgeEl.className = 'perm-badge-allow';
              badgeEl.textContent = '+ Allow';
            } else if (mode === 'deny') {
              badgeEl.className = 'perm-badge-deny';
              badgeEl.textContent = '− Deny';
            } else {
              badgeEl.className = 'perm-badge-inherit';
              badgeEl.textContent = inRole ? '✓ Inherited' : '— Not in role';
            }
          }
        }

        let allowCnt = 0;
        let denyCnt = 0;
        let effCnt = 0;
        for (const perm of authState.permissionCatalog) {
          const mode = draftOverrides.get(perm.id) || 'inherit';
          const inRole = roleHasWildcard || rolePermSet.has(perm.id);
          if (mode === 'allow') {
            allowCnt += 1;
            effCnt += 1;
          } else if (mode === 'deny') {
            denyCnt += 1;
          } else if (inRole) {
            effCnt += 1;
          }
        }
        summaryPill.textContent = `${effCnt} effective (+${allowCnt} / −${denyCnt})`;
      }

      const groupsHost = el('div', 'user-perm-groups');
      const groups = groupCatalogByCategory(authState.permissionCatalog);
      for (const [category, items] of groups) {
        const groupEl = el('div', 'perm-category-group');
        groupEl.appendChild(el('div', 'perm-category-title', category));
        const gridEl = el('div', 'perm-grid');

        for (const perm of items) {
          const inRole = roleHasWildcard || rolePermSet.has(perm.id);
          const row = el('div', 'perm-checkbox-row perm-override-row');
          const metaWrap = el('div', 'perm-row-meta');
          const headLine = el('div', 'perm-row-head');
          headLine.append(
            el('span', 'perm-row-label', perm.label || perm.id),
            el('code', 'perm-id-code', perm.id)
          );
          if (perm.dangerous) {
            headLine.appendChild(el('span', 'perm-danger-pill', 'Elevated'));
          }
          const statusBadge = el('span', 'perm-badge-inherit', '');
          badgeRefs.set(perm.id, statusBadge);
          headLine.appendChild(statusBadge);
          metaWrap.append(headLine, el('div', 'perm-row-desc', perm.description || ''));

          const triSelect = el('select', 'form-select form-select-compact perm-tristate-select');
          triSelect.setAttribute('aria-label', `Override for ${perm.id}`);
          const optInherit = el('option', '', `Inherit (${inRole ? '✓ In role' : '— Not in role'})`);
          optInherit.value = 'inherit';
          const optAllow = el('option', '', '+ Allow (Grant)');
          optAllow.value = 'allow';
          const optDeny = el('option', '', '− Deny (Revoke)');
          optDeny.value = 'deny';
          triSelect.append(optInherit, optAllow, optDeny);
          triSelect.value = draftOverrides.get(perm.id) || 'inherit';
          selectRefs.set(perm.id, triSelect);

          triSelect.addEventListener('change', () => {
            draftOverrides.set(perm.id, triSelect.value);
            updateOverrideSummaryAndRow(perm.id);
          });

          updateOverrideSummaryAndRow(perm.id);
          row.append(metaWrap, triSelect);
          gridEl.appendChild(row);
        }

        groupEl.appendChild(gridEl);
        groupsHost.appendChild(groupEl);
      }

      updateOverrideSummaryAndRow(null);

      const footer = el('div', 'user-perm-editor-footer');
      const saveOverridesBtn = el('button', 'btn-primary btn-small', '💾 Save User Overrides');
      saveOverridesBtn.type = 'button';
      const clearOverridesBtn = el('button', 'btn-secondary btn-small', '🧹 Clear All Overrides');
      clearOverridesBtn.type = 'button';
      const closeEditorBtn = el('button', 'btn-secondary btn-small', '✕ Close');
      closeEditorBtn.type = 'button';

      clearOverridesBtn.addEventListener('click', () => {
        for (const [permId, sel] of selectRefs.entries()) {
          sel.value = 'inherit';
          draftOverrides.set(permId, 'inherit');
          updateOverrideSummaryAndRow(permId);
        }
      });

      closeEditorBtn.addEventListener('click', () => {
        expandedOverrideUserId = null;
        void loadUsers();
      });

      saveOverridesBtn.addEventListener('click', async () => {
        const allowPermissions = [];
        const denyPermissions = [];
        for (const [permId, mode] of draftOverrides.entries()) {
          if (mode === 'allow') allowPermissions.push(permId);
          else if (mode === 'deny') denyPermissions.push(permId);
        }
        saveOverridesBtn.disabled = true;
        try {
          await fetchJsonSafe(`/api/auth/users/${encodeURIComponent(u.userId)}`, {
            method: 'PATCH',
            body: JSON.stringify({
              tenantId,
              allowPermissions,
              denyPermissions
            })
          });
          setBannerMessage(
            usersBanner,
            `Saved permission overrides for "${u.email || u.userId}" (+${allowPermissions.length} allow / −${denyPermissions.length} deny).`,
            'success'
          );
          if (u.userId === authState.userId) {
            await refreshAuthPermissions();
          }
          await loadUsers();
        } catch (err) {
          const msg = formatAdminActionError(err, 'Failed to save user overrides');
          setBannerMessage(editorBanner, msg, 'error');
          setBannerMessage(usersBanner, msg, 'error');
        } finally {
          saveOverridesBtn.disabled = false;
        }
      });

      footer.append(saveOverridesBtn, clearOverridesBtn, closeEditorBtn);
      editorBox.append(header, editorBanner, groupsHost, footer);
      editorCell.appendChild(editorBox);
      editorRow.appendChild(editorCell);
      return editorRow;
    }

    loadUsers = async () => {
      if (!authState.authEnabled) {
        usersContentWrap.classList.add('hidden');
        setBannerMessage(usersBanner, 'Enterprise authentication is disabled (Local Mode). Enable SECSCAN_AUTH_ENABLED=1 to manage users.', 'info');
        return;
      }

      usersContentWrap.classList.remove('hidden');
      const tenantId = authState.tenantId || 'default';

      try {
        const usersData = await fetchJsonSafe(`/api/auth/users?tenantId=${encodeURIComponent(tenantId)}`);
        const users = Array.isArray(usersData?.users) ? usersData.users : [];
        usersTbody.replaceChildren();
        if (users.length === 0) {
          const tr = el('tr');
          const td = el('td', '', 'No users found for this tenant.');
          td.colSpan = 5;
          tr.appendChild(td);
          usersTbody.appendChild(tr);
          return;
        }

        for (const u of users) {
          const tr = el('tr');
          const identityTd = el('td');
          if (u.email) {
            identityTd.append(el('div', '', u.email), el('code', 'perm-id-code', u.userId));
          } else {
            identityTd.appendChild(el('code', '', u.userId));
          }

          const roleTd = el('td');
          const roleSelect = el('select', 'form-select form-select-compact');
          for (const r of ['viewer', 'runner', 'analyst', 'admin']) {
            const opt = el('option', '', r);
            opt.value = r;
            roleSelect.appendChild(opt);
          }
          roleSelect.value = u.role || 'viewer';
          roleSelect.addEventListener('change', async () => {
            try {
              await fetchJsonSafe(`/api/auth/users/${encodeURIComponent(u.userId)}`, {
                method: 'PATCH',
                body: JSON.stringify({ tenantId, role: roleSelect.value })
              });
              setBannerMessage(usersBanner, `Updated role for "${u.email || u.userId}" to ${roleSelect.value}.`, 'success');
              if (u.userId === authState.userId) {
                await refreshAuthPermissions();
              }
              await loadUsers();
            } catch (err) {
              setBannerMessage(usersBanner, formatAdminActionError(err, 'Role update failed'), 'error');
              roleSelect.value = u.role || 'viewer';
            }
          });
          roleTd.appendChild(roleSelect);

          const effTd = el('td');
          const effPerms = Array.isArray(u.effectivePermissions) ? u.effectivePermissions : [];
          const allowCount = Array.isArray(u.allowPermissions) ? u.allowPermissions.length : 0;
          const denyCount = Array.isArray(u.denyPermissions) ? u.denyPermissions.length : 0;
          const effLabel = effPerms.includes('*')
            ? `* (all)`
            : `${effPerms.length} perms`;
          const effWrap = el('div', 'admin-row-actions');
          effWrap.appendChild(el('span', 'badge-mini info', effLabel));
          if (allowCount > 0) {
            effWrap.appendChild(el('span', 'perm-badge-allow', `+${allowCount}`));
          }
          if (denyCount > 0) {
            effWrap.appendChild(el('span', 'perm-badge-deny', `−${denyCount}`));
          }
          effTd.appendChild(effWrap);

          const statusTd = el('td');
          statusTd.appendChild(
            el('span', u.disabled ? 'badge-mini danger' : 'badge-mini success', u.disabled ? 'DISABLED' : 'ACTIVE')
          );

          const actionsTd = el('td', 'admin-row-actions');
          const isExpanded = expandedOverrideUserId === u.userId;
          const permsBtn = el('button', isExpanded ? 'btn-primary btn-small' : 'btn-secondary btn-small', '🔐 Permissions');
          permsBtn.type = 'button';
          permsBtn.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
          permsBtn.addEventListener('click', () => {
            expandedOverrideUserId = isExpanded ? null : u.userId;
            void loadUsers();
          });

          const toggleBtn = el('button', 'btn-secondary btn-small', u.disabled ? '✅ Enable' : '⛔ Disable');
          toggleBtn.type = 'button';
          toggleBtn.addEventListener('click', async () => {
            try {
              await fetchJsonSafe(`/api/auth/users/${encodeURIComponent(u.userId)}`, {
                method: 'PATCH',
                body: JSON.stringify({ tenantId, disabled: !u.disabled })
              });
              setBannerMessage(
                usersBanner,
                `${u.disabled ? 'Enabled' : 'Disabled'} user "${u.email || u.userId}".`,
                'info'
              );
              await loadUsers();
            } catch (err) {
              setBannerMessage(usersBanner, formatAdminActionError(err, 'User update failed'), 'error');
            }
          });
          actionsTd.append(permsBtn, toggleBtn);

          tr.append(identityTd, roleTd, effTd, statusTd, actionsTd);
          usersTbody.appendChild(tr);

          if (isExpanded) {
            usersTbody.appendChild(buildUserOverrideEditorRow(u, tenantId));
          }
        }
      } catch (err) {
        setBannerMessage(usersBanner, formatAdminActionError(err, 'Could not load users'), 'warning');
      }
    };

    userForm.addEventListener('submit', async e => {
      e.preventDefault();
      const email = userEmailInput.value.trim();
      const role = userRoleSelect.value || 'viewer';
      const password = userPassInput.value || '';
      userPassInput.value = '';

      if (!email || !password) {
        setBannerMessage(usersBanner, 'Email and password are required to create a user.', 'error');
        return;
      }

      try {
        const data = await fetchJsonSafe('/api/auth/users', {
          method: 'POST',
          body: JSON.stringify({
            tenantId: authState.tenantId || 'default',
            email,
            role,
            password
          })
        });
        userEmailInput.value = '';
        setBannerMessage(usersBanner, `Created user "${data?.user?.email || email}" (${data?.user?.role || role}).`, 'success');
        await loadUsers();
      } catch (err) {
        setBannerMessage(usersBanner, formatAdminActionError(err, 'Failed to create user'), 'error');
      }
    });

    refreshUsersBtn.addEventListener('click', () => {
      void loadUsers();
    });

    root.appendChild(usersPanel);
  }

  // ── SECTION 5: Tamper-Evident Audit Log (`audit:read`) ─────────────────────
  if (canReadAudit) {
    const auditPanel = el('section', `admin-access-section${initialTabId === 'audit' ? '' : ' hidden'}`);
    panels.set('audit', auditPanel);

    const auditBanner = el('div', 'feedback-banner hidden');
    auditBanner.setAttribute('role', 'status');

    const auditHeaderRow = el('div', 'admin-audit-header');
    const auditTitle = el('h3', 'admin-section-title', '📜 Tamper-Evident SHA-256 Audit Log');
    const auditRight = el('div', 'admin-row-actions');
    const auditIntegrityBadge = el('span', 'badge-mini info', 'Checking Chain...');
    const refreshAuditBtn = el('button', 'btn-secondary btn-small', '🔄 Refresh');
    refreshAuditBtn.type = 'button';
    auditRight.append(auditIntegrityBadge, refreshAuditBtn);
    auditHeaderRow.append(auditTitle, auditRight);

    const auditTableWrap = el('div', 'history-table-container');
    const auditTable = el('table', 'history-table');
    const auditHead = el('thead');
    const auditHeadRow = el('tr');
    for (const h of ['Seq', 'Time', 'Actor', 'Action', 'Resource', 'Outcome']) {
      auditHeadRow.appendChild(el('th', '', h));
    }
    auditHead.appendChild(auditHeadRow);
    const auditTbody = el('tbody');
    auditTable.append(auditHead, auditTbody);
    auditTableWrap.appendChild(auditTable);

    const auditContentWrap = el('div', 'admin-users-audit-content');
    auditContentWrap.appendChild(auditTableWrap);

    auditPanel.append(auditHeaderRow, auditBanner, auditContentWrap);

    loadAuditLog = async () => {
      if (!authState.authEnabled) {
        auditContentWrap.classList.add('hidden');
        auditIntegrityBadge.className = 'badge-mini info';
        auditIntegrityBadge.textContent = 'Local Mode';
        setBannerMessage(auditBanner, 'Enterprise authentication is disabled (Local Mode). Enable SECSCAN_AUTH_ENABLED=1 to view tenant audit logs.', 'info');
        return;
      }

      auditContentWrap.classList.remove('hidden');
      const tenantId = authState.tenantId || 'default';
      try {
        const auditData = await fetchJsonSafe(`/api/auth/audit?tenantId=${encodeURIComponent(tenantId)}&limit=100`);
        const integrity = auditData?.integrity || {};
        const valid = integrity.valid !== false && integrity.ok !== false;
        auditIntegrityBadge.className = valid ? 'badge-mini success' : 'badge-mini danger';
        auditIntegrityBadge.textContent = valid
          ? `✅ SHA-256 Chain Verified (${Number(integrity.entriesChecked ?? auditData?.entries?.length ?? 0)} entries)`
          : `❌ Chain Integrity Alert: ${integrity.reason || 'Mismatch'}`;

        const entries = Array.isArray(auditData?.entries) ? auditData.entries.slice().reverse() : [];
        auditTbody.replaceChildren();
        if (entries.length === 0) {
          const tr = el('tr');
          const td = el('td', '', 'No audit entries recorded yet.');
          td.colSpan = 6;
          tr.appendChild(td);
          auditTbody.appendChild(tr);
        } else {
          for (const entry of entries) {
            const tr = el('tr');
            const actionTd = el('td');
            actionTd.appendChild(el('code', '', entry.action || '—'));
            const resourceTd = el('td');
            resourceTd.appendChild(el('code', '', entry.resource || '—'));
            const outcomeTd = el('td');
            const allowed = String(entry.outcome || 'allowed').toLowerCase() === 'allowed';
            outcomeTd.appendChild(
              el('span', allowed ? 'badge-mini success' : 'badge-mini danger', `${entry.outcome || 'allowed'} (${entry.statusCode ?? 200})`)
            );

            tr.append(
              el('td', '', String(entry.seq ?? '—')),
              el('td', '', entry.timestamp ? new Date(entry.timestamp).toLocaleString() : '—'),
              el('td', '', `${entry.actorId || 'system'}${entry.actorRole ? ` (${entry.actorRole})` : ''}`),
              actionTd,
              resourceTd,
              outcomeTd
            );
            auditTbody.appendChild(tr);
          }
        }
      } catch (err) {
        setBannerMessage(auditBanner, formatAdminActionError(err, 'Could not load audit log'), 'warning');
      }
    };

    refreshAuditBtn.addEventListener('click', () => {
      void loadAuditLog();
    });

    root.appendChild(auditPanel);
  }

  containerEl.replaceChildren(root);

  void (async () => {
    if (authState.permissionCatalog.length === 0) {
      await refreshAuthPermissions();
    }
    const tasks = [];
    if (canVerifyDomains) tasks.push(loadVerifiedDomains());
    if (canManageApiKeys) tasks.push(loadApiKeys());
    if (canManageUsers) {
      tasks.push(loadRolePolicies());
      tasks.push(loadUsers());
    }
    if (canReadAudit) tasks.push(loadAuditLog());
    await Promise.allSettled(tasks);
  })();
}

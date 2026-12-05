import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  GEMINI_MODELS,
  normalizeGeminiModel,
  callGeminiInteraction,
  callProvider,
  LlmProviderError
} from '../../core/llm-provider.js';
import { LlmPool } from '../../core/llmpool.js';
import {
  AiAdvisorService,
  synthesizeAttackPaths
} from '../../core/ai-advisor.js';
import { createCacheLayer } from '../../core/cache/index.js';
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

test('llm-provider: GEMINI_MODELS constants and normalizeGeminiModel upgrades deprecated models', () => {
  assert.equal(GEMINI_MODELS.default, 'gemini-3.8-flash');
  assert.equal(GEMINI_MODELS.deep, 'gemini-4-argon');
  assert.equal(GEMINI_MODELS.fast, 'gemini-3.5-flash-lite');

  assert.equal(normalizeGeminiModel('gemini-2.5-flash'), 'gemini-3.8-flash');
  assert.equal(normalizeGeminiModel('gemini-2.0-flash'), 'gemini-3.8-flash');
  assert.equal(normalizeGeminiModel('gemini-1.5-pro'), 'gemini-3.8-flash');
  assert.equal(normalizeGeminiModel('models/gemini-2.5-pro'), 'gemini-3.8-flash');
  assert.equal(normalizeGeminiModel('gemini-4-argon'), 'gemini-4-argon');
  assert.equal(normalizeGeminiModel(''), 'gemini-3.8-flash');
});

test('llm-provider: callGeminiInteraction & callProvider(gemini) build Interactions API payload and normalize output/errors', async () => {
  const capturedCalls = [];
  const mockGeminiClient = {
    interactions: {
      async create(body, opts) {
        capturedCalls.push({ body, opts });
        return {
          id: 'int_12345',
          model: body.model,
          status: 'completed',
          output_text: '{"ok":true}',
          steps: [
            {
              type: 'model_output',
              content: [{ type: 'text', text: '{"ok":true}' }]
            },
            {
              type: 'function_call',
              id: 'fc_1',
              name: 'inspect_header',
              arguments: { header: 'content-security-policy' }
            }
          ],
          usage: {
            total_input_tokens: 120,
            total_output_tokens: 45,
            total_tokens: 165
          }
        };
      }
    }
  };

  const res = await callGeminiInteraction(
    { provider: 'gemini', model: 'gemini-3.8-flash', apiKey: 'test-gemini-key' },
    {
      system: 'Analyze safely',
      messages: [{ role: 'user', content: 'Check CSP' }],
      maxTokens: 512,
      temperature: 0.1,
      tools: [
        {
          name: 'inspect_header',
          description: 'Inspect HTTP header',
          parameters: {
            $schema: 'http://json-schema.org/draft-07/schema#',
            type: 'object',
            additionalProperties: false,
            properties: { header: { type: 'string' } }
          }
        }
      ],
      responseSchema: {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        additionalProperties: false,
        properties: { ok: { type: 'boolean' } }
      }
    },
    { geminiClient: mockGeminiClient }
  );

  assert.equal(capturedCalls.length, 1);
  const sentBody = capturedCalls[0].body;
  assert.equal(sentBody.model, 'gemini-3.8-flash');
  assert.equal(sentBody.store, false);
  assert.equal(sentBody.system_instruction, 'Analyze safely');
  assert.deepEqual(sentBody.generation_config, { max_output_tokens: 512, temperature: 0.1 });
  assert.equal(sentBody.tools[0].type, 'function');
  assert.equal(sentBody.tools[0].name, 'inspect_header');
  assert.equal(sentBody.tools[0].parameters.$schema, undefined);
  assert.equal(sentBody.tools[0].parameters.additionalProperties, undefined);
  assert.equal(sentBody.response_format.mime_type, 'application/json');
  assert.equal(sentBody.response_format.schema.$schema, undefined);

  assert.equal(res.text, '{"ok":true}');
  assert.equal(res.interactionId, 'int_12345');
  assert.equal(res.provider, 'gemini');
  assert.equal(res.stopReason, 'tool_use');
  assert.deepEqual(res.toolCalls, [
    { id: 'fc_1', name: 'inspect_header', arguments: { header: 'content-security-policy' } }
  ]);
  assert.deepEqual(res.usage, { inputTokens: 120, outputTokens: 45, totalTokens: 165 });

  // callProvider('gemini', ...) routes through Interactions API and upgrades deprecated model
  const viaCallProvider = await callProvider(
    { provider: 'gemini', model: 'gemini-2.5-flash', apiKey: 'test-gemini-key' },
    { messages: [{ role: 'user', content: 'Hello' }] },
    { geminiClient: mockGeminiClient }
  );
  assert.equal(viaCallProvider.model, 'gemini-3.8-flash');
  assert.equal(viaCallProvider.substitutedFrom, 'gemini-2.5-flash');

  // Error classification: 401 hard failure & 429 quota exhaustion -> 402 hard failure
  const err401Client = {
    interactions: {
      async create() {
        const e = new Error('API key not valid');
        e.status = 401;
        throw e;
      }
    }
  };
  await assert.rejects(
    () =>
      callProvider(
        { provider: 'gemini', apiKey: 'bad-key' },
        { messages: [{ role: 'user', content: 'hi' }] },
        { geminiClient: err401Client }
      ),
    (err) => err instanceof LlmProviderError && err.status === 401 && err.effectiveStatus === 401 && err.isHardFailure === true
  );

  const err429QuotaClient = {
    interactions: {
      async create() {
        const e = new Error('You exceeded your current quota, please check billing_not_active');
        e.status = 429;
        throw e;
      }
    }
  };
  await assert.rejects(
    () =>
      callProvider(
        { provider: 'gemini', apiKey: 'depleted-key' },
        { messages: [{ role: 'user', content: 'hi' }] },
        { geminiClient: err429QuotaClient }
      ),
    (err) => err instanceof LlmProviderError && err.status === 429 && err.effectiveStatus === 402 && err.isHardFailure === true
  );
});

test('ai-advisor: AiAdvisorService L1/L2 cache hit/miss, tenant isolation, and secret redaction', async () => {
  const l2Store = new Map();
  const mockRedisClient = {
    status: 'ready',
    async get(k) {
      return l2Store.has(k) ? l2Store.get(k) : null;
    },
    async set(k, v) {
      l2Store.set(k, v);
      return 'OK';
    },
    async del(k) {
      return l2Store.delete(k) ? 1 : 0;
    },
    async ping() {
      return 'PONG';
    },
    async quit() {
      this.status = 'end';
      return 'OK';
    }
  };

  const cache = createCacheLayer({ redisClient: mockRedisClient });
  let llmCalls = 0;

  const mockGeminiClient = {
    interactions: {
      async create(body) {
        llmCalls += 1;
        return {
          id: `int_fix_${llmCalls}`,
          model: body.model,
          status: 'completed',
          output_text: JSON.stringify({
            plainExplanation: 'Add strict headers and avoid leaking Authorization: Bearer sk-live-secret1234567890.',
            rootCause: 'Missing X-Frame-Options and CSP headers; sample key=AKIAIOSFODNN7EXAMPLE',
            solutionSteps: ['Enable Helmet or Nginx security headers', 'Verify with curl'],
            patchSnippet: 'add_header X-Content-Type-Options "nosniff" always;',
            patchLanguage: 'nginx',
            verifyCommand: 'curl -sI https://app.example.com/',
            verifyExpected: 'X-Content-Type-Options: nosniff present'
          }),
          usage: { total_input_tokens: 50, total_output_tokens: 60, total_tokens: 110 }
        };
      }
    }
  };

  const pool = new LlmPool({
    profiles: [
      { id: 'gemini-main', provider: 'gemini', model: GEMINI_MODELS.default, apiKey: 'dummy-key' }
    ],
    geminiClient: mockGeminiClient
  });

  const advisor = new AiAdvisorService({ llmPool: pool, cache, tenantId: 'tenant-alpha' });
  const finding = {
    checkId: 'security-headers',
    title: 'Missing Security Headers',
    severity: 'MEDIUM',
    status: 'VULNERABLE',
    target: 'https://app.example.com/'
  };

  // First call: cache miss -> calls Gemini Interactions API and populates L1 + L2 with redacted secrets
  const r1 = await advisor.generateFixSolution(finding, { stack: 'nginx', audience: 'pro' });
  assert.equal(r1.mode, 'ai');
  assert.equal(Boolean(r1.cached), false);
  assert.equal(llmCalls, 1);

  // Verify L2 stored entry has secrets redacted
  const l2Values = Array.from(l2Store.values()).join('\n');
  assert.ok(!l2Values.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!l2Values.includes('sk-live-secret1234567890'));
  assert.ok(l2Values.includes('<REDACTED>'));

  // Second call on same tenant: L1 cache hit -> zero additional LLM calls
  const r2 = await advisor.generateFixSolution(finding, { stack: 'nginx', audience: 'pro' });
  assert.equal(r2.mode, 'ai');
  assert.equal(r2.cached, true);
  assert.equal(llmCalls, 1);

  // Clear L1 -> L2 cache hit -> zero additional LLM calls
  cache.l1.clear();
  const r3 = await advisor.generateFixSolution(finding, { stack: 'nginx', audience: 'pro' });
  assert.equal(r3.mode, 'ai');
  assert.equal(r3.cached, true);
  assert.equal(llmCalls, 1);

  // Different tenant -> strict isolation -> cache miss -> invokes LLM again
  const r4 = await advisor.generateFixSolution(finding, {
    stack: 'nginx',
    audience: 'pro',
    tenantId: 'tenant-beta'
  });
  assert.equal(r4.mode, 'ai');
  assert.equal(Boolean(r4.cached), false);
  assert.equal(llmCalls, 2);

  await cache.close();
});

test('ai-advisor: synthesizeAttackPaths offline deterministic chains, Gemini upgrade, and POST /api/ai/attack-paths', async () => {
  const sampleFindings = [
    {
      checkId: 'cors',
      title: 'CORS Misconfiguration',
      severity: 'HIGH',
      status: 'VULNERABLE',
      target: 'https://api.example.com/profile'
    },
    {
      checkId: 'xss',
      title: 'Reflected XSS',
      severity: 'HIGH',
      status: 'VULNERABLE',
      target: 'https://api.example.com/search?q=test'
    },
    {
      checkId: 'env',
      title: 'Exposed .env file',
      severity: 'CRITICAL',
      status: 'VULNERABLE',
      target: 'https://api.example.com/.env'
    }
  ];

  // 1. Offline deterministic multi-step chains (no LLM)
  const offlineRes = await synthesizeAttackPaths(
    sampleFindings,
    { target: 'https://api.example.com/', stack: 'express' },
    { llmPool: null, audience: 'pro' }
  );
  assert.equal(offlineRes.mode, 'playbook');
  assert.equal(offlineRes.fallbackReason, 'no_llm_configured');
  assert.ok(offlineRes.attackPaths.length >= 1);
  assert.ok(offlineRes.highestRiskChain);
  assert.ok(offlineRes.prioritizedBreakPoints.length >= 1);

  // 2. Gemini Interactions API upgrade with deep model gemini-4-argon & store: false
  let capturedReq = null;
  const mockGeminiClient = {
    interactions: {
      async create(body) {
        capturedReq = body;
        return {
          id: 'int_ap_1',
          model: body.model,
          status: 'completed',
          output_text: JSON.stringify({
            summary: 'Attackers can chain XSS and CORS misconfiguration to exfiltrate tokens and pivot to exposed .env secrets.',
            attackPaths: [
              {
                id: 'CHAIN-AI-1',
                title: 'XSS + Permissive CORS -> Credential & Config Exfiltration',
                severity: 'CRITICAL',
                likelihood: 'HIGH',
                impact: 'Full account and infrastructure secret compromise.',
                findingCheckIds: ['xss', 'cors', 'env'],
                steps: [
                  { step: 1, stage: 'Initial Execution', checkId: 'xss', action: 'Execute script in victim browser.' },
                  { step: 2, stage: 'Cross-Origin Read', checkId: 'cors', action: 'Read authenticated API responses cross-origin.' },
                  { step: 3, stage: 'Secret Harvest', checkId: 'env', action: 'Retrieve leaked environment secrets.' }
                ],
                mitigations: ['Encode output and enforce CSP', 'Restrict CORS origins', 'Block .env access'],
                breakChainCheckId: 'xss'
              }
            ],
            prioritizedBreakPoints: ['Remediate xss first to prevent client-side script execution']
          }),
          usage: { total_input_tokens: 180, total_output_tokens: 95, total_tokens: 275 }
        };
      }
    }
  };

  const pool = new LlmPool({
    profiles: [
      {
        id: 'gemini-main',
        provider: 'gemini',
        model: GEMINI_MODELS.default,
        deepModel: GEMINI_MODELS.deep,
        apiKey: 'dummy-key'
      }
    ],
    geminiClient: mockGeminiClient
  });

  const aiRes = await synthesizeAttackPaths(
    sampleFindings,
    { target: 'https://api.example.com/', stack: 'express' },
    { llmPool: pool, audience: 'pro' }
  );
  assert.equal(aiRes.mode, 'ai');
  assert.equal(aiRes.model, 'gemini-4-argon');
  assert.equal(capturedReq.model, 'gemini-4-argon');
  assert.equal(capturedReq.store, false);
  assert.equal(aiRes.attackPaths[0].id, 'CHAIN-AI-1');

  // 3. Live HTTP endpoint POST /api/ai/attack-paths
  const live = await startLiveServer({ llmPool: pool });
  try {
    const httpRes = await fetch(`${live.baseUrl}/api/ai/attack-paths`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'https://api.example.com/',
        findings: sampleFindings,
        audience: 'beginner'
      })
    });
    assert.equal(httpRes.status, 200);
    const httpJson = await httpRes.json();
    assert.equal(httpJson.mode, 'ai');
    assert.equal(httpJson.attackPaths[0].id, 'CHAIN-AI-1');

    // useLlm: false forces deterministic offline playbook mode
    const offlineHttpRes = await fetch(`${live.baseUrl}/api/ai/attack-paths`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'https://api.example.com/',
        findings: sampleFindings,
        useLlm: false
      })
    });
    assert.equal(offlineHttpRes.status, 200);
    const offlineHttpJson = await offlineHttpRes.json();
    assert.equal(offlineHttpJson.mode, 'playbook');
  } finally {
    await live.close();
  }
});

/**
 * Multi-Provider LLM Wire Adapter (`anthropic`, `openai`, `openai-responses`, `ollama`, `gemini`).
 * Uses official `@google/genai` SDK Interactions API (`client.interactions.create`) for Gemini,
 * implements SecScan quota-aware HTTP status classification (429 -> 402 hard trip on billing/quota exhaustion),
 * secret masking, request formatting, and response normalization.
 */

import { GoogleGenAI } from '@google/genai';

export const PROVIDERS = Object.freeze([
  'anthropic',
  'openai',
  'openai-responses',
  'ollama',
  'gemini',
]);

export const GEMINI_MODELS = Object.freeze({
  default: 'gemini-3.8-flash',
  deep: 'gemini-4-argon',
  fast: 'gemini-3.5-flash-lite',
});

export const DEPRECATED_GEMINI_MODEL_RE = /^gemini-(?:1\.0|1\.5|2\.0|2\.5)\b/i;

const _warnedDeprecatedGeminiModels = new Set();

function resolveGeminiModel(model) {
  const raw = typeof model === 'string' ? model.trim() : '';
  if (!raw) {
    return { model: GEMINI_MODELS.default, substitutedFrom: null };
  }
  const bare = raw.replace(/^models\//i, '');
  if (DEPRECATED_GEMINI_MODEL_RE.test(bare)) {
    if (!_warnedDeprecatedGeminiModels.has(raw)) {
      _warnedDeprecatedGeminiModels.add(raw);
      console.warn(
        `[llm-provider] Deprecated Gemini model "${raw}" automatically upgraded to "${GEMINI_MODELS.default}".`
      );
    }
    return { model: GEMINI_MODELS.default, substitutedFrom: raw };
  }
  return { model: raw, substitutedFrom: null };
}

/**
 * Normalizes a Gemini model identifier, upgrading legacy/deprecated models
 * (`gemini-1.0-*`, `gemini-1.5-*`, `gemini-2.0-*`, `gemini-2.5-*`) to `gemini-3.8-flash`.
 *
 * @param {string} model
 * @returns {string}
 */
export function normalizeGeminiModel(model) {
  return resolveGeminiModel(model).model;
}

const GEMINI_UNSUPPORTED_SCHEMA_KEYS = new Set(['$schema', 'additionalProperties', '$id', '$ref', 'definitions', '$defs']);

function sanitizeGeminiSchema(schema) {
  if (Array.isArray(schema)) return schema.map(sanitizeGeminiSchema);
  if (!schema || typeof schema !== 'object') return schema;
  const out = {};
  for (const [k, v] of Object.entries(schema)) {
    if (GEMINI_UNSUPPORTED_SCHEMA_KEYS.has(k)) continue;
    out[k] = sanitizeGeminiSchema(v);
  }
  return out;
}

function normalizeGeminiTools(tools = []) {
  return tools.map((t) => {
    if (
      t &&
      typeof t === 'object' &&
      !t.function &&
      typeof t.type === 'string' &&
      t.type !== 'function' &&
      !t.parameters &&
      !t.input_schema &&
      !t.inputSchema
    ) {
      return t;
    }
    const fn = t?.function || t || {};
    const params =
      fn.parameters ||
      fn.input_schema ||
      fn.inputSchema ||
      t?.parameters ||
      t?.input_schema ||
      t?.inputSchema ||
      { type: 'object', properties: {} };
    return {
      type: 'function',
      name: fn.name || t?.name || 'tool',
      description: fn.description || t?.description || '',
      parameters: sanitizeGeminiSchema(params),
    };
  });
}

function buildGeminiInteractionsInput(nonSystemMessages = [], explicitInput) {
  if (typeof explicitInput === 'string' || Array.isArray(explicitInput)) {
    return explicitInput;
  }
  if (!Array.isArray(nonSystemMessages) || nonSystemMessages.length === 0) {
    return '';
  }
  if (nonSystemMessages.length === 1) {
    const first = nonSystemMessages[0];
    const role = String(first?.role || 'user').toLowerCase();
    if (
      role === 'user' &&
      !first?.type &&
      !first?.toolCalls &&
      !first?.tool_calls &&
      typeof first?.content === 'string'
    ) {
      return first.content;
    }
  }

  const steps = [];
  for (const m of nonSystemMessages) {
    if (!m) continue;
    if (m.type && typeof m.type === 'string') {
      steps.push(m);
      continue;
    }
    const role = String(m.role || 'user').toLowerCase();
    const text = typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? '');

    if (role === 'tool' || role === 'function') {
      steps.push({
        type: 'function_result',
        call_id: m.tool_call_id || m.call_id || `call_${steps.length + 1}`,
        name: m.name || 'tool',
        result: text,
      });
      continue;
    }

    if (role === 'assistant' || role === 'model') {
      if (text) {
        steps.push({
          type: 'model_output',
          content: [{ type: 'text', text }],
        });
      }
      const tcList = Array.isArray(m.toolCalls)
        ? m.toolCalls
        : Array.isArray(m.tool_calls)
          ? m.tool_calls
          : [];
      for (const tc of tcList) {
        steps.push({
          type: 'function_call',
          id: tc.id || `call_${steps.length + 1}`,
          name: tc.name || tc.function?.name || 'tool',
          arguments: safeJsonParse(tc.arguments ?? tc.function?.arguments, {}),
        });
      }
      continue;
    }

    steps.push({
      type: 'user_input',
      content: Array.isArray(m.content)
        ? m.content.map((part) => (typeof part === 'string' ? { type: 'text', text: part } : part))
        : [{ type: 'text', text }],
    });
  }
  return steps;
}

export const HARD_FAILURE_STATUSES = new Set([401, 402, 403, 404]);
export const SOFT_FAILURE_STATUSES = new Set([408, 409, 425, 429, 500, 502, 503, 504]);

const QUOTA_EXHAUSTED_PATTERNS = [
  /insufficient_quota/i,
  /credit balance is too low/i,
  /billing_hard_limit_reached/i,
  /quota exceeded/i,
  /exceeded your current quota/i,
  /out of credits/i,
  /insufficient credits/i,
  /billing_not_active/i,
  /monthly_spend_limit/i,
];

/**
 * Masks an API key or secret so raw credentials are never exposed in status responses or logs.
 * Returns '' if empty, or '__masked__:' + secret.slice(-4).
 *
 * @param {string} secret
 * @returns {string}
 */
export function maskSecret(secret) {
  if (!secret || typeof secret !== 'string') return '';
  const trimmed = secret.trim();
  if (!trimmed) return '';
  return '__masked__:' + trimmed.slice(-4);
}

/**
 * Detects billing/credit/quota exhaustion patterns on HTTP 429 or 402 responses
 * so the circuit breaker can normalize effectiveStatus to 402 (immediate hard trip)
 * rather than retrying a depleted key.
 *
 * @param {number|string} status
 * @param {string} [bodyText='']
 * @returns {boolean}
 */
export function isQuotaExhaustedMessage(status, bodyText = '') {
  if (typeof status === 'string' && bodyText === '') {
    return QUOTA_EXHAUSTED_PATTERNS.some((re) => re.test(status));
  }
  const numStatus = Number(status);
  if (numStatus === 402) return true;
  if (numStatus !== 429) return false;
  const text = typeof bodyText === 'string' ? bodyText : JSON.stringify(bodyText ?? '');
  return QUOTA_EXHAUSTED_PATTERNS.some((re) => re.test(text));
}

/**
 * Structured error thrown by `callProvider` on non-2xx HTTP responses or transport failures.
 */
export class LlmProviderError extends Error {
  constructor(
    message,
    {
      status = 0,
      effectiveStatus = null,
      code = 'LLM_PROVIDER_ERROR',
      isHardFailure = null,
      isSoftFailure = null,
      retryAfterMs = null,
      provider = null,
      rawBody = '',
    } = {}
  ) {
    super(message);
    this.name = 'LlmProviderError';
    this.status = status;
    this.effectiveStatus =
      effectiveStatus !== null
        ? effectiveStatus
        : isQuotaExhaustedMessage(status, rawBody || message)
          ? 402
          : status;
    this.code = code;
    this.isHardFailure =
      isHardFailure !== null ? Boolean(isHardFailure) : HARD_FAILURE_STATUSES.has(this.effectiveStatus);
    this.isSoftFailure =
      isSoftFailure !== null
        ? Boolean(isSoftFailure)
        : !this.isHardFailure &&
          (SOFT_FAILURE_STATUSES.has(this.effectiveStatus) ||
            this.effectiveStatus === 0 ||
            this.effectiveStatus >= 500);
    this.retryAfterMs = retryAfterMs;
    this.provider = provider;
    this.rawBody = rawBody;
  }
}

function safeJsonParse(value, fallback = {}) {
  if (value && typeof value === 'object') return value;
  if (typeof value !== 'string' || !value.trim()) return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function parseRetryAfterMs(headerVal) {
  if (!headerVal) return null;
  const num = Number(headerVal);
  if (Number.isFinite(num) && num >= 0) {
    return Math.round(num * 1000);
  }
  const dateMs = Date.parse(headerVal);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, dateMs - Date.now());
  }
  return null;
}

function normalizeAnthropicTools(tools = []) {
  return tools.map((t) => {
    const fn = t.function || t;
    return {
      name: fn.name || t.name || 'tool',
      description: fn.description || t.description || '',
      input_schema: fn.input_schema ||
        fn.inputSchema ||
        fn.parameters ||
        t.input_schema ||
        t.inputSchema ||
        t.parameters || { type: 'object', properties: {} },
    };
  });
}

function normalizeOpenAiTools(tools = []) {
  return tools.map((t) => {
    if (t.type === 'function' && t.function) return t;
    const fn = t.function || t;
    return {
      type: 'function',
      function: {
        name: fn.name || t.name || 'tool',
        description: fn.description || t.description || '',
        parameters: fn.parameters ||
          fn.input_schema ||
          fn.inputSchema ||
          t.parameters ||
          t.input_schema ||
          t.inputSchema || { type: 'object', properties: {} },
      },
    };
  });
}

function normalizeOpenAiResponsesTools(tools = []) {
  return tools.map((t) => {
    const fn = t.function || t;
    return {
      type: 'function',
      name: fn.name || t.name || 'tool',
      description: fn.description || t.description || '',
      parameters: fn.parameters ||
        fn.input_schema ||
        fn.inputSchema ||
        t.parameters ||
        t.input_schema ||
        t.inputSchema || { type: 'object', properties: {} },
    };
  });
}

/**
 * Builds the provider-specific URL, HTTP headers, and JSON body for any supported wire protocol.
 *
 * @param {object} profile
 * @param {object} request
 * @returns {{ url: string, method: string, headers: Record<string, string>, body: object, bodyText: string, provider: string }}
 */
export function buildProviderRequest(
  profile = {},
  {
    messages = [],
    system = '',
    tools = [],
    temperature,
    maxTokens,
    stream = false,
    input,
    store,
    responseSchema,
    jsonSchema,
    response_format: responseFormatInput,
    previousInteractionId,
    previous_interaction_id: previousInteractionIdSnake,
    model: requestedModelRaw,
  } = {}
) {
  const provider = (profile.provider || 'openai').toLowerCase();
  if (!PROVIDERS.includes(provider)) {
    throw new LlmProviderError(`Unsupported LLM provider: ${provider}`, {
      status: 400,
      effectiveStatus: 400,
      code: 'UNSUPPORTED_PROVIDER',
      isHardFailure: true,
      isSoftFailure: false,
      provider,
    });
  }

  const rawMessages = Array.isArray(messages) ? messages : [];
  const extractedSystems = [];
  if (system && typeof system === 'string' && system.trim()) {
    extractedSystems.push(system.trim());
  }
  const nonSystemMessages = [];
  for (const m of rawMessages) {
    if (!m) continue;
    if (m.role === 'system') {
      if (typeof m.content === 'string' && m.content.trim()) {
        extractedSystems.push(m.content.trim());
      }
    } else {
      nonSystemMessages.push({ role: m.role || 'user', content: m.content ?? '' });
    }
  }
  const combinedSystem = extractedSystems.join('\n\n');
  const resolvedMaxTokens = maxTokens ?? profile.maxOutputTokens ?? profile.maxTokens;

  if (provider === 'anthropic') {
    const base = (profile.baseUrl || 'https://api.anthropic.com').replace(/\/+$/, '');
    const url = base.endsWith('/v1/messages')
      ? base
      : base.endsWith('/v1')
        ? `${base}/messages`
        : `${base}/v1/messages`;

    const headers = {
      'Content-Type': 'application/json',
      'x-api-key': profile.apiKey || '',
      'anthropic-version': profile.anthropicVersion || '2023-06-01',
      ...(profile.headers || {}),
    };

    const body = {
      model: profile.model || 'claude-sonnet-4-5',
      max_tokens: resolvedMaxTokens || 4096,
      messages: nonSystemMessages.length > 0 ? nonSystemMessages : [{ role: 'user', content: '' }],
      stream: Boolean(stream),
    };
    if (combinedSystem) {
      body.system = combinedSystem;
    }
    if (Array.isArray(tools) && tools.length > 0) {
      body.tools = normalizeAnthropicTools(tools);
    }
    if (temperature !== undefined) {
      body.temperature = temperature;
    }

    return {
      url,
      method: 'POST',
      headers,
      body,
      bodyText: JSON.stringify(body),
      provider,
    };
  }

  if (provider === 'gemini') {
    const requestedGeminiModel =
      typeof requestedModelRaw === 'string' && /^gemini-/i.test(requestedModelRaw.trim())
        ? requestedModelRaw.trim()
        : '';
    const { model, substitutedFrom } = resolveGeminiModel(requestedGeminiModel || profile.model);
    const base = (profile.baseUrl || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/+$/, '');
    let url;
    if (/\/interactions$/i.test(base)) {
      url = base;
    } else if (/\/v1(?:beta|alpha)?$/i.test(base)) {
      url = `${base}/interactions`;
    } else {
      url = `${base}/v1beta/interactions`;
    }

    // API key goes in a header only; never in the URL query string (avoids leaking into logs).
    const headers = {
      'Content-Type': 'application/json',
      'x-goog-api-key': profile.apiKey || '',
      ...(profile.headers || {}),
    };

    const body = {
      model,
      input: buildGeminiInteractionsInput(nonSystemMessages, input),
      store: store === true,
    };
    if (combinedSystem) {
      body.system_instruction = combinedSystem;
    }
    const generationConfig = {
      ...(resolvedMaxTokens ? { max_output_tokens: resolvedMaxTokens } : {}),
      ...(temperature !== undefined ? { temperature } : {}),
    };
    if (Object.keys(generationConfig).length > 0) {
      body.generation_config = generationConfig;
    }
    if (Array.isArray(tools) && tools.length > 0) {
      body.tools = normalizeGeminiTools(tools);
    }

    const rawSchema = responseSchema || jsonSchema;
    if (responseFormatInput && typeof responseFormatInput === 'object') {
      body.response_format = {
        ...responseFormatInput,
        ...(responseFormatInput.schema
          ? { schema: sanitizeGeminiSchema(responseFormatInput.schema) }
          : {}),
      };
    } else if (rawSchema && typeof rawSchema === 'object') {
      body.response_format = {
        type: 'text',
        mime_type: 'application/json',
        schema: sanitizeGeminiSchema(rawSchema),
      };
    }

    const prevId = previousInteractionId || previousInteractionIdSnake;
    if (typeof prevId === 'string' && prevId.trim()) {
      body.previous_interaction_id = prevId.trim();
    }
    if (stream === true) {
      body.stream = true;
    }

    return {
      url,
      method: 'POST',
      headers,
      body,
      bodyText: JSON.stringify(body),
      provider,
      ...(substitutedFrom ? { substitutedFrom } : {}),
    };
  }

  if (provider === 'openai-responses') {
    const base = (profile.baseUrl || 'https://api.openai.com').replace(/\/+$/, '');
    const url = base.endsWith('/v1/responses') || base.endsWith('/responses')
      ? base
      : base.endsWith('/v1')
        ? `${base}/responses`
        : `${base}/v1/responses`;

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${profile.apiKey || ''}`,
      ...(profile.headers || {}),
    };

    const body = {
      model: profile.model || 'gpt-4o',
      input: nonSystemMessages.map((m) => ({
        role: m.role,
        content: m.content,
      })),
      stream: Boolean(stream),
    };
    if (combinedSystem) {
      body.instructions = combinedSystem;
    }
    if (Array.isArray(tools) && tools.length > 0) {
      body.tools = normalizeOpenAiResponsesTools(tools);
    }
    if (resolvedMaxTokens !== undefined) {
      body.max_output_tokens = resolvedMaxTokens;
    }
    if (temperature !== undefined) {
      body.temperature = temperature;
    }

    return {
      url,
      method: 'POST',
      headers,
      body,
      bodyText: JSON.stringify(body),
      provider,
    };
  }

  if (provider === 'ollama') {
    const base = (profile.baseUrl || 'http://127.0.0.1:11434').replace(/\/+$/, '');
    let url;
    if (base.endsWith('/v1/chat/completions') || base.endsWith('/api/chat')) {
      url = base;
    } else if (base.endsWith('/v1')) {
      url = `${base}/chat/completions`;
    } else if (base.endsWith('/api')) {
      url = `${base}/chat`;
    } else {
      url = `${base}/v1/chat/completions`;
    }

    // Never leak cloud API keys to local Ollama servers: default to placeholder 'ollama' when unset
    const bearerToken =
      profile.apiKey && typeof profile.apiKey === 'string' && profile.apiKey.trim()
        ? profile.apiKey.trim()
        : 'ollama';

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bearerToken}`,
      ...(profile.headers || {}),
    };

    const wireMessages = [];
    if (combinedSystem) {
      wireMessages.push({ role: 'system', content: combinedSystem });
    }
    wireMessages.push(...nonSystemMessages);

    const body = {
      model: profile.model || 'llama3.1',
      messages: wireMessages,
      stream: Boolean(stream),
    };
    if (Array.isArray(tools) && tools.length > 0) {
      body.tools = normalizeOpenAiTools(tools);
    }
    if (resolvedMaxTokens !== undefined) {
      body.max_tokens = resolvedMaxTokens;
    }
    if (temperature !== undefined) {
      body.temperature = temperature;
    }

    return {
      url,
      method: 'POST',
      headers,
      body,
      bodyText: JSON.stringify(body),
      provider,
    };
  }

  // Default: 'openai' (/v1/chat/completions)
  const base = (profile.baseUrl || 'https://api.openai.com').replace(/\/+$/, '');
  const url = base.endsWith('/chat/completions')
    ? base
    : base.endsWith('/v1')
      ? `${base}/chat/completions`
      : `${base}/v1/chat/completions`;

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${profile.apiKey || ''}`,
    ...(profile.headers || {}),
  };

  const wireMessages = [];
  if (combinedSystem) {
    wireMessages.push({ role: 'system', content: combinedSystem });
  }
  wireMessages.push(...nonSystemMessages);

  const body = {
    model: profile.model || 'gpt-4o',
    messages: wireMessages,
    stream: Boolean(stream),
  };
  if (Array.isArray(tools) && tools.length > 0) {
    body.tools = normalizeOpenAiTools(tools);
  }
  if (resolvedMaxTokens !== undefined) {
    const tokenField = profile.maxTokensField || 'max_tokens';
    body[tokenField] = resolvedMaxTokens;
  }
  if (temperature !== undefined) {
    body.temperature = temperature;
  }

  return {
    url,
    method: 'POST',
    headers,
    body,
    bodyText: JSON.stringify(body),
    provider,
  };
}

/**
 * Normalizes raw provider JSON payload into a unified completion result.
 *
 * @param {string} provider
 * @param {object|string} rawJson
 * @returns {{ text: string, toolCalls: Array<{ id: string, name: string, arguments: object }>, usage: { inputTokens: number, outputTokens: number, totalTokens: number }, model: string, provider: string, finishReason: string }}
 */
export function parseProviderResponse(provider, rawJson) {
  const normProvider = (provider || 'openai').toLowerCase();
  const raw = typeof rawJson === 'string' ? safeJsonParse(rawJson, {}) : rawJson || {};

  if (normProvider === 'anthropic') {
    const contentBlocks = Array.isArray(raw.content) ? raw.content : [];
    const textParts = [];
    const toolCalls = [];

    for (const block of contentBlocks) {
      if (!block) continue;
      if (block.type === 'text' && typeof block.text === 'string') {
        textParts.push(block.text);
      } else if (block.type === 'tool_use') {
        toolCalls.push({
          id: block.id || `tool_${toolCalls.length + 1}`,
          name: block.name || '',
          arguments: safeJsonParse(block.input, {}),
        });
      }
    }

    const inputTokens = Number(raw.usage?.input_tokens ?? raw.usage?.inputTokens ?? 0);
    const outputTokens = Number(raw.usage?.output_tokens ?? raw.usage?.outputTokens ?? 0);
    const totalTokens = Number(raw.usage?.total_tokens ?? inputTokens + outputTokens);

    return {
      text: textParts.join(''),
      toolCalls,
      usage: { inputTokens, outputTokens, totalTokens },
      model: raw.model || '',
      provider: normProvider,
      finishReason: raw.stop_reason || raw.finishReason || 'end_turn',
    };
  }

  if (normProvider === 'gemini') {
    const hasInteractionShape =
      Array.isArray(raw.steps) ||
      typeof raw.output_text === 'string' ||
      (raw.usage && typeof raw.usage === 'object') ||
      (typeof raw.id === 'string' && !Array.isArray(raw.candidates));

    if (hasInteractionShape || !Array.isArray(raw.candidates)) {
      const steps = Array.isArray(raw.steps) ? raw.steps : [];
      let turnStartIdx = 0;
      for (let i = steps.length - 1; i >= 0; i--) {
        if (steps[i]?.type === 'user_input') {
          turnStartIdx = i + 1;
          break;
        }
      }

      const textParts = [];
      const toolCalls = [];
      for (let i = turnStartIdx; i < steps.length; i++) {
        const step = steps[i];
        if (!step) continue;
        if (step.type === 'model_output' && Array.isArray(step.content)) {
          for (const block of step.content) {
            if (!block) continue;
            if ((block.type === 'text' || block.type === undefined) && typeof block.text === 'string') {
              textParts.push(block.text);
            }
          }
        } else if (step.type === 'function_call') {
          toolCalls.push({
            id: step.id || step.call_id || `call_${toolCalls.length + 1}`,
            name: step.name || '',
            arguments: safeJsonParse(step.arguments ?? step.args, {}),
          });
        }
      }

      const text =
        typeof raw.output_text === 'string' && raw.output_text.length > 0
          ? raw.output_text
          : textParts.join('');
      const u = raw.usage || {};
      const inputTokens = Number(u.total_input_tokens ?? u.input_tokens ?? u.initial_input_tokens ?? u.inputTokens ?? 0);
      const outputTokens = Number(u.total_output_tokens ?? u.output_tokens ?? u.outputTokens ?? 0);
      const totalTokens = Number(u.total_tokens ?? u.totalTokens ?? inputTokens + outputTokens);
      const finishReason = raw.status || raw.finishReason || 'completed';

      return {
        text,
        toolCalls,
        usage: { inputTokens, outputTokens, totalTokens },
        model: raw.model || raw.modelVersion || '',
        provider: normProvider,
        finishReason,
        stopReason: toolCalls.length > 0 ? 'tool_use' : finishReason,
        ...(raw.id ? { interactionId: raw.id } : {}),
        raw,
      };
    }

    // Legacy generateContent mock fixture backwards compatibility
    const candidate = Array.isArray(raw.candidates) ? raw.candidates[0] : null;
    const parts = Array.isArray(candidate?.content?.parts) ? candidate.content.parts : [];
    const textParts = [];
    const toolCalls = [];
    for (const part of parts) {
      if (!part) continue;
      if (typeof part.text === 'string' && !part.thought) {
        textParts.push(part.text);
      } else if (part.functionCall) {
        toolCalls.push({
          id: part.functionCall.id || `call_${toolCalls.length + 1}`,
          name: part.functionCall.name || '',
          arguments: safeJsonParse(part.functionCall.args, {}),
        });
      }
    }
    const um = raw.usageMetadata || {};
    const inputTokens = Number(um.promptTokenCount ?? 0);
    const outputTokens = Number(um.candidatesTokenCount ?? 0);
    const totalTokens = Number(um.totalTokenCount ?? inputTokens + outputTokens);
    const finishReason = candidate?.finishReason || 'STOP';
    return {
      text: textParts.join(''),
      toolCalls,
      usage: { inputTokens, outputTokens, totalTokens },
      model: raw.modelVersion || raw.model || '',
      provider: normProvider,
      finishReason,
      stopReason: toolCalls.length > 0 ? 'tool_use' : finishReason,
      raw,
    };
  }

  if (normProvider === 'openai-responses') {
    const textParts = [];
    const toolCalls = [];

    if (typeof raw.output_text === 'string' && raw.output_text) {
      textParts.push(raw.output_text);
    }

    const outputItems = Array.isArray(raw.output) ? raw.output : [];
    for (const item of outputItems) {
      if (!item) continue;
      if (item.type === 'message' && Array.isArray(item.content)) {
        for (const c of item.content) {
          if (
            (c.type === 'output_text' || c.type === 'text') &&
            typeof c.text === 'string' &&
            textParts.length === 0
          ) {
            textParts.push(c.text);
          }
        }
      } else if (
        (item.type === 'output_text' || item.type === 'text') &&
        typeof item.text === 'string' &&
        textParts.length === 0
      ) {
        textParts.push(item.text);
      } else if (item.type === 'function_call' || item.type === 'tool_call') {
        toolCalls.push({
          id: item.call_id || item.id || `call_${toolCalls.length + 1}`,
          name: item.name || item.function?.name || '',
          arguments: safeJsonParse(item.arguments ?? item.function?.arguments, {}),
        });
      }
    }

    const inputTokens = Number(raw.usage?.input_tokens ?? raw.usage?.prompt_tokens ?? 0);
    const outputTokens = Number(raw.usage?.output_tokens ?? raw.usage?.completion_tokens ?? 0);
    const totalTokens = Number(raw.usage?.total_tokens ?? inputTokens + outputTokens);

    return {
      text: textParts.join(''),
      toolCalls,
      usage: { inputTokens, outputTokens, totalTokens },
      model: raw.model || '',
      provider: normProvider,
      finishReason: raw.status || raw.finish_reason || 'completed',
    };
  }

  // 'openai' and 'ollama' (/v1/chat/completions or /api/chat)
  const choice = Array.isArray(raw.choices) ? raw.choices[0] : null;
  const msg = choice?.message || raw.message || {};

  let text = '';
  if (typeof msg.content === 'string') {
    text = msg.content;
  } else if (Array.isArray(msg.content)) {
    text = msg.content.map((c) => (typeof c === 'string' ? c : c?.text || '')).join('');
  } else if (typeof raw.response === 'string') {
    text = raw.response;
  }

  const rawToolCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
  const toolCalls = rawToolCalls.map((tc, idx) => ({
    id: tc.id || `call_${idx + 1}`,
    name: tc.function?.name || tc.name || '',
    arguments: safeJsonParse(tc.function?.arguments ?? tc.arguments, {}),
  }));

  const inputTokens = Number(
    raw.usage?.prompt_tokens ??
      raw.usage?.input_tokens ??
      raw.usage?.inputTokens ??
      raw.prompt_eval_count ??
      0
  );
  const outputTokens = Number(
    raw.usage?.completion_tokens ??
      raw.usage?.output_tokens ??
      raw.usage?.outputTokens ??
      raw.eval_count ??
      0
  );
  const totalTokens = Number(raw.usage?.total_tokens ?? inputTokens + outputTokens);

  return {
    text,
    toolCalls,
    usage: { inputTokens, outputTokens, totalTokens },
    model: raw.model || '',
    provider: normProvider,
    finishReason: choice?.finish_reason || raw.done_reason || 'stop',
  };
}

export const MAX_LLM_RESPONSE_BYTES = 2 * 1024 * 1024;

async function readResponseBodyWithLimit(res, signal, maxBytes = MAX_LLM_RESPONSE_BYTES) {
  if (signal?.aborted) {
    const err = new Error('The operation was aborted');
    err.name = 'AbortError';
    throw err;
  }

  const readUnbounded = async () => {
    if (res?.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let totalBytes = 0;
      let out = '';
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            totalBytes += value.byteLength ?? value.length ?? 0;
            if (totalBytes > maxBytes) {
              try { await reader.cancel(); } catch {}
              const err = new Error(`LLM response body exceeded ${maxBytes} bytes limit`);
              err.code = 'RESPONSE_TOO_LARGE';
              throw err;
            }
            out += decoder.decode(value, { stream: true });
          }
        }
        out += decoder.decode();
        return out;
      } finally {
        try { reader.releaseLock(); } catch {}
      }
    }

    let text = '';
    if (typeof res?.text === 'function') {
      text = String((await res.text()) ?? '');
    } else if (typeof res?.json === 'function') {
      const j = await res.json();
      text = JSON.stringify(j);
    } else if (res?.body !== undefined) {
      text = typeof res.body === 'string' ? res.body : JSON.stringify(res.body);
    }

    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      const err = new Error(`LLM response body exceeded ${maxBytes} bytes limit`);
      err.code = 'RESPONSE_TOO_LARGE';
      throw err;
    }
    return text;
  };

  if (!signal || typeof signal.addEventListener !== 'function') {
    return await readUnbounded();
  }

  let onAbort;
  const abortPromise = new Promise((_, reject) => {
    onAbort = () => {
      const err = new Error('The operation was aborted');
      err.name = 'AbortError';
      reject(err);
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });

  try {
    return await Promise.race([readUnbounded(), abortPromise]);
  } finally {
    if (onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

function createGoogleGenAIClient(profile = {}, timeoutMs = 60000) {
  const apiKey = typeof profile?.apiKey === 'string' ? profile.apiKey.trim() : '';
  const envKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '';
  if (!apiKey && !envKey && !profile?.baseUrl) {
    throw new LlmProviderError('Missing Gemini API key', {
      status: 401,
      effectiveStatus: 401,
      code: 'MISSING_API_KEY',
      isHardFailure: true,
      isSoftFailure: false,
      provider: 'gemini',
    });
  }

  const sdkOpts = {};
  if (apiKey) sdkOpts.apiKey = apiKey;

  const httpOptions = {};
  if (profile?.baseUrl) {
    const trimmedBase = String(profile.baseUrl).trim().replace(/\/+$/, '');
    const verMatch = trimmedBase.match(/\/(v1(?:beta|alpha)?)$/i);
    if (verMatch) {
      const rootBase = trimmedBase.slice(0, -verMatch[0].length);
      if (rootBase) httpOptions.baseUrl = rootBase;
      sdkOpts.apiVersion = verMatch[1];
    } else if (trimmedBase) {
      httpOptions.baseUrl = trimmedBase;
    }
  }
  if (profile?.headers && typeof profile.headers === 'object') {
    httpOptions.headers = { ...profile.headers };
  }
  if (timeoutMs > 0) {
    httpOptions.timeout = timeoutMs;
  }
  if (Object.keys(httpOptions).length > 0) {
    sdkOpts.httpOptions = httpOptions;
  }

  return new GoogleGenAI(sdkOpts);
}

function normalizeGeminiSdkError(err, timedOut = false) {
  if (err instanceof LlmProviderError) return err;

  const isAbort =
    timedOut ||
    err?.name === 'AbortError' ||
    err?.name === 'RequestTimeoutError' ||
    err?.name === 'APIUserAbortError' ||
    err?.code === 'ABORT_ERR' ||
    err?.code === 20;

  if (isAbort) {
    return new LlmProviderError(err?.message || 'Gemini interaction request timed out', {
      status: 408,
      effectiveStatus: 408,
      code: 'ETIMEDOUT',
      isHardFailure: false,
      isSoftFailure: true,
      provider: 'gemini',
    });
  }

  const status = Number(err?.status ?? err?.statusCode ?? 0);
  const rawBody =
    typeof err?.body === 'string'
      ? err.body
      : err?.error
        ? JSON.stringify(err.error)
        : String(err?.message || '');

  if (status > 0) {
    const quotaExhausted = isQuotaExhaustedMessage(status, rawBody || err?.message || '');
    const effectiveStatus = quotaExhausted ? 402 : status;
    const parsedErr =
      (err?.error && typeof err.error === 'object' ? err.error : safeJsonParse(rawBody, null)) || {};
    const errObj = parsedErr.error || parsedErr;
    const code =
      (typeof errObj?.code === 'string' && errObj.code) ||
      (typeof errObj?.status === 'string' && errObj.status) ||
      (typeof errObj?.type === 'string' && errObj.type) ||
      (quotaExhausted ? 'insufficient_quota' : `HTTP_${status}`);
    const message =
      (typeof errObj?.message === 'string' && errObj.message) ||
      err?.message ||
      rawBody ||
      `Gemini API returned HTTP ${status}`;
    const retryAfterHeader =
      typeof err?.headers?.get === 'function'
        ? err.headers.get('retry-after')
        : err?.headers?.['retry-after'] ?? err?.headers?.['Retry-After'];

    return new LlmProviderError(message, {
      status,
      effectiveStatus,
      code,
      isHardFailure: HARD_FAILURE_STATUSES.has(effectiveStatus),
      isSoftFailure:
        !HARD_FAILURE_STATUSES.has(effectiveStatus) &&
        (SOFT_FAILURE_STATUSES.has(effectiveStatus) || effectiveStatus >= 500),
      retryAfterMs: parseRetryAfterMs(retryAfterHeader),
      provider: 'gemini',
      rawBody,
    });
  }

  return new LlmProviderError(err?.message || 'Gemini SDK transport failure', {
    status: 0,
    effectiveStatus: 503,
    code: err?.code || 'NETWORK_ERROR',
    isHardFailure: false,
    isSoftFailure: true,
    provider: 'gemini',
    rawBody,
  });
}

/**
 * Executes a Gemini completion using the official `@google/genai` SDK Interactions API
 * (`client.interactions.create`), enforcing request timeout and normalizing errors into `LlmProviderError`.
 *
 * @param {object} profile
 * @param {object} [request]
 * @param {object} [options]
 * @returns {Promise<{ text: string, toolCalls: Array<object>, usage: object, model: string, provider: string, finishReason: string, interactionId?: string }>}
 */
export async function callGeminiInteraction(
  profile = {},
  request = {},
  { timeoutMs = 60000, geminiClient = null } = {}
) {
  const built = buildProviderRequest({ ...profile, provider: 'gemini' }, request);
  const client = geminiClient || createGoogleGenAIClient(profile, timeoutMs);
  const controller = new AbortController();
  let timedOut = false;
  let timer = null;

  const sdkRequestOptions = {
    signal: controller.signal,
    ...(timeoutMs > 0 ? { timeout_ms: timeoutMs } : {}),
  };

  let interaction;
  try {
    const callPromise = client.interactions.create(built.body, sdkRequestOptions);
    if (timeoutMs > 0) {
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
          const timeoutErr = new Error('Gemini interaction request timed out');
          timeoutErr.name = 'AbortError';
          reject(timeoutErr);
        }, timeoutMs);
      });
      interaction = await Promise.race([callPromise, timeoutPromise]);
    } else {
      interaction = await callPromise;
    }
  } catch (err) {
    throw normalizeGeminiSdkError(err, timedOut || controller.signal.aborted);
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (interaction && interaction.status === 'failed') {
    const firstErr = Array.isArray(interaction.errors) ? interaction.errors[0] : null;
    const msg = firstErr?.message || 'Gemini interaction failed';
    const code = firstErr?.code || 'INTERACTION_FAILED';
    throw new LlmProviderError(msg, {
      status: 502,
      effectiveStatus: 502,
      code: String(code),
      isHardFailure: false,
      isSoftFailure: true,
      provider: 'gemini',
      rawBody: JSON.stringify(interaction),
    });
  }

  const normalized = parseProviderResponse('gemini', interaction || {});
  if (!normalized.model) {
    normalized.model = built.body.model || profile?.model || GEMINI_MODELS.default;
  }
  if (built.substitutedFrom) {
    normalized.substitutedFrom = built.substitutedFrom;
  }
  return normalized;
}

/**
 * Executes a completion request against the given provider profile.
 * For `gemini`, defaults to the official `@google/genai` SDK (`client.interactions.create`) unless
 * a custom `fetcher` mock or `profile.useHttpTransport === true` is provided.
 * Throws `LlmProviderError` on non-2xx responses or transport timeouts.
 *
 * @param {object} profile
 * @param {object} request
 * @param {object} [options]
 * @returns {Promise<{ text: string, toolCalls: Array<object>, usage: object, model: string, provider: string, finishReason: string }>}
 */
export async function callProvider(
  profile,
  request = {},
  {
    fetcher = globalThis.fetch,
    timeoutMs = 60000,
    maxResponseBytes = MAX_LLM_RESPONSE_BYTES,
    geminiClient = null,
  } = {}
) {
  const built = buildProviderRequest(profile, request);
  const hasCustomFetcher = typeof fetcher === 'function' && fetcher !== globalThis.fetch;

  if (built.provider === 'gemini' && !profile?.useHttpTransport && (geminiClient || !hasCustomFetcher)) {
    return await callGeminiInteraction(profile, request, { timeoutMs, geminiClient });
  }

  const controller = new AbortController();
  const timer = timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null;

  let res;
  let bodyText = '';
  try {
    res = await fetcher(built.url, {
      method: built.method,
      headers: built.headers,
      body: built.bodyText,
      signal: controller.signal,
    });
    bodyText = await readResponseBodyWithLimit(res, controller.signal, maxResponseBytes);
  } catch (err) {
    if (err instanceof LlmProviderError) throw err;
    if (err?.code === 'RESPONSE_TOO_LARGE') {
      throw new LlmProviderError(err.message, {
        status: 502,
        effectiveStatus: 502,
        code: 'RESPONSE_TOO_LARGE',
        isHardFailure: false,
        isSoftFailure: true,
        provider: built.provider,
      });
    }
    const isAbort =
      controller.signal.aborted ||
      err?.name === 'AbortError' ||
      err?.code === 'ABORT_ERR' ||
      err?.code === 20;
    const status = isAbort ? 408 : 0;
    throw new LlmProviderError(err?.message || (isAbort ? 'LLM request timed out' : 'LLM transport failure'), {
      status,
      effectiveStatus: isAbort ? 408 : 503,
      code: isAbort ? 'ETIMEDOUT' : err?.code || 'NETWORK_ERROR',
      isHardFailure: false,
      isSoftFailure: true,
      provider: built.provider,
    });
  } finally {
    if (timer) clearTimeout(timer);
  }

  const status = Number(res.status ?? (res.ok ? 200 : 500));
  const ok = res.ok !== undefined ? Boolean(res.ok) : status >= 200 && status < 300;

  if (!ok) {
    const quotaExhausted = isQuotaExhaustedMessage(status, bodyText);
    const effectiveStatus = quotaExhausted ? 402 : status;
    const parsedErr = safeJsonParse(bodyText, null);
    const errObj = parsedErr?.error || parsedErr;
    const code =
      (typeof errObj?.code === 'string' && errObj.code) ||
      (typeof errObj?.type === 'string' && errObj.type) ||
      (quotaExhausted ? 'insufficient_quota' : `HTTP_${status}`);
    const message =
      (typeof errObj?.message === 'string' && errObj.message) ||
      bodyText ||
      `LLM provider returned HTTP ${status}`;
    const retryAfterHeader =
      typeof res.headers?.get === 'function'
        ? res.headers.get('retry-after')
        : res.headers?.['retry-after'] ?? res.headers?.['Retry-After'];

    throw new LlmProviderError(message, {
      status,
      effectiveStatus,
      code,
      isHardFailure: HARD_FAILURE_STATUSES.has(effectiveStatus),
      isSoftFailure:
        !HARD_FAILURE_STATUSES.has(effectiveStatus) &&
        (SOFT_FAILURE_STATUSES.has(effectiveStatus) || effectiveStatus >= 500),
      retryAfterMs: parseRetryAfterMs(retryAfterHeader),
      provider: built.provider,
      rawBody: bodyText,
    });
  }

  const parsedJson = safeJsonParse(bodyText, {});
  const normalized = parseProviderResponse(built.provider, parsedJson);
  if (!normalized.model) {
    normalized.model = built.body?.model || profile.model || '';
  }
  if (built.substitutedFrom) {
    normalized.substitutedFrom = built.substitutedFrom;
  }
  return normalized;
}

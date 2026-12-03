import fs from 'node:fs';
import path from 'node:path';
import { resolveTargetUrl } from './cve-utils.js';
import {
  getHeader,
  extractVerbatimSnippet,
  isSoft404Response,
  verifyFindingBeforeReport
} from './check-verify.js';

export const MAX_TEMPLATE_FILE_BYTES = 256 * 1024;
export const MAX_REGEX_PATTERN_LEN = 512;
const MAX_MATCHER_CORPUS_BYTES = 65536;
const MAX_DSL_EXPR_LEN = 1024;
const MAX_DSL_DEPTH = 32;

const VALID_TEMPLATE_ID_RE = /^[a-zA-Z0-9._-]{2,80}$/;
const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'NONE']);
const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);
const VALID_MATCHER_TYPES = new Set(['status', 'word', 'regex', 'header', 'dsl']);
const VALID_MATCHER_PARTS = new Set(['body', 'header', 'all', 'response']);
const VALID_EXTRACTOR_TYPES = new Set(['regex', 'kval']);

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Dangerous Nuclei / non-HTTP execution keys that MUST fail-closed with TemplateValidationError (400).
 */
export const DANGEROUS_TEMPLATE_KEYS = Object.freeze([
  'code',
  'file',
  'javascript',
  'headless',
  'workflow',
  'workflows',
  'network',
  'tcp',
  'dns',
  'ssl',
  'websocket',
  'exec',
  'shell',
  'flow'
]);
const DANGEROUS_TEMPLATE_KEYS_SET = new Set(DANGEROUS_TEMPLATE_KEYS);

const ALLOWED_DSL_FUNCTIONS = new Set([
  'contains',
  'contains_all',
  'contains_any',
  'len',
  'tolower',
  'toupper'
]);

const ALLOWED_DSL_VARS = new Set([
  'status_code',
  'body',
  'header',
  'all_headers',
  'all',
  'content_length'
]);

export class TemplateValidationError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = 'TemplateValidationError';
    this.statusCode = statusCode;
  }
}

function assertSafePropertyKey(key, context = 'template') {
  if (FORBIDDEN_PROTO_KEYS.has(String(key))) {
    throw new TemplateValidationError(
      `Forbidden prototype-pollution key "${key}" detected in ${context}`,
      400
    );
  }
}

function assignSafeProperty(target, key, value) {
  assertSafePropertyKey(key);
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true
  });
}

function assertNoPrototypePollution(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  const proto = Object.getPrototypeOf(value);
  if (Array.isArray(value)) {
    if (proto !== Array.prototype) {
      throw new TemplateValidationError('Template array has tampered prototype', 400);
    }
    for (let i = 0; i < value.length; i++) {
      assertNoPrototypePollution(value[i], seen);
    }
    return;
  }

  if (proto !== Object.prototype && proto !== null) {
    throw new TemplateValidationError('Template object has forbidden prototype chain', 400);
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    assertSafePropertyKey(key);
    assertNoPrototypePollution(value[key], seen);
  }
}

const MAX_BRACE_QUANTIFIER_BOUND = 10000;
const CS_ALL = Object.freeze({ all: true, negated: false, ranges: [] });
const CS_EMPTY = Object.freeze({ all: false, negated: false, ranges: [] });
const DIGIT_RANGES = Object.freeze([[48, 57]]);
const WORD_RANGES = Object.freeze([[48, 57], [65, 90], [95, 95], [97, 122]]);
const SPACE_RANGES = Object.freeze([[9, 13], [32, 32], [160, 160], [0x2000, 0x200b], [0x2028, 0x2029], [0x3000, 0x3000]]);

function mergeRanges(ranges) {
  if (ranges.length <= 1) return ranges;
  const sorted = [...ranges].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [sorted[0].slice()];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i];
    const last = merged[merged.length - 1];
    if (s <= last[1] + 1) {
      if (e > last[1]) last[1] = e;
    } else {
      merged.push([s, e]);
    }
  }
  return merged;
}

function isEmptyCharSet(cs) {
  return !cs || (!cs.all && !cs.negated && cs.ranges.length === 0);
}

function isContainedInRanges(subRanges, supRanges) {
  for (const [s, e] of subRanges) {
    let cursor = s;
    for (const [ss, se] of supRanges) {
      if (se < cursor) continue;
      if (ss > cursor) return false;
      if (se >= e) {
        cursor = e + 1;
        break;
      }
      cursor = se + 1;
    }
    if (cursor <= e) return false;
  }
  return true;
}

function charSetsOverlap(a, b) {
  if (isEmptyCharSet(a) || isEmptyCharSet(b)) return false;
  if (a.all || b.all) return true;
  if (a.negated && b.negated) return true;
  if (a.negated) return !isContainedInRanges(b.ranges, a.ranges);
  if (b.negated) return !isContainedInRanges(a.ranges, b.ranges);
  for (const [s1, e1] of a.ranges) {
    for (const [s2, e2] of b.ranges) {
      if (s1 <= e2 && s2 <= e1) return true;
    }
  }
  return false;
}

function unionCharSets(a, b) {
  if (isEmptyCharSet(a)) return b || CS_EMPTY;
  if (isEmptyCharSet(b)) return a || CS_EMPTY;
  if (a.all || b.all) return CS_ALL;
  if (a.negated || b.negated) return CS_ALL;
  return { all: false, negated: false, ranges: mergeRanges([...a.ranges, ...b.ranges]) };
}

function emptyActiveQuantifiers() {
  return { all: false, posRanges: [], negs: [] };
}

function addActiveQuantifier(state, cs) {
  if (isEmptyCharSet(cs)) return state;
  if (state.all || cs.all) return { all: true, posRanges: [], negs: [] };
  if (cs.negated) {
    if (state.negs.length >= 8) return { all: true, posRanges: [], negs: [] };
    return { all: false, posRanges: state.posRanges, negs: [...state.negs, cs] };
  }
  return {
    all: false,
    posRanges: mergeRanges([...state.posRanges, ...cs.ranges]),
    negs: state.negs
  };
}

function overlapsActiveQuantifier(state, cs) {
  if (isEmptyCharSet(cs)) return false;
  if (state.all) return true;
  if (state.posRanges.length > 0 && charSetsOverlap({ all: false, negated: false, ranges: state.posRanges }, cs)) {
    return true;
  }
  for (const neg of state.negs) {
    if (charSetsOverlap(neg, cs)) return true;
  }
  return false;
}

const MAX_VAR_QUANTIFIER_CHAIN = 4;

function isTrackableQuantifier(q) {
  if (!q) return false;
  if (q.isUnbounded || q.isExcessive) return true;
  return q.max > q.min && (q.max >= 5 || (q.max - q.min) >= 2);
}

function isVariableQuantifier(q) {
  if (!q) return false;
  return q.isUnbounded || q.isExcessive || q.max > q.min;
}

function emptyActiveState() {
  return {
    heavy: emptyActiveQuantifiers(),
    varBuckets: [emptyActiveQuantifiers(), emptyActiveQuantifiers(), emptyActiveQuantifiers()]
  };
}

function getMaxOverlapVarDepth(state, cs) {
  for (let d = MAX_VAR_QUANTIFIER_CHAIN - 1; d >= 1; d--) {
    if (overlapsActiveQuantifier(state.varBuckets[d - 1], cs)) {
      return d;
    }
  }
  return 0;
}

function addVarBucketEntry(varBuckets, depth, cs) {
  const idx = depth - 1;
  if (idx < 0 || idx >= varBuckets.length) return varBuckets;
  const next = varBuckets.slice();
  next[idx] = addActiveQuantifier(next[idx], cs);
  return next;
}

function singleVarBucket(depth, cs) {
  const next = [emptyActiveQuantifiers(), emptyActiveQuantifiers(), emptyActiveQuantifiers()];
  const idx = depth - 1;
  if (idx >= 0 && idx < next.length) {
    next[idx] = addActiveQuantifier(next[idx], cs);
  }
  return next;
}

function unionActiveState(a, b) {
  return {
    heavy: unionActiveQuantifiers(a.heavy, b.heavy),
    varBuckets: a.varBuckets.map((bucket, idx) => unionActiveQuantifiers(bucket, b.varBuckets[idx]))
  };
}

function stepQuantifiedActiveState(entryState, fallbackState, charSet, q, isMandatory) {
  const isHeavy = isTrackableQuantifier(q);
  if (isHeavy && overlapsActiveQuantifier(entryState.heavy, charSet)) {
    return null;
  }
  const newVarDepth = getMaxOverlapVarDepth(entryState, charSet) + 1;
  if (newVarDepth >= MAX_VAR_QUANTIFIER_CHAIN) {
    return null;
  }

  if (isMandatory) {
    const nextHeavy = isHeavy
      ? addActiveQuantifier(emptyActiveQuantifiers(), charSet)
      : (overlapsActiveQuantifier(entryState.heavy, charSet) ? entryState.heavy : emptyActiveQuantifiers());
    return {
      heavy: nextHeavy,
      varBuckets: singleVarBucket(newVarDepth, charSet)
    };
  }

  return {
    heavy: isHeavy ? addActiveQuantifier(fallbackState.heavy, charSet) : fallbackState.heavy,
    varBuckets: addVarBucketEntry(fallbackState.varBuckets, newVarDepth, charSet)
  };
}

function foldRangesCaseInsensitive(ranges) {
  if (!ranges || ranges.length === 0) return ranges;
  const out = [];
  for (const [s, e] of ranges) {
    out.push([s, e]);
    const us = Math.max(s, 65);
    const ue = Math.min(e, 90);
    if (us <= ue) out.push([us + 32, ue + 32]);
    const ls = Math.max(s, 97);
    const le = Math.min(e, 122);
    if (ls <= le) out.push([ls - 32, le - 32]);
  }
  return mergeRanges(out);
}

function foldCharSetCase(cs, caseInsensitive) {
  if (!caseInsensitive || isEmptyCharSet(cs) || cs.all) return cs;
  return {
    all: false,
    negated: cs.negated,
    ranges: foldRangesCaseInsensitive(cs.ranges)
  };
}

function parseInlineCaseInsensitiveFlag(flagStr, currentFlag) {
  if (typeof flagStr !== 'string' || !/^[imsux-]+$/i.test(flagStr)) return null;
  const dashIdx = flagStr.indexOf('-');
  const enablePart = dashIdx === -1 ? flagStr : flagStr.slice(0, dashIdx);
  const disablePart = dashIdx === -1 ? '' : flagStr.slice(dashIdx + 1);
  if (disablePart.includes('i')) return false;
  if (enablePart.includes('i')) return true;
  return currentFlag;
}

function unionActiveQuantifiers(a, b) {
  if (a.all || b.all) return { all: true, posRanges: [], negs: [] };
  const negs = [...a.negs, ...b.negs];
  if (negs.length >= 8) return { all: true, posRanges: [], negs: [] };
  return {
    all: false,
    posRanges: mergeRanges([...a.posRanges, ...b.posRanges]),
    negs
  };
}

function parseQuantifierAt(str, idx) {
  if (idx >= str.length) return null;
  const ch = str[idx];
  if (ch === '+' || ch === '*' || ch === '?') {
    const hasLazy = str[idx + 1] === '?';
    return {
      len: hasLazy ? 2 : 1,
      min: ch === '+' ? 1 : 0,
      max: ch === '?' ? 1 : Infinity,
      isUnbounded: ch !== '?',
      isMultiplier: ch !== '?',
      isExcessive: false
    };
  }
  if (ch === '{') {
    const match = str.slice(idx).match(/^\{(\d+)(?:,(\d*))?\}/);
    if (!match) return null;
    const min = Number(match[1]);
    const hasComma = match[0].includes(',');
    const max = !hasComma ? min : (match[2] === '' ? Infinity : Number(match[2]));
    const hasLazy = str[idx + match[0].length] === '?';
    return {
      len: match[0].length + (hasLazy ? 1 : 0),
      min,
      max,
      isUnbounded: max === Infinity,
      isMultiplier: max > 1,
      isExcessive: min > MAX_BRACE_QUANTIFIER_BOUND || (Number.isFinite(max) && max > MAX_BRACE_QUANTIFIER_BOUND)
    };
  }
  return null;
}

function parseEscapedItem(str, idx, { inCharClass = false } = {}) {
  if (idx + 1 >= str.length) {
    return { kind: 'literal', codePoint: 92, charSet: { all: false, negated: false, ranges: [[92, 92]] }, endIdx: idx };
  }
  const next = str[idx + 1];
  if (!inCharClass && (next === 'b' || next === 'B')) {
    return { kind: 'assertion', charSet: CS_EMPTY, endIdx: idx + 1 };
  }
  if (inCharClass && next === 'b') {
    return { kind: 'literal', codePoint: 8, charSet: { all: false, negated: false, ranges: [[8, 8]] }, endIdx: idx + 1 };
  }
  if (next === 'd') return { kind: 'class', charSet: { all: false, negated: false, ranges: DIGIT_RANGES }, endIdx: idx + 1 };
  if (next === 'D') return { kind: 'class', charSet: { all: false, negated: true, ranges: DIGIT_RANGES }, endIdx: idx + 1 };
  if (next === 'w') return { kind: 'class', charSet: { all: false, negated: false, ranges: WORD_RANGES }, endIdx: idx + 1 };
  if (next === 'W') return { kind: 'class', charSet: { all: false, negated: true, ranges: WORD_RANGES }, endIdx: idx + 1 };
  if (next === 's') return { kind: 'class', charSet: { all: false, negated: false, ranges: SPACE_RANGES }, endIdx: idx + 1 };
  if (next === 'S') return { kind: 'class', charSet: { all: false, negated: true, ranges: SPACE_RANGES }, endIdx: idx + 1 };

  const simpleControl = { n: 10, r: 13, t: 9, f: 12, v: 11 };
  if (Object.hasOwn(simpleControl, next)) {
    const cp = simpleControl[next];
    return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 1 };
  }
  if (next === '0' && !/^\d/.test(str[idx + 2] || '')) {
    return { kind: 'literal', codePoint: 0, charSet: { all: false, negated: false, ranges: [[0, 0]] }, endIdx: idx + 1 };
  }
  if (next === 'x') {
    const hex = str.slice(idx + 2, idx + 4);
    if (/^[0-9a-fA-F]{2}$/.test(hex)) {
      const cp = parseInt(hex, 16);
      return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 3 };
    }
  }
  if (next === 'u') {
    const braceHex = str.slice(idx + 2).match(/^\{([0-9a-fA-F]{1,6})\}/);
    if (braceHex) {
      const cp = parseInt(braceHex[1], 16);
      return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 1 + braceHex[0].length };
    }
    const hex4 = str.slice(idx + 2, idx + 6);
    if (/^[0-9a-fA-F]{4}$/.test(hex4)) {
      const cp = parseInt(hex4, 16);
      return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 5 };
    }
  }
  if (next === 'c' && /^[A-Za-z]$/.test(str[idx + 2] || '')) {
    const cp = str.charCodeAt(idx + 2) & 31;
    return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 2 };
  }
  if (!inCharClass && next >= '1' && next <= '9') {
    return { kind: 'class', charSet: CS_ALL, endIdx: idx + 1 };
  }
  if (!inCharClass && next === 'k' && str[idx + 2] === '<') {
    const gtIdx = str.indexOf('>', idx + 3);
    if (gtIdx !== -1) return { kind: 'class', charSet: CS_ALL, endIdx: gtIdx };
  }
  if ((next === 'p' || next === 'P') && str[idx + 2] === '{') {
    const braceEnd = str.indexOf('}', idx + 3);
    if (braceEnd !== -1) return { kind: 'class', charSet: CS_ALL, endIdx: braceEnd };
  }

  const cp = next.charCodeAt(0);
  return { kind: 'literal', codePoint: cp, charSet: { all: false, negated: false, ranges: [[cp, cp]] }, endIdx: idx + 1 };
}

function parseCharClass(str, startIdx, { caseInsensitive = false } = {}) {
  let i = startIdx + 1;
  let negated = false;
  if (str[i] === '^') {
    negated = true;
    i++;
  }
  const ranges = [];
  let all = false;
  let prevSingle = null;
  let pendingFrom = null;

  while (i < str.length) {
    const ch = str[i];
    if (ch === ']') break;
    if (ch === '\\') {
      const item = parseEscapedItem(str, i, { inCharClass: true });
      i = item.endIdx;
      if (item.kind === 'class') {
        if (item.charSet.negated) {
          all = true;
        } else {
          ranges.push(...item.charSet.ranges);
        }
        prevSingle = null;
        pendingFrom = null;
      } else if (item.codePoint !== undefined) {
        const cp = item.codePoint;
        if (pendingFrom !== null) {
          ranges.push([Math.min(pendingFrom, cp), Math.max(pendingFrom, cp)]);
          pendingFrom = null;
          prevSingle = null;
        } else {
          ranges.push([cp, cp]);
          prevSingle = cp;
        }
      }
    } else if (ch === '-' && prevSingle !== null && i + 1 < str.length && str[i + 1] !== ']') {
      pendingFrom = prevSingle;
      prevSingle = null;
    } else {
      const cp = str.charCodeAt(i);
      if (pendingFrom !== null) {
        ranges.push([Math.min(pendingFrom, cp), Math.max(pendingFrom, cp)]);
        pendingFrom = null;
        prevSingle = null;
      } else {
        ranges.push([cp, cp]);
        prevSingle = cp;
      }
    }
    i++;
  }

  if (all) {
    return { charSet: CS_ALL, endIdx: Math.min(i, str.length - 1) };
  }
  const finalRanges = caseInsensitive ? foldRangesCaseInsensitive(ranges) : mergeRanges(ranges);
  return {
    charSet: { all: false, negated, ranges: finalRanges },
    endIdx: Math.min(i, str.length - 1)
  };
}

/**
 * Linear-time O(n) static analyzer that detects nested quantifiers (e.g., `(a+)+`, `([a-z]*)*`, `(.*)+`),
 * excessive brace bounds inside quantified groups (e.g., `(a{10,10000000})+!`), chained overlapping
 * unbounded or variable-length bounded quantifiers (e.g., `.*.*`, `a+a+a+!`, `a+A+!`, `[a-z]+[A-Z]+!`,
 * `a{0,50}a{0,50}!`), or oversized regex patterns (`> 512` chars) to block ReDoS in custom templates.
 *
 * @param {string} patternStr
 * @param {{ caseInsensitive?: boolean }} [options={}]
 * @returns {boolean}
 */
export function hasNestedQuantifiers(patternStr, options = {}) {
  if (typeof patternStr !== 'string') return false;
  if (patternStr.length > MAX_REGEX_PATTERN_LEN) return true;

  const defaultCaseInsensitive = options?.caseInsensitive !== false;
  let active = emptyActiveState();
  const groupStack = [{
    hasInnerQuantifier: false,
    hasExcessiveBound: false,
    hasAlternation: false,
    isLookaround: false,
    caseInsensitive: defaultCaseInsensitive,
    entryActive: active,
    branches: [],
    branchUnionChars: CS_EMPTY,
    branchMandatory: false
  }];

  for (let i = 0; i < patternStr.length; i++) {
    const ch = patternStr[i];

    if (ch === '^' || ch === '$') {
      continue;
    }

    if (ch === '(') {
      const parentGroup = groupStack[groupStack.length - 1];
      let isLookaround = false;
      let groupCaseInsensitive = parentGroup.caseInsensitive;
      if (patternStr[i + 1] === '?') {
        const mod = patternStr[i + 2];
        if (mod === ':') {
          i += 2;
        } else if (mod === '=' || mod === '!') {
          isLookaround = true;
          i += 2;
        } else if (mod === '<' && (patternStr[i + 3] === '=' || patternStr[i + 3] === '!')) {
          isLookaround = true;
          i += 3;
        } else if (mod === '<') {
          const gtIdx = patternStr.indexOf('>', i + 3);
          if (gtIdx !== -1) i = gtIdx;
        } else {
          const colonIdx = patternStr.indexOf(':', i + 2);
          if (colonIdx !== -1 && colonIdx - i <= 10 && !/[()[\]|]/.test(patternStr.slice(i + 2, colonIdx))) {
            const flagVal = parseInlineCaseInsensitiveFlag(patternStr.slice(i + 2, colonIdx), groupCaseInsensitive);
            if (flagVal !== null) {
              groupCaseInsensitive = flagVal;
            }
            i = colonIdx;
          } else {
            const closeIdx = patternStr.indexOf(')', i + 2);
            if (closeIdx !== -1 && closeIdx - i <= 10 && !/[()[\]|]/.test(patternStr.slice(i + 2, closeIdx))) {
              const flagVal = parseInlineCaseInsensitiveFlag(patternStr.slice(i + 2, closeIdx), groupCaseInsensitive);
              if (flagVal !== null) {
                parentGroup.caseInsensitive = flagVal;
                i = closeIdx;
                continue;
              }
            }
          }
        }
      }

      const branchEntry = isLookaround ? emptyActiveState() : active;
      groupStack.push({
        hasInnerQuantifier: false,
        hasExcessiveBound: false,
        hasAlternation: false,
        isLookaround,
        caseInsensitive: groupCaseInsensitive,
        entryActive: active,
        branchEntry,
        branches: [],
        branchUnionChars: CS_EMPTY,
        branchMandatory: false
      });
      active = branchEntry;
      continue;
    }

    if (ch === '|') {
      const top = groupStack[groupStack.length - 1];
      top.hasAlternation = true;
      top.branches.push({
        exitActive: active,
        unionChars: top.branchUnionChars,
        mandatory: top.branchMandatory
      });
      active = top.isLookaround ? emptyActiveState() : (top.branchEntry ?? top.entryActive);
      top.branchUnionChars = CS_EMPTY;
      top.branchMandatory = false;
      continue;
    }

    if (ch === ')') {
      if (groupStack.length <= 1) continue;
      const group = groupStack.pop();
      group.branches.push({
        exitActive: active,
        unionChars: group.branchUnionChars,
        mandatory: group.branchMandatory
      });

      const qAfter = parseQuantifierAt(patternStr, i + 1);
      if (qAfter) i += qAfter.len;

      const isGroupQuantified = Boolean(qAfter && (qAfter.isMultiplier || qAfter.isUnbounded || qAfter.isExcessive));
      if ((group.hasInnerQuantifier || group.hasAlternation) && isGroupQuantified) {
        return true;
      }
      if (group.hasExcessiveBound && qAfter) {
        return true;
      }
      if (qAfter && qAfter.isExcessive) {
        return true;
      }

      let groupUnionChars = CS_EMPTY;
      let groupExitActive = emptyActiveState();
      let allBranchesMandatory = group.branches.length > 0;
      for (const br of group.branches) {
        groupUnionChars = unionCharSets(groupUnionChars, br.unionChars);
        groupExitActive = unionActiveState(groupExitActive, br.exitActive);
        if (!br.mandatory) allBranchesMandatory = false;
      }

      const parent = groupStack[groupStack.length - 1];
      if (group.hasInnerQuantifier || isGroupQuantified || isVariableQuantifier(qAfter)) {
        parent.hasInnerQuantifier = true;
      }
      if (group.hasExcessiveBound) {
        parent.hasExcessiveBound = true;
      }
      if (group.hasAlternation) {
        parent.hasAlternation = true;
      }
      parent.branchUnionChars = unionCharSets(parent.branchUnionChars, groupUnionChars);

      if (group.isLookaround) {
        active = group.entryActive;
      } else if (qAfter && isVariableQuantifier(qAfter)) {
        const isMandatory = qAfter.min >= 1 && allBranchesMandatory;
        const fallbackState = isMandatory
          ? group.entryActive
          : unionActiveState(group.entryActive, groupExitActive);
        const nextState = stepQuantifiedActiveState(group.entryActive, fallbackState, groupUnionChars, qAfter, isMandatory);
        if (!nextState) {
          return true;
        }
        active = nextState;
        if (isMandatory) {
          parent.branchMandatory = true;
        }
      } else if (qAfter && qAfter.min === 0) {
        active = unionActiveState(group.entryActive, groupExitActive);
      } else {
        active = groupExitActive;
        if (allBranchesMandatory) {
          parent.branchMandatory = true;
        }
      }
      continue;
    }

    const currentCaseInsensitive = groupStack[groupStack.length - 1].caseInsensitive;
    let atomCharSet = CS_EMPTY;
    let isAssertion = false;
    let endIdx = i;

    if (ch === '\\') {
      const escaped = parseEscapedItem(patternStr, i, { inCharClass: false });
      atomCharSet = foldCharSetCase(escaped.charSet, currentCaseInsensitive);
      isAssertion = escaped.kind === 'assertion';
      endIdx = escaped.endIdx;
    } else if (ch === '[') {
      const parsedClass = parseCharClass(patternStr, i, { caseInsensitive: currentCaseInsensitive });
      atomCharSet = parsedClass.charSet;
      endIdx = parsedClass.endIdx;
    } else if (ch === '.') {
      atomCharSet = CS_ALL;
    } else {
      const cp = ch.charCodeAt(0);
      atomCharSet = foldCharSetCase({ all: false, negated: false, ranges: [[cp, cp]] }, currentCaseInsensitive);
    }

    const q = parseQuantifierAt(patternStr, endIdx + 1);
    i = endIdx + (q ? q.len : 0);

    if (isAssertion) continue;

    const top = groupStack[groupStack.length - 1];
    if (q && (q.isMultiplier || isVariableQuantifier(q))) {
      top.hasInnerQuantifier = true;
    }
    if (q && q.isExcessive) {
      top.hasExcessiveBound = true;
    }
    top.branchUnionChars = unionCharSets(top.branchUnionChars, atomCharSet);

    if (q && isVariableQuantifier(q)) {
      const isMandatory = q.min >= 1;
      const nextState = stepQuantifiedActiveState(active, active, atomCharSet, q, isMandatory);
      if (!nextState) {
        return true;
      }
      active = nextState;
      if (isMandatory) {
        top.branchMandatory = true;
      }
    } else if (!q || q.min >= 1) {
      top.branchMandatory = true;
      active = {
        heavy: overlapsActiveQuantifier(active.heavy, atomCharSet) ? active.heavy : emptyActiveQuantifiers(),
        varBuckets: active.varBuckets.map((bucket) =>
          overlapsActiveQuantifier(bucket, atomCharSet) ? bucket : emptyActiveQuantifiers()
        )
      };
    }
  }

  return false;
}

// ── Zero-Dependency Safe YAML-Subset Parser (Nuclei-v3 & SecScan) ─────────────

function stripYamlComment(rawLine) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < rawLine.length; i++) {
    const ch = rawLine[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (rawLine[i + 1] === "'") {
          i++;
          continue;
        }
        inSingle = false;
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(rawLine[i - 1]))) {
      return rawLine.slice(0, i);
    }
  }
  return rawLine;
}

function splitTopLevelDelimited(inner, delimiterChar) {
  const parts = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;
  let parenDepth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inDouble) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") {
        if (inner[i + 1] === "'") {
          current += "'";
          i++;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      current += ch;
    } else if (ch === "'") {
      inSingle = true;
      current += ch;
    } else if (ch === '[') {
      bracketDepth++;
      current += ch;
    } else if (ch === ']' && bracketDepth > 0) {
      bracketDepth--;
      current += ch;
    } else if (ch === '{') {
      braceDepth++;
      current += ch;
    } else if (ch === '}' && braceDepth > 0) {
      braceDepth--;
      current += ch;
    } else if (ch === '(') {
      parenDepth++;
      current += ch;
    } else if (ch === ')' && parenDepth > 0) {
      parenDepth--;
      current += ch;
    } else if (
      ch === delimiterChar &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      parenDepth === 0
    ) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim() !== '' || parts.length > 0) {
    parts.push(current);
  }
  return parts;
}

function parseYamlKeyVal(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('"')) {
    let escaped = false;
    for (let i = 1; i < trimmed.length; i++) {
      const ch = trimmed[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        const after = trimmed.slice(i + 1);
        const m = after.match(/^\s*:(?:\s+(.*)|$)$/);
        if (!m) return null;
        return { key: unquoteYamlScalar(trimmed.slice(0, i + 1)), rest: (m[1] ?? '').trim() };
      }
    }
    return null;
  }

  if (trimmed.startsWith("'")) {
    for (let i = 1; i < trimmed.length; i++) {
      if (trimmed[i] === "'") {
        if (trimmed[i + 1] === "'") {
          i++;
          continue;
        }
        const after = trimmed.slice(i + 1);
        const m = after.match(/^\s*:(?:\s+(.*)|$)$/);
        if (!m) return null;
        return { key: unquoteYamlScalar(trimmed.slice(0, i + 1)), rest: (m[1] ?? '').trim() };
      }
    }
    return null;
  }

  const m = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:(?:\s+(.*)|$)$/);
  if (!m) return null;
  return { key: m[1], rest: (m[2] ?? '').trim() };
}

function unquoteYamlScalar(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '';

  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }

  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }

  if (/^(?:true|false)$/i.test(trimmed)) return trimmed.toLowerCase() === 'true';
  if (/^(?:null|~)$/i.test(trimmed)) return null;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelDelimited(inner, ',')
      .map(item => item.trim())
      .filter(item => item.length > 0)
      .map(item => unquoteYamlScalar(item));
  }

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const pair of splitTopLevelDelimited(inner, ',')) {
      const kv = parseYamlKeyVal(pair);
      if (kv) {
        assignSafeProperty(obj, String(kv.key), kv.rest === '' ? null : unquoteYamlScalar(kv.rest));
      }
    }
    return obj;
  }

  return trimmed;
}

function tokenizeYamlLines(rawYaml) {
  const rawLines = rawYaml.replace(/^\uFEFF/, '').split(/\r?\n/);
  const tokens = [];

  for (let idx = 0; idx < rawLines.length; idx++) {
    const rawLine = rawLines[idx];
    const leadingWs = rawLine.match(/^([ \t]*)/)[1];
    if (leadingWs.includes('\t')) {
      throw new TemplateValidationError(`Invalid YAML indentation (tabs are not permitted on line ${idx + 1})`);
    }
    const stripped = stripYamlComment(rawLine);
    const text = stripped.trim();
    if (!text) continue;
    const indent = leadingWs.length;
    if (indent === 0 && (text === '---' || text === '...')) continue;
    tokens.push({ indent, text, rawLine, lineNo: idx + 1 });
  }

  return tokens;
}

function parseYamlDocument(rawYaml) {
  const tokens = tokenizeYamlLines(rawYaml);
  if (tokens.length === 0) {
    throw new TemplateValidationError('Template content is empty');
  }

  let cursor = 0;

  function peek() {
    return tokens[cursor] || null;
  }

  function parseBlockScalar(parentIndent, indicator) {
    const isFolded = indicator.startsWith('>');
    const first = peek();
    if (!first || first.indent <= parentIndent) return '';
    const blockIndent = first.indent;
    const lines = [];
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok.indent < blockIndent) break;
      const content = tok.rawLine.slice(Math.min(tok.rawLine.length, blockIndent));
      lines.push(content.replace(/\s+$/, ''));
      cursor++;
    }
    return isFolded ? lines.join(' ').trim() : lines.join('\n');
  }

  function parseValueForKey(keyIndent, inlineVal) {
    if (inlineVal === '|' || inlineVal === '|-' || inlineVal === '|+' || inlineVal === '>' || inlineVal === '>-') {
      return parseBlockScalar(keyIndent, inlineVal);
    }
    if (inlineVal !== '') {
      return unquoteYamlScalar(inlineVal);
    }
    const next = peek();
    if (!next) return null;
    if (next.indent === keyIndent && (next.text === '-' || next.text.startsWith('- '))) {
      return parseSequence(keyIndent);
    }
    if (next.indent > keyIndent) {
      if (next.text === '-' || next.text.startsWith('- ')) {
        return parseSequence(next.indent);
      }
      return parseMapping(next.indent);
    }
    return null;
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) break;
      if (tok.text !== '-' && !tok.text.startsWith('- ')) break;

      const dashIndent = tok.indent;
      const rest = tok.text === '-' ? '' : tok.text.slice(2).trim();
      cursor++;

      if (rest === '') {
        const next = peek();
        if (next && next.indent > dashIndent) {
          if (next.text === '-' || next.text.startsWith('- ')) {
            arr.push(parseSequence(next.indent));
          } else {
            arr.push(parseMapping(next.indent));
          }
        } else {
          arr.push(null);
        }
        continue;
      }

      const inlineKv = parseYamlKeyVal(rest);
      if (inlineKv) {
        const itemObj = {};
        const effectiveKeyIndent = dashIndent + 2;
        const firstVal = parseValueForKey(effectiveKeyIndent, inlineKv.rest);
        assignSafeProperty(itemObj, String(inlineKv.key), firstVal);

        while (cursor < tokens.length) {
          const sibling = tokens[cursor];
          if (sibling.indent <= dashIndent) break;
          if (sibling.text === '-' || sibling.text.startsWith('- ')) break;
          const skv = parseYamlKeyVal(sibling.text);
          if (!skv) {
            cursor++;
            continue;
          }
          const sibIndent = sibling.indent;
          cursor++;
          const val = parseValueForKey(sibIndent, skv.rest);
          assignSafeProperty(itemObj, String(skv.key), val);
        }

        arr.push(itemObj);
        continue;
      }

      arr.push(unquoteYamlScalar(rest));
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (cursor < tokens.length) {
      const tok = tokens[cursor];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        cursor++;
        continue;
      }
      if (tok.text === '-' || tok.text.startsWith('- ')) break;

      const kv = parseYamlKeyVal(tok.text);
      if (!kv) {
        cursor++;
        continue;
      }
      const keyIndent = tok.indent;
      cursor++;
      const val = parseValueForKey(keyIndent, kv.rest);
      assignSafeProperty(obj, String(kv.key), val);
    }
    return obj;
  }

  const first = peek();
  if (first.text === '-' || first.text.startsWith('- ')) {
    throw new TemplateValidationError('YAML template root must be an object mapping, not a list');
  }
  return parseMapping(first.indent);
}

/**
 * Lightweight zero-dependency Nuclei-style YAML subset parser for declarative HTTP CVE templates.
 * Also supports JSON strings and pre-parsed objects directly.
 *
 * @param {string|object} rawInput
 * @param {'auto'|'yaml'|'json'} [formatHint='auto']
 * @returns {object}
 */
export function parseDeclarativeTemplate(rawInput, formatHint = 'auto') {
  if (rawInput && typeof rawInput === 'object' && !Array.isArray(rawInput)) {
    assertNoPrototypePollution(rawInput);
    const cloned = structuredClone(rawInput);
    assertNoPrototypePollution(cloned);
    return cloned;
  }
  if (typeof rawInput !== 'string') {
    throw new TemplateValidationError('Template input must be a YAML/JSON string or object');
  }
  if (Buffer.byteLength(rawInput, 'utf8') > MAX_TEMPLATE_FILE_BYTES) {
    throw new TemplateValidationError(`Template exceeds maximum size (${MAX_TEMPLATE_FILE_BYTES} bytes)`);
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new TemplateValidationError('Template content is empty');
  }

  if (formatHint === 'json' || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new TemplateValidationError('JSON template must be a root object');
      }
      assertNoPrototypePollution(parsed);
      return parsed;
    } catch (err) {
      if (err instanceof TemplateValidationError) throw err;
      throw new TemplateValidationError(`Invalid JSON template: ${err.message}`);
    }
  }

  const parsedYaml = parseYamlDocument(trimmed);
  assertNoPrototypePollution(parsedYaml);
  return parsedYaml;
}

// ── Safe DSL Lexer, Recursive-Descent Parser, Validator & Evaluator ───────────

function tokenizeDslExpression(expr) {
  if (typeof expr !== 'string' || !expr.trim()) {
    throw new TemplateValidationError('DSL expression must be a non-empty string');
  }
  if (expr.length > MAX_DSL_EXPR_LEN) {
    throw new TemplateValidationError(`DSL expression exceeds max length (${MAX_DSL_EXPR_LEN})`);
  }

  const tokens = [];
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    const two = expr.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '==' || two === '!=' || two === '>=' || two === '<=') {
      tokens.push({ type: 'OP', value: two });
      i += 2;
      continue;
    }

    if (ch === '>' || ch === '<' || ch === '!') {
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }

    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')' });
      i++;
      continue;
    }
    if (ch === ',') {
      tokens.push({ type: 'COMMA', value: ',' });
      i++;
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quoteChar = ch;
      i++;
      let strVal = '';
      let closed = false;
      while (i < expr.length) {
        const c = expr[i];
        if (c === '\\') {
          if (i + 1 >= expr.length) {
            throw new TemplateValidationError('Unterminated escape in DSL string literal');
          }
          const next = expr[i + 1];
          if (next === 'n') strVal += '\n';
          else if (next === 'r') strVal += '\r';
          else if (next === 't') strVal += '\t';
          else strVal += next;
          i += 2;
          continue;
        }
        if (c === quoteChar) {
          closed = true;
          i++;
          break;
        }
        strVal += c;
        i++;
      }
      if (!closed) {
        throw new TemplateValidationError('Unterminated string literal in DSL expression');
      }
      tokens.push({ type: 'STRING', value: strVal });
      continue;
    }

    if (/[0-9]/.test(ch)) {
      const numMatch = expr.slice(i).match(/^\d+(?:\.\d+)?/);
      if (!numMatch) {
        throw new TemplateValidationError(`Invalid numeric literal in DSL near "${expr.slice(i, i + 12)}"`);
      }
      tokens.push({ type: 'NUMBER', value: Number(numMatch[0]) });
      i += numMatch[0].length;
      continue;
    }

    if (/[a-zA-Z_]/.test(ch)) {
      const idMatch = expr.slice(i).match(/^[a-zA-Z_][a-zA-Z0-9_]*/);
      tokens.push({ type: 'IDENT', value: idMatch[0] });
      i += idMatch[0].length;
      continue;
    }

    throw new TemplateValidationError(
      `Unsupported token "${ch}" in DSL expression (only safe comparisons, boolean operators, and allowlisted functions are permitted)`
    );
  }

  return tokens;
}

export function compileSafeDslExpression(expr) {
  const tokens = tokenizeDslExpression(expr);
  let pos = 0;

  function peek() {
    return tokens[pos] || null;
  }

  function consume() {
    return tokens[pos++] || null;
  }

  function parseOr(depth) {
    if (depth > MAX_DSL_DEPTH) {
      throw new TemplateValidationError('DSL expression exceeds maximum nesting depth');
    }
    let left = parseAnd(depth + 1);
    while (peek()?.type === 'OP' && peek().value === '||') {
      consume();
      const right = parseAnd(depth + 1);
      left = { kind: 'logical', op: '||', left, right };
    }
    return left;
  }

  function parseAnd(depth) {
    if (depth > MAX_DSL_DEPTH) {
      throw new TemplateValidationError('DSL expression exceeds maximum nesting depth');
    }
    let left = parseNot(depth + 1);
    while (peek()?.type === 'OP' && peek().value === '&&') {
      consume();
      const right = parseNot(depth + 1);
      left = { kind: 'logical', op: '&&', left, right };
    }
    return left;
  }

  function parseNot(depth) {
    if (depth > MAX_DSL_DEPTH) {
      throw new TemplateValidationError('DSL expression exceeds maximum nesting depth');
    }
    if (peek()?.type === 'OP' && peek().value === '!') {
      consume();
      return { kind: 'not', arg: parseNot(depth + 1) };
    }
    return parseComparison(depth + 1);
  }

  function parseComparison(depth) {
    const left = parsePrimary(depth + 1);
    const tok = peek();
    if (
      tok &&
      tok.type === 'OP' &&
      (tok.value === '==' ||
        tok.value === '!=' ||
        tok.value === '>=' ||
        tok.value === '<=' ||
        tok.value === '>' ||
        tok.value === '<')
    ) {
      consume();
      const right = parsePrimary(depth + 1);
      return { kind: 'compare', op: tok.value, left, right };
    }
    return left;
  }

  function parsePrimary(depth) {
    if (depth > MAX_DSL_DEPTH) {
      throw new TemplateValidationError('DSL expression exceeds maximum nesting depth');
    }
    const tok = peek();
    if (!tok) {
      throw new TemplateValidationError('Unexpected end of DSL expression');
    }

    if (tok.type === 'LPAREN') {
      consume();
      const inner = parseOr(depth + 1);
      if (peek()?.type !== 'RPAREN') {
        throw new TemplateValidationError('Expected closing ")" in DSL expression');
      }
      consume();
      return inner;
    }

    if (tok.type === 'STRING' || tok.type === 'NUMBER') {
      consume();
      return { kind: 'literal', value: tok.value };
    }

    if (tok.type === 'IDENT') {
      consume();
      const name = tok.value;

      if (peek()?.type === 'LPAREN') {
        if (!ALLOWED_DSL_FUNCTIONS.has(name)) {
          throw new TemplateValidationError(
            `Unsupported or unsafe DSL function "${name}" (only contains, contains_all, contains_any, len, tolower, toupper are allowed)`
          );
        }
        consume(); // '('
        const args = [];
        if (peek()?.type !== 'RPAREN') {
          args.push(parseOr(depth + 1));
          while (peek()?.type === 'COMMA') {
            consume();
            args.push(parseOr(depth + 1));
          }
        }
        if (peek()?.type !== 'RPAREN') {
          throw new TemplateValidationError(`Expected closing ")" for DSL function "${name}"`);
        }
        consume();

        if ((name === 'len' || name === 'tolower' || name === 'toupper') && args.length !== 1) {
          throw new TemplateValidationError(`DSL function "${name}" requires exactly 1 argument`);
        }
        if (name === 'contains' && args.length !== 2) {
          throw new TemplateValidationError('DSL function "contains" requires exactly 2 arguments');
        }
        if ((name === 'contains_all' || name === 'contains_any') && args.length < 2) {
          throw new TemplateValidationError(`DSL function "${name}" requires at least 2 arguments`);
        }

        return { kind: 'call', name, args };
      }

      if (name === 'true') return { kind: 'literal', value: true };
      if (name === 'false') return { kind: 'literal', value: false };
      if (!ALLOWED_DSL_VARS.has(name)) {
        throw new TemplateValidationError(
          `Unsupported or unsafe DSL identifier "${name}"`
        );
      }
      return { kind: 'var', name };
    }

    throw new TemplateValidationError(`Unexpected token "${tok.value}" in DSL expression`);
  }

  const ast = parseOr(0);
  if (pos < tokens.length) {
    throw new TemplateValidationError(`Unexpected trailing token "${tokens[pos].value}" in DSL expression`);
  }
  return ast;
}

function evaluateDslAst(ast, ctx, collectedQuotes = []) {
  switch (ast.kind) {
    case 'literal':
      return ast.value;

    case 'var':
      switch (ast.name) {
        case 'status_code':
          return ctx.status;
        case 'body':
          return ctx.body;
        case 'header':
        case 'all_headers':
          return ctx.header;
        case 'all':
          return ctx.all;
        case 'content_length':
          return ctx.body.length;
        default:
          return '';
      }

    case 'not':
      return !Boolean(evaluateDslAst(ast.arg, ctx, collectedQuotes));

    case 'logical':
      if (ast.op === '&&') {
        return Boolean(evaluateDslAst(ast.left, ctx, collectedQuotes)) &&
          Boolean(evaluateDslAst(ast.right, ctx, collectedQuotes));
      }
      return Boolean(evaluateDslAst(ast.left, ctx, collectedQuotes)) ||
        Boolean(evaluateDslAst(ast.right, ctx, collectedQuotes));

    case 'compare': {
      const lv = evaluateDslAst(ast.left, ctx, collectedQuotes);
      const rv = evaluateDslAst(ast.right, ctx, collectedQuotes);
      switch (ast.op) {
        case '==': return lv === rv;
        case '!=': return lv !== rv;
        case '>': return Number(lv) > Number(rv);
        case '>=': return Number(lv) >= Number(rv);
        case '<': return Number(lv) < Number(rv);
        case '<=': return Number(lv) <= Number(rv);
        default: return false;
      }
    }

    case 'call': {
      if (ast.name === 'len') {
        const v = evaluateDslAst(ast.args[0], ctx, collectedQuotes);
        return typeof v === 'string' || Array.isArray(v) ? v.length : 0;
      }
      if (ast.name === 'tolower') {
        return String(evaluateDslAst(ast.args[0], ctx, collectedQuotes) ?? '').toLowerCase();
      }
      if (ast.name === 'toupper') {
        return String(evaluateDslAst(ast.args[0], ctx, collectedQuotes) ?? '').toUpperCase();
      }
      if (ast.name === 'contains') {
        const hay = String(evaluateDslAst(ast.args[0], ctx, collectedQuotes) ?? '');
        const needle = String(evaluateDslAst(ast.args[1], ctx, collectedQuotes) ?? '');
        if (!needle) return false;
        const matched = ctx.caseInsensitive === true
          ? hay.toLowerCase().includes(needle.toLowerCase())
          : hay.includes(needle);
        if (matched) {
          const snippet = extractVerbatimSnippet(hay, needle) || (needle.length >= 8 ? needle : null);
          if (snippet) collectedQuotes.push(snippet);
        }
        return matched;
      }
      if (ast.name === 'contains_all' || ast.name === 'contains_any') {
        const hay = String(evaluateDslAst(ast.args[0], ctx, collectedQuotes) ?? '');
        const needles = ast.args.slice(1).map(a => String(evaluateDslAst(a, ctx, collectedQuotes) ?? ''));
        const check = (needle) => {
          if (!needle) return false;
          const ok = ctx.caseInsensitive === true
            ? hay.toLowerCase().includes(needle.toLowerCase())
            : hay.includes(needle);
          if (ok) {
            const snippet = extractVerbatimSnippet(hay, needle) || (needle.length >= 8 ? needle : null);
            if (snippet) collectedQuotes.push(snippet);
          }
          return ok;
        };
        return ast.name === 'contains_all' ? needles.every(check) : needles.some(check);
      }
      return false;
    }

    default:
      return false;
  }
}

// ── Template Validation (Fail-Closed Safety & Nuclei-v3 Normalization) ────────

function assertNoDangerousKeysInObject(obj, id, scopeName) {
  if (!obj || typeof obj !== 'object') return;
  for (const key of Object.keys(obj)) {
    const lowerKey = key.toLowerCase();
    if (DANGEROUS_TEMPLATE_KEYS_SET.has(lowerKey)) {
      throw new TemplateValidationError(
        `Template "${id}" rejected: dangerous non-HTTP/execution key "${key}" is not allowed in ${scopeName}`,
        400
      );
    }
  }
  const selfContained = obj['self-contained'] ?? obj.self_contained ?? obj.selfContained;
  if (selfContained === true || String(selfContained ?? '').trim().toLowerCase() === 'true') {
    throw new TemplateValidationError(
      `Template "${id}" rejected: "self-contained: true" templates are blocked for security`,
      400
    );
  }
}

function normalizeStringListField(raw, splitCommas = false) {
  if (raw === undefined || raw === null) return [];
  if (Array.isArray(raw)) {
    return raw.map(v => String(v ?? '').trim()).filter(Boolean);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    if (splitCommas) {
      return trimmed.split(',').map(s => s.trim()).filter(Boolean);
    }
    return [trimmed];
  }
  return [];
}

function validateSafeTemplatePath(p, id) {
  const pStr = String(p || '').trim();
  if (!pStr) {
    throw new TemplateValidationError(`Template "${id}" contains an empty path entry`);
  }

  let rel = pStr;
  if (pStr.startsWith('{{BaseURL}}')) {
    rel = pStr.slice('{{BaseURL}}'.length) || '/';
  } else if (pStr.startsWith('{{RootURL}}')) {
    rel = pStr.slice('{{RootURL}}'.length) || '/';
  } else if (!pStr.startsWith('/')) {
    throw new TemplateValidationError(
      `Template "${id}" path "${pStr}" must start with {{BaseURL}}, {{RootURL}}, or / (external URLs are blocked)`
    );
  }

  if (/\{\{|\}\}/.test(rel)) {
    throw new TemplateValidationError(
      `Template "${id}" path "${pStr}" contains unsupported placeholder after base URL (SSRF blocked)`
    );
  }

  if (
    !rel.startsWith('/') ||
    rel.startsWith('//') ||
    rel.startsWith('/\\') ||
    rel.includes('\\') ||
    rel.includes('://') ||
    /[\x00-\x1f\x7f]/.test(rel)
  ) {
    throw new TemplateValidationError(
      `Template "${id}" path "${pStr}" attempts to escape target origin (SSRF blocked)`
    );
  }

  let sentinelParsed;
  try {
    sentinelParsed = new URL(rel, 'https://secscan-sentinel.invalid');
  } catch {
    throw new TemplateValidationError(
      `Template "${id}" path "${pStr}" is malformed (SSRF blocked)`
    );
  }

  if (
    sentinelParsed.origin !== 'https://secscan-sentinel.invalid' ||
    sentinelParsed.username ||
    sentinelParsed.password
  ) {
    throw new TemplateValidationError(
      `Template "${id}" path "${pStr}" attempts to escape target origin (SSRF blocked)`
    );
  }

  return rel;
}

/**
 * Validates a parsed declarative template (SecScan or Nuclei-v3 safe HTTP subset)
 * for ID hygiene, dangerous non-HTTP execution key blocking, same-origin path containment
 * (blocking SSRF to external URLs), safe DSL subset compilation, and ReDoS-safe regular expressions.
 *
 * @param {object} tpl
 * @returns {object}
 */
export function validateDeclarativeTemplate(tpl) {
  if (!tpl || typeof tpl !== 'object' || Array.isArray(tpl)) {
    throw new TemplateValidationError('Template must be a non-null object');
  }
  assertNoPrototypePollution(tpl);

  const id = String(tpl.id || '').trim();
  assertNoDangerousKeysInObject(tpl, id || 'unknown', 'template root');

  if (!VALID_TEMPLATE_ID_RE.test(id)) {
    throw new TemplateValidationError(`Invalid template id "${id}". Expected 2-80 alphanumeric/._- characters.`);
  }

  const info = tpl.info && typeof tpl.info === 'object' && !Array.isArray(tpl.info) ? tpl.info : null;
  if (!info || typeof info.name !== 'string' || !info.name.trim()) {
    throw new TemplateValidationError(`Template "${id}" is missing info.name`);
  }

  const rawSeverity = String(info.severity || 'MEDIUM').trim().toUpperCase();
  const severity = rawSeverity === 'INFO' ? 'LOW' : rawSeverity;
  if (!VALID_SEVERITIES.has(rawSeverity)) {
    throw new TemplateValidationError(`Template "${id}" has unsupported info.severity "${info.severity}"`);
  }

  const rawRequests = Array.isArray(tpl.http)
    ? tpl.http
    : Array.isArray(tpl.requests)
      ? tpl.requests
      : [];
  if (rawRequests.length === 0) {
    throw new TemplateValidationError(`Template "${id}" must define at least one http/requests block`);
  }

  const normalizedRequests = [];
  for (const req of rawRequests) {
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      throw new TemplateValidationError(`Template "${id}" contains an invalid request entry`);
    }
    assertNoDangerousKeysInObject(req, id, 'http request block');

    const method = String(req.method || 'GET').trim().toUpperCase();
    if (!VALID_METHODS.has(method)) {
      throw new TemplateValidationError(`Template "${id}" uses unsupported HTTP method "${method}"`);
    }

    const pathField = req.path !== undefined ? req.path : req.paths;
    const rawPaths = Array.isArray(pathField) ? pathField : (typeof pathField === 'string' ? [pathField] : []);
    if (rawPaths.length === 0) {
      throw new TemplateValidationError(`Template "${id}" request is missing path[]`);
    }

    const relativePaths = rawPaths.map(p => validateSafeTemplatePath(p, id));

    const normalizedHeaders = {};
    if (req.headers !== undefined && req.headers !== null) {
      if (typeof req.headers !== 'object' || Array.isArray(req.headers)) {
        throw new TemplateValidationError(`Template "${id}" request headers must be a mapping object`);
      }
      for (const [hk, hv] of Object.entries(req.headers)) {
        assertSafePropertyKey(hk, 'headers');
        if (/[\r\n\x00]/.test(hk) || /[\r\n\x00]/.test(String(hv ?? ''))) {
          throw new TemplateValidationError(`Template "${id}" header "${hk}" contains invalid control characters`);
        }
        assignSafeProperty(normalizedHeaders, hk, String(hv ?? ''));
      }
    }

    const matchers = Array.isArray(req.matchers) ? req.matchers : [];
    if (matchers.length === 0) {
      throw new TemplateValidationError(`Template "${id}" request must define at least one matcher`);
    }

    const normalizedMatchers = [];
    for (const m of matchers) {
      if (!m || typeof m !== 'object' || Array.isArray(m)) {
        throw new TemplateValidationError(`Template "${id}" contains an invalid matcher object`);
      }
      assertNoDangerousKeysInObject(m, id, 'matcher');

      const type = String(m.type || 'word').trim().toLowerCase();
      if (!VALID_MATCHER_TYPES.has(type)) {
        throw new TemplateValidationError(`Template "${id}" uses unsupported matcher type "${type}"`);
      }

      const rawPart = String(m.part || (type === 'header' ? 'header' : 'body')).trim().toLowerCase();
      if (!VALID_MATCHER_PARTS.has(rawPart)) {
        throw new TemplateValidationError(`Template "${id}" uses unsupported matcher part "${rawPart}"`);
      }
      const part = rawPart === 'response' ? 'all' : rawPart;

      const rawCaseInsensitive = m['case-insensitive'] !== undefined ? m['case-insensitive'] : m.caseInsensitive;
      const caseInsensitive = type === 'dsl'
        ? Boolean(rawCaseInsensitive === true)
        : (rawCaseInsensitive === undefined ? true : Boolean(rawCaseInsensitive));

      const statusList = Array.isArray(m.status)
        ? m.status.map(Number)
        : (m.status !== undefined && m.status !== null ? [Number(m.status)] : []);
      if (type === 'status') {
        if (statusList.length === 0 || statusList.some(s => !Number.isInteger(s) || s < 100 || s > 599)) {
          throw new TemplateValidationError(`Template "${id}" status matcher must contain valid HTTP status codes`);
        }
      }

      const wordsList = Array.isArray(m.words)
        ? m.words.map(String)
        : (typeof m.words === 'string' ? [m.words] : []);
      if ((type === 'word' || type === 'header') && wordsList.length === 0) {
        throw new TemplateValidationError(`Template "${id}" ${type} matcher is missing words[]`);
      }

      const regexList = Array.isArray(m.regex)
        ? m.regex.map(String)
        : (typeof m.regex === 'string' ? [m.regex] : []);
      if (type === 'regex') {
        if (regexList.length === 0) {
          throw new TemplateValidationError(`Template "${id}" regex matcher is missing regex patterns`);
        }
        for (const patStr of regexList) {
          if (hasNestedQuantifiers(patStr, { caseInsensitive })) {
            throw new TemplateValidationError(
              `Template "${id}" regex pattern "${patStr.slice(0, 60)}" rejected due to nested quantifiers or length > ${MAX_REGEX_PATTERN_LEN} (ReDoS guard)`
            );
          }
          try {
            new RegExp(patStr, caseInsensitive ? 'i' : '');
          } catch (err) {
            throw new TemplateValidationError(`Template "${id}" has invalid regex "${patStr}": ${err.message}`);
          }
        }
      }

      const dslList = Array.isArray(m.dsl)
        ? m.dsl.map(String)
        : (typeof m.dsl === 'string' ? [m.dsl] : []);
      const compiledDsl = [];
      if (type === 'dsl') {
        if (dslList.length === 0) {
          throw new TemplateValidationError(`Template "${id}" dsl matcher is missing dsl[] expressions`);
        }
        for (const expr of dslList) {
          compiledDsl.push(compileSafeDslExpression(expr));
        }
      }

      normalizedMatchers.push({
        type,
        part,
        condition: String(m.condition || 'or').toLowerCase() === 'and' ? 'and' : 'or',
        negative: Boolean(m.negative),
        caseInsensitive,
        status: statusList,
        words: wordsList,
        regex: regexList,
        dsl: dslList,
        ...(compiledDsl.length > 0 ? { _compiledDsl: compiledDsl } : {})
      });
    }

    const rawExtractors = Array.isArray(req.extractors) ? req.extractors : [];
    const normalizedExtractors = [];
    for (const ex of rawExtractors) {
      if (!ex || typeof ex !== 'object' || Array.isArray(ex)) {
        throw new TemplateValidationError(`Template "${id}" contains an invalid extractor object`);
      }
      assertNoDangerousKeysInObject(ex, id, 'extractor');

      const exType = String(ex.type || 'regex').trim().toLowerCase();
      if (!VALID_EXTRACTOR_TYPES.has(exType)) {
        throw new TemplateValidationError(`Template "${id}" uses unsupported extractor type "${exType}"`);
      }

      const exPartRaw = String(ex.part || (exType === 'kval' ? 'header' : 'body')).trim().toLowerCase();
      if (!VALID_MATCHER_PARTS.has(exPartRaw)) {
        throw new TemplateValidationError(`Template "${id}" uses unsupported extractor part "${exPartRaw}"`);
      }
      const exPart = exPartRaw === 'response' ? 'all' : exPartRaw;

      const rawGroup = ex.group !== undefined && ex.group !== null ? Number(ex.group) : 0;
      if (!Number.isInteger(rawGroup) || rawGroup < 0 || rawGroup > 20) {
        throw new TemplateValidationError(`Template "${id}" extractor group must be an integer between 0 and 20`);
      }

      const rawCaseIns = ex['case-insensitive'] !== undefined ? ex['case-insensitive'] : ex.caseInsensitive;
      const exCaseInsensitive = rawCaseIns === undefined ? true : Boolean(rawCaseIns);

      const exRegex = Array.isArray(ex.regex)
        ? ex.regex.map(String)
        : (typeof ex.regex === 'string' ? [ex.regex] : []);
      if (exType === 'regex') {
        if (exRegex.length === 0) {
          throw new TemplateValidationError(`Template "${id}" regex extractor is missing regex patterns`);
        }
        for (const patStr of exRegex) {
          if (hasNestedQuantifiers(patStr, { caseInsensitive: exCaseInsensitive })) {
            throw new TemplateValidationError(
              `Template "${id}" extractor regex pattern "${patStr.slice(0, 60)}" rejected due to nested quantifiers or length > ${MAX_REGEX_PATTERN_LEN} (ReDoS guard)`
            );
          }
          try {
            new RegExp(patStr, exCaseInsensitive ? 'i' : '');
          } catch (err) {
            throw new TemplateValidationError(`Template "${id}" has invalid extractor regex "${patStr}": ${err.message}`);
          }
        }
      }

      const exKval = Array.isArray(ex.kval)
        ? ex.kval.map(s => String(s || '').trim()).filter(Boolean)
        : (typeof ex.kval === 'string' && ex.kval.trim() ? [ex.kval.trim()] : []);
      if (exType === 'kval' && exKval.length === 0) {
        throw new TemplateValidationError(`Template "${id}" kval extractor is missing kval[] keys`);
      }

      normalizedExtractors.push({
        type: exType,
        name: typeof ex.name === 'string' && ex.name.trim() ? ex.name.trim() : exType,
        part: exPart,
        group: rawGroup,
        internal: Boolean(ex.internal),
        caseInsensitive: exCaseInsensitive,
        regex: exRegex,
        kval: exKval
      });
    }

    normalizedRequests.push({
      method,
      paths: relativePaths,
      headers: normalizedHeaders,
      body: req.body !== undefined && req.body !== null ? String(req.body) : undefined,
      matchersCondition: String(req['matchers-condition'] || req.matchersCondition || 'or').toLowerCase() === 'and' ? 'and' : 'or',
      matchers: normalizedMatchers,
      ...(normalizedExtractors.length > 0 ? { extractors: normalizedExtractors } : {})
    });
  }

  const classification = info.classification && typeof info.classification === 'object' ? info.classification : {};
  const rawCve =
    classification['cve-id'] ??
    classification.cveId ??
    classification.cveIds ??
    info.cveIds ??
    info.cve ??
    null;
  const cveIds = Array.isArray(rawCve)
    ? rawCve.map(c => String(c).trim().toUpperCase()).filter(Boolean)
    : (typeof rawCve === 'string' && rawCve.trim()
        ? rawCve.split(',').map(c => c.trim().toUpperCase()).filter(Boolean)
        : []);
  const rawCwe = classification['cwe-id'] || classification.cweId || info.cwe || 'CWE-200';
  const cwe = Array.isArray(rawCwe) ? String(rawCwe[0] || 'CWE-200').toUpperCase() : String(rawCwe).toUpperCase();
  const cvssScore = Number.isFinite(Number(classification['cvss-score'] ?? classification.cvssScore ?? info.cvssScore))
    ? Number(classification['cvss-score'] ?? classification.cvssScore ?? info.cvssScore)
    : (severity === 'CRITICAL' ? 9.1 : severity === 'HIGH' ? 7.5 : severity === 'MEDIUM' ? 5.3 : 3.1);

  const authorList = normalizeStringListField(info.author, true);
  const references = normalizeStringListField(info.reference ?? info.references, false);
  const tags = Array.from(
    new Set(normalizeStringListField(info.tags, true).map(t => t.toLowerCase()))
  );

  return {
    id,
    info: {
      name: info.name.trim(),
      ...(authorList.length > 0 ? { author: authorList.join(', '), authors: authorList } : {}),
      severity,
      description: String(info.description || info.name || '').trim(),
      remediation: String(info.remediation || 'Apply vendor security patches and restrict access to sensitive endpoints.').trim(),
      cwe,
      cvssScore,
      cveIds,
      ...(references.length > 0 ? { references } : {}),
      ...(tags.length > 0 ? { tags } : {})
    },
    requests: normalizedRequests
  };
}

export const validateTemplate = validateDeclarativeTemplate;

/**
 * Loads and validates declarative `.yaml`, `.yml`, or `.json` CVE templates from a file or directory.
 *
 * @param {string} fileOrDirPath
 * @returns {Array<object>}
 */
export function loadTemplatesFromPath(fileOrDirPath) {
  if (typeof fileOrDirPath !== 'string' || !fileOrDirPath.trim()) {
    throw new TemplateValidationError('Template file or directory path is required');
  }
  const resolved = path.resolve(fileOrDirPath.trim());
  if (!fs.existsSync(resolved)) {
    throw new TemplateValidationError(`Template path not found: ${fileOrDirPath}`, 404);
  }

  const stat = fs.statSync(resolved);
  const files = [];
  if (stat.isFile()) {
    files.push(resolved);
  } else if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
      if (entry.isFile() && /\.(?:ya?ml|json)$/i.test(entry.name)) {
        files.push(path.join(resolved, entry.name));
      }
    }
    files.sort();
  }

  const templates = [];
  for (const f of files) {
    const fStat = fs.statSync(f);
    if (fStat.size > MAX_TEMPLATE_FILE_BYTES) {
      throw new TemplateValidationError(`Template exceeds maximum size (${MAX_TEMPLATE_FILE_BYTES} bytes)`);
    }
    const raw = fs.readFileSync(f, 'utf8');
    const formatHint = f.toLowerCase().endsWith('.json') ? 'json' : 'yaml';
    const parsed = parseDeclarativeTemplate(raw, formatHint);
    templates.push(validateDeclarativeTemplate(parsed));
  }
  return templates;
}

function serializeHeadersForMatch(headers) {
  if (!headers || typeof headers !== 'object') return '';
  if (typeof headers.entries === 'function') {
    const lines = [];
    for (const [k, v] of headers.entries()) {
      lines.push(`${k}: ${v}`);
    }
    return lines.join('\n');
  }
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join('; ') : String(v ?? '')}`)
    .join('\n');
}

function escapeRegExpLiteral(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function evaluateSingleMatcher(matcher, res) {
  const status = Number(res?.status ?? 0);
  const bodyText = typeof res?.text === 'string' ? res.text : '';
  const headerText = serializeHeadersForMatch(res?.headers);
  const allText = `${headerText}\n${bodyText}`;
  const rawCorpus =
    matcher.part === 'header' || matcher.type === 'header'
      ? headerText
      : matcher.part === 'all'
        ? allText
        : bodyText;
  const targetCorpus = rawCorpus.slice(0, MAX_MATCHER_CORPUS_BYTES);

  let rawMatched = false;
  let quote = null;

  if (matcher.type === 'status') {
    rawMatched = matcher.status.includes(status);
  } else if (matcher.type === 'word' || matcher.type === 'header') {
    const matches = [];
    for (const w of matcher.words) {
      const has = matcher.caseInsensitive !== false
        ? targetCorpus.toLowerCase().includes(w.toLowerCase())
        : targetCorpus.includes(w);
      matches.push(has);
      if (has && !quote) {
        const snippetTarget = matcher.caseInsensitive !== false ? w : new RegExp(escapeRegExpLiteral(w));
        const candidate = extractVerbatimSnippet(targetCorpus, snippetTarget) || (w.length >= 8 ? w : null);
        if (candidate && candidate.replace(/\s+/g, ' ').trim().length >= 8) {
          quote = candidate;
        }
      }
    }
    rawMatched =
      matcher.condition === 'and'
        ? matches.length > 0 && matches.every(Boolean)
        : matches.some(Boolean);
  } else if (matcher.type === 'regex') {
    const matches = [];
    const flags = matcher.caseInsensitive !== false ? 'i' : '';
    for (const pat of matcher.regex) {
      const re = new RegExp(pat, flags);
      const m = re.exec(targetCorpus);
      const has = Boolean(m);
      matches.push(has);
      if (m && !quote) {
        const candidate = extractVerbatimSnippet(targetCorpus, re) || (m[0].length >= 8 ? m[0] : null);
        if (candidate && candidate.replace(/\s+/g, ' ').trim().length >= 8) {
          quote = candidate;
        }
      }
    }
    rawMatched =
      matcher.condition === 'and'
        ? matches.length > 0 && matches.every(Boolean)
        : matches.some(Boolean);
  } else if (matcher.type === 'dsl') {
    const ctx = {
      status,
      body: bodyText.slice(0, MAX_MATCHER_CORPUS_BYTES),
      header: headerText.slice(0, MAX_MATCHER_CORPUS_BYTES),
      all: allText.slice(0, MAX_MATCHER_CORPUS_BYTES),
      caseInsensitive: Boolean(matcher.caseInsensitive)
    };
    const astList = Array.isArray(matcher._compiledDsl)
      ? matcher._compiledDsl
      : matcher.dsl.map(compileSafeDslExpression);

    const results = [];
    const dslQuotes = [];
    for (const ast of astList) {
      const val = Boolean(evaluateDslAst(ast, ctx, dslQuotes));
      results.push(val);
    }
    rawMatched =
      matcher.condition === 'and'
        ? results.length > 0 && results.every(Boolean)
        : results.some(Boolean);
    if (rawMatched && dslQuotes.length > 0) {
      const validQ = dslQuotes.find(q => typeof q === 'string' && q.replace(/\s+/g, ' ').trim().length >= 8);
      if (validQ) quote = validQ;
    }
  }

  const finalMatched = matcher.negative ? !rawMatched : rawMatched;
  return { matched: finalMatched, quote: finalMatched ? quote : null };
}

function runExtractors(extractors, res) {
  if (!Array.isArray(extractors) || extractors.length === 0) {
    return { extracted: {}, extractedResults: [] };
  }

  const bodyText = (typeof res?.text === 'string' ? res.text : '').slice(0, MAX_MATCHER_CORPUS_BYTES);
  const headerText = serializeHeadersForMatch(res?.headers).slice(0, MAX_MATCHER_CORPUS_BYTES);
  const allText = `${headerText}\n${bodyText}`.slice(0, MAX_MATCHER_CORPUS_BYTES);

  const extracted = {};
  const extractedResults = [];

  for (const ex of extractors) {
    if (ex.internal) continue;
    const targetCorpus =
      ex.part === 'header'
        ? headerText
        : ex.part === 'all'
          ? allText
          : bodyText;

    const values = [];
    if (ex.type === 'regex') {
      const flags = ex.caseInsensitive !== false ? 'i' : '';
      for (const pat of ex.regex) {
        const re = new RegExp(pat, flags);
        const m = re.exec(targetCorpus);
        if (m) {
          const val = m[ex.group ?? 0] ?? m[0];
          if (typeof val === 'string' && val.trim()) {
            values.push(val.trim());
          }
        }
      }
    } else if (ex.type === 'kval') {
      for (const kvalName of ex.kval) {
        const normTarget = kvalName.toLowerCase().replace(/_/g, '-');
        const directHeader = getHeader(res?.headers, kvalName) || getHeader(res?.headers, normTarget);
        if (directHeader) {
          values.push(directHeader.trim());
        } else if (ex.part !== 'header') {
          for (const line of targetCorpus.split(/\r?\n/)) {
            const idxColon = line.indexOf(':');
            const idxEq = line.indexOf('=');
            const sepIdx = idxColon !== -1 && (idxEq === -1 || idxColon < idxEq) ? idxColon : idxEq;
            if (sepIdx <= 0) continue;
            const k = line.slice(0, sepIdx).trim().toLowerCase().replace(/_/g, '-');
            if (k === normTarget) {
              const v = line.slice(sepIdx + 1).trim();
              if (v) values.push(v);
            }
          }
        }
      }
    }

    if (values.length > 0) {
      const uniqueVals = Array.from(new Set(values));
      assignSafeProperty(extracted, ex.name || ex.type, uniqueVals);
      for (const v of uniqueVals) {
        if (!extractedResults.includes(v)) extractedResults.push(v);
      }
    }
  }

  return { extracted, extractedResults };
}

function extractFallbackHeaderQuote(headers) {
  if (!headers || typeof headers !== 'object') return null;
  const entries = typeof headers.entries === 'function'
    ? Array.from(headers.entries())
    : Object.entries(headers);

  for (const [k, v] of entries) {
    if (String(k).toLowerCase() === 'content-type' && v !== undefined && v !== null) {
      const val = Array.isArray(v) ? v.join(', ') : String(v);
      const line = `${k}: ${val}`.replace(/\s+/g, ' ').trim();
      if (line.length >= 8) return line;
    }
  }

  for (const [k, v] of entries) {
    if (v === undefined || v === null) continue;
    const val = Array.isArray(v) ? v.join(', ') : String(v);
    const line = `${k}: ${val}`.replace(/\s+/g, ' ').trim();
    if (line.length >= 8) return line;
  }

  return null;
}

/**
 * Executes a validated declarative template against `targetUrl`, automatically wrapping
 * responses in SecScan's Soft-404 shingle filter (`isSoft404Response`) and Pre-Report Gate (`verifyFindingBeforeReport`).
 *
 * @param {object|string} templateOrRaw
 * @param {string} targetUrl
 * @param {Function} fetchWithRetry
 * @param {object} [options={}]
 * @returns {Promise<object>}
 */
export async function runDeclarativeTemplate(templateOrRaw, targetUrl, fetchWithRetry, options = {}) {
  const parsed = typeof templateOrRaw === 'string'
    ? parseDeclarativeTemplate(templateOrRaw)
    : templateOrRaw;
  const tpl = validateDeclarativeTemplate(parsed);

  if (typeof fetchWithRetry !== 'function') {
    throw new TemplateValidationError('fetchWithRetry function is required to execute template');
  }

  let baseline404Res = options.baseline404Res || null;
  if (!baseline404Res && options.enableSoft404Filter !== false) {
    const canaryUrl = resolveTargetUrl(targetUrl, '/.secscan_tpl_404_canary');
    if (canaryUrl) {
      try {
        baseline404Res = await fetchWithRetry(canaryUrl, { followRedirects: false });
      } catch (err) {
        if (err?.isGovernanceBlock) throw err;
        baseline404Res = null;
      }
    }
  }

  for (const reqBlock of tpl.requests) {
    for (const relPath of reqBlock.paths) {
      const fullUrl = resolveTargetUrl(targetUrl, relPath);
      if (!fullUrl) continue;

      let res;
      try {
        res = await fetchWithRetry(fullUrl, {
          method: reqBlock.method,
          headers: reqBlock.headers,
          ...(reqBlock.body !== undefined ? { body: reqBlock.body } : {}),
          followRedirects: false
        });
      } catch (err) {
        if (err?.isGovernanceBlock) throw err;
        continue;
      }

      if (!res) continue;

      // Soft-404 suppression: skip HTTP 200 responses that match the target's soft-404 page
      const expects404 = reqBlock.matchers.some(m =>
        (m.type === 'status' && m.status.includes(404)) ||
        (m.type === 'dsl' && m.dsl.some(expr => /\bstatus_code\s*==\s*404\b/.test(expr)))
      );
      if (!expects404 && isSoft404Response(res, baseline404Res)) {
        continue;
      }

      const evalResults = reqBlock.matchers.map(m => evaluateSingleMatcher(m, res));
      const allPassed =
        reqBlock.matchersCondition === 'and'
          ? evalResults.every(r => r.matched)
          : evalResults.some(r => r.matched);

      if (!allPassed) continue;

      const quotes = Array.from(
        new Set(
          evalResults
            .map(r => r.quote)
            .filter(q => typeof q === 'string' && q.replace(/\s+/g, ' ').trim().length >= 8)
        )
      );

      if (quotes.length === 0) {
        if (typeof res.text === 'string') {
          const bodyNorm = res.text.replace(/\s+/g, ' ').trim();
          if (bodyNorm.length >= 8) {
            quotes.push(bodyNorm.slice(0, 120).trim());
          }
        }
        if (quotes.length === 0) {
          const headerQuote = extractFallbackHeaderQuote(res.headers);
          if (headerQuote) quotes.push(headerQuote);
        }
      }

      const { extracted, extractedResults } = runExtractors(reqBlock.extractors, res);

      const candidateFinding = {
        checkId: tpl.id,
        name: tpl.info.name,
        target: targetUrl,
        url: fullUrl,
        path: relPath,
        method: reqBlock.method,
        observedStatus: res.status,
        status: 'VULNERABLE',
        severity: tpl.info.severity,
        cwe: tpl.info.cwe,
        owasp: tpl.info.cveIds.length > 0
          ? 'A06:2021-Vulnerable and Outdated Components'
          : 'A05:2021-Security Misconfiguration',
        cvssScore: tpl.info.cvssScore,
        ...(tpl.info.cveIds.length > 0 ? { cve: tpl.info.cveIds[0], cveIds: tpl.info.cveIds } : { cveIds: [] }),
        ...(tpl.info.tags ? { tags: tpl.info.tags } : {}),
        ...(tpl.info.references ? { references: tpl.info.references } : {}),
        detail: `${tpl.info.description} (matched declarative template ${tpl.id} on ${reqBlock.method} ${relPath})`,
        fix: tpl.info.remediation,
        poeLevel: quotes.length > 0 ? 3 : 2,
        reproVerified: true,
        ...(quotes.length > 0 ? { evidenceQuotes: quotes } : {}),
        ...(extractedResults.length > 0 ? { extractedResults, extracted } : {}),
        ...(res.trafficId !== undefined ? { trafficId: res.trafficId } : {})
      };

      return verifyFindingBeforeReport(candidateFinding, options);
    }
  }

  return verifyFindingBeforeReport(
    {
      checkId: tpl.id,
      name: tpl.info.name,
      target: targetUrl,
      status: 'SAFE',
      severity: 'NONE',
      cveIds: [],
      detail: `Template ${tpl.id} did not match any vulnerable conditions`
    },
    options
  );
}

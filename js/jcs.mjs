/**
 * Pure zero-dependency ESM RFC 8785 JSON Canonicalization Scheme (JCS)
 * and volatile-path exclusion helper for replay-diff-kit.
 *
 * Compatible with browser ES modules and Node.js >= 18 without external packages.
 */

export const DEFAULT_JCS_MAX_NESTING_DEPTH = 64;
export const DEFAULT_VOLATILE_PATHS = Object.freeze([
  "$.timestamp",
  "$.generated_at",
  "$.updated_at",
  "$.runtime_ms",
  "$.pid",
  "$.host",
  "$.frames[*].wall_clock_ms",
  "$.metadata.run_id",
  "$.metadata.trace_id",
]);

const CONTROL_CHAR_LIMIT = 0x20;
const HIGH_SURROGATE_START = 0xd800;
const HIGH_SURROGATE_END = 0xdbff;
const LOW_SURROGATE_START = 0xdc00;
const LOW_SURROGATE_END = 0xdfff;
const HEX_PAD_WIDTH = 4;
const HEX_RADIX = 16;

const CHAR_ESCAPE_MAP = new Map([
  ["\b", "\\b"],
  ["\f", "\\f"],
  ["\n", "\\n"],
  ["\r", "\\r"],
  ["\t", "\\t"],
  ["\"", "\\\""],
  ["\\", "\\\\"],
]);

const UTF8_ENCODER = new TextEncoder();

export class JcsCanonicalizationError extends Error {
  constructor(message) {
    super(message);
    this.name = "JcsCanonicalizationError";
  }
}

export function formatJcsNumber(value) {
  if (typeof value !== "number") {
    throw new JcsCanonicalizationError(`Expected number, got ${typeof value}`);
  }
  if (!Number.isFinite(value)) {
    throw new JcsCanonicalizationError(`Non-finite number not allowed: ${String(value)}`);
  }
  if (Object.is(value, -0) || value === 0) {
    return "0";
  }
  return String(value);
}

export function formatJcsString(value) {
  if (typeof value !== "string") {
    throw new JcsCanonicalizationError(`Expected string, got ${typeof value}`);
  }
  let out = "\"";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= HIGH_SURROGATE_START && code <= HIGH_SURROGATE_END) {
      if (i + 1 >= value.length) {
        throw new JcsCanonicalizationError(
          `Unpaired high surrogate U+${code.toString(HEX_RADIX).toUpperCase()}`,
        );
      }
      const next = value.charCodeAt(i + 1);
      if (next < LOW_SURROGATE_START || next > LOW_SURROGATE_END) {
        throw new JcsCanonicalizationError(
          `Unpaired high surrogate U+${code.toString(HEX_RADIX).toUpperCase()}`,
        );
      }
      out += value[i] + value[i + 1];
      i += 1;
      continue;
    }
    if (code >= LOW_SURROGATE_START && code <= LOW_SURROGATE_END) {
      throw new JcsCanonicalizationError(
        `Unpaired low surrogate U+${code.toString(HEX_RADIX).toUpperCase()}`,
      );
    }
    const ch = value[i];
    const mapped = CHAR_ESCAPE_MAP.get(ch);
    if (mapped !== undefined) {
      out += mapped;
    } else if (code < CONTROL_CHAR_LIMIT) {
      out += `\\u${code.toString(HEX_RADIX).padStart(HEX_PAD_WIDTH, "0")}`;
    } else {
      out += ch;
    }
  }
  out += "\"";
  return out;
}

function compareUtf16CodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function deepClone(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item));
  }
  const out = {};
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (value[key] !== undefined) {
      out[key] = deepClone(value[key]);
    }
  }
  return out;
}

function parseVolatilePath(path) {
  let normalized = String(path).trim();
  if (normalized.startsWith("$.")) {
    normalized = normalized.slice(2);
  } else if (normalized.startsWith("$")) {
    normalized = normalized.slice(1).replace(/^\.+/, "");
  }
  if (!normalized) {
    return [];
  }
  const tokens = [];
  const parts = normalized.split(".");
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i].trim();
    if (!part) {
      continue;
    }
    if (part.endsWith("[*]")) {
      const head = part.slice(0, -3);
      if (head) {
        tokens.push(head);
      }
      tokens.push("*");
    } else {
      tokens.push(part);
    }
  }
  return tokens;
}

function deleteAtSegments(node, segments) {
  if (segments.length === 0 || node === null || typeof node !== "object") {
    return node;
  }
  const head = segments[0];
  const tail = segments.slice(1);
  if (Array.isArray(node)) {
    if (head === "*") {
      if (tail.length === 0) {
        return [];
      }
      return node.map((item) => deleteAtSegments(item, tail));
    }
    if (/^\d+$/.test(head)) {
      const idx = Number.parseInt(head, 10);
      if (idx >= 0 && idx < node.length) {
        if (tail.length === 0) {
          node.splice(idx, 1);
        } else {
          node[idx] = deleteAtSegments(node[idx], tail);
        }
      }
    }
    return node;
  }
  if (tail.length === 0) {
    if (head === "*") {
      return {};
    }
    delete node[head];
    return node;
  }
  if (head === "*") {
    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      node[key] = deleteAtSegments(node[key], tail);
    }
  } else if (Object.prototype.hasOwnProperty.call(node, head)) {
    node[head] = deleteAtSegments(node[head], tail);
  }
  return node;
}

export function stripVolatilePaths(value, volatilePaths = DEFAULT_VOLATILE_PATHS) {
  let cloned = deepClone(value);
  for (let i = 0; i < volatilePaths.length; i += 1) {
    const segments = parseVolatilePath(volatilePaths[i]);
    if (segments.length > 0) {
      cloned = deleteAtSegments(cloned, segments);
    }
  }
  return cloned;
}

function encodeJcsValue(value, depth, maxDepth) {
  if (depth > maxDepth) {
    throw new JcsCanonicalizationError(
      `Value nesting depth exceeds maxNestingDepth=${maxDepth}`,
    );
  }
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    return formatJcsNumber(value);
  }
  if (typeof value === "string") {
    return formatJcsString(value);
  }
  if (Array.isArray(value)) {
    const parts = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      parts[i] = encodeJcsValue(value[i], depth + 1, maxDepth);
    }
    return `[${parts.join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort(compareUtf16CodeUnits);
    const members = new Array(keys.length);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      members[i] = `${formatJcsString(key)}:${encodeJcsValue(value[key], depth + 1, maxDepth)}`;
    }
    return `{${members.join(",")}}`;
  }
  throw new JcsCanonicalizationError(`Unsupported JSON value type: ${typeof value}`);
}

export function canonicalizeJcs(value, options = {}) {
  const maxDepth =
    options.maxNestingDepth === undefined
      ? DEFAULT_JCS_MAX_NESTING_DEPTH
      : options.maxNestingDepth;
  const target =
    options.volatilePaths !== undefined && options.volatilePaths !== null
      ? stripVolatilePaths(value, options.volatilePaths)
      : value;
  return encodeJcsValue(target, 0, maxDepth);
}

export function canonicalizeJcsBytes(value, options = {}) {
  return UTF8_ENCODER.encode(canonicalizeJcs(value, options));
}

export async function computeJcsDigestSha256(value, options = {}) {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("Web Crypto SubtleCrypto is required for SHA-256 JCS digesting");
  }
  const bytes = canonicalizeJcsBytes(value, options);
  const buffer = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const digest = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < digest.length; i += 1) {
    hex += digest[i].toString(16).padStart(2, "0");
  }
  return hex;
}

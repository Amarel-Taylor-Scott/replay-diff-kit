/**
 * Pure zero-dependency ESM deterministic replay tape recorder and FNV-1a hasher.
 * Compatible with browser ES modules and Node.js >= 18 without external packages.
 */

export const FNV_OFFSET_BASIS = 0x811c9dc5;
export {
  DEFAULT_JCS_MAX_NESTING_DEPTH,
  DEFAULT_VOLATILE_PATHS,
  JcsCanonicalizationError,
  canonicalizeJcs,
  canonicalizeJcsBytes,
  computeJcsDigestSha256,
  formatJcsNumber,
  formatJcsString,
  stripVolatilePaths,
} from "./jcs.mjs";
export const FNV_PRIME = 0x01000193;
export const FNV_DUAL_SEED = 0x9e3779b9;
export const DEFAULT_TAPE_SCHEMA_VERSION = 1;
export const DEFAULT_TICK_RATE_HZ = 60;
export const DEFAULT_HEX_WIDTH = 8;

function cloneJsonSafe(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite number is not valid in canonical JSON");
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => cloneJsonSafe(item));
  }
  if (typeof value === "object") {
    const out = {};
    const keys = Object.keys(value).sort();
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const entry = value[key];
      if (entry !== undefined) {
        out[key] = cloneJsonSafe(entry);
      }
    }
    return out;
  }
  throw new TypeError(`Unsupported value type for canonical JSON: ${typeof value}`);
}

export function canonicalizeValue(value) {
  return cloneJsonSafe(value);
}

export function canonicalJson(value) {
  return JSON.stringify(canonicalizeValue(value));
}

export function fnv1aUpdate(hash, text, prime = FNV_PRIME) {
  let h = hash >>> 0;
  const bytes = new TextEncoder().encode(String(text));
  for (let i = 0; i < bytes.length; i += 1) {
    h ^= bytes[i];
    h = Math.imul(h, prime) >>> 0;
  }
  return h >>> 0;
}

export function fnv1aHex(text, options = {}) {
  const offset = options.offsetBasis ?? FNV_OFFSET_BASIS;
  const prime = options.prime ?? FNV_PRIME;
  const width = options.hexWidth ?? DEFAULT_HEX_WIDTH;
  const hash = fnv1aUpdate(offset, text, prime);
  return hash.toString(16).padStart(width, "0");
}

export function fnv1aDual64Hex(text, tick = 0, options = {}) {
  const offset = options.offsetBasis ?? FNV_OFFSET_BASIS;
  const dualSeed = options.dualSeed ?? FNV_DUAL_SEED;
  const prime = options.prime ?? FNV_PRIME;
  const width = options.hexWidth ?? DEFAULT_HEX_WIDTH;
  const str = String(text);
  const laneA = fnv1aUpdate(offset, str, prime);
  const laneB = fnv1aUpdate(dualSeed, `${str}|${Math.trunc(Number(tick))}`, prime);
  return `${laneA.toString(16).padStart(width, "0")}${laneB.toString(16).padStart(width, "0")}`;
}

export function hashTokens(tokens, options = {}) {
  const offset = options.offsetBasis ?? FNV_OFFSET_BASIS;
  const prime = options.prime ?? FNV_PRIME;
  const width = options.hexWidth ?? DEFAULT_HEX_WIDTH;
  let h = offset >>> 0;
  for (let i = 0; i < tokens.length; i += 1) {
    h = fnv1aUpdate(h, tokens[i], prime);
    h = fnv1aUpdate(h, "|", prime);
  }
  return (h >>> 0).toString(16).padStart(width, "0");
}

export function computeStateDigest(state, tick = 0, mode = "fnv1a_32", options = {}) {
  const serialized = typeof state === "string" ? state : canonicalJson(state);
  if (mode === "fnv1a_32") {
    return fnv1aHex(serialized, options);
  }
  if (mode === "fnv1a_dual64") {
    return fnv1aDual64Hex(serialized, tick, options);
  }
  throw new RangeError(`Unsupported hash mode: ${mode}`);
}

export function coreTapePayload(tape) {
  const core = {
    schema_version: tape.schema_version,
    seed: tape.seed,
    engine_version: tape.engine_version,
    tick_rate_hz: tape.tick_rate_hz,
    frames: tape.frames,
  };
  if (tape.metadata !== undefined) {
    core.metadata = tape.metadata;
  }
  return core;
}

export async function computeTapeDigestSha256(tape) {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("Web Crypto SubtleCrypto is required for SHA-256 tape sealing");
  }
  const encoder = new TextEncoder();
  const payload = encoder.encode(canonicalJson(coreTapePayload(tape)));
  const buffer = await globalThis.crypto.subtle.digest("SHA-256", payload);
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sealTape(tape) {
  const snapshot = cloneJsonSafe(tape);
  delete snapshot.integrity_digest;
  const digest = await computeTapeDigestSha256(snapshot);
  return { ...snapshot, integrity_digest: digest };
}

export function createTapeRecorder(config) {
  if (!config || typeof config !== "object") {
    throw new TypeError("Tape recorder requires a configuration object");
  }
  const seed = Number(config.seed);
  if (!Number.isInteger(seed)) {
    throw new TypeError("Tape seed must be an integer");
  }
  const engineVersion = String(config.engineVersion ?? "").trim();
  if (!engineVersion) {
    throw new TypeError("Tape engineVersion must be a non-empty string");
  }
  const tickRateHz = config.tickRateHz === undefined ? DEFAULT_TICK_RATE_HZ : Number(config.tickRateHz);
  if (!Number.isInteger(tickRateHz) || tickRateHz < 1) {
    throw new RangeError("Tape tickRateHz must be a positive integer");
  }
  const schemaVersion = config.schemaVersion ?? DEFAULT_TAPE_SCHEMA_VERSION;
  const hashMode = config.hashMode ?? "fnv1a_32";
  const metadata = config.metadata === undefined ? undefined : cloneJsonSafe(config.metadata);

  const frames = [];
  let lastTick = null;

  function recordFrame(tick, input, stateOrDigest = null, includeSnapshot = false) {
    const numTick = Number(tick);
    if (!Number.isInteger(numTick) || numTick < 0) {
      throw new RangeError(`Frame tick must be a non-negative integer: ${tick}`);
    }
    if (lastTick !== null && numTick <= lastTick) {
      throw new RangeError(`Frame ticks must strictly increase: ${numTick} after ${lastTick}`);
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new TypeError("Frame input must be a plain object");
    }
    const entry = {
      tick: numTick,
      input: cloneJsonSafe(input),
    };
    if (stateOrDigest !== null && stateOrDigest !== undefined) {
      if (typeof stateOrDigest === "string") {
        entry.digest = stateOrDigest;
      } else {
        entry.digest = computeStateDigest(stateOrDigest, numTick, hashMode);
        if (includeSnapshot) {
          entry.snapshot = cloneJsonSafe(stateOrDigest);
        }
      }
    }
    frames.push(entry);
    lastTick = numTick;
    return cloneJsonSafe(entry);
  }

  function getFrames() {
    return cloneJsonSafe(frames);
  }

  function getTraceMap() {
    const trace = {};
    for (let i = 0; i < frames.length; i += 1) {
      const frame = frames[i];
      if (typeof frame.digest === "string") {
        trace[String(frame.tick)] = frame.digest;
      }
    }
    return trace;
  }

  function exportTape() {
    const tape = {
      schema_version: schemaVersion,
      seed,
      engine_version: engineVersion,
      tick_rate_hz: tickRateHz,
      frames: cloneJsonSafe(frames),
    };
    if (metadata !== undefined) {
      tape.metadata = cloneJsonSafe(metadata);
    }
    return tape;
  }

  async function exportSealedTape() {
    return sealTape(exportTape());
  }

  return {
    recordFrame,
    getFrames,
    getTraceMap,
    exportTape,
    exportSealedTape,
  };
}

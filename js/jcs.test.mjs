import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_VOLATILE_PATHS,
  JcsCanonicalizationError,
  canonicalizeJcs,
  canonicalizeJcsBytes,
  computeJcsDigestSha256,
  formatJcsNumber,
  formatJcsString,
  stripVolatilePaths,
} from "./jcs.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = path.resolve(HERE, "..", "config", "jcs_parity_vectors.json");
const VECTORS = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));

test("RFC 8785 JCS canonical_vectors match exact expected output in ESM JS", () => {
  for (const vec of VECTORS.canonical_vectors) {
    const actual = canonicalizeJcs(vec.input);
    assert.equal(actual, vec.expected, `mismatch on vector ${vec.id}`);
    const bytes = canonicalizeJcsBytes(vec.input);
    assert.equal(new TextDecoder().decode(bytes), vec.expected);
  }
});

test("volatile_exclusion_vectors produce identical RFC 8785 JSON and SHA-256 digests", async () => {
  for (const vec of VECTORS.volatile_exclusion_vectors) {
    const leftText = canonicalizeJcs(vec.left, { volatilePaths: vec.volatile_paths });
    const rightText = canonicalizeJcs(vec.right, { volatilePaths: vec.volatile_paths });
    assert.equal(leftText, vec.expected, `left mismatch on ${vec.id}`);
    assert.equal(rightText, vec.expected, `right mismatch on ${vec.id}`);

    const leftSha = await computeJcsDigestSha256(vec.left, { volatilePaths: vec.volatile_paths });
    const rightSha = await computeJcsDigestSha256(vec.right, { volatilePaths: vec.volatile_paths });
    assert.equal(leftSha.length, 64);
    assert.equal(leftSha, rightSha);
  }
});

test("stripVolatilePaths does not mutate inputs and honors DEFAULT_VOLATILE_PATHS", () => {
  const input = {
    timestamp: "2026-12-21T00:00:00Z",
    metadata: { run_id: "abc", lane: "stable" },
    frames: [{ tick: 0, wall_clock_ms: 42.5, val: 1 }],
  };
  const stripped = stripVolatilePaths(input, DEFAULT_VOLATILE_PATHS);
  assert.equal(input.timestamp, "2026-12-21T00:00:00Z");
  assert.equal(stripped.timestamp, undefined);
  assert.equal(stripped.metadata.run_id, undefined);
  assert.equal(stripped.metadata.lane, "stable");
  assert.equal(stripped.frames[0].wall_clock_ms, undefined);
  assert.equal(stripped.frames[0].val, 1);
});

test("JCS formatter rejects non-finite numbers and unpaired UTF-16 surrogates", () => {
  assert.throws(() => formatJcsNumber(Number.NaN), JcsCanonicalizationError);
  assert.throws(() => formatJcsNumber(Number.POSITIVE_INFINITY), JcsCanonicalizationError);
  assert.throws(() => formatJcsString("\ud800"), JcsCanonicalizationError);
  assert.throws(() => formatJcsString("\udc00"), JcsCanonicalizationError);
});

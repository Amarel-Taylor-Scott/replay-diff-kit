import assert from "node:assert/strict";
import test from "node:test";

import {
  canonicalJson,
  computeStateDigest,
  createTapeRecorder,
  fnv1aDual64Hex,
  fnv1aHex,
  hashTokens,
  sealTape,
} from "./replay_tape.mjs";

test("fnv1aHex matches standard 32-bit test vectors", () => {
  assert.equal(fnv1aHex(""), "811c9dc5");
  assert.equal(fnv1aHex("a"), "e40c292c");
  assert.equal(fnv1aHex("foobar"), "bf9cf968");
});

test("hashTokens follows trailing pipe delimiter convention", () => {
  const fromTokens = hashTokens(["mode", 1337, 42]);
  const direct = fnv1aHex("mode|1337|42|");
  assert.equal(fromTokens, direct);
  assert.equal(fromTokens.length, 8);
});

test("fnv1aDual64Hex produces deterministic 16-char hex digest sensitive to tick", () => {
  const h1 = fnv1aDual64Hex('{"x":1}', 10);
  const h2 = fnv1aDual64Hex('{"x":1}', 10);
  const h3 = fnv1aDual64Hex('{"x":1}', 11);
  assert.equal(h1.length, 16);
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
});

test("canonicalJson sorts object keys recursively and normalizes negative zero", () => {
  assert.equal(
    canonicalJson({ z: -0, a: { c: 2, b: 1 }, ignored: undefined }),
    '{"a":{"b":1,"c":2},"z":0}',
  );
  assert.throws(() => canonicalJson({ bad: Number.NaN }), TypeError);
});

test("createTapeRecorder enforces strictly increasing ticks and returns immutable copies", () => {
  const recorder = createTapeRecorder({
    seed: 1337,
    engineVersion: "kernel-1.0.0",
    tickRateHz: 60,
    hashMode: "fnv1a_32",
    metadata: { lane: "alpha" },
  });

  const rec0 = recorder.recordFrame(0, { moveX: 1, action: false }, { x: 0, y: 0 }, true);
  recorder.recordFrame(1, { moveX: 0, action: true }, { x: 1, y: 0 }, true);
  assert.throws(() => recorder.recordFrame(1, { moveX: 0 }), RangeError);
  assert.throws(() => recorder.recordFrame(-1, { moveX: 0 }), RangeError);

  rec0.input.moveX = 99;
  const frames = recorder.getFrames();
  assert.equal(frames[0].input.moveX, 1);
  assert.equal(frames[0].digest, computeStateDigest({ x: 0, y: 0 }, 0, "fnv1a_32"));
  assert.deepEqual(frames[0].snapshot, { x: 0, y: 0 });

  const trace = recorder.getTraceMap();
  assert.equal(Object.keys(trace).length, 2);
  assert.equal(trace["0"], frames[0].digest);
});

test("sealTape stamps deterministic 64-char SHA-256 integrity_digest", async () => {
  const recorder = createTapeRecorder({
    seed: 42071,
    engineVersion: "kernel3d-0.1.0",
    tickRateHz: 60,
    hashMode: "fnv1a_dual64",
  });
  recorder.recordFrame(0, { forward: 0 }, { x: 0, y: 0 });
  recorder.recordFrame(1, { forward: 1 }, { x: 0, y: 1 });
  const sealedA = await recorder.exportSealedTape();
  const sealedB = await sealTape(recorder.exportTape());
  assert.equal(sealedA.integrity_digest.length, 64);
  assert.equal(sealedA.integrity_digest, sealedB.integrity_digest);
});

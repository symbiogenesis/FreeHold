// SPDX-License-Identifier: Apache-2.0
// Host-only example for the [detached evidence interface](../../../docs/implementation/contracts/application-host.md#detached-object-evidence).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

// (import "h" "m" (memory 1 1))
// (func $start (memory.copy (i32.const dst) (i32.const src) (i32.const n)))
// (start $start)
function fitsOperand(value) {
  // This one instruction shape uses nonnegative one-byte signed LEBs.
  return Number.isInteger(value) && value >= 0 && value < 64;
}

function copyModule(dst, src, n) {
  assert([dst, src, n].every(fitsOperand));
  return Buffer.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    1, 4, 1, 0x60, 0, 0,
    2, 9, 1, 1, 104, 1, 109, 2, 1, 1, 1,
    3, 2, 1, 0,
    8, 1, 0,
    10, 14, 1, 12, 0, 0x41, dst, 0x41, src, 0x41, n, 0xfc, 10, 0, 0, 0x0b,
  ]);
}

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

// The host owns the allocation and the field layout. The guest cannot
// enlarge either extent. Bytes [12,16) are a sibling field, [16,20) a peer.
const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
const bytes = new Uint8Array(memory.buffer);
const binding = { memory, epoch: 1, initialized: 4, writable: true };
const moduleBytes = copyModule(8, 0, 4);
const evidence = { digest: digest(moduleBytes), epoch: 1, dst: 8, src: 0, n: 4 };

function start(candidate, claim, current) {
  if (!claim) return "missing";
  if (claim.digest !== digest(candidate)) return "identity";
  const { dst, src, n } = claim;
  if (![dst, src, n].every(fitsOperand)) return "operand";
  if (!candidate.equals(copyModule(dst, src, n))) return "instruction";
  if (current.memory !== memory || claim.epoch !== current.epoch) return "binding";
  if (src + n > 8 || dst < 8 || dst + n > 16) return "allocation";
  if (dst + n > 12) return "field";
  if (src + n > current.initialized) return "initialization";
  if (!current.writable) return "permission";
  new WebAssembly.Instance(new WebAssembly.Module(candidate), { h: { m: current.memory } });
  return "copied";
}

bytes.fill(0xff);
bytes.set([1, 2, 3, 4]);
const before = bytes.slice();
const observations = [];
function refuse(expected, candidate, claim, current = binding) {
  assert(WebAssembly.validate(candidate));
  assert.equal(start(candidate, claim, current), expected);
  assert.deepEqual(bytes, before);
  observations.push([expected, digest(candidate), digest(bytes)]);
}

refuse("missing", moduleBytes, null);
refuse("operand", moduleBytes, { ...evidence, n: 260 });
refuse("binding", moduleBytes, evidence, { ...binding, epoch: 2 });
refuse("binding", moduleBytes, evidence, {
  ...binding, memory: new WebAssembly.Memory({ initial: 1, maximum: 1 }),
});
refuse("initialization", moduleBytes, evidence, { ...binding, initialized: 3 });
refuse("permission", moduleBytes, evidence, { ...binding, writable: false });

for (const [dst, reason] of [[9, "field"], [13, "allocation"]]) {
  const changed = copyModule(dst, 0, 4);
  refuse("identity", changed, evidence);
  const refreshed = { ...evidence, digest: digest(changed) };
  refuse("instruction", changed, refreshed);
  refuse(reason, changed, { ...refreshed, dst });

  // Show why ordinary Core validation cannot be the object test. Only the
  // disposable control instance executes the crossing copy.
  const scratch = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  const view = new Uint8Array(scratch.buffer);
  view.set(before);
  new WebAssembly.Instance(new WebAssembly.Module(changed), { h: { m: scratch } });
  assert.equal(view[dst + 3], 4);
  observations.push(["scratch", digest(changed), digest(view)]);
}
assert.equal(start(moduleBytes, evidence, binding), "copied");
const expected = before.slice();
expected.set(before.slice(0, 4), 8);
assert.deepEqual(bytes, expected);
observations.push(["copied", digest(moduleBytes), digest(bytes)]);
console.log(process.argv[2] === "--transcript"
  ? JSON.stringify(observations)
  : "ok wasm-host: detached memory.copy controls");

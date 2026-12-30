// SPDX-License-Identifier: Apache-2.0
// Observe the [fixed host comparison](../../docs/implementation/contracts/wasm-execution.md#unute-session-comparison).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const bytes = readFileSync(process.argv[2]);
const module = new WebAssembly.Module(bytes);
const inputs = JSON.parse(process.argv[3]);

function digest(data) {
  return createHash("sha256").update(data).digest("hex");
}

function run([seed, steps]) {
  const m = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  const page = new Uint8Array(m.buffer);
  page[0] = seed;
  const imports = [];
  function record(value) {
    imports.push([value, digest(page)]);
  }

  const events = [];
  let instance;
  for (const delta of [null, ...steps]) {
    let outcome;
    try {
      if (delta === null) {
        instance = new WebAssembly.Instance(module, { h: { m, record } });
        outcome = "ready";
      } else {
        outcome = instance.exports.step(delta);
      }
    } catch (error) {
      if (!(error instanceof WebAssembly.RuntimeError) || error.message !== "unreachable") throw error;
      outcome = "unreachable";
    }
    events.push({ imports: imports.splice(0), outcome, page_sha256: digest(page) });
    if (outcome === "unreachable") break;
  }
  return events;
}

console.log(JSON.stringify({ module_sha256: digest(bytes), runs: inputs.map(run) }));

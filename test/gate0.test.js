import test from "node:test";
import assert from "node:assert/strict";
import { runGate0 } from "../scripts/gate0-libpg-query.mjs";

test("Gate 0: libpg-query@18.3.0 WASM loads and parses under 500ms on current Node runtime", async () => {
  const res = await runGate0(false);
  assert.equal(res.passed, true, `Expected Gate 0 pass, got: ${JSON.stringify(res)}`);
  assert.ok(res.warmMaxMs < 500, `Expected warm parse < 500ms, got ${res.warmMaxMs}`);
  assert.ok(res.statementCount >= 20);
});

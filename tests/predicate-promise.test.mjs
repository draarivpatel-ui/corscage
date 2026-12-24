import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';

const cjs = createRequire(import.meta.url)('../cjs/index.cjs');

for (const [kind, api] of [['esm', esm], ['cjs', cjs]]) {
  test('a rejected promise from the predicate denies without an unhandled rejection (' + kind + ')', async () => {
    const seen = [];
    const listener = (error) => seen.push(error);
    process.on('unhandledRejection', listener);
    try {
      const policy = api.createCorsPolicy({ originPredicate: () => Promise.reject(new Error('down')) });
      assert.equal(policy.isOriginAllowed('https://a.example'), false);
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      process.off('unhandledRejection', listener);
    }
    assert.deepEqual(seen, []);
  });
}

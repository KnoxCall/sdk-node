// Row 3-1537 (wave-3): a non-finite number in an encrypt or tokenize payload is
// refused BEFORE any request, with the error the server's `value_not_encodable`
// surfaces as: a KnoxCallError whose `code` is `value_not_encodable`.
//
// THE DEFECT. The request body is serialised with JSON.stringify, which writes
// NaN, Infinity and -Infinity as `null`. So `crypto.encryptData({amount: NaN})`
// sent `{"data":{"amount":null}}`, the server encrypted `null`, and the caller got
// a ciphertext for a value it never sent, with no error. Vault metadata was
// changed the same way. See sdk/PARITY.md (crypto, "A non-finite number").

import { describe, it, expect } from 'vitest';
import { KnoxCall, KnoxCallError } from '../src/index.js';

interface StubCall {
  url: string;
  method: string;
  body?: string;
}

function makeStub() {
  const calls: StubCall[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : (input as Request).url;
    calls.push({ url, method: init?.method ?? 'GET', body: typeof init?.body === 'string' ? init.body : undefined });
    const path = new URL(url).pathname;
    const data = path === '/v1/encrypt'
      ? { ciphertext: 'kc:sealed', key: 'default', key_version: 1 }
      : path.endsWith('/tokens/bulk')
        ? { tokens: [], count: 0 }
        : { id: 't1', token: 'tok_1', vault_id: 'v1', expires_at: null, created_at: '2026-12-02T00:00:00Z' };
    return new Response(JSON.stringify({ data, meta: { request_id: 'req-1' } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  return { fetchImpl, calls };
}

function makeClient(fetchImpl: typeof fetch, jsonReplacer?: (key: string, value: unknown) => unknown) {
  return new KnoxCall({
    tenant: 'globex',
    baseUrl: 'https://api.test',
    bootstrap: { type: 'access_token', accessToken: 'kc_live_x' },
    fetchImpl,
    jsonReplacer,
  });
}

const NON_FINITE: Array<[string, number]> = [['NaN', Number.NaN], ['Infinity', Infinity], ['-Infinity', -Infinity]];

async function refusal(p: Promise<unknown>): Promise<unknown> {
  return p.then(() => null, (e: unknown) => e);
}

function expectValueNotEncodable(err: unknown, label: string): void {
  expect(err, `${label}: no error was raised`).toBeInstanceOf(KnoxCallError);
  expect((err as KnoxCallError).code, label).toBe('value_not_encodable');
  // Client-side: no HTTP exchange happened, so there is no status to report.
  expect((err as KnoxCallError).status, label).toBeUndefined();
}

describe('row 3-1537: crypto.encryptData refuses a non-finite number before any request', () => {
  for (const [name, v] of NON_FINITE) {
    it(`${name}, top-level and nested: KnoxCallError value_not_encodable, no request made`, async () => {
      const { fetchImpl, calls } = makeStub();
      const client = makeClient(fetchImpl);
      for (const data of [v, { amount: v }, { a: { b: [1, 2, v] } }, [{ x: 'ok' }, { y: v }]]) {
        const err = await refusal(client.crypto.encryptData(data));
        expectValueNotEncodable(err, `${name} in ${JSON.stringify(data)}`);
      }
      expect(calls, 'nothing may be sent: the server would have encrypted null').toEqual([]);
    });
  }

  it('finite numbers, including the extremes, are encrypted exactly as sent', async () => {
    const { fetchImpl, calls } = makeStub();
    const client = makeClient(fetchImpl);
    const data = { max: 1.7976931348623157e308, tiny: 5e-324, neg: -12.5, zero: 0, list: [1, 2, 3] };
    const out = await client.crypto.encryptData(data);
    expect(out.ciphertext).toBe('kc:sealed');
    expect(calls).toHaveLength(1);
    expect(JSON.parse(calls[0].body!).data).toEqual(data);
  });

  it("the check reads the body as it would be SENT: the client's own jsonReplacer is applied first", async () => {
    const { fetchImpl, calls } = makeStub();
    const client = makeClient(fetchImpl, (_k, v) => (typeof v === 'number' && !Number.isFinite(v) ? String(v) : v));
    await client.crypto.encryptData({ amount: Infinity });
    expect(calls).toHaveLength(1);
    expect(JSON.parse(calls[0].body!).data).toEqual({ amount: 'Infinity' });
  });
});

describe('row 3-1537: vaults.tokenize and bulkTokenize refuse a non-finite number, metadata included', () => {
  for (const [name, v] of NON_FINITE) {
    it(`${name} in tokenize metadata (top-level and nested): refused, no request made`, async () => {
      const { fetchImpl, calls } = makeStub();
      const client = makeClient(fetchImpl);
      for (const metadata of [{ score: v }, { a: { b: [v] } }]) {
        const err = await refusal(client.vaults.tokenize('cards', { value: '4111111111111111', metadata }));
        expectValueNotEncodable(err, `${name} in ${JSON.stringify(metadata)}`);
      }
      const asValue = await refusal(client.vaults.tokenize('cards', { value: v as unknown as string }));
      expectValueNotEncodable(asValue, `${name} as the value`);
      expect(calls).toEqual([]);
    });

    it(`${name} in one bulk entry's metadata: the whole batch is refused, no request made`, async () => {
      const { fetchImpl, calls } = makeStub();
      const client = makeClient(fetchImpl);
      const err = await refusal(client.vaults.bulkTokenize('cards', {
        values: [{ value: 'a' }, { value: 'b', metadata: { n: { deep: v } } }],
      }));
      expectValueNotEncodable(err, `${name} in bulk metadata`);
      expect(calls).toEqual([]);
    });
  }

  it('finite metadata is sent exactly as given', async () => {
    const { fetchImpl, calls } = makeStub();
    const client = makeClient(fetchImpl);
    await client.vaults.tokenize('cards', { value: '4111111111111111', metadata: { score: 0.25, n: [1, -1] } });
    await client.vaults.bulkTokenize('cards', { values: [{ value: 'a', metadata: { n: 3 } }] });
    expect(calls).toHaveLength(2);
    expect(JSON.parse(calls[0].body!).metadata).toEqual({ score: 0.25, n: [1, -1] });
    expect(JSON.parse(calls[1].body!).values[0].metadata).toEqual({ n: 3 });
  });
});

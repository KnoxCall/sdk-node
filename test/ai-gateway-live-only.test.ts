// AI Gateway control plane in Test mode — wave-3 row 3-87 (sdk/PARITY.md §11).
//
// Gateways, agents, agent tokens and the firewall/PII policies are not
// partitioned by mode on the server: each tenant has ONE copy, the one Live
// traffic uses. So a Test-mode credential reads them and is refused
// `403 ai_gateway_live_only` on every write. MCP servers ARE partitioned, and
// the two dry-run testers save nothing, so those still answer.
//
// The SDK needs no code for this — the mapper keys on STATUS (PARITY §16) —
// so what this file pins is the contract a caller sees: the refusal arrives as
// a PermissionDeniedError carrying the code and the request id, it is not
// retried, and a read through the same Test-mode client still unwraps the
// real {data, meta} envelope.
import { describe, it, expect } from 'vitest';
import { KnoxCall, PermissionDeniedError } from '../src/index.js';

const LIVE_ONLY_BODY = {
  error: {
    type: 'ai_gateway_live_only',
    message:
      'AI Gateway configuration (gateways, agents, agent tokens, firewall and PII policies) is shared ' +
      'with Live mode, so a Test-mode credential can read it but not change it. Make this change with ' +
      'a Live API key on api.knoxcall.com.',
    request_id: 'req_live_only',
  },
};

/** Mirrors the server's rule closely enough to tell the two answers apart. */
function testModeClient(calls: string[]) {
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    const path = new URL(String(url)).pathname;
    calls.push(`${method} ${path}`);
    const json = (status: number, body: unknown, extra: Record<string, string> = {}) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...extra } });
    const exempt = /\/mcp-servers(\/|$)/.test(path) || /\/(firewall-policies|pii-recognizers)\/test$/.test(path);
    if (method === 'GET' || exempt) {
      return json(200, { data: { id: 'ag_live', slug: 'prod-assistant', firewall_policy_id: 'fp_1' }, meta: { request_id: 'req_read' } });
    }
    return json(403, LIVE_ONLY_BODY, { 'X-Request-Id': 'req_live_only' });
  }) as unknown as typeof fetch;
  return new KnoxCall({
    tenant: 'acme',
    sandbox: true,
    bootstrap: { type: 'access_token', accessToken: 'kc_test_x' },
    fetchImpl,
  });
}

const REFUSED: Array<[string, (c: KnoxCall) => Promise<unknown>]> = [
  ['createGateway', (c) => c.aiGateway.createGateway({ name: 'Prod', slug: 'prod' })],
  ['updateGateway', (c) => c.aiGateway.updateGateway('gw_1', { name: 'Prod 2' })],
  ['deleteGateway', (c) => c.aiGateway.deleteGateway('gw_1')],
  ['createAgent', (c) => c.aiGateway.createAgent('gw_1', { name: 'Copilot', slug: 'copilot' })],
  ['updateAgent', (c) => c.aiGateway.updateAgent('ag_live', { firewall_policy_id: null, pii_redact_policy_id: null })],
  ['deleteAgent', (c) => c.aiGateway.deleteAgent('ag_live')],
  ['mintToken', (c) => c.aiGateway.mintToken('ag_live', { kind: 'agent' })],
  ['revokeToken', (c) => c.aiGateway.revokeToken('ag_live', 'tok_1')],
  ['revokeGatewayToken', (c) => c.aiGateway.revokeGatewayToken('gw_1', 'tok_1')],
  ['createFirewallPolicy', (c) => c.aiGateway.createFirewallPolicy({ name: 'strict', heuristics: [] } as any)],
  ['updateFirewallPolicy', (c) => c.aiGateway.updateFirewallPolicy('fp_1', { action: 'warn' } as any)],
  ['deleteFirewallPolicy', (c) => c.aiGateway.deleteFirewallPolicy('fp_1')],
  ['createPiiPolicy', (c) => c.aiGateway.createPiiPolicy({ name: 'hipaa' } as any)],
  ['updatePiiPolicy', (c) => c.aiGateway.updatePiiPolicy('pp_1', { description: 'x' } as any)],
  ['deletePiiPolicy', (c) => c.aiGateway.deletePiiPolicy('pp_1')],
  ['createPiiRecognizer', (c) => c.aiGateway.createPiiRecognizer({ name: 'mrn', kind: 'regex', pattern: 'MRN-\\d+' } as any)],
  ['updatePiiRecognizer', (c) => c.aiGateway.updatePiiRecognizer('rc_1', { enabled: false } as any)],
  ['deletePiiRecognizer', (c) => c.aiGateway.deletePiiRecognizer('rc_1')],
];

describe('aiGateway — a Test-mode credential is refused ai_gateway_live_only on writes', () => {
  for (const [name, call] of REFUSED) {
    it(`${name} rejects with a typed PermissionDeniedError carrying the code, once`, async () => {
      const calls: string[] = [];
      const err = await call(testModeClient(calls)).then(
        () => { throw new Error(`${name} resolved; the server refused it`); },
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(PermissionDeniedError);
      const e = err as PermissionDeniedError;
      expect(e.status).toBe(403);
      expect(e.code).toBe('ai_gateway_live_only');
      expect(e.requestId).toBe('req_live_only');
      expect(e.message).toMatch(/Live API key/);
      // A 403 is not retryable: retrying the same Test credential gets the same answer.
      expect(calls).toHaveLength(1);
    });
  }

  it('a read through the same Test-mode client still returns the Live row', async () => {
    const agent = await testModeClient([]).aiGateway.getAgent('ag_live');
    expect(agent.id).toBe('ag_live');
    expect(agent.firewall_policy_id).toBe('fp_1');
  });

  it('an MCP server write is not refused: MCP servers are partitioned by mode', async () => {
    const server = await testModeClient([]).aiGateway.updateMcpServer('mcp_test', { name: 'tools' } as any);
    expect(server.id).toBe('ag_live');
  });
});

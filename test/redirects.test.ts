// The no-redirect rule (PARITY §4 and §5, wave-3 row 3-1020), driven by the
// CROSS-LANGUAGE fixture sdk/fixtures/redirect-policy.json over two REAL
// loopback origins (a second port is a second origin). python/go/php/ruby run
// the same cases. The merge-required twin of this file is
// tests/coverage/sdk-redirect-credential-custody-coverage.test.ts at the repo
// root, which also drives this SDK's other credential-bearing paths.
//
// Before the fix, fetch followed: the target received x-knoxcall-key,
// X-Knox-Upstream-Authorization and the 307/308 body, and a mint adopted the
// target's token.
import { afterEach, describe, expect, it } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { KnoxCall, KnoxCallError, SignupError, claimSignup, signup } from "../src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE_PATH = join(HERE, "..", "..", "fixtures", "redirect-policy.json");

interface Case {
  name: string;
  surface: "call" | "ephemeral" | "management" | "token";
  credential: "legacy_key" | "oauth_token" | "client_credentials";
  method: string;
  status: number;
  target: "cross_origin" | "same_origin";
  expect: { outcome: "raw_3xx" | "redirect_refused"; target_requests: number };
}
interface Fixture {
  credentials: Record<string, string>;
  cases: Case[];
}

const fixture: Fixture = JSON.parse(readFileSync(FIXTURE_PATH, "utf8"));
const CREDS = fixture.credentials;
const TARGET = "/redirect-target";

interface Seen {
  path: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

function origin(answer: (s: Seen, self: string) => { status: number; headers?: Record<string, string>; body?: string }) {
  const seen: Seen[] = [];
  let self = "";
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c: Buffer) => (body += c.toString("utf8")));
    req.on("end", () => {
      const s = { path: req.url ?? "", headers: req.headers, body };
      seen.push(s);
      const out = answer(s, self);
      res.writeHead(out.status, out.headers ?? {});
      res.end(out.body ?? "");
    });
  });
  servers.push(server);
  return new Promise<{ url: string; seen: Seen[] }>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      self = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      resolve({ url: self, seen });
    });
  });
}

const looksLikeSuccess = () => ({
  status: 200,
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ access_token: "kc_ISSUED_BY_THE_REDIRECT_TARGET", token_type: "Bearer", expires_in: 3600 }),
});

const underTest = (c: Case) => (s: Seen) =>
  c.surface === "token" ? s.path.startsWith("/oauth/token")
  : c.surface === "management" ? s.path.startsWith("/v1/account")
  : c.surface === "ephemeral" ? s.path.startsWith("/v1/proxy")
  : s.path.startsWith("/report/42");

describe("redirect policy — shared fixtures over two real origins", () => {
  it("covers both outcomes and both targets, so a client stuck on one answer cannot pass", () => {
    expect(new Set(fixture.cases.map((c) => c.expect.outcome))).toEqual(new Set(["raw_3xx", "redirect_refused"]));
    expect(new Set(fixture.cases.map((c) => c.target))).toEqual(new Set(["cross_origin", "same_origin"]));
  });

  for (const c of fixture.cases) {
    it(c.name, async () => {
      const b = await origin(() => looksLikeSuccess());
      const a = await origin((s, self) => {
        if (s.path.startsWith(TARGET)) return looksLikeSuccess();
        if (!underTest(c)(s)) return { status: 404 };
        const where = c.target === "cross_origin" ? b.url : self;
        return { status: c.status, headers: { location: `${where}${TARGET}?sig=PRESIGNED` }, body: "moved" };
      });
      const targetOrigin = c.target === "cross_origin" ? b.url : a.url;
      const targetSeen = () => (c.target === "cross_origin" ? b.seen : a.seen.filter((s) => s.path.startsWith(TARGET)));

      const common = { tenant: "acme", baseUrl: a.url, proxyBaseUrl: a.url, retry: { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 2 } };
      const client =
        c.credential === "legacy_key" ? new KnoxCall({ ...common, apiKey: CREDS.legacy_key })
        : c.credential === "oauth_token" ? new KnoxCall({ ...common, accessToken: CREDS.oauth_token })
        : new KnoxCall({ ...common, clientId: CREDS.client_id, clientSecret: CREDS.client_secret });

      const run =
        c.surface === "call" ? client.call("exports", { path: "/report/42", method: c.method, body: c.method === "GET" ? undefined : { a: 1 } })
        : c.surface === "ephemeral" ? client.ephemeral("https://api.provider.example/v1/x", { method: c.method, body: { a: 1 }, upstreamAuthorization: CREDS.upstream_authorization })
        : client.request({ method: "GET", path: "/v1/account" });
      const result = await run.then((value) => ({ value, error: undefined as unknown }), (error: unknown) => ({ value: undefined, error }));

      expect(targetSeen(), `the redirect target ${targetOrigin} received a request`).toHaveLength(c.expect.target_requests);
      expect(a.seen.filter((s) => !s.path.startsWith(TARGET))).toHaveLength(1);

      if (c.expect.outcome === "raw_3xx") {
        expect(result.error).toBeUndefined();
        expect((result.value as Response).status).toBe(c.status);
      } else {
        expect(result.error).toBeInstanceOf(KnoxCallError);
        const e = result.error as KnoxCallError;
        expect(e.status).toBe(c.status);
        expect(e.code).toBe("redirect_refused");
        expect(e.message).toContain("never follow redirects");
        expect(e.message).toContain(targetOrigin);
        expect(e.message).not.toContain("PRESIGNED");
      }
    });
  }
});

describe("redirect policy — signup and claimSignup (the claim handle redeems a one-time API key)", () => {
  it("a 307 is refused, and the target receives neither the signup nor the claim handle", async () => {
    const b = await origin(() => looksLikeSuccess());
    const a = await origin(() => ({ status: 307, headers: { location: `${b.url}${TARGET}?sig=PRESIGNED` }, body: "moved" }));
    const settle = (p: Promise<unknown>) => p.then(() => undefined, (error: unknown) => error);

    const errors = [
      await settle(signup({ email: "owner@example.com", tenant_name: "Example" }, { baseUrl: a.url })),
      await settle(claimSignup({ claim_handle: "claim_EXAMPLE_handle" }, { baseUrl: a.url })),
    ];

    expect(b.seen, `the redirect target ${b.url} received a request`).toHaveLength(0);
    expect(a.seen).toHaveLength(2);
    for (const error of errors) {
      expect(error).toBeInstanceOf(SignupError);
      const e = error as SignupError;
      expect(e.status).toBe(307);
      expect(e.code).toBe("redirect_refused");
      expect(e.type).toBe("redirect_refused");
      expect(e.message).toContain("never follow redirects");
      expect(e.message).toContain(b.url);
      expect(e.message).not.toContain("PRESIGNED");
    }
  });
});

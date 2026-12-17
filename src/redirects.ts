// The SDK never follows a redirect (PARITY §4 and §5; wave-3 row 3-1020).
//
// WHY. WHATWG fetch follows a 3xx by default. On a cross-origin hop it drops
// `Authorization` and copies every other header, so a data-plane `call()`
// whose upstream answered `302 Location: https://elsewhere/` re-sent the legacy
// `x-knoxcall-key`, and an `ephemeral()` re-sent `X-Knox-Upstream-Authorization`
// (a 307/308 re-sent the body as well). The data plane relays an upstream's 3xx
// with its `Location`, and a tenant chooses the upstream. A management request
// or a token mint that met a redirect took the other host's answer as
// KnoxCall's, so a mint could adopt a token another origin issued.
//
// THE RULE, identical in all five SDKs:
//   - every request this SDK sends to KnoxCall passes `redirect: "manual"`,
//     same-origin redirects included, so nothing is ever sent to a
//     `Location`. Two kinds of request are not KnoxCall's and keep their own
//     policy: the cloud metadata probes in auth/bootstrap.ts (platform
//     endpoints named by the platform's own env vars; they carry no KnoxCall
//     credential), and a wrapped SDK's DIRECT call (route-around, kill
//     switch), which is that SDK's own request with its own redirect policy;
//   - `call()` / `ephemeral()` return the 3xx raw (the upstream's status
//     belongs to the caller, PARITY §5);
//   - every other request that carries a credential (management, the token
//     endpoint, the credentials-file refresh, `exchangeToken`, the CLI) raises
//     `redirect_refused` naming the target ORIGIN. The KnoxCall API never
//     redirects, so a 3xx there means a wrong base URL or something in
//     between rewriting the answer. The full Location is never echoed: it can
//     carry a presigned signature.
//
// A `fetchImpl` the caller supplies must honour `init.redirect`; the SDK
// always passes it.
//
// Guard: tests/coverage/sdk-redirect-credential-custody-coverage.test.ts drives
// this SDK over two real loopback origins from sdk/fixtures/redirect-policy.json.

import { KnoxCallError } from "./error.js";

/** The `redirect` mode every fetch this SDK makes passes. */
export const NO_FOLLOW = "manual" as const;

/** The machine code on every refused redirect, in all five SDKs. */
export const REDIRECT_REFUSED = "redirect_refused";

/** A redirect status: any 3xx except 304 Not Modified, which is not a redirect. */
export function isRedirectStatus(status: number): boolean {
  return status >= 300 && status < 400 && status !== 304;
}

/** `scheme://host[:port]` of where a `Location` points, resolved against the request URL. */
export function redirectTargetOrigin(requestUrl: string, location: string | null | undefined): string {
  if (!location) return "(no Location header)";
  try {
    return new URL(location, requestUrl).origin;
  } catch {
    return "(an unparseable Location)";
  }
}

function originOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

/** The one message, so all five SDKs say the same thing. */
export function redirectRefusedMessage(status: number, requestUrl: string, location: string | null | undefined): string {
  return (
    `refused to follow a ${status} redirect from ${originOf(requestUrl)} to ` +
    `${redirectTargetOrigin(requestUrl, location)}: KnoxCall SDKs never follow redirects, ` +
    `so no credential is re-sent (PARITY §4). Check the base URL.`
  );
}

/** The error a credential-bearing, non-data-plane request raises on a 3xx. */
export function redirectRefusedError(
  status: number,
  requestUrl: string,
  headers: Record<string, string>,
  body?: unknown,
): KnoxCallError {
  return new KnoxCallError(redirectRefusedMessage(status, requestUrl, headers["location"]), {
    status,
    code: REDIRECT_REFUSED,
    requestId: headers["x-request-id"],
    headers,
    body,
  });
}

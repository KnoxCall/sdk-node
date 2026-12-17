// Routes resource — mirrors src/client-api/routes.ts

import type { APIClient } from "../core.js";
import { type Envelope, type Page, type PageParams, iteratePages, unwrap } from "./shared.js";

/** Row returned by GET /v1/routes. */
export interface RouteListItem {
  id: string;
  name: string;
  /** Write-once machine handle — reference the route in code as client.route(slug). */
  slug: string | null;
  /** Derived from the base environment's config; null only when the route has no environment configs. */
  target_base_url: string | null;
  base_environment: string | null;
  enabled: boolean;
  requires_clients: boolean;
  collection_id: string | null;
  created_at: string;
  environment_override_count: number;
  require_signature: boolean | null;
  rate_limit_enabled: boolean | null;
  rate_limit_requests: number | null;
  rate_limit_window_sec: number | null;
  allowed_methods: string[] | null;
}

/** Detail returned by GET /v1/routes/:id. */
export interface Route {
  id: string;
  name: string;
  /** Write-once machine handle — reference the route in code as client.route(slug). */
  slug: string | null;
  /** Derived from the base environment's config; null only when the route has no environment configs. */
  target_base_url: string | null;
  base_environment: string | null;
  enabled: boolean;
  requires_clients: boolean;
  mtls_certificate_id: string | null;
  collection_id: string | null;
  created_at: string;
  environment_override_count: number;
  configured_environments: string[];
  // Present only when a base-environment config row exists:
  /**
   * The base environment's saved sample request body as its STRUCTURE only:
   * the same keys and nesting, every value replaced by a type placeholder
   * (`'<string>'`, `'<number>'`, `'<boolean>'`; `null` stays `null`). The
   * sample's values are never returned by the API (a dashboard reveal for an
   * Admin or the Owner) — see sdk/PARITY.md §11.
   */
  payload_structure?: Record<string, unknown>;
  injection_rules?: unknown[];
  ip_allowlist?: string[];
  data_plane_node_id?: string | null;
}

/** Full `routes` row returned by POST /v1/routes and PATCH /v1/routes/:id. */
export interface RouteRecord {
  id: string;
  tenant_id: string;
  name: string;
  slug: string | null;
  sandbox: boolean;
  /** Derived from the base environment's config (echoed from the request on create). */
  target_base_url: string | null;
  enabled: boolean;
  created_at: string;
  requires_clients: boolean;
  base_environment: string | null;
  mtls_certificate_id: string | null;
  egress_server_id: string | null;
  collection_id: string | null;
  favicon_url: string | null;
  favicon_updated_at: string | null;
  favicon_data: string | null;
}

/** Row returned by GET /v1/routes/:id/logs (`api_requests`). */
export interface RouteLogEntry {
  id: string;
  request_id: string;
  ts: string;
  src_ip: string | null;
  method: string;
  path: string;
  status_code: number | null;
  latency_ms: number | null;
  upstream_host: string | null;
  error: string | null;
  environment: string | null;
  rate_limited: boolean;
  signature_valid: boolean | null;
  source_ip_country: string | null;
  source_ip_city: string | null;
}

/** Item returned by GET /v1/routes/:id/environments (bare array). */
export interface RouteEnvironmentSummary {
  environment_name: string;
  target_base_url: string;
  inject_headers_json: Record<string, unknown>;
  inject_body_json: Record<string, unknown>;
  require_signature: boolean;
  signature_tolerance_sec: number;
  rate_limit_enabled: boolean;
  rate_limit_requests: number | null;
  rate_limit_window_sec: number | null;
  rate_limit_burst: number | null;
  allowed_methods: string[] | null;
  /** Per-environment serving switch — false pauses this environment only. */
  enabled: boolean;
  requires_clients: boolean;
  mtls_certificate_id: string | null;
}

// Per-environment enforcement knobs (migration 20260723): requires_clients
// gates client authorization; mtls_certificate_id is the certificate-type
// secret used for upstream mTLS in that environment.

/** Full `route_environment_configs` row returned by PUT /v1/routes/:id/environments/:env. */
export interface RouteEnvironmentConfig {
  id: string;
  route_id: string;
  environment_name: string;
  target_base_url: string;
  inject_headers_json: Record<string, unknown>;
  inject_body_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  require_signature: boolean;
  signature_tolerance_sec: number;
  rate_limit_enabled: boolean;
  rate_limit_requests: number | null;
  rate_limit_window_sec: number | null;
  rate_limit_burst: number | null;
  allowed_methods: string[] | null;
  /** Per-method overrides; a `payload_structure` inside an entry is STRUCTURE only, like the environment's. */
  method_configs: unknown[] | null;
  use_method_specific_configs: boolean | null;
  http_method_restrictions_enabled: boolean | null;
  egress_server_id: string | null;
  /** Per-environment serving switch — false pauses this environment only. */
  enabled: boolean;
  requires_clients: boolean;
  mtls_certificate_id: string | null;
  /** This environment's saved sample body, STRUCTURE only (type placeholders, never values). */
  payload_structure: Record<string, unknown>;
  injection_rules: unknown[];
  ip_allowlist: string[];
  data_plane_node_id: string | null;
  intercept_enabled: boolean;
}

export type ListRoutesResponse = Page<RouteListItem>;

export interface CreateRouteInput {
  name: string;
  /** Opt the base environment into transparent interception (agent intercept mode + `wrap.intercept()`). */
  intercept_enabled?: boolean;
  /**
   * Write-once machine handle (1-63 chars, [a-z0-9-]). Omit to derive
   * "{collection}-{name}" automatically; pass null for no slug. Immutable
   * once set — code references can never be broken by a rename.
   */
  slug?: string | null;
  /**
   * A destination (`target_base_url`, a `method_configs` `target_url`) may
   * reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
   * `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
   * request and logs only the reference, and that parameter is always sent
   * after the caller's own query. Credential material in a destination's path
   * or query, or a reference anywhere else, answers 400 `inline_credential`.
   * See sdk/PARITY.md ("A route's destination references a Secret").
   */
  target_base_url: string;
}

export interface UpdateRouteInput {
  name?: string;
  /**
   * Written into the base environment. Cannot be cleared: `null`, `""` or a
   * blank string answers 400 `validation_error`. A destination read back as
   * `""` is WITHHELD (it carries a credential that cannot be removed without
   * changing where requests go), and so is a `method_configs` entry whose
   * `target_url` reads back as `""`: sending that entry back with `target_url`
   * empty or absent answers 400 `validation_error`, naming the method
   * (sdk/PARITY.md, row 3-853 fold 2).
   */
  target_base_url?: string;
  enabled?: boolean;
  /** Per-environment field — the PATCH fans the value out to every environment. */
  requires_clients?: boolean;
  /** Per-environment field (base environment): opt the route into transparent interception. */
  intercept_enabled?: boolean;
  /** Per-environment field — the PATCH fans the value out to every environment. */
  mtls_certificate_id?: string | null;
  /**
   * Headers to inject. Reference a secret — `Bearer {{secret:NAME}}` or
   * `{{secret_id:<uuid>}}` — never the value: a credential-shaped literal is
   * refused with 400 `inline_credential` (sdk/PARITY.md §11), and so is any
   * literal under a header whose name always carries a credential
   * (`Authorization`, `Cookie`, `X-Api-Key`, any `*-Api-Key`, …).
   */
  inject_headers_json?: Record<string, unknown>;
  /** Body fields to inject. Credential material is refused with 400 `inline_credential`. */
  inject_body_json?: Record<string, unknown>;
  /**
   * @deprecated Never applied to any request. `PATCH /v1/routes/:id` rejects a
   * non-empty value with 400 (wave-2 row 2-273); an empty array is still
   * accepted as a no-op. Body secret injection uses `{{secret_id:<uuid>}}` /
   * `{{secret:<name>}}` placeholders in the request body your client sends.
   * Retained so the API's own explanatory refusal reaches the caller.
   */
  injection_rules?: unknown[];
  ip_allowlist?: string[];
  require_signature?: boolean;
  signature_tolerance_sec?: number;
  rate_limit_enabled?: boolean;
  rate_limit_requests?: number;
  rate_limit_window_sec?: number;
  rate_limit_burst?: number;
  allowed_methods?: string[];
}

export interface RouteEnvironmentInput {
  /** Per-environment serving switch — false pauses this environment only. */
  enabled?: boolean;
  /** Opt this environment into transparent interception (agent intercept mode + `wrap.intercept()`). */
  intercept_enabled?: boolean;
  /**
   * Required to create the environment config. On an existing one, absent or
   * `null` keeps the stored target; `""` or a blank string answers 400
   * `validation_error` (it cannot be cleared; until 2026-12 `""` also kept it).
   * A target read back as `""` is withheld, and sending it back must not wipe it.
   */
  target_base_url?: string;
  /**
   * Headers to inject. Reference a secret — `Bearer {{secret:NAME}}` or
   * `{{secret_id:<uuid>}}` — never the value: a credential-shaped literal is
   * refused with 400 `inline_credential` (sdk/PARITY.md §11), and so is any
   * literal under a header whose name always carries a credential
   * (`Authorization`, `Cookie`, `X-Api-Key`, any `*-Api-Key`, …). A value
   * stored before that check is refused too when it is written back unchanged.
   */
  inject_headers_json?: Record<string, unknown>;
  /** Body fields to inject. Credential material is refused with 400 `inline_credential`. */
  inject_body_json?: Record<string, unknown>;
  /**
   * @deprecated Never applied to any request, and this endpoint never even read
   * it — the handler did not destructure the field, so it was silently dropped
   * on every call. It is now refused with 400 alongside the other `/v1` writers
   * (wave-2 row 2-273). See {@link UpdateRouteInput}.
   */
  injection_rules?: unknown[];
  ip_allowlist?: string[];
  require_signature?: boolean;
  signature_tolerance_sec?: number;
  rate_limit_enabled?: boolean;
  rate_limit_requests?: number;
  rate_limit_window_sec?: number;
  rate_limit_burst?: number;
  allowed_methods?: string[];
}

export class RoutesResource {
  constructor(private readonly client: APIClient) {}

  async list(params?: PageParams): Promise<Page<RouteListItem>> {
    return this.client.request<Page<RouteListItem>>({
      method: "GET",
      path: "/v1/routes",
      query: params as Record<string, string | number | undefined>,
    });
  }

  iterate(params?: PageParams): AsyncIterableIterator<RouteListItem> {
    return iteratePages((page) => this.list({ ...params, page }), params?.page ?? 1);
  }

  async get(id: string): Promise<Route> {
    return unwrap(await this.client.request<Envelope<Route>>({
      method: "GET",
      path: `/v1/routes/${encodeURIComponent(id)}`,
    }));
  }

  async create(input: CreateRouteInput, opts?: { idempotencyKey?: string }): Promise<RouteRecord> {
    return unwrap(await this.client.request<Envelope<RouteRecord>>({
      method: "POST",
      path: "/v1/routes",
      body: input,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  /**
   * A route that carries a standing `decrypt` or `detokenize` field action is
   * destination-locked: storing a destination URL it does not already store
   * (`target_base_url`, or a `method_configs[].target_url`), or switching on
   * one it stores but does not send to (a disabled environment, an idle
   * method target), or sending it through an `egress_server_id` /
   * `data_plane_node_id` it does not already send through, answers 403 unless
   * the credential holds the action's own permission (`transit:decrypt` /
   * `vault:detokenize`). A token issued to a person is always refused
   * (`forbidden`); a narrowed OAuth token without the scope gets
   * `insufficient_scope`. Nothing is written; do not retry it unchanged.
   * A body that sets `data_plane_node_id` can also answer 409
   * `data_plane_node_changed`: that VPN connection was re-pointed while the
   * request was being checked, and nothing was written; re-read it and retry.
   * See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
   *
   * A credential-shaped literal in `inject_headers_json` / `inject_body_json`
   * (or a `method_configs[]` copy), or any literal under a header whose name
   * always carries a credential, answers 400 `inline_credential` — a
   * `KnoxCallError` whose `code` is `'inline_credential'`. Nothing is written;
   * store the value as a Secret and reference it. Not retried.
   *
   * A destination (`target_base_url`, a `method_configs` `target_url`) may
   * reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
   * `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
   * request and logs only the reference, and that parameter is always sent
   * after the caller's own query. Credential material in a destination's path
   * or query, or a reference anywhere else, answers 400 `inline_credential`.
   * See sdk/PARITY.md ("A route's destination references a Secret").
   *
   * `signature_tolerance_sec` and the `rate_limit_requests` /
   * `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
   * 2147483647. A value the server cannot store as one answers 400
   * `validation_error` and nothing is written, not even the name or slug; do
   * not retry it unchanged. See sdk/PARITY.md ("The four integer caller
   * controls are 32-bit").
   */
  async update(id: string, input: UpdateRouteInput, opts?: { idempotencyKey?: string }): Promise<RouteRecord> {
    return unwrap(await this.client.request<Envelope<RouteRecord>>({
      method: "PATCH",
      path: `/v1/routes/${encodeURIComponent(id)}`,
      body: input,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  async delete(id: string, opts?: { idempotencyKey?: string }): Promise<{ deleted: true }> {
    return unwrap(await this.client.request<Envelope<{ deleted: true }>>({
      method: "DELETE",
      path: `/v1/routes/${encodeURIComponent(id)}`,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  async getLogs(id: string, params?: PageParams): Promise<Page<RouteLogEntry>> {
    return this.client.request<Page<RouteLogEntry>>({
      method: "GET",
      path: `/v1/routes/${encodeURIComponent(id)}/logs`,
      query: params as Record<string, string | number | undefined>,
    });
  }

  async listEnvironments(id: string): Promise<RouteEnvironmentSummary[]> {
    return unwrap(await this.client.request<Envelope<RouteEnvironmentSummary[]>>({
      method: "GET",
      path: `/v1/routes/${encodeURIComponent(id)}/environments`,
    }));
  }

  /**
   * A route that carries a standing `decrypt` or `detokenize` field action is
   * destination-locked: storing a destination URL it does not already store
   * (`target_base_url`, or a `method_configs[].target_url`), or switching on
   * one it stores but does not send to (a disabled environment, an idle
   * method target), answers 403 unless
   * the credential holds the action's own permission (`transit:decrypt` /
   * `vault:detokenize`). A token issued to a person is always refused
   * (`forbidden`); a narrowed OAuth token without the scope gets
   * `insufficient_scope`. Nothing is written; do not retry it unchanged.
   * See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
   *
   * A credential-shaped literal in `inject_headers_json` / `inject_body_json`,
   * or any literal under a header whose name always carries a credential
   * (`Authorization`, `Cookie`, `X-Api-Key`, …), answers 400
   * `inline_credential` (a `KnoxCallError`, `code`
   * `'inline_credential'`), and nothing is written. This is an upsert, so a
   * caller that reads the override and writes it back whole re-sends a value
   * stored before that check: replace it with a Secret reference first.
   *
   * A destination (`target_base_url`, a `method_configs` `target_url`) may
   * reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
   * `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
   * request and logs only the reference, and that parameter is always sent
   * after the caller's own query. Credential material in a destination's path
   * or query, or a reference anywhere else, answers 400 `inline_credential`.
   * See sdk/PARITY.md ("A route's destination references a Secret").
   *
   * A pack's placeholder upstream (`your-store.com`, `your-org.okta.com`, ...: a
   * host a pack ships for you to replace, which belongs to whoever claims it) is
   * never served. Enabling an environment whose stored target is still one, or
   * writing one into an environment that is enabled, answers 400
   * `validation_error` naming the missing Target URL, and nothing is written. Set
   * your own `target_base_url` with `enabled: true` in the same call. See
   * sdk/PARITY.md ("Pack placeholder upstreams").
   *
   * `signature_tolerance_sec` and the `rate_limit_requests` /
   * `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
   * 2147483647. A value the server cannot store as one answers 400
   * `validation_error` and nothing is written; do not retry it unchanged.
   * See sdk/PARITY.md ("The four integer caller controls are 32-bit").
   */
  async upsertEnvironment(
    id: string,
    envName: string,
    input: RouteEnvironmentInput,
    opts?: { idempotencyKey?: string },
  ): Promise<RouteEnvironmentConfig> {
    return unwrap(await this.client.request<Envelope<RouteEnvironmentConfig>>({
      method: "PUT",
      path: `/v1/routes/${encodeURIComponent(id)}/environments/${encodeURIComponent(envName)}`,
      body: input,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  async deleteEnvironment(id: string, envName: string, opts?: { idempotencyKey?: string }): Promise<{ deleted: true }> {
    return unwrap(await this.client.request<Envelope<{ deleted: true }>>({
      method: "DELETE",
      path: `/v1/routes/${encodeURIComponent(id)}/environments/${encodeURIComponent(envName)}`,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  // ── Relay field-actions (declarative field-level encrypt/decrypt/tokenize) ──

  async listActions(id: string): Promise<RouteAction[]> {
    return unwrap(await this.client.request<Envelope<RouteAction[]>>({
      method: "GET", path: `/v1/routes/${encodeURIComponent(id)}/actions`,
    }));
  }

  async createAction(id: string, input: CreateRouteActionInput, opts?: { idempotencyKey?: string }): Promise<RouteAction> {
    return unwrap(await this.client.request<Envelope<RouteAction>>({
      method: "POST",
      path: `/v1/routes/${encodeURIComponent(id)}/actions`,
      body: input,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }

  async deleteAction(id: string, actionId: string, opts?: { idempotencyKey?: string }): Promise<{ deleted: string }> {
    return unwrap(await this.client.request<Envelope<{ deleted: string }>>({
      method: "DELETE",
      path: `/v1/routes/${encodeURIComponent(id)}/actions/${encodeURIComponent(actionId)}`,
      idempotencyKey: opts?.idempotencyKey,
    }));
  }
}

export interface RouteAction {
  id: string;
  route_id: string;
  tenant_id: string;
  direction: "request" | "response";
  action: "encrypt" | "decrypt" | "tokenize" | "detokenize";
  selectors: string[];
  key_name: string | null;
  data_role: string | null;
  content_type: string;
  sort_order: number;
  enabled: boolean;
}

export interface CreateRouteActionInput {
  direction: "request" | "response";
  action: "encrypt" | "decrypt" | "tokenize" | "detokenize";
  selectors: string[];
  key_name?: string;
  data_role?: string;
  content_type?: string;
  sort_order?: number;
}

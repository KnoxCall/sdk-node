// Request Logs resource — the per-call proxy log, and Merkle inclusion proofs.
//
// Distinct from `auditLogs`, which is the CHANGE log (who edited what). This is
// the record of requests that went THROUGH the proxy, and `proof()` is the
// evidence that a given entry existed, unaltered, when it was anchored.

import type { APIClient } from "../core.js";
import {
  type CursorPage,
  type CursorParams,
  type Envelope,
  iterateCursor,
} from "./shared.js";

/**
 * One proxied request.
 *
 * The first twelve fields are exactly what the Merkle anchor commits to, in
 * that order. Everything after `ts` is operational detail and is NOT part of
 * the leaf — so a verifier reconstructing the leaf hash uses the first twelve
 * and nothing else.
 */
export interface RequestLog {
  /**
   * Row id, a DECIMAL STRING. `api_requests.id` is a bigint; JSON numbers are
   * doubles and cannot hold one exactly past 2^53, so it is never a number.
   */
  id: string;
  /** Stable per-request id, also returned in the `X-Request-Id` header. Dedupe on this. */
  request_id: string;
  tenant_id: string;
  route_id: string | null;
  /** Identity tier — absent (not null) unless the caller holds `log:read_identity`. */
  matched_client_id?: string | null;
  /**
   * Identity tier. How the caller was attributed: `ip`, `oauth_client`, …
   * (`mtls_thumbprint` appears only on rows logged before that kind was retired.)
   */
  identification_method?: string | null;
  method: string | null;
  status_code: number | null;
  /** Identity tier. Host form, without a prefix length. */
  src_ip?: string | null;
  environment: string | null;
  /**
   * Live/Test partition. `null` on rows written before the partition existed,
   * which are treated as Live. Null, false and true are three distinct facts
   * and the anchor keeps them apart.
   */
  sandbox: boolean | null;
  ts: string;

  path: string | null;
  latency_ms: number | null;
  upstream_host: string | null;
  error: string | null;
  rate_limited: boolean | null;
  proxy_mode: string | null;
  /**
   * How the call arrived at the Route: `sdk_intercept` when a KnoxCall SDK's
   * route-aware interceptor rerouted a third-party SDK's request (PARITY
   * §21.2), `direct` for a plain `call()` and for every row written before the
   * marker existed. Informational only.
   */
  client_origin: "direct" | "sdk_intercept";
  /** Opaque resume token. Pass the last row's value as `cursor`. */
  cursor: string;
}

export interface ListRequestLogsParams extends CursorParams {
  /** Only requests handled by this route. */
  route_id?: string;
  /** Only requests that returned this status. */
  status_code?: number;
}

/** One step of an inclusion proof. */
export interface ProofStep {
  /** Hex sibling hash. */
  hash: string;
  /** True when the sibling is the RIGHT operand: hash(accumulator, sibling). */
  right: boolean;
}

/** Why a proof could not be produced. Absent when `verified` is true. */
export type ProofFailureReason =
  | "not_yet_anchored"
  /**
   * Only on an older anchor with no stored tree yet: rows it covered were since deleted by
   * retention, so its tree cannot be rebuilt and no proof can be produced. Not a sign of
   * tampering.
   */
  | "range_incomplete"
  | "range_grew"
  /**
   * Your row no longer hashes to the leaf the anchor committed for it: it was ALTERED after
   * anchoring. A tamper indication: escalate. On an older anchor with no stored tree yet, the
   * whole range is rebuilt instead, so the altered row can be any row in the range.
   */
  | "root_mismatch"
  | "row_not_in_range"
  | "anchor_range_too_large"
  /**
   * The anchor's own row no longer verifies against the hash-chained critical audit
   * log. It arrives with NO `anchor` object. A tamper indication on the anchor itself:
   * escalate. It says nothing either way about the request rows.
   */
  | "chain_unverified"
  /**
   * The anchor recorded in the audit chain that its Merkle tree was stored with it, and that
   * stored tree is gone while rows it covers still exist. Retention removes a stored tree only
   * once none of its rows is left, so this is NOT retention. No proof is returned; KnoxCall's
   * operators are alerted. A tamper indication: escalate. An older anchor that never recorded a
   * stored tree does not answer this.
   */
  | "stored_tree_missing";

export interface RequestLogProof extends RequestLog {
  /** Whether any anchor covers this row yet. */
  anchored: boolean;
  /**
   * Whether your OWN row, and the stored path from it, still reach the root the anchor
   * recorded, in a range that has not grown. On an older anchor with no stored tree yet, the
   * whole range is rebuilt and checked instead. Absent when `anchored` is false.
   */
  verified?: boolean;
  reason?: ProofFailureReason;
  /** A sentence explaining `reason` in context. */
  detail?: string;
  observed_leaf_count?: number;
  /**
   * Present only on `root_mismatch`: the root your row produces now, folded with the anchored
   * path (on an older anchor with no stored tree yet, the root the whole range produces now).
   */
  recomputed_root?: string | null;
  /**
   * The anchor row the proof stands on. Absent when `anchored` is false, AND when
   * `reason` is `"chain_unverified"`. Never read `anchored: true` as "`anchor` is present".
   */
  anchor?: {
    id: string;
    /** Position in the hash-chained critical audit log, as a decimal string. */
    sequence_number: string;
    anchored_at: string;
    algo: string;
    /** Hex root committed by the anchor. */
    merkle_root: string;
    leaf_count: number;
    from_id: string;
    to_id: string;
    /** Hex row hash of the anchor's own audit-chain entry. Ties the root to the chain. */
    chain_row_hash: string | null;
    /**
     * How the anchor chose its range's upper end. The meaning of a `range_grew` outcome
     * depends on it: `'sequence-settled-v1'` means the range was sealed, so an extra row is an
     * integrity event to escalate; `null` means a legacy anchor that cut by timestamp, where an
     * extra row is an expected late commit. Any OTHER value is an anchor written by a newer
     * server and must not be read as the legacy case.
     */
    cut_rule: string | null;
  };
  leaf_index?: number;
  /** Hex SHA-256 of this row's canonical leaf bytes. */
  leaf_hash?: string;
  /** Absent whenever `verified` is not true — a proof never accompanies a failed verification. */
  proof?: ProofStep[];
  verification?: {
    algo: string;
    /** Field order the leaf was serialised in. Fixed forever. */
    leaf_fields: string[];
    /** The canonicalisation and domain-separation scheme, in prose. */
    note: string;
  };
  _redacted?: string[];
}

export class LogsResource {
  constructor(private readonly client: APIClient) {}

  /**
   * One page of the request log feed.
   *
   * Keyset, not offset: ordering is ascending `cursor` and stable across calls.
   * Delivery is AT LEAST ONCE — dedupe on `request_id`. `meta.next_cursor` is
   * OPAQUE; pass it back verbatim.
   *
   * `meta.next_cursor === null` means you have drained the feed to the
   * watermark, NOT that it has ended — poll again later with your last non-null
   * cursor.
   */
  async list(params?: ListRequestLogsParams): Promise<CursorPage<RequestLog>> {
    return this.client.request<CursorPage<RequestLog>>({
      method: "GET",
      path: "/v1/logs",
      query: params as Record<string, string | number | undefined>,
    });
  }

  /**
   * Walk the feed from `params.cursor`, yielding rows until it is drained to
   * the watermark. See `iterateCursor` for why this terminates rather than
   * polling forever.
   */
  iterate(params?: ListRequestLogsParams): AsyncIterableIterator<RequestLog> {
    return iterateCursor(
      (cursor) => this.list({ ...params, cursor }),
      params?.cursor,
    );
  }

  /** Fetch a single request by its `request_id` (the `X-Request-Id` header value). */
  async get(requestId: string): Promise<RequestLog> {
    const res = await this.client.request<Envelope<RequestLog>>({
      method: "GET",
      path: `/v1/logs/${encodeURIComponent(requestId)}`,
    });
    return res.data;
  }

  /**
   * Merkle inclusion proof for one request.
   *
   * Resolves for every outcome — read `anchored` and `verified` rather than
   * catching.
   *
   * One call checks your OWN row: that it still hashes to the leaf the anchor
   * committed for it, that the path from it reaches the anchored root, and that
   * the anchored range has not grown. It does not check the other rows
   * in the range, so a change to another row does not show in this call's
   * answer.
   *
   * `reason: "root_mismatch"` is a tamper indication, and so are
   * `reason: "chain_unverified"`, which comes with no `anchor` object, and
   * `reason: "stored_tree_missing"`, the anchor's stored tree gone while rows it
   * covers remain.
   * `reason: "range_incomplete"` reaches only an older anchor with no stored
   * tree yet whose rows were since deleted by retention, and is NOT a sign of
   * tampering.
   */
  async proof(requestId: string): Promise<RequestLogProof> {
    const res = await this.client.request<Envelope<RequestLogProof>>({
      method: "GET",
      path: `/v1/logs/${encodeURIComponent(requestId)}/proof`,
    });
    return res.data;
  }
}

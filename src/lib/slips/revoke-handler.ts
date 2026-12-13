// POST /api/revoke and GET /api/slips logic (§7.6), dependencies injected so tests need no
// Supabase. Both need the worker's bank login session; a worker only sees and revokes
// their own slips (worker_ref), and a slip of someone else answers 404 like a missing one.
import type { ClaimType, StatusRef } from "@/lib/types/slip";
import { SLIP_ID_RE, type SlipRegistry } from "./registry";

/** {"slipId": "<43 chars>"} is ~60 bytes; anything much larger is not a revoke request. */
export const MAX_REVOKE_REQUEST_BYTES = 1024;

export interface WorkerAuth {
  workerId: string;
}

export interface RevokeDeps {
  registry: SlipRegistry;
  /** Rate limit per worker: false = 429. Omitted = no limit (tests). */
  allow?: (workerId: string) => boolean;
  /** Called with the status list id that changed (drops the published list's cache). */
  onRevoked?: (listId: string) => void;
}

export type RevokeResponse =
  | { status: 200; body: { slipId: string; revoked: true; alreadyRevoked: boolean; status: StatusRef } }
  | { status: 400 | 401 | 404 | 413 | 429 | 500; body: { error: string } };

export async function handleRevoke(rawBody: string, deps: RevokeDeps, auth: WorkerAuth | null): Promise<RevokeResponse> {
  if (!auth) return { status: 401, body: { error: "bank login required" } };
  if (new TextEncoder().encode(rawBody).length > MAX_REVOKE_REQUEST_BYTES) return { status: 413, body: { error: "request body too large" } };
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return { status: 400, body: { error: "body must be JSON" } };
  }
  if (typeof json !== "object" || json === null || Array.isArray(json)) return { status: 400, body: { error: "body must be a JSON object" } };
  const extra = Object.keys(json).filter((k) => k !== "slipId");
  if (extra.length) return { status: 400, body: { error: `unknown field(s): ${extra.join(", ").slice(0, 80)}` } };
  const { slipId } = json as { slipId?: unknown };
  if (typeof slipId !== "string" || !SLIP_ID_RE.test(slipId)) return { status: 400, body: { error: "slipId must be a 43-character base64url slip id" } };
  if (deps.allow && !deps.allow(auth.workerId)) return { status: 429, body: { error: "too many revoke requests; try again later" } };

  try {
    const rec = await deps.registry.getSlip(slipId);
    // Not found and not yours look the same: no existence leak.
    if (!rec || rec.workerRef !== auth.workerId) return { status: 404, body: { error: "no such slip" } };
    const alreadyRevoked = rec.revokedAt !== null;
    // Always run the revoke: idempotent, and it re-sets the bit even if only revoked_at was set.
    const outcome = await deps.registry.revokeSlip(slipId);
    if (outcome === "not_found") return { status: 404, body: { error: "no such slip" } };
    deps.onRevoked?.(rec.status.list);
    return { status: 200, body: { slipId, revoked: true, alreadyRevoked, status: rec.status } };
  } catch (e) {
    console.error("revoke failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "revocation failed" } };
  }
}

/** What the bank shows a worker about their slips: ids, types, status and dates. No claim values. */
export interface SlipSummary {
  id: string;
  type: ClaimType;
  status: StatusRef;
  issuedAt: string;
  expiresAt: string;
  revokedAt: string | null;
  supersededBy: string | null;
}

export type ListSlipsResponse = { status: 200; body: { slips: SlipSummary[] } } | { status: 401 | 500; body: { error: string } };

export async function handleListSlips(deps: Pick<RevokeDeps, "registry">, auth: WorkerAuth | null): Promise<ListSlipsResponse> {
  if (!auth) return { status: 401, body: { error: "bank login required" } };
  try {
    const rows = await deps.registry.listSlips(auth.workerId, 100);
    return {
      status: 200,
      body: {
        slips: rows.map((r) => ({
          id: r.id,
          type: r.type,
          status: r.status,
          issuedAt: r.issuedAt,
          expiresAt: r.expiresAt,
          revokedAt: r.revokedAt,
          supersededBy: r.supersededBy,
        })),
      },
    };
  } catch (e) {
    console.error("slip list failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "could not list slips" } };
  }
}

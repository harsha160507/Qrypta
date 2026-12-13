// Client-side slip checks for the wallet (and anything else that displays a slip).
// Issuer keys are fetched from GET /api/issuer/keys, never embedded. Safe for client and server.
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { classicalVerify } from "@/lib/crypto/classical";
import { hybridVerifyDetailed } from "@/lib/crypto/hybrid";
import { hashDisclosure, verifyDisclosure } from "@/lib/sd/disclosure";
import { decompress, isRevoked } from "@/lib/status-list/bitstring";
import { LIST_ID_RE } from "@/lib/status-list/publish";
import type { HolderKeys, SealAlg, Slip } from "@/lib/types/slip";
import { slipIdFromBody } from "./id";

export interface IssuerInfo {
  issuer: string;
  alg: SealAlg;
  keys: Required<HolderKeys>;
}

export interface SlipCheck {
  /** Recomputed from the body; the id that came with the slip is ignored. */
  id: string;
  issuerKnown: boolean;
  seals: { ed25519: boolean; mldsa65: boolean };
  /** Both seals verify (hybridVerify) and the issuer matches: the only seal verdict to act on. */
  sealsOk: boolean;
  disclosuresOk: boolean;
  /** `sub` equals the given holder keys (undefined if none given). */
  boundToHolder?: boolean;
  expired: boolean;
  /** Can be presented: double seal, facts match, bound to the holder, not expired. */
  ok: boolean;
  /**
   * Legacy classical-only slip (alg "Ed25519", phase 7): `ok` is always false (verifiers need
   * both seals). `legacy.sealOk` = the bank's single Ed25519 seal verifies; `legacy.ok` = that
   * seal, facts, binding to `opts.legacyHolder` (required) and expiry all pass: it can be upgraded.
   */
  legacy?: { sealOk: boolean; boundToLegacyKey?: boolean; ok: boolean };
}

export function checkSlip(
  slip: Slip,
  issuer: IssuerInfo,
  opts: { holder?: Required<HolderKeys>; legacyHolder?: string; now?: Date } = {},
): SlipCheck {
  const msg = utf8(canonicalize(slip.body));
  const detail = hybridVerifyDetailed(msg, slip.seal, issuer.keys);
  const issuerKnown = slip.body.iss === issuer.issuer;
  // detail.valid already requires hybridVerify (both seals); no need to verify a third time.
  const sealsOk = issuerKnown && detail.valid;
  // Every disclosure must hash into _sd, and together they must cover every _sd entry
  // (a repeated disclosure must not stand in for a missing one).
  const disclosuresOk =
    Array.isArray(slip.disclosures) &&
    slip.disclosures.every((d) => verifyDisclosure(d, slip.body._sd) !== null) &&
    new Set(slip.disclosures.map(hashDisclosure)).size === slip.body._sd.length &&
    slip.body._sd.every((h) => slip.disclosures.some((d) => hashDisclosure(d) === h));
  const boundToHolder = opts.holder
    ? slip.body.sub.ed25519 === opts.holder.ed25519 && slip.body.sub.mldsa65 === opts.holder.mldsa65
    : undefined;
  const expired = slip.body.exp * 1000 <= (opts.now ?? new Date()).getTime();
  let legacy: SlipCheck["legacy"];
  if (slip.body.alg === "Ed25519") {
    // Display and upgrade eligibility only: classicalVerify never makes a slip presentable.
    const sealOk = issuerKnown && slip.seal?.mldsa65 === undefined && classicalVerify(msg, slip.seal?.ed25519, issuer.keys.ed25519);
    const boundToLegacyKey = opts.legacyHolder !== undefined ? slip.body.sub.ed25519 === opts.legacyHolder && slip.body.sub.mldsa65 === undefined : undefined;
    // Upgradable only with the matching old key at hand: no legacy key given = not ok.
    legacy = { sealOk, boundToLegacyKey, ok: sealOk && disclosuresOk && boundToLegacyKey === true && !expired };
  }
  return {
    id: slipIdFromBody(slip.body),
    issuerKnown,
    seals: { ed25519: detail.ed25519, mldsa65: detail.mldsa65 },
    sealsOk,
    disclosuresOk,
    boundToHolder,
    expired,
    ok: sealsOk && disclosuresOk && boundToHolder !== false && !expired,
    ...(legacy ? { legacy } : {}),
  };
}

/** Parse a JSON response; on failure report the HTTP status and any server error text. */
export async function readJson<T>(res: Response, what: string): Promise<T> {
  const text = await res.text();
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON: e.g. a proxy error page */
  }
  if (!res.ok || json === null) {
    const msg = json && typeof json === "object" && "error" in json ? String((json as { error: unknown }).error) : "unexpected response";
    throw new Error(`${what} failed (HTTP ${res.status}): ${msg}`);
  }
  return json as T;
}

let issuerCache: Promise<IssuerInfo> | null = null;

/** Issuer public keys from GET /api/issuer/keys, cached for the page's lifetime. */
export function fetchIssuerInfo(): Promise<IssuerInfo> {
  issuerCache ??= fetch("/api/issuer/keys")
    .then((r) => readJson<IssuerInfo>(r, "issuer keys"))
    .catch((e) => {
      issuerCache = null;
      throw e;
    });
  return issuerCache;
}

/**
 * Revocation state of each slip, by recomputed id: true = revoked, false = not, null = could
 * not be checked. Downloads each status list whole (GET /api/status-list/{id}, this origin's
 * issuer), so the bank does not learn which slip is looked at.
 */
export async function fetchRevocation(slips: Slip[]): Promise<Map<string, boolean | null>> {
  const lists = new Map<string, Promise<Uint8Array | null>>();
  for (const s of slips) {
    const id = s.body.status.list;
    if (!lists.has(id) && LIST_ID_RE.test(id)) {
      lists.set(
        id,
        fetch(`/api/status-list/${id}`, { cache: "no-store" })
          .then((r) => readJson<{ encodedList: string }>(r, "status list"))
          .then((j) => decompress(j.encodedList))
          .catch(() => null),
      );
    }
  }
  const out = new Map<string, boolean | null>();
  for (const s of slips) {
    const list = await (lists.get(s.body.status.list) ?? Promise.resolve(null));
    let v: boolean | null = null;
    try {
      v = list ? isRevoked(list, s.body.status.index) : null;
    } catch {
      v = null;
    }
    out.set(slipIdFromBody(s.body), v);
  }
  return out;
}

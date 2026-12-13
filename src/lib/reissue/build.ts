// Wallet side of the upgrade (§7.7 steps 1-6): build the request, sign it with the old key
// and both new keys, send it, and turn the answer into a slip the wallet can keep (the
// bank re-seals the same `_sd`, so the wallet's own disclosures still fit). Safe for client
// and server (tests drive it in Node).
import { slipIdFromBody } from "@/lib/slips/id";
import type { HolderKeys, Seal, Slip, SlipBody } from "@/lib/types/slip";
import { isClassicalSlip, reissueMessage, type ReissueRequest, type SignedReissueRequest } from "./message";

/** Whatever signs for the slip's current `sub`: the legacy Ed25519 key, or a hybrid signer. */
export type OldKeySigner =
  | { kind: "classical"; publicKey: string; sign(msg: Uint8Array): Promise<string> }
  | { kind: "hybrid"; publicKeys: Required<HolderKeys>; sign(msg: Uint8Array): Promise<Seal> };

export interface NewKeySigner {
  publicKeys: Required<HolderKeys>;
  sign(msg: Uint8Array): Promise<Seal>;
}

export async function signReissue(
  oldSlip: { body: SlipBody; seal: Seal },
  oldKey: OldKeySigner,
  newKey: NewKeySigner,
  challenge: { nonce: string; issuerId: string; timestamp: number },
): Promise<SignedReissueRequest> {
  const request: ReissueRequest = {
    oldSlip: { body: oldSlip.body, seal: oldSlip.seal },
    newHolderKeys: { ed25519: newKey.publicKeys.ed25519, mldsa65: newKey.publicKeys.mldsa65 },
    nonce: challenge.nonce,
    issuerId: challenge.issuerId,
    timestamp: challenge.timestamp,
  };
  const msg = reissueMessage(request);
  let sigOld: Seal;
  if (oldKey.kind === "classical") {
    if (oldSlip.body.sub.ed25519 !== oldKey.publicKey || oldSlip.body.sub.mldsa65 !== undefined) throw new Error("this slip is not bound to the wallet's old key");
    sigOld = { ed25519: await oldKey.sign(msg) };
  } else {
    if (oldSlip.body.sub.ed25519 !== oldKey.publicKeys.ed25519 || oldSlip.body.sub.mldsa65 !== oldKey.publicKeys.mldsa65) {
      throw new Error("this slip is not bound to the given hybrid key");
    }
    sigOld = await oldKey.sign(msg);
  }
  return { request, sigOld, sigNew: await newKey.sign(msg) };
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface UpgradeResult {
  /** The re-sealed slip with the wallet's own disclosures attached. */
  slip: Slip;
  supersedes: string;
  notice: string;
}

/** Server answer for a refused request: HTTP status, short reason code, message. */
export class UpgradeRefused extends Error {
  constructor(
    readonly status: number,
    readonly reason: string | undefined,
    message: string,
  ) {
    super(message);
    this.name = "UpgradeRefused";
  }
}

async function json(res: Response): Promise<Record<string, unknown>> {
  try {
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return {};
  }
}

/**
 * The whole round trip: challenge, sign, POST /api/reissue. `tamper` is for the demo only:
 * it runs on the signed request before sending (e.g. swap in other new keys).
 */
export async function upgradeSlip(
  oldSlip: Slip,
  oldKey: OldKeySigner,
  newKey: NewKeySigner,
  issuerId: string,
  opts: { fetch?: FetchLike; now?: () => number; tamper?: (r: SignedReissueRequest) => SignedReissueRequest | Promise<SignedReissueRequest> } = {},
): Promise<UpgradeResult> {
  const f = opts.fetch ?? ((u, i) => fetch(u, i));
  const ch = await f("/api/reissue/challenge", { cache: "no-store" });
  const chJson = await json(ch);
  if (!ch.ok || typeof chJson.nonce !== "string") throw new UpgradeRefused(ch.status, undefined, `challenge failed (HTTP ${ch.status}): ${String(chJson.error ?? "unexpected response")}`);
  let signed = await signReissue(oldSlip, oldKey, newKey, { nonce: chJson.nonce, issuerId, timestamp: (opts.now ?? Date.now)() });
  if (opts.tamper) signed = await opts.tamper(signed);
  const res = await f("/api/reissue", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(signed) });
  const out = await json(res);
  if (!res.ok) throw new UpgradeRefused(res.status, typeof out.reason === "string" ? out.reason : undefined, String(out.error ?? `HTTP ${res.status}`));
  const s = out.slip as { body: SlipBody; seal: Seal } | undefined;
  if (!s?.body || !s.seal || typeof out.supersedes !== "string") throw new Error("upgrade: unexpected response");
  // Same fact type and the very same `_sd` hashes, bound to the new keys: else the wallet's
  // disclosures would not fit (checkSlip then checks both seals and the binding).
  const oldSd = [...oldSlip.body._sd].sort();
  const sameSd = Array.isArray(s.body._sd) && s.body._sd.length === oldSd.length && s.body._sd.every((h, i) => h === oldSd[i]);
  if (s.body.type !== oldSlip.body.type || !sameSd || s.body.sub?.ed25519 !== newKey.publicKeys.ed25519 || s.body.sub?.mldsa65 !== newKey.publicKeys.mldsa65) {
    throw new Error("upgrade: the bank returned a slip that does not match the request");
  }
  return {
    slip: { id: slipIdFromBody(s.body), body: s.body, seal: s.seal, disclosures: [...oldSlip.disclosures] },
    supersedes: out.supersedes,
    notice: typeof out.notice === "string" ? out.notice : "",
  };
}

export { isClassicalSlip };

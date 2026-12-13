// Wallet side (§7.2): match a verifier's request against the slips held, pick the required
// disclosures and any optional ones the holder chose, and add the hybrid holder proof (both holder keys sign the bytes
// from message.ts). Browser and Node-testable; no server imports.
import { decodeDisclosure } from "@/lib/sd/disclosure";
import type { ClaimType, HolderKeys, Presentation, PresentationRequest, RequestedSlip, Slip } from "@/lib/types/slip";
import type { HolderSigner } from "@/lib/wallet/keys";
import { presentationMessage } from "./message";
import { SESSION_ID_RE } from "./request";

export interface RequestedFact {
  name: string;
  value: unknown;
  /** Encoded disclosure, as stored in the slip. */
  encoded: string;
}

export interface RequestMatch {
  requested: RequestedSlip;
  /** The slip to share: the chosen one, else the newest unexpired slip of the type bound to this holder; or null. */
  slip: Slip | null;
  /** Every usable slip of the type, newest first (an older one is e.g. a superseded income slip). */
  options: Slip[];
  /** Required facts the slip holds (in the order requested). */
  facts: RequestedFact[];
  /** Optional facts the slip holds (in the order requested). Not chosen unless the holder adds them. */
  optionalFacts: RequestedFact[];
  /** Required claim names the slip does not hold. */
  missing: string[];
}

const sameHolder = (a: HolderKeys, b: Required<HolderKeys>) => a.ed25519 === b.ed25519 && a.mldsa65 === b.mldsa65;

/**
 * For each requested slip type, the slip and facts the wallet would share. `chosen` maps a
 * type to a slip id (recomputed ids, as listSlips returns them) to use instead of the newest.
 */
export function matchRequest(
  required: RequestedSlip[],
  slips: Slip[],
  holder: Required<HolderKeys>,
  now: Date = new Date(),
  chosen: Partial<Record<ClaimType, string>> = {},
): RequestMatch[] {
  return required.map((requested) => {
    const options = slips
      .filter((s) => s.body.type === requested.type && s.body.exp * 1000 > now.getTime() && sameHolder(s.body.sub, holder))
      .sort((a, b) => b.body.iat - a.body.iat);
    const slip = options.find((s) => s.id === chosen[requested.type]) ?? options[0] ?? null;
    const held = new Map<string, RequestedFact>();
    for (const encoded of slip?.disclosures ?? []) {
      try {
        const [, name, value] = decodeDisclosure(encoded);
        if (!held.has(name)) held.set(name, { name, value, encoded });
      } catch {
        /* a malformed stored disclosure is simply not offered */
      }
    }
    const facts = requested.claims.flatMap((c) => (held.has(c) ? [held.get(c)!] : []));
    const optionalFacts = (requested.optional ?? []).flatMap((c) => (held.has(c) ? [held.get(c)!] : []));
    const missing = requested.claims.filter((c) => !held.has(c));
    return { requested, slip, options, facts, optionalFacts, missing };
  });
}

/** The encoded disclosures for `names` from `slip`. Throws if the slip lacks one. */
export function pickDisclosures(slip: Slip, names: string[]): string[] {
  return names.map((n) => {
    const d = slip.disclosures.find((enc) => {
      try {
        return decodeDisclosure(enc)[1] === n;
      } catch {
        return false;
      }
    });
    if (!d) throw new Error(`this ${slip.body.type} slip has no fact "${n}"`);
    return d;
  });
}

/**
 * Build the presentation: each slip's body and both issuer seals, the chosen disclosures,
 * and one hybrid holder proof over sessionId + nonce + verifierId + slip ids + disclosure
 * hashes (message.ts). Every slip must be bound to `signer`'s keys.
 */
export async function buildPresentation(
  request: Pick<PresentationRequest, "sessionId" | "nonce" | "verifierId">,
  chosen: { slip: Slip; disclosures: string[] }[],
  signer: Pick<HolderSigner, "publicKeys" | "sign">,
): Promise<Presentation> {
  if (chosen.length === 0) throw new Error("nothing to share");
  for (const c of chosen) {
    if (!sameHolder(c.slip.body.sub, signer.publicKeys)) throw new Error(`the ${c.slip.body.type} slip is not bound to this wallet`);
    for (const d of c.disclosures) {
      if (!c.slip.disclosures.includes(d)) throw new Error(`a chosen fact is not part of the ${c.slip.body.type} slip`);
    }
  }
  const slips = chosen.map((c) => ({ body: c.slip.body, seal: c.slip.seal, disclosures: [...c.disclosures] }));
  const msg = presentationMessage({ sessionId: request.sessionId, nonce: request.nonce, verifierId: request.verifierId, slips });
  return {
    v: 1,
    sessionId: request.sessionId,
    nonce: request.nonce,
    verifierId: request.verifierId,
    slips,
    holderProof: await signer.sign(msg),
  };
}

/**
 * Resolve a scanned or pasted request (full URL or a `/v/{id}` path) against the wallet's
 * own origin. Only same-origin requests are accepted: the wallet posts the presentation
 * back to this URL, and in this demo the verifier runs on the same host.
 */
export function parseRequestUrl(input: string, origin: string): { url: string; sessionId: string } {
  let u: URL;
  try {
    u = new URL(input.trim(), origin);
  } catch {
    throw new Error("That is not a request link.");
  }
  if (u.origin !== new URL(origin).origin) throw new Error(`This request is from another site (${u.host}). Only ${new URL(origin).host} is trusted here.`);
  const m = /^\/v\/([^/]+)$/.exec(u.pathname);
  if (!m || !SESSION_ID_RE.test(m[1])) throw new Error("That is not a Qrypta request link (expected /v/<session>).");
  return { url: `${u.origin}/v/${m[1]}`, sessionId: m[1] };
}

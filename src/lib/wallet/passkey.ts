// WebAuthn passkey with the PRF extension (§7.1b). The passkey is local-only: nothing is
// sent to a server, and the assertion signature is not checked. What matters is the PRF
// output, a 32-byte secret the authenticator releases only after the fingerprint/face
// check; vault.ts turns it into the key that unwraps the wallet data key.
// PRF support varies by browser, OS and authenticator, so it is detected at runtime and
// the PIN path always works without it.
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import { buf, randomBytes } from "./crypto";

export class PrfUnsupportedError extends Error {
  constructor(message = "This passkey or browser does not support the PRF extension. Use the PIN instead.") {
    super(message);
    this.name = "PrfUnsupportedError";
  }
}

export interface PrfMaterial {
  credentialId: string; // base64url rawId
  prfSalt: Uint8Array;
  prfOutput: Uint8Array; // 32 bytes; keep in memory only
}

/** WebAuthn PRF output, typed locally (lib.dom typings vary by TypeScript version). */
type PrfResults = { enabled?: boolean; results?: { first?: BufferSource } };

function prfFirst(cred: PublicKeyCredential): { enabled: boolean; first: Uint8Array | null } {
  const prf = (cred.getClientExtensionResults() as { prf?: PrfResults }).prf;
  const first = prf?.results?.first;
  let bytes: Uint8Array | null = null;
  if (first instanceof ArrayBuffer) bytes = new Uint8Array(first.slice(0));
  else if (first && ArrayBuffer.isView(first)) bytes = new Uint8Array(first.buffer, first.byteOffset, first.byteLength).slice();
  return { enabled: prf?.enabled === true || !!bytes, first: bytes };
}

/**
 * Cheap pre-check before offering "use fingerprint": a platform authenticator exists, and
 * (where the browser says so) PRF is supported. "unknown" = try it; enrolment tells for sure.
 */
export async function passkeyAvailability(): Promise<"no" | "unknown" | "yes"> {
  if (typeof window === "undefined" || !window.isSecureContext || typeof PublicKeyCredential === "undefined") return "no";
  try {
    if (!(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())) return "no";
    const caps = await (PublicKeyCredential as unknown as { getClientCapabilities?: () => Promise<Record<string, boolean>> })
      .getClientCapabilities?.();
    if (caps && "extension:prf" in caps) return caps["extension:prf"] ? "yes" : "no";
    return "unknown";
  } catch {
    return "unknown";
  }
}

async function assertPrf(credentialId: string, prfSalt: Uint8Array): Promise<Uint8Array> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32), // local-only: nothing verifies the assertion
      allowCredentials: [{ type: "public-key", id: buf(fromB64u(credentialId)) }],
      userVerification: "required",
      timeout: 60_000,
      extensions: { prf: { eval: { first: buf(prfSalt) } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("passkey prompt was cancelled");
  const { first } = prfFirst(cred);
  if (!first || first.length < 32) throw new PrfUnsupportedError();
  return first;
}

/**
 * Create a wallet passkey and get its PRF output. Some authenticators return the PRF
 * output at creation; the others need one assertion straight after (a second prompt).
 */
export async function enrolPrfPasskey(): Promise<PrfMaterial> {
  if (typeof PublicKeyCredential === "undefined") throw new PrfUnsupportedError("Passkeys are not supported in this browser.");
  const prfSalt = randomBytes(32);
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "Qrypta Wallet" },
      user: { id: randomBytes(16), name: "qrypta-wallet", displayName: "Qrypta wallet" },
      challenge: randomBytes(32),
      pubKeyCredParams: [
        { type: "public-key", alg: -8 }, // EdDSA
        { type: "public-key", alg: -7 }, // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      timeout: 60_000,
      extensions: { prf: { eval: { first: prfSalt } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("passkey creation was cancelled");
  const credentialId = toB64u(new Uint8Array(cred.rawId));
  const { enabled, first } = prfFirst(cred);
  if (!enabled) throw new PrfUnsupportedError();
  const prfOutput = first && first.length >= 32 ? first : await assertPrf(credentialId, prfSalt);
  return { credentialId, prfSalt, prfOutput };
}

/** Fingerprint/face prompt; returns the PRF output for an enrolled wallet passkey. */
export function passkeyPrfOutput(credentialId: string, prfSalt: Uint8Array): Promise<Uint8Array> {
  return assertPrf(credentialId, prfSalt);
}

import { describe, it, expect } from "vitest";
import { createSessionToken, loadSessionSecret, SESSION_TTL_SECONDS, verifySessionToken } from "@/lib/bank/session";
import { checkBankLogin } from "@/lib/issuer/mock-workers";
import { DEMO_BANK_LOGIN } from "@/lib/bank/demo-login";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";

const secret = crypto.getRandomValues(new Uint8Array(32));
const now = new Date("2026-12-13T10:00:00Z");

describe("session tokens", () => {
  it("round-trips a session", () => {
    const { token, session } = createSessionToken("ravi", secret, now);
    expect(verifySessionToken(token, secret, now)).toEqual(session);
    expect(session.sub).toBe("ravi");
    expect(session.exp - session.iat).toBe(SESSION_TTL_SECONDS);
  });

  it("gives every login its own sid", () => {
    expect(createSessionToken("ravi", secret, now).session.sid).not.toBe(createSessionToken("ravi", secret, now).session.sid);
  });

  it("rejects a tampered payload (worker swapped)", () => {
    const { token } = createSessionToken("ravi", secret, now);
    const [v, payload, mac] = token.split(".");
    const p = JSON.parse(new TextDecoder().decode(fromB64u(payload)));
    const forged = `${v}.${toB64u(utf8(JSON.stringify({ ...p, sub: "mallory" })))}.${mac}`;
    expect(verifySessionToken(forged, secret, now)).toBeNull();
  });

  it("rejects a tampered or truncated MAC", () => {
    const { token } = createSessionToken("ravi", secret, now);
    const last = token.at(-1) === "A" ? "B" : "A";
    expect(verifySessionToken(token.slice(0, -1) + last, secret, now)).toBeNull();
    expect(verifySessionToken(token.slice(0, -2), secret, now)).toBeNull();
  });

  it("rejects a token signed with another secret", () => {
    const { token } = createSessionToken("ravi", crypto.getRandomValues(new Uint8Array(32)), now);
    expect(verifySessionToken(token, secret, now)).toBeNull();
  });

  it("rejects an expired token and one issued in the future", () => {
    const { token } = createSessionToken("ravi", secret, now);
    expect(verifySessionToken(token, secret, new Date(now.getTime() + SESSION_TTL_SECONDS * 1000))).toBeNull();
    expect(verifySessionToken(token, secret, new Date(now.getTime() - 5 * 60_000))).toBeNull();
  });

  it.each([undefined, null, "", "v1", "v1.a.b.c", "v2.e30.AAAA", "x".repeat(600)])("rejects malformed %s", (t) => {
    expect(verifySessionToken(t as string, secret, now)).toBeNull();
  });

  it("refuses to sign an invalid worker id", () => {
    expect(() => createSessionToken("../x", secret, now)).toThrow();
  });
});

describe("loadSessionSecret", () => {
  it("accepts 32+ base64url bytes", () => {
    expect(loadSessionSecret({ SESSION_SECRET: toB64u(secret) })).toEqual(secret);
  });
  it.each([
    ["missing", {}],
    ["short", { SESSION_SECRET: toB64u(new Uint8Array(16)) }],
    ["not base64url", { SESSION_SECRET: "abc+/=" }],
  ])("rejects %s without echoing the value", (_n, env) => {
    expect(() => loadSessionSecret(env as Record<string, string>)).toThrow(/SESSION_SECRET/);
  });
});

describe("checkBankLogin", () => {
  it("maps the demo login to Ravi", () => {
    expect(checkBankLogin(DEMO_BANK_LOGIN.username, DEMO_BANK_LOGIN.password)).toBe("ravi");
  });
  it.each([
    ["wrong password", DEMO_BANK_LOGIN.username, "nope"],
    ["wrong user", "mallory", DEMO_BANK_LOGIN.password],
    ["non-string", 1, {}],
    ["empty", "", ""],
  ])("rejects %s", (_n, u, p) => {
    expect(checkBankLogin(u, p)).toBeNull();
  });
});

// Client address for rate limiting. Forwarded headers are trusted only when TRUSTED_PROXY
// names the proxy that sits in front of this server and sets them:
//   caddy       the right-most X-Forwarded-For entry (the peer address Caddy saw; Caddy v2
//               replaces a client-sent X-Forwarded-For unless the client is in its
//               trusted_proxies, which our Caddyfile leaves empty). Production behind Caddy.
//   cloudflare  CF-Connecting-IP only (Cloudflare tunnel in dev).
//   none        no forwarded header is trusted (default when unset).
// Anything else is treated as `none` (fail safe) with one warning. IPv4 clients are keyed per
// address, IPv6 clients per /64 (see ipOrNull). With `none`, or when the
// trusted header is missing or not an IP address, every client shares one key (SHARED_KEY):
// the per-address limits then act as one global limit for everybody.
// Only safe when the app port is reachable through that proxy alone (start:prod binds to
// 127.0.0.1); otherwise a client could talk to Next directly and set the header itself.
import { isIP } from "node:net";

export type TrustedProxy = "caddy" | "cloudflare" | "none";
export const SHARED_KEY = "shared";

let warned: string | undefined;

/** TRUSTED_PROXY from the environment; unset/empty = none, invalid = none (warned once). */
export function trustedProxy(env: Record<string, string | undefined> = process.env): TrustedProxy {
  const raw = (env.TRUSTED_PROXY ?? "").trim().toLowerCase();
  if (raw === "caddy" || raw === "cloudflare" || raw === "none") return raw;
  if (raw && warned !== raw) {
    warned = raw;
    console.warn(`TRUSTED_PROXY=${JSON.stringify(raw)} is not caddy, cloudflare or none: forwarded headers are ignored`);
  }
  return "none";
}

/**
 * Rate-limit key for a bare IP address (v4 or v6), or null if the value is not one.
 * IPv4: the address itself. IPv6: the /64 it is in, as `a:b:c:d::/64` (lower case, no leading
 * zeros), because one customer or host usually holds a whole /64 and can pick any source
 * address in it; per-/128 keys would make every per-address limit unlimited for it. An
 * IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is keyed as the IPv4 address. A zone id
 * (`fe80::1%eth0`) is refused: it never comes from a real client through a proxy.
 */
function ipOrNull(value: string | null | undefined): string | null {
  const v = value?.trim();
  if (!v || v.length > 45) return null;
  const kind = isIP(v);
  if (kind === 4) return v;
  if (kind !== 6 || v.includes("%")) return null;
  return ipv6Key(v.toLowerCase());
}

/** `/64` key of a valid IPv6 address (isIP already checked it), or the IPv4 for a mapped one. */
function ipv6Key(v: string): string | null {
  // Trailing dotted IPv4 (e.g. ::ffff:1.2.3.4): turn it into two hextets.
  let tail4: string | null = null;
  const lastColon = v.lastIndexOf(":");
  if (v.includes(".", lastColon)) {
    tail4 = v.slice(lastColon + 1);
    if (isIP(tail4) !== 4) return null;
    const [a, b, c, d] = tail4.split(".").map(Number);
    v = `${v.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = v.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...Array<string>(fill).fill("0"), ...tail];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const n = groups.map((g) => parseInt(g, 16));
  // IPv4-mapped (::ffff:0:0/96): the same client as the plain IPv4 address.
  if (n.slice(0, 5).every((x) => x === 0) && n[5] === 0xffff) {
    return `${n[6] >> 8}.${n[6] & 255}.${n[7] >> 8}.${n[7] & 255}`;
  }
  return `${n.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}

export function clientKey(req: Request, mode: TrustedProxy = trustedProxy()): string {
  if (mode === "cloudflare") return ipOrNull(req.headers.get("cf-connecting-ip")) ?? SHARED_KEY;
  if (mode === "caddy") {
    // Several X-Forwarded-For headers are joined with ", " by fetch's Headers.
    const parts = req.headers.get("x-forwarded-for")?.split(",") ?? [];
    return ipOrNull(parts[parts.length - 1]) ?? SHARED_KEY;
  }
  return SHARED_KEY;
}

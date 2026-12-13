// Best-effort client address for rate limiting: headers set by the tunnel (cf-connecting-ip)
// or Caddy (x-forwarded-for). Spoofable when the app is reached without either in front.
export function clientKey(req: Request): string {
  return (
    req.headers.get("cf-connecting-ip")?.trim() ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "local"
  );
}

// Read a request body as text without buffering more than `max` bytes.
// Rejects up front on a too-large Content-Length, then counts bytes while streaming
// (Content-Length can be absent or wrong with chunked uploads) and aborts past `max`.

export type CappedBody = { ok: true; text: string } | { ok: false; reason: "too_large" | "unreadable" };

export async function readBodyCapped(req: Request, max: number): Promise<CappedBody> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0) return { ok: false, reason: "unreadable" };
    if (n > max) return { ok: false, reason: "too_large" };
  }
  if (!req.body) return { ok: true, text: "" };

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  const bytes = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { bytes.set(c, off); off += c.byteLength; }
  return { ok: true, text: new TextDecoder().decode(bytes) };
}

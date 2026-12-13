import { describe, it, expect } from "vitest";
import { readBodyCapped } from "@/lib/http/read-body";

const URL_ = "http://localhost/api/issue";

/** A streamed (chunked) body with no Content-Length; records how many chunks were pulled. */
function streamingRequest(chunks: Uint8Array[]) {
  let pulled = 0;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled < chunks.length) controller.enqueue(chunks[pulled++]);
      else controller.close();
    },
    cancel() { cancelled = true; },
  });
  const req = new Request(URL_, { method: "POST", body, duplex: "half" } as RequestInit & { duplex: "half" });
  return { req, pulled: () => pulled, cancelled: () => cancelled };
}

describe("readBodyCapped", () => {
  it("returns the text of a body within the limit", async () => {
    const r = await readBodyCapped(new Request(URL_, { method: "POST", body: '{"a":"é"}' }), 100);
    expect(r).toEqual({ ok: true, text: '{"a":"é"}' });
  });

  it("accepts a body of exactly max bytes", async () => {
    const r = await readBodyCapped(new Request(URL_, { method: "POST", body: "x".repeat(10) }), 10);
    expect(r).toEqual({ ok: true, text: "x".repeat(10) });
  });

  it("returns empty text when there is no body", async () => {
    expect(await readBodyCapped(new Request(URL_, { method: "POST" }), 10)).toEqual({ ok: true, text: "" });
  });

  it("rejects up front when Content-Length exceeds max, without reading", async () => {
    const req = new Request(URL_, { method: "POST", body: "{}", headers: { "content-length": "999999" } });
    expect(await readBodyCapped(req, 100)).toEqual({ ok: false, reason: "too_large" });
    expect(req.bodyUsed).toBe(false);
  });

  it("rejects a malformed Content-Length", async () => {
    const req = new Request(URL_, { method: "POST", body: "{}", headers: { "content-length": "abc" } });
    expect(await readBodyCapped(req, 100)).toEqual({ ok: false, reason: "unreadable" });
  });

  it("aborts a streamed body as soon as it passes max", async () => {
    const chunks = Array.from({ length: 50 }, () => new Uint8Array(10).fill(65));
    const { req, pulled, cancelled } = streamingRequest(chunks);
    expect(await readBodyCapped(req, 25)).toEqual({ ok: false, reason: "too_large" });
    expect(pulled()).toBeLessThan(10); // stopped early, did not drain all 50 chunks
    expect(cancelled()).toBe(true);
  });

  it("counts bytes, not characters", async () => {
    const r = await readBodyCapped(new Request(URL_, { method: "POST", body: "é".repeat(6) }), 10); // 12 bytes
    expect(r).toEqual({ ok: false, reason: "too_large" });
  });
});

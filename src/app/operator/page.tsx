"use client";

// Neutral fraud-log operator dashboard (§7.4-7.5). In the demo, this app's Supabase database
// plays the operator run by the verifiers (never the issuer). Polls every 3 s.
// Access: the operator token (OPERATOR_TOKEN on the server) is typed in once and kept in this
// tab's sessionStorage (gone when the tab closes); it is sent as a Bearer header.
import { useEffect, useState, type FormEvent } from "react";
import AlertList from "@/components/AlertList";
import type { AlertsBody } from "@/lib/fraud/handlers";

const POLL_MS = 3000;
const TOKEN_KEY = "qrypta-operator-token";

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Same rule as the server (MIN_OPERATOR_TOKEN_LENGTH): printable ASCII, no spaces, 32+ chars. */
const MIN_TOKEN_LENGTH = 32;
const TOKEN_RE = /^[\x21-\x7e]+$/;
const validToken = (t: string) => t.length >= MIN_TOKEN_LENGTH && TOKEN_RE.test(t);

async function loadAlerts(token: string): Promise<AlertsBody> {
  // A token that cannot be sent as a header value (e.g. edited in sessionStorage) would make
  // fetch throw a TypeError: treat it like a refused token instead.
  if (!validToken(token)) throw new HttpError(401, "invalid operator token");
  const res = await fetch("/api/fraud/alerts", { cache: "no-store", headers: { Authorization: `Bearer ${token}` } });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new HttpError(res.status, (body && typeof body.error === "string" && body.error) || `load alerts: HTTP ${res.status}`);
  return body as AlertsBody;
}

export default function OperatorPage() {
  const [token, setToken] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [draft, setDraft] = useState("");
  const [data, setData] = useState<AlertsBody | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updated, setUpdated] = useState<number | null>(null);

  useEffect(() => {
    setToken(sessionStorage.getItem(TOKEN_KEY));
    setReady(true);
  }, []);

  useEffect(() => {
    if (!token) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const body = await loadAlerts(token);
        if (stop) return;
        setData(body);
        setError(null);
        setUpdated(Date.now());
      } catch (e) {
        if (stop) return;
        if (e instanceof HttpError && e.status === 401) {
          // Wrong token: forget it and ask again (no polling with a bad token).
          sessionStorage.removeItem(TOKEN_KEY);
          setToken(null);
          setData(null);
          setError("That operator token was not accepted.");
          return;
        }
        setError(e instanceof Error ? e.message : String(e));
      }
      if (!stop) timer = setTimeout(tick, POLL_MS);
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [token]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const t = draft.trim();
    if (!t) return;
    if (!validToken(t)) {
      setError(`An operator token is at least ${MIN_TOKEN_LENGTH} characters, letters, digits and symbols only (no spaces).`);
      return;
    }
    sessionStorage.setItem(TOKEN_KEY, t);
    setDraft("");
    setError(null);
    setToken(t);
  };

  const signOut = () => {
    sessionStorage.removeItem(TOKEN_KEY);
    setToken(null);
    setData(null);
    setUpdated(null);
  };

  return (
    <main className="mx-auto max-w-4xl px-4 pb-12 pt-6">
      <header className="mb-6">
        <h1 className="text-2xl font-semibold">Fraud log operator</h1>
        <p className="text-sm text-neutral-600">
          Run by the verifiers, not the bank. Sees only a keyed hash of each slip, the verifier, the time, the result and where a
          location hint came from. No names, no claim values.
        </p>
        {token && (
          <p className="mt-1 text-xs text-neutral-500">
            {updated ? `Updated ${new Date(updated).toLocaleTimeString()} · refreshes every 3 s` : "Loading…"} ·{" "}
            <button type="button" onClick={signOut} className="underline">
              Forget token
            </button>
          </p>
        )}
      </header>
      {error && <p className="mb-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
      {ready && !token && (
        <form onSubmit={submit} className="max-w-md rounded-xl border border-neutral-200 p-4">
          <label htmlFor="operator-token" className="block text-sm font-medium">
            Operator token
          </label>
          <p className="mb-2 text-xs text-neutral-500">Kept in this tab only and sent with each refresh.</p>
          <input
            id="operator-token"
            type="password"
            autoComplete="off"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            className="mb-3 w-full rounded-lg border border-neutral-300 px-3 py-2 font-mono text-sm"
          />
          <button type="submit" className="rounded-lg bg-neutral-900 px-4 py-2 text-sm font-medium text-white">
            Open dashboard
          </button>
        </form>
      )}
      {token && data && <AlertList data={data} />}
    </main>
  );
}

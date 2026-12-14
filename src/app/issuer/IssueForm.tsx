"use client";
// Issue slips to a holder and check the result the way a verifier would.
// /api/issue needs the worker's bank login session (phase 3), so this page logs in with
// the worker's mock bank credentials, issues, then logs out. The holder keys here are
// throwaway demo keys: only the public halves are kept, so slips issued here can never be
// presented (no holder proof is possible). Real slips are fetched by the wallet (/wallet).
// Phase 5: the bank's list of the worker's slips (ids, types, status; no claim values) with
// a Revoke button each (POST /api/revoke), so a slip held in the phone's wallet can be
// revoked here and then fails at the verifier.
import { useState } from "react";
import { DEMO_BANK_LOGIN } from "@/lib/bank/demo-login";
import { readJson } from "@/lib/slips/check";
import type { SlipSummary } from "@/lib/slips/revoke-handler";
import { SLIP_LABELS } from "@/components/SlipCard";
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { decodeDisclosure, verifyDisclosure } from "@/lib/sd/disclosure";
import { slipIdFromBody } from "@/lib/slips/id";
import { TAMPER_KINDS, TAMPER_LABELS, tamperTest, type TamperResult } from "@/lib/slips/tamper";
import { ISSUABLE_TYPES, type IssuableType } from "@/lib/slips/issue-request";
import type { HolderKeys, Slip } from "@/lib/types/slip";

const TYPE_LABELS: Record<IssuableType, string> = {
  AgeOver18: "Age over 18",
  DrivingLicenceValid: "Driving licence valid",
  IdentityVerified: "Identity verified (Aadhaar masked, last 4 only)",
  BankAccountVerified: "Bank account verified (masked account)",
};

interface Checked {
  slip: Slip;
  sealsOk: boolean;
  tamperedRejected: boolean;
  disclosuresOk: boolean;
  boundToHolder: boolean;
  idOk: boolean;
}

interface IssuerInfo { issuer: string; alg: string; keys: Required<HolderKeys> }

export default function IssueForm({ workers }: { workers: { id: string; displayName: string; city: string }[] }) {
  const [username, setUsername] = useState<string>(DEMO_BANK_LOGIN.username);
  const [password, setPassword] = useState<string>(DEMO_BANK_LOGIN.password);
  const [loggedInAs, setLoggedInAs] = useState<string | null>(null);
  const [types, setTypes] = useState<Set<IssuableType>>(new Set(ISSUABLE_TYPES));
  const [holder, setHolder] = useState<Required<HolderKeys> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<Checked[]>([]);
  const [issuerInfo, setIssuerInfo] = useState<IssuerInfo | null>(null);
  const [bankSlips, setBankSlips] = useState<SlipSummary[] | null>(null);
  const [revoked, setRevoked] = useState<Set<string>>(new Set());

  /** Log in as the worker, run `fn` with the session cookie, always log out. */
  async function withBank<T>(fn: () => Promise<T>): Promise<T> {
    const login = await readJson<{ displayName: string }>(
      await fetch("/api/bank/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) }),
      "bank login",
    );
    setLoggedInAs(login.displayName);
    try {
      return await fn();
    } finally {
      await fetch("/api/bank/logout", { method: "POST" }).catch(() => {});
    }
  }

  async function act(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const loadSlips = () =>
    act(async () => {
      const { slips } = await withBank(async () => readJson<{ slips: SlipSummary[] }>(await fetch("/api/slips", { cache: "no-store" }), "list slips"));
      setBankSlips(slips);
    });

  const revoke = (slipId: string) =>
    act(async () => {
      if (!confirm("Revoke this slip? Every verifier will refuse it from now on. This cannot be undone.")) return;
      await withBank(async () =>
        readJson(await fetch("/api/revoke", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slipId }) }), "revoke"),
      );
      setRevoked((r) => new Set(r).add(slipId));
      setBankSlips((list) => list?.map((x) => (x.id === slipId ? { ...x, revokedAt: x.revokedAt ?? new Date().toISOString() } : x)) ?? null);
    });

  function toggle(t: IssuableType) {
    setTypes((prev) => {
      const next = new Set(prev);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  }

  function newHolderKeys() {
    const keys = publicKeysToB64u(generateHybridKeys().pk) as Required<HolderKeys>;
    setHolder(keys);
    return keys;
  }

  async function issue() {
    setBusy(true);
    setError(null);
    setResults([]);
    try {
      const holderKeys = holder ?? newHolderKeys();
      // The worker id comes from the bank login session, not from this request.
      const login = await readJson<{ displayName: string }>(
        await fetch("/api/bank/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password }),
        }),
        "bank login",
      );
      setLoggedInAs(login.displayName);
      let json: { slips: Slip[] };
      try {
        const res = await fetch("/api/issue", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ holder: holderKeys, types: ISSUABLE_TYPES.filter((t) => types.has(t)) }),
        });
        json = await readJson<{ slips: Slip[] }>(res, "issue");
      } finally {
        await fetch("/api/bank/logout", { method: "POST" }).catch(() => {});
      }

      // Check like a verifier: fetch the issuer's published keys, never trust embedded ones.
      const info = await readJson<IssuerInfo>(await fetch("/api/issuer/keys"), "issuer keys");
      setIssuerInfo(info);

      setResults(
        json.slips.map((slip) => {
          const msg = utf8(canonicalize(slip.body));
          const tampered = utf8(canonicalize({ ...slip.body, exp: slip.body.exp + 1 }));
          return {
            slip,
            sealsOk: slip.body.iss === info.issuer && hybridVerify(msg, slip.seal, info.keys),
            tamperedRejected: !hybridVerify(tampered, slip.seal, info.keys),
            disclosuresOk:
              slip.disclosures.length === slip.body._sd.length &&
              slip.disclosures.every((d) => verifyDisclosure(d, slip.body._sd) !== null),
            boundToHolder: slip.body.sub.ed25519 === holderKeys.ed25519 && slip.body.sub.mldsa65 === holderKeys.mldsa65,
            idOk: slipIdFromBody(slip.body) === slip.id,
          };
        }),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-6 space-y-6">
      <section className="rounded-xl border border-neutral-200 bg-white p-5 shadow-sm">
        <div className="text-sm font-medium text-neutral-700">Worker bank login (KYC on file)</div>
        <p className="mt-1 text-xs text-neutral-500">
          Workers on file: {workers.map((w) => `${w.displayName}, ${w.city}`).join("; ")}. Slips are issued to the logged-in
          worker only; demo login {DEMO_BANK_LOGIN.username} / {DEMO_BANK_LOGIN.password}.
        </p>
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          <input
            aria-label="Bank username"
            className="w-full rounded-lg border border-neutral-300 bg-white px-3 py-2"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <input
            aria-label="Bank password"
            type="password"
            className="w-full rounded-lg border border-neutral-300 bg-white px-3 py-2"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        {loggedInAs && <p className="mt-1 text-xs text-neutral-500">Last issued to: {loggedInAs}</p>}

        <fieldset className="mt-5">
          <legend className="text-sm font-medium text-neutral-700">Slips to issue</legend>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            {ISSUABLE_TYPES.map((t) => (
              <label key={t} className="flex items-start gap-2 rounded-lg border border-neutral-200 px-3 py-2 hover:bg-neutral-50">
                <input type="checkbox" className="mt-1" checked={types.has(t)} onChange={() => toggle(t)} />
                <span>
                  <span className="block font-mono text-sm">{t}</span>
                  <span className="block text-xs text-neutral-500">{TYPE_LABELS[t]}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        <div className="mt-5 rounded-lg bg-amber-50 p-3 text-sm text-amber-900">
          <div className="font-medium">Demo holder keys</div>
          <p className="mt-1 text-amber-800">
            This page generates a throwaway Ed25519 + ML-DSA-65 key pair in the browser and binds the slips to it. To get
            usable slips, use the wallet at /wallet.
          </p>
          {holder && (
            <p className="mt-2 break-all font-mono text-xs">
              ed25519 {holder.ed25519}
              <br />
              mldsa65 {holder.mldsa65.slice(0, 48)}… ({Math.floor((holder.mldsa65.length * 3) / 4)} bytes)
            </p>
          )}
          <button type="button" className="mt-2 text-xs underline" onClick={newHolderKeys}>
            {holder ? "Generate new demo keys" : "Generate demo keys now"}
          </button>
        </div>

        <button
          type="button"
          disabled={busy || types.size === 0 || !username || !password}
          onClick={issue}
          className="mt-5 w-full rounded-lg bg-neutral-900 px-4 py-2.5 font-medium text-white disabled:opacity-40"
        >
          {busy ? "Issuing…" : `Issue ${types.size} slip${types.size === 1 ? "" : "s"}`}
        </button>
        {error && <p className="mt-3 text-sm text-red-700">Error: {error}</p>}
      </section>

      {issuerInfo && (
        <p className="text-xs text-neutral-500">
          Checked against keys from <code>/api/issuer/keys</code>: issuer <code>{issuerInfo.issuer}</code>, {issuerInfo.alg}
        </p>
      )}

      {results.map((r) => (
        <SlipResult
          key={r.slip.id}
          r={r}
          issuerKeys={issuerInfo?.keys ?? null}
          revoked={revoked.has(slipIdFromBody(r.slip.body))}
          busy={busy}
          onRevoke={() => revoke(slipIdFromBody(r.slip.body))}
        />
      ))}

      <section className="rounded-xl border border-neutral-200 bg-white p-5 shadow-sm">
        <div className="flex items-baseline justify-between gap-3">
          <h2 className="font-semibold">Slips on record for this worker</h2>
          <button type="button" className="rounded-lg border border-neutral-300 px-3 py-1.5 text-sm disabled:opacity-40" disabled={busy || !username || !password} onClick={loadSlips}>
            {bankSlips ? "Reload" : "Load"}
          </button>
        </div>
        <p className="mt-1 text-xs text-neutral-500">
          What the bank keeps: slip id, type, status-list index, dates. No claim values. Revoking flips the slip&apos;s bit in status list
          (GET /api/status-list/1); verifiers see it within seconds.
        </p>
        {bankSlips && bankSlips.length === 0 && <p className="mt-3 text-sm text-neutral-500">No slips on record.</p>}
        {bankSlips && bankSlips.length > 0 && (
          <table className="mt-3 w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-neutral-500">
                <th className="py-1 pr-2 font-normal">Type</th>
                <th className="py-1 pr-2 font-normal">Issued</th>
                <th className="py-1 pr-2 font-normal">Status</th>
                <th className="py-1 font-normal" />
              </tr>
            </thead>
            <tbody>
              {bankSlips.map((x) => (
                <tr key={x.id} className="border-t border-neutral-100 align-top">
                  <td className="py-1.5 pr-2">
                    {SLIP_LABELS[x.type] ?? x.type}
                    <span className="block font-mono text-[10px] text-neutral-400">{x.id.slice(0, 16)}… #{x.status.index}</span>
                  </td>
                  <td className="py-1.5 pr-2 text-xs">{new Date(x.issuedAt).toLocaleString()}</td>
                  <td className="py-1.5 pr-2 text-xs">
                    {x.supersededBy ? (
                      <span className="text-amber-800">superseded</span>
                    ) : x.revokedAt ? (
                      <span className="text-red-700">revoked</span>
                    ) : new Date(x.expiresAt).getTime() <= Date.now() ? (
                      <span className="text-neutral-500">expired</span>
                    ) : (
                      <span className="text-emerald-700">active</span>
                    )}
                  </td>
                  <td className="py-1.5 text-right">
                    {!x.revokedAt && (
                      <button type="button" className="rounded-lg border border-red-300 px-2 py-1 text-xs text-red-700 disabled:opacity-40" disabled={busy} onClick={() => revoke(x.id)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function Check({ ok, label }: { ok: boolean; label: string }) {
  return (
    <li className={ok ? "text-emerald-700" : "text-red-700"}>
      {ok ? "✓" : "✗"} {label}
    </li>
  );
}

function SlipResult({
  r,
  issuerKeys,
  revoked,
  busy,
  onRevoke,
}: {
  r: Checked;
  issuerKeys: Required<HolderKeys> | null;
  revoked: boolean;
  busy: boolean;
  onRevoke: () => void;
}) {
  const { slip } = r;
  const [tampered, setTampered] = useState<TamperResult[]>([]);
  const allOk = r.sealsOk && r.tamperedRejected && r.disclosuresOk && r.boundToHolder && r.idOk;
  return (
    <section className="rounded-xl border border-neutral-200 bg-white p-5 shadow-sm">
      <div className="flex items-baseline justify-between gap-3">
        <h2 className="font-mono text-lg font-semibold">{slip.body.type}</h2>
        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${allOk ? "bg-emerald-100 text-emerald-800" : "bg-red-100 text-red-800"}`}>
          {allOk ? "seals verify" : "check failed"}
        </span>
      </div>
      <p className="mt-1 text-xs text-neutral-500">
        id <span className="font-mono">{slip.id}</span> · status list {slip.body.status.list} #{slip.body.status.index} · expires{" "}
        {new Date(slip.body.exp * 1000).toLocaleDateString()}
      </p>

      <ul className="mt-3 space-y-0.5 text-sm">
        <Check ok={r.sealsOk} label="Both issuer seals verify (Ed25519 and ML-DSA-65)" />
        <Check ok={r.tamperedRejected} label="A tampered copy (exp + 1 s) is rejected" />
        <Check ok={r.disclosuresOk} label="Every disclosure hashes into _sd" />
        <Check ok={r.boundToHolder} label="Bound to the demo holder keys (sub)" />
        <Check ok={r.idOk} label="Slip id = SHA-256 of the canonical body" />
      </ul>
      <div className="mt-3 flex items-center gap-3 text-sm">
        {revoked ? (
          <span className="rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-800">revoked: status bit #{slip.body.status.index} set</span>
        ) : (
          <button type="button" className="rounded-lg border border-red-300 px-3 py-1.5 text-red-700 disabled:opacity-40" disabled={busy} onClick={onRevoke}>
            Revoke this slip
          </button>
        )}
      </div>

      {issuerKeys && (
        <div className="mt-4 rounded-lg border border-neutral-200 p-3">
          <h3 className="text-sm font-medium text-neutral-700">Tamper test: change the slip, check it again like a verifier</h3>
          <div className="mt-2 flex flex-wrap gap-2">
            {TAMPER_KINDS.map((k) => (
              <button
                key={k}
                type="button"
                className="rounded-lg border border-neutral-300 px-3 py-1.5 text-sm"
                onClick={() => setTampered((list) => [tamperTest(slip, issuerKeys, k), ...list.filter((x) => x.kind !== k)])}
              >
                {TAMPER_LABELS[k]}
              </button>
            ))}
          </div>
          {tampered.map((t) => (
            <div key={t.kind} className={`mt-2 rounded-lg p-2 text-sm ${t.accepted ? "bg-emerald-50 text-emerald-900" : "bg-red-50 text-red-900"}`}>
              <p className="font-medium">
                {TAMPER_LABELS[t.kind]}: {t.accepted ? "ACCEPTED (this must never happen)" : "✗ rejected"}
              </p>
              <p className="text-xs">{t.change}</p>
              <p className="text-xs">
                Ed25519 seal {t.seals.ed25519 ? "verifies" : "fails"} · ML-DSA-65 seal {t.seals.mldsa65 ? "verifies" : "fails"} · the double seal needs both
              </p>
            </div>
          ))}
        </div>
      )}

      <h3 className="mt-4 text-sm font-medium text-neutral-700">Disclosures (held only by the wallet)</h3>
      <table className="mt-1 w-full text-sm">
        <tbody>
          {slip.disclosures.map((d) => {
            const [, name, value] = decodeDisclosure(d);
            return (
              <tr key={d} className="border-t border-neutral-100">
                <td className="py-1 pr-3 font-mono text-neutral-600">{name}</td>
                <td className="py-1 font-mono">{JSON.stringify(value)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>

      <details className="mt-3">
        <summary className="cursor-pointer text-sm text-neutral-600">Signed body and seal</summary>
        <pre className="mt-2 max-h-80 overflow-auto rounded-lg bg-neutral-900 p-3 text-xs text-neutral-100">
          {JSON.stringify(
            {
              body: { ...slip.body, sub: { ed25519: slip.body.sub.ed25519, mldsa65: `${slip.body.sub.mldsa65?.slice(0, 32)}…` } },
              seal: { ed25519: slip.seal.ed25519, mldsa65: `${slip.seal.mldsa65?.slice(0, 32)}… (3,309 bytes)` },
            },
            null,
            2,
          )}
        </pre>
      </details>
    </section>
  );
}

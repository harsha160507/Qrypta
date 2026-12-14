"use client";
// Worker's wallet (§7.1b): first-run setup, unlock (passkey PRF or PIN), encrypted slips.
import { useCallback, useEffect, useRef, useState } from "react";
import SlipCard, { keyFingerprint } from "@/components/SlipCard";
import ShareFlow from "./ShareFlow";
import { DEMO_BANK_LOGIN } from "@/lib/bank/demo-login";
import { checkSlip, fetchIssuerInfo, fetchRevocation, readJson, type IssuerInfo } from "@/lib/slips/check";
import { fyMonths, fyOfMonth, lastCompletedMonth } from "@/lib/slips/income";
import { INCOME_TYPE, ISSUE_REQUEST_TYPES } from "@/lib/slips/issue-request";
import { decodeDisclosure } from "@/lib/sd/disclosure";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { upgradeSlip, UpgradeRefused } from "@/lib/reissue/build";
import { reissueMessage } from "@/lib/reissue/message";
import type { Slip } from "@/lib/types/slip";
import type { LegacySigner } from "@/lib/wallet/keys";
import { MIN_PIN_LENGTH } from "@/lib/wallet/crypto";
import { enrolPrfPasskey, passkeyAvailability, passkeyPrfOutput } from "@/lib/wallet/passkey";
import { browserKV, type KV, type WalletMeta } from "@/lib/wallet/storage";
import {
  addPasskey,
  legacyHolder,
  listSlips,
  lock,
  readMeta,
  removePasskey,
  removeSlip,
  resetWallet,
  saveLegacySlips,
  saveSlips,
  setupWallet,
  unlockWithPin,
  unlockWithPrf,
  WrongPinError,
  type OpenWallet,
} from "@/lib/wallet/vault";

type Phase = "loading" | "unsupported" | "setup" | "locked" | "unlocked";

/** Phase 7 demo: "last year's" classical-only slips (the facts the delivery app asks for). */
const LEGACY_DEMO_TYPES = ["AgeOver18", "DrivingLicenceValid"] as const;

/** A legacy (one-seal) slip: not presentable, only upgradable. */
const isLegacy = (s: Slip) => s.body.alg === "Ed25519";

/** Lock after the app has been in the background this long. */
const AUTO_LOCK_MS = 2 * 60_000;

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

const btn = "w-full rounded-xl px-4 py-3 font-medium disabled:opacity-40";
const btnPrimary = `${btn} bg-neutral-900 text-white`;
const btnSecondary = `${btn} border border-neutral-300 bg-white text-neutral-900`;
const input = "w-full rounded-xl border border-neutral-300 bg-white px-3 py-3 text-base";

export default function WalletApp() {
  const kvRef = useRef<KV | null>(null);
  const [phase, setPhase] = useState<Phase>("loading");
  const [fatal, setFatal] = useState<string | null>(null);
  const [meta, setMeta] = useState<WalletMeta | undefined>();
  const [wallet, setWallet] = useState<OpenWallet | null>(null);
  /** The old classical key legacy slips are bound to (phase 7 demo), if this wallet has one. */
  const [legacyKey, setLegacyKey] = useState<LegacySigner | null>(null);
  const [slips, setSlips] = useState<Slip[]>([]);
  const [issuer, setIssuer] = useState<IssuerInfo | null>(null);
  /** Status-list bit per slip id (true = revoked by the bank). */
  const [revocation, setRevocation] = useState<Map<string, boolean | null>>(new Map());
  /** Bumped to re-download the status lists (back in view, after a share). Unlock sets `slips`, which also re-checks. */
  const [revCheck, setRevCheck] = useState(0);
  const [passkeyAvail, setPasskeyAvail] = useState<"no" | "unknown" | "yes">("no");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** Request link from /wallet?request=... (same-phone deep link), answered after unlock. */
  const [pendingRequest, setPendingRequest] = useState<string | null>(null);
  /** /wallet?reset=demo (printed by `npm run demo:reset`): ask before deleting the wallet. */
  const [resetPrompt, setResetPrompt] = useState(false);
  /** Open "Scan to share" panel, with the request link to open first (if any). */
  const [share, setShare] = useState<{ initial: string | null } | null>(null);

  const kv = () => {
    if (!kvRef.current) throw new Error("storage not ready");
    return kvRef.current;
  };

  const run = useCallback(async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setError(null);
    setNotice(null);
    try {
      await fn();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(null);
    }
  }, []);

  // Boot: check the platform, open IndexedDB, read the (plaintext) metadata.
  useEffect(() => {
    (async () => {
      try {
        if (!window.isSecureContext) throw new Error("The wallet needs a secure (https://) page. Open it through the tunnel address.");
        if (!globalThis.crypto?.subtle) throw new Error("WebCrypto is unavailable in this browser.");
        // Same-phone flow: /wallet?request=/v/{id}. Taken out of the address bar at once,
        // so a reload does not answer it twice.
        const params = new URLSearchParams(window.location.search);
        const req = params.get("request");
        if (req) {
          setPendingRequest(req.slice(0, 512));
          params.delete("request");
          const qs = params.toString();
          window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
        }
        // Never deletes on its own: shows a confirm screen; the query goes after the tap.
        if (params.get("reset") === "demo") setResetPrompt(true);
        kvRef.current = await browserKV();
        const m = await readMeta(kvRef.current);
        setMeta(m);
        setPasskeyAvail(await passkeyAvailability());
        setPhase(m ? "locked" : "setup");
      } catch (e) {
        setFatal(errText(e));
        setPhase("unsupported");
      }
    })();
  }, []);

  // Check every held slip against the bank's status list (whole list, so the bank learns nothing).
  useEffect(() => {
    if (slips.length === 0) return;
    let live = true;
    fetchRevocation(slips).then((m) => live && setRevocation(m), () => {});
    return () => {
      live = false;
    };
  }, [slips, revCheck]);

  // The bank may revoke while the app is in the background: check again when it comes back.
  useEffect(() => {
    if (phase !== "unlocked") return;
    const onVis = () => {
      if (document.visibilityState === "visible") setRevCheck((n) => n + 1);
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, [phase]);

  // Mirrors `wallet` so doLock can wipe keys outside a state updater (StrictMode runs updaters twice).
  const walletRef = useRef<OpenWallet | null>(null);
  useEffect(() => {
    walletRef.current = wallet;
  }, [wallet]);

  const doLock = useCallback(() => {
    if (walletRef.current) lock(walletRef.current);
    walletRef.current = null;
    setWallet(null);
    setLegacyKey(null);
    setSlips([]);
    setShare(null);
    setPhase((p) => (p === "unlocked" ? "locked" : p));
  }, []);

  // Auto-lock when the app stays in the background.
  useEffect(() => {
    if (phase !== "unlocked") return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onVis = () => {
      clearTimeout(timer);
      if (document.visibilityState === "hidden") timer = setTimeout(doLock, AUTO_LOCK_MS);
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [phase, doLock]);

  async function opened(w: OpenWallet) {
    // List first: if a record fails to decrypt, wipe the keys instead of keeping an
    // unlocked wallet in memory behind the locked screen.
    let list: Slip[];
    let legacy: LegacySigner | null;
    try {
      list = await listSlips(kv(), w);
      legacy = await legacyHolder(kv(), w);
    } catch (e) {
      lock(w);
      throw e;
    }
    setWallet(w);
    setLegacyKey(legacy);
    setSlips(list);
    setMeta(await readMeta(kv()));
    setPhase("unlocked");
    if (pendingRequest) {
      setShare({ initial: pendingRequest });
      setPendingRequest(null);
    }
    fetchIssuerInfo().then(setIssuer, (e) => setError(errText(e)));
  }

  /** Bank login, run `fn` with the session cookie, always log out. */
  async function withBank<T>(username: string, password: string, fn: () => Promise<T>): Promise<T> {
    await readJson(
      await fetch("/api/bank/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) }),
      "bank login",
    );
    try {
      return await fn();
    } finally {
      await fetch("/api/bank/logout", { method: "POST" }).catch(() => {});
    }
  }

  /** Delete the wallet (keys, slips, metadata) from this browser: the "Delete wallet" path. */
  async function deleteWallet() {
    if (walletRef.current) lock(walletRef.current);
    walletRef.current = null;
    await resetWallet(kv());
    setWallet(null);
    setLegacyKey(null);
    setSlips([]);
    setRevocation(new Map());
    setShare(null);
    setMeta(undefined);
    setPhase("setup");
  }

  /** Leave the demo-reset screen and take ?reset=demo out of the address bar. */
  function closeResetPrompt() {
    setResetPrompt(false);
    const params = new URLSearchParams(window.location.search);
    params.delete("reset");
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }

  /** Check every new slip like a verifier would before keeping it. */
  async function keepChecked(issued: Slip[]) {
    const info = await fetchIssuerInfo();
    setIssuer(info);
    for (const s of issued) {
      const c = checkSlip(s, info, { holder: wallet!.holder.publicKeys });
      if (!c.ok) throw new Error(`Refused a ${s.body.type} slip that failed its checks.`);
    }
  }

  if (phase === "loading") return <Shell><p className="text-neutral-500">Opening wallet…</p></Shell>;
  if (phase === "unsupported") {
    return (
      <Shell>
        <p className="rounded-xl bg-red-50 p-4 text-red-800">{fatal}</p>
      </Shell>
    );
  }

  if (resetPrompt) {
    return (
      <Shell>
        <DemoResetPrompt
          hasWallet={phase !== "setup"}
          busy={busy}
          onConfirm={() =>
            run("Deleting wallet…", async () => {
              await deleteWallet();
              closeResetPrompt();
              setNotice("Wallet deleted. Set up a new one for the demo.");
            })
          }
          onCancel={closeResetPrompt}
        />
        {busy && <p className="mt-4 text-center text-sm text-neutral-600">{busy}</p>}
        {error && <p className="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
      </Shell>
    );
  }

  return (
    <Shell>
      {phase === "setup" && pendingRequest && (
        <p className="mb-4 rounded-xl bg-amber-50 p-3 text-sm text-amber-900">A platform is asking for some of your facts, but this browser has no wallet. Open the Qrypta wallet where your slips are and use Scan to share.</p>
      )}

      {phase === "setup" && (
        <SetupForm
          busy={busy}
          passkeyAvail={passkeyAvail}
          onSubmit={(pin, usePasskey) =>
            run("Creating your wallet…", async () => {
              let prf;
              let note: string | null = null;
              if (usePasskey) {
                // Passkey first, while the tap still counts as a user gesture.
                try {
                  prf = await enrolPrfPasskey();
                } catch (e) {
                  note = `Fingerprint unlock not set up (${errText(e)}). Your PIN unlocks the wallet.`;
                }
              }
              try {
                await opened(await setupWallet(kv(), pin, { prf }));
              } finally {
                prf?.prfOutput.fill(0);
              }
              if (note) setNotice(note);
            })
          }
        />
      )}

      {phase === "locked" && pendingRequest && (
        <p className="mb-4 rounded-xl bg-sky-50 p-3 text-sm text-sky-900">A platform is asking for some of your facts. Unlock to see the request.</p>
      )}

      {phase === "locked" && (
        <UnlockForm
          busy={busy}
          hasPasskey={!!meta?.passkey}
          onPasskey={() =>
            run("Waiting for fingerprint…", async () => {
              const pk = meta!.passkey!;
              const out = await passkeyPrfOutput(pk.credentialId, pk.prfSalt);
              try {
                await opened(await unlockWithPrf(kv(), out));
              } finally {
                out.fill(0);
              }
            })
          }
          onPin={(pin) =>
            run("Unlocking…", async () => {
              try {
                await opened(await unlockWithPin(kv(), pin));
              } catch (e) {
                throw e instanceof WrongPinError ? new Error("Wrong PIN. Try again.") : e;
              }
            })
          }
          onReset={() => run("Deleting wallet…", deleteWallet)}
        />
      )}

      {phase === "unlocked" && wallet && (
        <Unlocked
          shareSlot={
            share ? (
              <ShareFlow
                wallet={wallet}
                slips={slips}
                initialRequest={share.initial}
                onClose={() => {
                  setShare(null);
                  setRevCheck((n) => n + 1);
                }}
              />
            ) : (
              <button type="button" className={btnPrimary} disabled={!!busy} onClick={() => setShare({ initial: null })}>
                Scan to share
              </button>
            )
          }
          wallet={wallet}
          slips={slips}
          issuer={issuer}
          busy={busy}
          meta={meta}
          passkeyAvail={passkeyAvail}
          onLock={doLock}
          revocation={revocation}
          onRemoveSlip={(id) =>
            run("Removing…", async () => {
              await removeSlip(kv(), wallet, id);
              setSlips(await listSlips(kv(), wallet));
            })
          }
          onGetSlips={(username, password, coversThrough) =>
            run("Logging in to your bank…", async () => {
              // A slip the bank revoked (status list) counts as missing, so it is issued again.
              // A legacy one-seal slip cannot be presented, so it counts as missing too.
              const missing = ISSUE_REQUEST_TYPES.filter(
                (t) => !slips.some((s) => s.body.type === t && !isLegacy(s) && s.body.exp * 1000 > Date.now() && revocation.get(s.id) !== true),
              );
              if (missing.length === 0) {
                setNotice("You already hold every slip your bank offers.");
                return;
              }
              const issued = await withBank(username, password, async () => {
                setBusy("Bank is issuing your slips…");
                const body = { holder: wallet.holder.publicKeys, types: missing, ...(missing.includes(INCOME_TYPE) ? { coversThrough } : {}) };
                const res = await fetch("/api/issue", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
                return (await readJson<{ slips: Slip[] }>(res, "issue")).slips;
              });
              await keepChecked(issued);
              const added = await saveSlips(kv(), wallet, issued);
              setSlips(await listSlips(kv(), wallet));
              setNotice(`Saved ${added} new slip${added === 1 ? "" : "s"}, encrypted on this phone.`);
            })
          }
          onRefreshIncome={(username, password, current) =>
            run("Logging in to your bank…", async () => {
              const coversThrough = current.disclosures.find((d) => {
                try {
                  return decodeDisclosure(d)[1] === "coversThrough";
                } catch {
                  return false;
                }
              });
              if (!coversThrough) throw new Error("This income slip has no coversThrough fact.");
              const { slip } = await withBank(username, password, async () => {
                setBusy("Bank is refreshing your income slip…");
                const res = await fetch("/api/income/refresh", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ slip: { body: current.body, seal: current.seal }, coversThrough }),
                });
                return readJson<{ slip: Slip }>(res, "income refresh");
              });
              await keepChecked([slip]);
              await saveSlips(kv(), wallet, [slip]);
              setSlips(await listSlips(kv(), wallet));
              setNotice("Income slip refreshed. The bank revoked the old one; it stays here marked superseded (remove it, or present it to see it fail).");
            })
          }
          legacyKey={legacyKey?.publicKey}
          onSeedLegacy={(username, password) =>
            run("Logging in to your bank…", async () => {
              const legacy = await legacyHolder(kv(), wallet, { create: true });
              setLegacyKey(legacy);
              const issued = await withBank(username, password, async () => {
                setBusy("Bank is re-creating last year's classical slips…");
                const res = await fetch("/api/issue/legacy", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ holder: { ed25519: legacy!.publicKey }, types: LEGACY_DEMO_TYPES }),
                });
                return (await readJson<{ slips: Slip[] }>(res, "legacy issue")).slips;
              });
              const info = await fetchIssuerInfo();
              setIssuer(info);
              for (const s of issued) {
                if (!checkSlip(s, info, { legacyHolder: legacy!.publicKey }).legacy?.ok) throw new Error(`Refused a ${s.body.type} legacy slip that failed its checks.`);
              }
              const added = await saveLegacySlips(kv(), wallet, legacy!, issued);
              setSlips(await listSlips(kv(), wallet));
              setNotice(`Added ${added} old classical-only slip${added === 1 ? "" : "s"} (one Ed25519 seal, old key). Verifiers refuse them until you upgrade.`);
            })
          }
          onUpgrade={(old) =>
            run("Upgrading to the double seal…", async () => {
              if (!legacyKey) throw new Error("This wallet has no old classical key.");
              const info = await fetchIssuerInfo();
              setIssuer(info);
              const notices: string[] = [];
              const skipped: string[] = [];
              try {
                for (const s of old) {
                  setBusy(`Upgrading ${s.body.type}: new keys sign, old key signs over them…`);
                  let r;
                  try {
                    r = await upgradeSlip(s, { kind: "classical", ...legacyKey }, wallet.holder, info.issuer);
                  } catch (e) {
                    // Upgraded earlier (e.g. a save failed afterwards): move on to the next slip.
                    if (e instanceof UpgradeRefused && e.reason === "already_upgraded") {
                      skipped.push(s.body.type);
                      continue;
                    }
                    throw e;
                  }
                  // The bank has already revoked the old slip: if this one cannot be kept, say how to recover.
                  const lost = `The bank upgraded your ${s.body.type} slip and revoked the old one, but this phone could not keep the new one. Use "Bank login & get slips" to get it again (no new KYC).`;
                  if (!checkSlip(r.slip, info, { holder: wallet.holder.publicKeys }).ok) throw new Error(`${lost} (The new slip failed its checks.)`);
                  try {
                    await saveSlips(kv(), wallet, [r.slip]);
                  } catch (e) {
                    throw new Error(`${lost} (${errText(e)})`);
                  }
                  notices.push(r.notice);
                }
              } finally {
                // Refresh after partial progress too, so the list and the status check stay current.
                setSlips(await listSlips(kv(), wallet));
              }
              const done = notices.length;
              setNotice(
                (done
                  ? `Upgraded ${done} slip${done === 1 ? "" : "s"}: two seals, bound to this wallet's hybrid keys, no documents asked for. ` +
                    `Bank notice (mock SMS): ${notices.join(" ")}`
                  : "Nothing upgraded.") + (skipped.length ? ` Already upgraded earlier: ${skipped.join(", ")} (get it again with bank login if it is missing).` : ""),
              );
            })
          }
          onTamperDemo={(old) =>
            run("Sending an upgrade with swapped-in keys…", async () => {
              if (!legacyKey) throw new Error("This wallet has no old classical key.");
              const info = await fetchIssuerInfo();
              try {
                await upgradeSlip(old, { kind: "classical", ...legacyKey }, wallet.holder, info.issuer, {
                  // An attacker's keys: they even sign for themselves, but the old key signed ours.
                  tamper: (signed) => {
                    const evil = generateHybridKeys();
                    const request = { ...signed.request, newHolderKeys: publicKeysToB64u(evil.pk) as Required<typeof signed.request.newHolderKeys> };
                    return { ...signed, request, sigNew: hybridSign(reissueMessage(request), evil.sk) };
                  },
                });
              } catch (e) {
                if (e instanceof UpgradeRefused && e.reason === "bad_old_signature") {
                  setNotice(`Rejected, as it should be (HTTP ${e.status}): ${e.message}. The slip is untouched; upgrade it for real below.`);
                  return;
                }
                throw e;
              }
              throw new Error("The bank accepted swapped keys. This must never happen.");
            })
          }
          onAddPasskey={(pin) =>
            run("Setting up fingerprint unlock…", async () => {
              const prf = await enrolPrfPasskey();
              try {
                await addPasskey(kv(), pin, prf);
              } catch (e) {
                throw e instanceof WrongPinError ? new Error("Wrong PIN. Fingerprint unlock not added.") : e;
              } finally {
                prf.prfOutput.fill(0);
              }
              setMeta(await readMeta(kv()));
              setNotice("Fingerprint unlock is on.");
            })
          }
          onRemovePasskey={() =>
            run("Removing…", async () => {
              await removePasskey(kv());
              setMeta(await readMeta(kv()));
              setNotice("Fingerprint unlock removed. Use your PIN.");
            })
          }
          onReset={() => run("Deleting wallet…", deleteWallet)}
        />
      )}

      {busy && <p className="mt-4 text-center text-sm text-neutral-600">{busy}</p>}
      {error && <p className="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
      {notice && <p className="mt-4 rounded-xl bg-emerald-50 p-3 text-sm text-emerald-900">{notice}</p>}
    </Shell>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <main className="mx-auto min-h-screen max-w-md px-4 pb-10 pt-6">
      <header className="mb-5 flex items-center gap-3">
        <img src="/icons/icon-192.png" alt="" width={36} height={36} className="rounded-lg" />
        <div>
          <h1 className="text-xl font-semibold leading-tight">Qrypta Wallet</h1>
          <p className="text-xs text-neutral-500">Your KYC slips, sealed and kept on this phone</p>
        </div>
      </header>
      {children}
    </main>
  );
}

function DemoResetPrompt({
  hasWallet,
  busy,
  onConfirm,
  onCancel,
}: {
  hasWallet: boolean;
  busy: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div className="space-y-4 rounded-2xl border border-red-200 bg-white p-5 shadow-sm">
      <h2 className="text-lg font-semibold">Delete this wallet for a fresh demo?</h2>
      {hasWallet ? (
        <p className="text-sm text-neutral-600">
          This deletes the wallet, its keys and all slips from this browser, like &quot;Delete wallet&quot; in Security settings. No PIN needed. Slips stay valid at
          the bank until it revokes them (the demo reset script clears the bank&apos;s records too).
        </p>
      ) : (
        <p className="text-sm text-neutral-600">This browser has no wallet: it is already in the demo starting state.</p>
      )}
      {hasWallet && (
        <button type="button" className={`${btn} bg-red-700 text-white`} disabled={!!busy} onClick={onConfirm}>
          Delete wallet
        </button>
      )}
      <button type="button" className={btnSecondary} disabled={!!busy} onClick={onCancel}>
        {hasWallet ? "Keep it" : "Continue"}
      </button>
    </div>
  );
}

function SetupForm({
  busy,
  passkeyAvail,
  onSubmit,
}: {
  busy: string | null;
  passkeyAvail: "no" | "unknown" | "yes";
  onSubmit: (pin: string, usePasskey: boolean) => void;
}) {
  const [pin, setPin] = useState("");
  const [pin2, setPin2] = useState("");
  const [usePasskey, setUsePasskey] = useState(passkeyAvail !== "no");
  const tooShort = [...pin].length < MIN_PIN_LENGTH;
  const mismatch = pin2.length > 0 && pin !== pin2;
  return (
    <form
      className="space-y-4 rounded-2xl border border-neutral-200 bg-white p-5 shadow-sm"
      onSubmit={(e) => {
        e.preventDefault();
        if (!tooShort && pin === pin2) onSubmit(pin, usePasskey && passkeyAvail !== "no");
      }}
    >
      <div>
        <h2 className="text-lg font-semibold">Set up your wallet</h2>
        <p className="mt-1 text-sm text-neutral-600">
          Choose a PIN. It encrypts your slips and your quantum-safe signing key on this phone.
        </p>
      </div>
      <input className={input} type="password" inputMode="numeric" autoComplete="new-password" placeholder={`New PIN (${MIN_PIN_LENGTH}+ digits)`} value={pin} onChange={(e) => setPin(e.target.value)} />
      <input className={input} type="password" inputMode="numeric" autoComplete="new-password" placeholder="Repeat PIN" value={pin2} onChange={(e) => setPin2(e.target.value)} />
      {mismatch && <p className="text-sm text-red-700">PINs do not match.</p>}
      {passkeyAvail !== "no" && (
        <label className="flex items-start gap-3 rounded-xl border border-neutral-200 p-3 text-sm">
          <input type="checkbox" className="mt-0.5 h-5 w-5" checked={usePasskey} onChange={(e) => setUsePasskey(e.target.checked)} />
          <span>
            <span className="font-medium">Also unlock with fingerprint or face</span>
            <span className="block text-neutral-500">Uses a passkey with the PRF extension. The PIN keeps working as a fallback.</span>
          </span>
        </label>
      )}
      <button type="submit" className={btnPrimary} disabled={!!busy || tooShort || pin !== pin2}>
        Create wallet
      </button>
    </form>
  );
}

function UnlockForm({
  busy,
  hasPasskey,
  onPasskey,
  onPin,
  onReset,
}: {
  busy: string | null;
  hasPasskey: boolean;
  onPasskey: () => void;
  onPin: (pin: string) => void;
  onReset: () => void;
}) {
  const [pin, setPin] = useState("");
  return (
    <div className="space-y-4 rounded-2xl border border-neutral-200 bg-white p-5 shadow-sm">
      <h2 className="text-lg font-semibold">Wallet locked</h2>
      {hasPasskey && (
        <button type="button" className={btnPrimary} disabled={!!busy} onClick={onPasskey}>
          Unlock with fingerprint / face
        </button>
      )}
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (pin) {
            onPin(pin);
            setPin("");
          }
        }}
      >
        <input className={input} type="password" inputMode="numeric" autoComplete="current-password" placeholder="PIN" value={pin} onChange={(e) => setPin(e.target.value)} />
        <button type="submit" className={hasPasskey ? btnSecondary : btnPrimary} disabled={!!busy || !pin}>
          Unlock with PIN
        </button>
      </form>
      <button
        type="button"
        className="w-full text-sm text-red-700 underline"
        disabled={!!busy}
        onClick={() => {
          if (confirm("Forgot your PIN? This deletes the wallet, its keys and all slips from this phone. Log in to your bank again to get new slips (no new KYC).")) onReset();
        }}
      >
        Forgot PIN: delete wallet
      </button>
    </div>
  );
}

function Unlocked({
  shareSlot,
  wallet,
  slips,
  issuer,
  busy,
  meta,
  passkeyAvail,
  onLock,
  revocation,
  onRemoveSlip,
  onGetSlips,
  onRefreshIncome,
  legacyKey,
  onSeedLegacy,
  onUpgrade,
  onTamperDemo,
  onAddPasskey,
  onRemovePasskey,
  onReset,
}: {
  shareSlot: React.ReactNode;
  wallet: OpenWallet;
  slips: Slip[];
  issuer: IssuerInfo | null;
  busy: string | null;
  meta: WalletMeta | undefined;
  passkeyAvail: "no" | "unknown" | "yes";
  onLock: () => void;
  revocation: Map<string, boolean | null>;
  onRemoveSlip: (id: string) => void;
  onGetSlips: (username: string, password: string, coversThrough: string) => void;
  onRefreshIncome: (username: string, password: string, current: Slip) => void;
  legacyKey: string | undefined;
  onSeedLegacy: (username: string, password: string) => void;
  onUpgrade: (old: Slip[]) => void;
  onTamperDemo: (old: Slip) => void;
  onAddPasskey: (pin: string) => void;
  onRemovePasskey: () => void;
  onReset: () => void;
}) {
  const [username, setUsername] = useState<string>(DEMO_BANK_LOGIN.username);
  const [password, setPassword] = useState<string>(DEMO_BANK_LOGIN.password);
  const [pin, setPin] = useState("");
  const pk = wallet.holder.publicKeys;
  // Income slip months the bank can issue: April of the current FY .. last completed month.
  // Picking an earlier month is the demo start for "Refresh income slip".
  const lastMonth = lastCompletedMonth(new Date());
  const incomeMonths = fyMonths(fyOfMonth(lastMonth)).filter((m) => m <= lastMonth);
  const [coversThrough, setCoversThrough] = useState(lastMonth);
  const upgradable = slips.filter((s) => isLegacy(s) && s.body.exp * 1000 > Date.now() && revocation.get(s.id) !== true);
  const newest = new Map<string, Slip>();
  for (const s of slips) if (!isLegacy(s) && (!newest.has(s.body.type) || newest.get(s.body.type)!.body.iat < s.body.iat)) newest.set(s.body.type, s);
  const income = newest.get(INCOME_TYPE);
  const incomeCovers = income
    ? (income.disclosures.map((d) => {
        try {
          return decodeDisclosure(d);
        } catch {
          return null;
        }
      }).find((d) => d?.[1] === "coversThrough")?.[2] as string | undefined)
    : undefined;
  const hasIncome = slips.some((s) => s.body.type === INCOME_TYPE && s.body.exp * 1000 > Date.now() && revocation.get(s.id) !== true);
  return (
    <div className="space-y-5">
      <section className="flex items-center justify-between gap-3 rounded-2xl bg-neutral-900 p-4 text-white">
        <div className="min-w-0 text-xs">
          <div className="text-sm font-medium">Unlocked</div>
          <div className="mt-1 font-mono text-neutral-300">Ed25519 {keyFingerprint(pk.ed25519)}</div>
          <div className="font-mono text-neutral-300">ML-DSA-65 {keyFingerprint(pk.mldsa65)}</div>
        </div>
        <button type="button" onClick={onLock} className="shrink-0 rounded-xl bg-white px-4 py-2 text-sm font-medium text-neutral-900">
          Lock
        </button>
      </section>

      {shareSlot}

      {upgradable.length > 0 && (
        <section className="space-y-3 rounded-2xl border border-amber-300 bg-amber-50 p-4 shadow-sm">
          <h2 className="font-semibold">Upgrade old slips to the quantum-safe double seal</h2>
          <p className="text-sm text-amber-900">
            {upgradable.length} slip{upgradable.length === 1 ? " has" : "s have"} only the classical Ed25519 seal and an old classical key. Verifiers refuse
            them. Upgrading needs no documents and no bank login: your old key signs over this wallet&apos;s new hybrid keys, and the bank re-seals the same
            facts with both seals.
          </p>
          <button type="button" className={btnPrimary} disabled={!!busy} onClick={() => onUpgrade(upgradable)}>
            Upgrade {upgradable.length} slip{upgradable.length === 1 ? "" : "s"}
          </button>
          <button type="button" className={btnSecondary} disabled={!!busy} onClick={() => onTamperDemo(upgradable[0])}>
            Demo: try it with swapped-in keys
          </button>
        </section>
      )}

      <section className="space-y-3 rounded-2xl border border-neutral-200 bg-white p-4 shadow-sm">
        <h2 className="font-semibold">Get slips from your bank</h2>
        <p className="text-sm text-neutral-600">
          Log in to your bank (no new KYC). It issues slips bound to this phone&apos;s keys.
        </p>
        <div className="grid grid-cols-2 gap-2">
          <input className={input} aria-label="Bank username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
          <input className={input} aria-label="Bank password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </div>
        <p className="text-xs text-neutral-500">Demo login prefilled: {DEMO_BANK_LOGIN.username} / {DEMO_BANK_LOGIN.password}</p>
        {!hasIncome && (
          <label className="block text-sm text-neutral-600">
            Income slip covers through
            <select className={`${input} mt-1`} value={coversThrough} onChange={(e) => setCoversThrough(e.target.value)}>
              {[...incomeMonths].reverse().map((m) => (
                <option key={m} value={m}>
                  {m}
                  {m === lastMonth ? " (latest)" : " (demo: refresh it later)"}
                </option>
              ))}
            </select>
          </label>
        )}
        <button type="button" className={btnPrimary} disabled={!!busy || !username || !password} onClick={() => onGetSlips(username, password, coversThrough)}>
          Bank login &amp; get slips
        </button>
        {/* Demo start state only: with no legacy slips and none of these types held yet. */}
        {!slips.some((s) => isLegacy(s) || (LEGACY_DEMO_TYPES as readonly string[]).includes(s.body.type)) && (
          <button type="button" className={btnSecondary} disabled={!!busy || !username || !password} onClick={() => onSeedLegacy(username, password)}>
            Demo: add last year&apos;s classical-only slips
          </button>
        )}
        {income && incomeCovers && incomeCovers < lastMonth && (
          <button type="button" className={btnSecondary} disabled={!!busy || !username || !password} onClick={() => onRefreshIncome(username, password, income)}>
            Refresh income slip ({incomeCovers} → {lastMonth})
          </button>
        )}
      </section>

      <section className="space-y-3">
        <h2 className="font-semibold">
          My slips <span className="font-normal text-neutral-500">({slips.length})</span>
        </h2>
        {slips.length === 0 && <p className="text-sm text-neutral-500">No slips yet.</p>}
        {slips.map((s) => {
          const superseded = !isLegacy(s) && newest.get(s.body.type)?.id !== s.id;
          const revoked = revocation.get(s.id);
          return (
            <SlipCard
              key={s.id}
              slip={s}
              issuer={issuer}
              holder={pk}
              legacyHolder={legacyKey}
              revoked={revoked}
              superseded={superseded}
              onRemove={superseded || revoked ? () => onRemoveSlip(s.id) : undefined}
            />
          );
        })}
        {issuer && <p className="text-xs text-neutral-500">Seals checked on this phone against keys from /api/issuer/keys ({issuer.issuer}).</p>}
      </section>

      <details className="rounded-2xl border border-neutral-200 bg-white p-4 text-sm shadow-sm">
        <summary className="cursor-pointer font-medium">Security settings</summary>
        <div className="mt-3 space-y-3">
          {meta?.passkey ? (
            <div className="flex items-center justify-between gap-3">
              <span>Fingerprint / face unlock is on.</span>
              <button type="button" className="rounded-lg border border-neutral-300 px-3 py-1.5" disabled={!!busy} onClick={onRemovePasskey}>
                Remove
              </button>
            </div>
          ) : passkeyAvail !== "no" ? (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (pin) {
                  onAddPasskey(pin);
                  setPin("");
                }
              }}
            >
              <p>Add fingerprint / face unlock (confirm with your PIN):</p>
              <input className={input} type="password" inputMode="numeric" autoComplete="current-password" placeholder="PIN" value={pin} onChange={(e) => setPin(e.target.value)} />
              <button type="submit" className={btnSecondary} disabled={!!busy || !pin}>
                Add fingerprint unlock
              </button>
            </form>
          ) : (
            <p className="text-neutral-500">Fingerprint unlock is not available in this browser; the PIN protects the wallet.</p>
          )}
          <button
            type="button"
            className="w-full rounded-xl border border-red-300 px-4 py-2 text-red-700"
            disabled={!!busy}
            onClick={() => {
              if (confirm("Delete this wallet, its keys and all slips from this phone? Slips stay valid at the bank until it revokes them.")) onReset();
            }}
          >
            Delete wallet from this phone
          </button>
        </div>
      </details>
    </div>
  );
}

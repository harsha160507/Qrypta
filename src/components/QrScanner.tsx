"use client";

// Scans the verifier's request QR with the camera. html5-qrcode uses the browser's
// BarcodeDetector where available and falls back to its bundled JS decoder (ZXing).
// Loaded on demand, so the wallet does not ship the decoder until "Scan" is tapped.
// Camera access needs https (the tunnel) and a user tap.
import { useEffect, useId, useRef, useState } from "react";

export default function QrScanner({ onScan, onCancel }: { onScan: (text: string) => void; onCancel?: () => void }) {
  const regionId = `qr-${useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(true);
  const done = useRef(false);
  // StrictMode mounts twice: the second start waits until the first scanner has stopped.
  const teardown = useRef<Promise<void>>(Promise.resolve());
  const onScanRef = useRef(onScan);
  useEffect(() => {
    onScanRef.current = onScan;
  }, [onScan]);

  useEffect(() => {
    let scanner: import("html5-qrcode").Html5Qrcode | null = null;
    let stopped = false;
    const stop = async () => {
      if (!scanner) return;
      const s = scanner;
      scanner = null;
      try {
        if (s.isScanning) await s.stop();
        s.clear();
      } catch {
        /* already stopped */
      }
    };
    const prev = teardown.current;
    const started = (async () => {
      await prev;
      if (stopped) return;
      try {
        if (!navigator.mediaDevices?.getUserMedia) throw new Error("This browser cannot open the camera here (it needs https). Paste the link instead.");
        const { Html5Qrcode, Html5QrcodeSupportedFormats } = await import("html5-qrcode");
        if (stopped) return;
        scanner = new Html5Qrcode(regionId, {
          verbose: false,
          formatsToSupport: [Html5QrcodeSupportedFormats.QR_CODE],
          useBarCodeDetectorIfSupported: true,
        });
        await scanner.start(
          { facingMode: "environment" },
          { fps: 10, qrbox: (w, h) => ({ width: Math.floor(Math.min(w, h) * 0.75), height: Math.floor(Math.min(w, h) * 0.75) }) },
          (text) => {
            if (done.current) return;
            done.current = true;
            void stop();
            onScanRef.current(text);
          },
          undefined,
        );
        if (stopped) await stop();
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        setError(/permission|denied|notallowed/i.test(msg) ? "Camera permission was refused. Allow it, or paste the link instead." : msg);
      } finally {
        setStarting(false);
      }
    })();
    return () => {
      stopped = true;
      teardown.current = started.then(stop, stop);
    };
  }, [regionId]);

  return (
    <div className="space-y-2">
      <div id={regionId} className="aspect-square w-full overflow-hidden rounded-xl bg-neutral-900" />
      {starting && !error && <p className="text-center text-sm text-neutral-500">Starting camera…</p>}
      {error && <p className="rounded-xl bg-amber-50 p-3 text-sm text-amber-900">{error}</p>}
      {onCancel && (
        <button type="button" className="w-full rounded-xl border border-neutral-300 bg-white px-4 py-2 text-sm" onClick={onCancel}>
          Stop camera
        </button>
      )}
    </div>
  );
}

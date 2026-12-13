"use client";

// Shows the request URL as a QR. The QR holds only https://<host>/v/{sessionId}: a
// presentation (~20 KB as sent) could never fit in one (§7.2).
import { useEffect, useState } from "react";
import QRCode from "qrcode";

export default function RequestQr({ url }: { url: string }) {
  const [src, setSrc] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let live = true;
    QRCode.toDataURL(url, { errorCorrectionLevel: "M", margin: 2, width: 320 })
      .then((d) => live && setSrc(d))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [url]);

  return (
    <figure className="flex flex-col items-center gap-2">
      {src ? (
        // eslint-disable-next-line @next/next/no-img-element
        <img src={src} alt={`QR code for ${url}`} width={320} height={320} className="h-64 w-64 rounded-xl border border-neutral-200 bg-white sm:h-80 sm:w-80" />
      ) : (
        <div className="flex h-64 w-64 items-center justify-center rounded-xl border border-neutral-200 bg-white text-sm text-neutral-500 sm:h-80 sm:w-80">
          {failed ? "Could not draw the QR." : "Drawing QR…"}
        </div>
      )}
      <figcaption className="flex max-w-full items-center gap-2 text-xs text-neutral-500">
        <span className="truncate font-mono">{url}</span>
        <button
          type="button"
          className="shrink-0 rounded border border-neutral-300 px-2 py-0.5"
          onClick={() => {
            navigator.clipboard?.writeText(url).then(() => setCopied(true), () => {});
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </figcaption>
    </figure>
  );
}

"use client";
// Registers public/sw.js for the /wallet scope in production builds only. In dev it
// removes any earlier registration instead, so stale caches never hide code changes.
import { useEffect } from "react";

export default function RegisterServiceWorker() {
  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    if (process.env.NODE_ENV === "production") {
      navigator.serviceWorker.register("/sw.js", { scope: "/wallet" }).catch((e) => console.warn("service worker not registered:", e));
    } else {
      navigator.serviceWorker.getRegistrations().then((regs) => regs.forEach((r) => r.unregister()), () => {});
    }
  }, []);
  return null;
}

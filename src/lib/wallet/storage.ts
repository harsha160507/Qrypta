"use client";
// Encrypted slip storage in IndexedDB via idb-keyval (§3, §7.1b).
import type { Slip } from "@/lib/types/slip";

export async function saveSlip(_slip: Slip, _key: CryptoKey): Promise<void> {
  throw new Error("TODO: AES-GCM encrypt, then idb-keyval set");
}
export async function listSlips(_key: CryptoKey): Promise<Slip[]> {
  throw new Error("TODO");
}

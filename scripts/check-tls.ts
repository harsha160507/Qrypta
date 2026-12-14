// Phase 8: which TLS key exchange does the deployed host negotiate? Demo step 7 (§7.8) wants
// the hybrid post-quantum group X25519MLKEM768, which Caddy built with Go 1.24+ prefers.
//
// Usage: npm run check:tls -- <host[:port] | https://url> [--insecure] [--ca <root.pem>]
//   --insecure   skip certificate checks (local smoke test against `tls internal`)
//   --ca <file>  trust this extra root (e.g. Caddy's local root.crt) instead of --insecure
//
// Two handshakes:
//   1. browser-like offer  X25519MLKEM768, X25519, P-256  -> must pick X25519MLKEM768 (exit 1 if not)
//   2. classical offer     X25519, P-256                  -> old clients still work (info only)
// Needs Node built with OpenSSL 3.5+ (Node 24.5+/26). On older Node, use instead:
//   openssl s_client -connect <host>:443 -servername <host> -groups X25519MLKEM768 </dev/null
// ("Negotiated TLS1.3 group: X25519MLKEM768" in the output; OpenSSL 3.5+ needed there too).
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import tls from "node:tls";

const HYBRID = "X25519MLKEM768";

function parseArgs(argv: string[]) {
  let target: string | undefined;
  let insecure = false;
  let ca: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--insecure") insecure = true;
    else if (a === "--ca") ca = argv[++i];
    else if (!a.startsWith("--") && !target) target = a;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!target) throw new Error("usage: npm run check:tls -- <host[:port] | https://url> [--insecure] [--ca <root.pem>]");
  const url = new URL(/^[a-z]+:\/\//i.test(target) ? target : `https://${target}`);
  return { host: url.hostname.replace(/^\[|\]$/g, ""), port: Number(url.port || 443), insecure, ca: ca ? readFileSync(ca) : undefined };
}

const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v.join(", ") : v);

interface Handshake {
  protocol: string | null;
  group: string | undefined;
  cipher: string;
  authorized: boolean;
  authError?: string;
  subject?: string;
  issuer?: string;
  validTo?: string;
}

function handshake(o: ReturnType<typeof parseArgs>, groups: string): Promise<Handshake> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: o.host,
        port: o.port,
        servername: isIP(o.host) ? undefined : o.host, // SNI must be a name, not an address
        ecdhCurve: groups,
        minVersion: "TLSv1.2",
        rejectUnauthorized: !o.insecure,
        ca: o.ca ? [...tls.rootCertificates, o.ca.toString()] : undefined,
        timeout: 10_000,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
        resolve({
          protocol: socket.getProtocol(),
          group: info?.name,
          cipher: socket.getCipher().name,
          authorized: socket.authorized,
          authError: socket.authorizationError ? String(socket.authorizationError) : undefined,
          subject: one(cert?.subject?.CN),
          issuer: one(cert?.issuer?.O ?? cert?.issuer?.CN),
          validTo: cert?.valid_to,
        });
        socket.end();
      },
    );
    socket.on("timeout", () => socket.destroy(new Error("timed out after 10 s")));
    socket.on("error", reject);
  });
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  console.log(`TLS check: ${o.host}:${o.port} (Node ${process.versions.node}, OpenSSL ${process.versions.openssl})\n`);

  let pq: Handshake;
  try {
    pq = await handshake(o, `${HYBRID}:X25519:P-256`);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/curve|group/i.test(msg)) {
      console.error(`This Node/OpenSSL cannot offer ${HYBRID} (${msg}). Use Node 24.5+ or openssl s_client -groups ${HYBRID} (see the header of this script).`);
    } else console.error(`Handshake failed: ${msg}`);
    process.exitCode = 2;
    return;
  }
  console.log("1. Browser-like offer (X25519MLKEM768, X25519, P-256)");
  console.log(`   protocol ${pq.protocol}, key exchange ${pq.group ?? "unknown"}, cipher ${pq.cipher}`);
  console.log(`   certificate CN=${pq.subject ?? "?"}, issuer ${pq.issuer ?? "?"}, valid to ${pq.validTo ?? "?"}`);
  console.log(`   certificate ${pq.authorized ? "trusted" : o.insecure ? `NOT checked (--insecure${pq.authError ? `: ${pq.authError}` : ""})` : "NOT trusted"}`);

  try {
    const classic = await handshake(o, "X25519:P-256");
    console.log("\n2. Classical-only offer (X25519, P-256)");
    console.log(`   protocol ${classic.protocol}, key exchange ${classic.group ?? "unknown"} (older clients still connect)`);
  } catch (e) {
    console.log(`\n2. Classical-only offer failed: ${e instanceof Error ? e.message : e}`);
  }

  if (pq.group === HYBRID && pq.protocol === "TLSv1.3") {
    console.log(`\nPASS: hybrid post-quantum key exchange ${HYBRID} negotiated.`);
  } else {
    console.log(`\nFAIL: expected ${HYBRID} over TLSv1.3, got ${pq.group ?? "unknown"} over ${pq.protocol}. Is Caddy built with Go 1.24+? Run npm run check:caddy.`);
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exitCode = 2;
});

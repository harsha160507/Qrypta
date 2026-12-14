// Phase 8: is this Caddy built with Go 1.24 or later? Go's crypto/tls offers and prefers the
// hybrid post-quantum key exchange X25519MLKEM768 by default from Go 1.24 on; older builds
// fall back to classical X25519 silently.
//
// Usage: npm run check:caddy [-- <path to caddy>]   (default: `caddy` on PATH, or CADDY_BIN)
// Same as reading the `go` line of `caddy build-info` by hand.
import { execFileSync } from "node:child_process";

const MIN = [1, 24] as const;
const bin = process.argv[2] ?? process.env.CADDY_BIN ?? "caddy";

function run(args: string[]): string {
  return execFileSync(bin, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

try {
  const version = run(["version"]).trim();
  const info = run(["build-info"]);
  const go = info.match(/^go\s+go(\d+)\.(\d+)(?:\.(\d+))?/m);
  // `go install`ed builds print "unknown" for `caddy version`; the module line still has it.
  const mod = info.match(/^mod\s+github\.com\/caddyserver\/caddy\/v2\s+(\S+)/m)?.[1];
  console.log(`caddy version: ${version === "unknown" && mod ? mod : version}`);
  if (!go) {
    console.error("Could not find the `go` line in `caddy build-info`.");
    process.exitCode = 2;
  } else {
    const [maj, min] = [Number(go[1]), Number(go[2])];
    const ok = maj > MIN[0] || (maj === MIN[0] && min >= MIN[1]);
    console.log(`built with:    go${go[1]}.${go[2]}${go[3] ? `.${go[3]}` : ""}`);
    console.log(ok ? "PASS: Go >= 1.24, X25519MLKEM768 is on by default." : "FAIL: Go older than 1.24; install a newer Caddy (docs/setup.md, section 5).");
    if (!ok) process.exitCode = 1;
  }
} catch (e) {
  console.error(`Could not run ${bin}: ${e instanceof Error ? e.message : e}`);
  process.exitCode = 2;
}

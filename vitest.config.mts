import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@": here("./src"),
      // Vitest does not use the react-server condition, so `import "server-only"`
      // would throw in tests. Point it at the package's no-op module instead.
      "server-only": here("./node_modules/server-only/empty.js"),
    },
  },
  test: {
    // Route tests vary X-Forwarded-For per request to get separate rate-limit buckets;
    // tests/phase8.test.ts covers the other TRUSTED_PROXY modes explicitly.
    env: { TRUSTED_PROXY: "caddy" },
  },
});

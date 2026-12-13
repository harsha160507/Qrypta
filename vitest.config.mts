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
});

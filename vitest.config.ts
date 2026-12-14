import { fileURLToPath } from "node:url";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const migrationDirectory = fileURLToPath(new URL("./migrations/d1", import.meta.url));

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      remoteBindings: false,
      wrangler: { configPath: "./worker-tests/wrangler.jsonc" },
      miniflare: {
        bindings: { TEST_MIGRATIONS: await readD1Migrations(migrationDirectory) },
      },
    })),
  ],
  test: {
    include: ["worker-tests/**/*.test.ts"],
    setupFiles: ["./worker-tests/setup.ts"],
  },
});

// Builds quorumvault/server/static/crypto.js. Run "npm ci" and "npm run build" here
// after a change in src/ or in the crypto core of recover.html.
import { readFileSync } from "node:fs";
import { build } from "esbuild";

// The offline page and this module share one implementation of "open a vault".
const recoverCore = {
  name: "recover-core",
  setup(b) {
    b.onResolve({ filter: /^recover-core$/ }, () => ({ path: "recover-core", namespace: "core" }));
    b.onLoad({ filter: /.*/, namespace: "core" }, () => {
      const page = readFileSync(new URL("../quorumvault/recover.html", import.meta.url), "utf8").replaceAll("\r\n", "\n");
      const code = page.split("// ---- crypto core")[1].split("// ---- end of crypto core")[0];
      return { contents: `//${code}\nexport { mul, join, hex, hkdf, scrypt, parseVault, parseShare, findCode, checkShare, choose, decryptVault };` };
    });
  },
};

await build({
  entryPoints: ["src/core.js"],
  outfile: "../quorumvault/server/static/crypto.js",
  bundle: true, format: "esm", target: "es2022", minify: true, legalComments: "eof",
  plugins: [recoverCore],
});

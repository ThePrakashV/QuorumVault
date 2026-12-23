// Builds the two files in quorumvault/server/static. Run "npm ci" and "npm run build"
// here after a change in src/ or in the crypto core of recover.html.
import { readFileSync } from "node:fs";
import { build } from "esbuild";

const out = "../quorumvault/server/static/", common = { bundle: true, format: "esm", target: "es2022", minify: true, legalComments: "eof" };

// The offline page and crypto.js share one implementation of "open a vault".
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
await build({ ...common, entryPoints: ["src/core.js"], outfile: out + "crypto.js", plugins: [recoverCore] });

// The app loads crypto.js as a separate file, so there is one copy, the tested one.
const cryptoFile = { name: "crypto-file", setup: b => b.onResolve({ filter: /^crypto-core$/ }, () => ({ path: "./crypto.js", external: true })) };
await build({ ...common, entryPoints: ["src/app.tsx"], outfile: out + "app.js", jsx: "automatic", define: { "process.env.NODE_ENV": '"production"' }, plugins: [cryptoFile] });

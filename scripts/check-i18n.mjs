// Vérifie que chaque texte passé à t("…") (ou tr("…")) a une traduction anglaise.
//   node scripts/check-i18n.mjs
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../src/", import.meta.url));
const files = [];
(function walk(d) {
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(svelte|ts)$/.test(n)) files.push(p);
  }
})(root);

// Clés des dictionnaires : chaînes "…": ou '…': en début d'entrée.
const keys = new Set();
const unq = (s) => JSON.parse('"' + s.replace(/\\'/g, "'").replace(/^'|'$/g, "") + '"');
for (const f of files.filter((f) => /i18n/.test(f))) {
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(/^\s*"((?:[^"\\]|\\.)*)"\s*:/gm)) keys.add(unq(m[1]));
}

const missing = new Map();
const call = /\b(?:t|tr)\(\s*(["'`])((?:(?!\1)[^\\]|\\.)*)\1/g;
for (const f of files) {
  if (/i18n|[\\/]help[\\/]/.test(f)) continue;
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(call)) {
    if (m[1] === "`" && m[2].includes("${")) continue;
    let s;
    try {
      s = m[1] === '"' ? JSON.parse('"' + m[2] + '"') : m[2].replace(/\\(.)/g, "$1");
    } catch {
      s = m[2];
    }
    if (!/[A-Za-zÀ-ÿ]/.test(s) || keys.has(s)) continue;
    if (!missing.has(s)) missing.set(s, f.slice(root.length));
  }
}
for (const [s, f] of missing) console.log(`${f}: ${JSON.stringify(s)}`);
console.log(missing.size ? `${missing.size} texte(s) sans traduction anglaise` : "traductions complètes");
process.exit(missing.size ? 1 : 0);

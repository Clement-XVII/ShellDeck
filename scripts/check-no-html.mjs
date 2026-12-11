// Garde-fou (S10) : le frontend n'utilise ni {@html} ni innerHTML (risque d'injection de script).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const bad = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(svelte|ts|js)$/.test(name)) {
      readFileSync(p, "utf8").split(/\r?\n/).forEach((line, i) => {
        if (/\{@html\b|\.innerHTML\b|outerHTML\s*=|insertAdjacentHTML|document\.write\(/.test(line)) bad.push(`${p}:${i + 1}: ${line.trim()}`);
      });
    }
  }
}
walk("src");
if (bad.length) {
  console.error("Rendu HTML brut interdit dans le frontend :\n" + bad.join("\n"));
  process.exit(1);
}
console.log("check-no-html : OK");

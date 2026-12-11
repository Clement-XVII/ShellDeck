// Variables typées des modèles (F13) :
//   {{nom}}                 texte
//   {{nom=valeur}}          texte avec valeur par défaut
//   {{nom|nombre}}          nombre
//   {{nom|liste:a,b,c}}     choix dans une liste
//   {{nom|hôte}}            adresse d'un hôte de l'inventaire
export type VarType = "texte" | "nombre" | "liste" | "hôte";
export interface TplVar { name: string; type: VarType; options: string[]; def: string; raw: string[] }

const RE = /\{\{\s*([^{}|=]+?)\s*(?:\|\s*([^{}=:]+?)\s*(?::\s*([^{}=]*?))?)?\s*(?:=\s*([^{}]*?))?\s*\}\}/g;

export function parseVars(script: string): TplVar[] {
  const out = new Map<string, TplVar>();
  for (const m of script.matchAll(RE)) {
    const name = m[1].trim();
    const t = (m[2] ?? "texte").trim().toLowerCase();
    const type: VarType = t.startsWith("nomb") ? "nombre" : t.startsWith("list") ? "liste" : t.startsWith("h") ? "hôte" : "texte";
    const v = out.get(name) ?? { name, type, options: (m[3] ?? "").split(",").map((x) => x.trim()).filter(Boolean), def: (m[4] ?? "").trim(), raw: [] };
    v.raw.push(m[0]);
    out.set(name, v);
  }
  return [...out.values()];
}

export function fillVars(script: string, values: Record<string, string>): string {
  return script.replace(RE, (_all, name: string) => values[name.trim()] ?? "");
}

// File d'attente de la boîte de saisie (une à la fois).
export const varsReq = $state({ current: null as null | { script: string; vars: TplVar[]; resolve: (s: string | null) => void } });

/** Ouvre le formulaire de saisie des variables ; renvoie le script final ou null (annulé). */
export function askVars(script: string): Promise<string | null> {
  const vars = parseVars(script);
  if (!vars.length) return Promise.resolve(script);
  return new Promise((resolve) => {
    varsReq.current = { script, vars, resolve };
  });
}

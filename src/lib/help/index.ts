import { app } from "../state.svelte";
import type { HelpBase, HelpBook, HelpDoc, HelpKey } from "./types";
import { fr } from "./fr";
import { en } from "./en";
import { extraEn, extraFr, type HelpExtra } from "./extra";

export type { HelpKey, HelpDoc } from "./types";

/** Fiche de base complétée (titre, introduction, sections ajoutées). */
function merge(book: HelpBase, extra: HelpExtra): HelpBook {
  const out = { ...book } as HelpBook;
  for (const [k, x] of Object.entries(extra) as [HelpKey, NonNullable<HelpExtra[HelpKey]>][]) {
    // Fiche absente de la base (écran récent) : entièrement fournie par extra.ts.
    const d: HelpDoc = out[k] ?? { title: "", intro: "", sections: [] };
    out[k] = { ...d, title: x.title ?? d.title, intro: x.intro ?? d.intro, sections: [...d.sections, ...x.sections] };
  }
  return out;
}
const BOOKS: Record<"fr" | "en", HelpBook> = { fr: merge(fr, extraFr), en: merge(en, extraEn) };

export function helpBook(): HelpBook {
  return BOOKS[app.prefs.lang] ?? fr;
}

export function helpDoc(key: HelpKey): HelpDoc {
  return helpBook()[key] ?? BOOKS.fr[key];
}

/** Écran affiché : onglet actif, fiche hôte ouverte ou page de l'accueil. */
export function currentHelpKey(): HelpKey {
  if (app.active !== "home") {
    const t = app.tabs.find((x) => x.id === app.active);
    if (t && t.kind !== "home") return t.kind;
  }
  if (app.editing) return "hostEditor";
  return app.page;
}

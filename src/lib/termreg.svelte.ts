// Registre des terminaux ouverts (F18) : recherche dans toutes les sessions et envoi d'extraits
// au dernier terminal actif.
import type { Terminal } from "@xterm/xterm";
import type { SearchAddon } from "@xterm/addon-search";
import { app, leaves } from "./state.svelte";

export interface TermEntry {
  /** Identifiant du panneau (feuille de l'onglet). */
  paneId: string;
  hostId: string;
  title: () => string;
  term: Terminal;
  search: SearchAddon;
  /** Envoie du texte à la session (false si aucune session ouverte). */
  send: (text: string) => boolean;
  focus: () => void;
}

const entries = new Map<string, TermEntry>();
export const termState = $state({ lastPane: null as string | null, searchOpen: false });

export function registerTerm(e: TermEntry): () => void {
  entries.set(e.paneId, e);
  return () => {
    entries.delete(e.paneId);
    if (termState.lastPane === e.paneId) termState.lastPane = null;
  };
}

export function allTerms(): TermEntry[] {
  return [...entries.values()];
}

export function activeTerm(): TermEntry | null {
  // Panneau actif de l'onglet affiché, sinon dernier terminal utilisé.
  const tab = app.tabs.find((t) => t.id === app.active);
  if (tab?.kind === "terminal" && entries.has(tab.focusedPane)) return entries.get(tab.focusedPane)!;
  return termState.lastPane ? (entries.get(termState.lastPane) ?? null) : null;
}

/** Affiche l'onglet qui contient le panneau et lui donne le focus. */
export function revealPane(paneId: string) {
  for (const t of app.tabs) {
    if (t.kind === "terminal" && leaves(t.root).some((l) => l.id === paneId)) {
      app.active = t.id;
      t.focusedPane = paneId;
      requestAnimationFrame(() => entries.get(paneId)?.focus());
      return;
    }
  }
}

export interface SearchHit {
  paneId: string;
  title: string;
  line: number;
  text: string;
}

/** Recherche (insensible à la casse) dans le tampon de chaque terminal ouvert. */
export function searchAll(query: string, max = 300): SearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const hits: SearchHit[] = [];
  for (const e of entries.values()) {
    const buf = e.term.buffer.active;
    for (let y = 0; y < buf.length && hits.length < max; y++) {
      const text = buf.getLine(y)?.translateToString(true) ?? "";
      if (text.toLowerCase().includes(q)) hits.push({ paneId: e.paneId, title: e.title(), line: y, text: text.trim().slice(0, 300) });
    }
  }
  return hits;
}

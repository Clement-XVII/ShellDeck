// Aide intégrée : une fiche par écran, en français et en anglais.
import type { Page } from "../state.svelte";

/** Écrans documentés : pages de l'accueil, onglets et fiche hôte. */
export type HelpKey = Page | "terminal" | "sftp" | "live" | "rdp" | "hostEditor";

export interface HelpSection {
  title: string;
  /** Paragraphes ou étapes (texte simple, pas de HTML). */
  items: string[];
}

export interface HelpDoc {
  title: string;
  /** Une ou deux phrases : à quoi sert l'écran. */
  intro: string;
  sections: HelpSection[];
}

export type HelpBook = Record<HelpKey, HelpDoc>;
/** Fiches de base (fr.ts, en.ts) : les écrans plus récents (Agent) sont entièrement dans extra.ts. */
export type HelpBase = Omit<HelpBook, "agent">;

// Raccourcis clavier configurables, au format « Ctrl+Shift+P ».

/** Texte d'un raccourci à partir d'un appui de touche (null si seule une touche de modification est pressée). */
export function comboFromEvent(e: KeyboardEvent): string | null {
  if (["Control", "Shift", "Alt", "Meta"].includes(e.key)) return null;
  const parts: string[] = [];
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  if (e.metaKey) parts.push("Meta");
  const key = e.key.length === 1 ? e.key.toUpperCase() : e.key;
  parts.push(key === " " ? "Space" : key);
  return parts.join("+");
}

/** Vrai si l'appui correspond au raccourci (casse et ordre des modificateurs indifférents). */
export function matchesCombo(e: KeyboardEvent, combo: string): boolean {
  if (!combo) return false;
  const got = comboFromEvent(e);
  if (!got) return false;
  const norm = (c: string) => {
    const p = c.split("+").map((x) => x.trim().toLowerCase());
    const key = p.pop() ?? "";
    return [...p.sort(), key].join("+");
  };
  return norm(got) === norm(combo);
}

/** Affichage français : Ctrl+Maj+P. */
export function comboLabel(combo: string): string {
  return combo.replace(/\bShift\b/g, "Maj");
}

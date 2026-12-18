// Rendu « visible » d'un texte à approuver : les caractères de contrôle et l'Unicode ambigu
// (invisibles, sens d'écriture, espaces exotiques) deviennent des marqueurs explicites, pour que
// la commande affichée soit exactement celle qui sera exécutée. Fonction pure, sans HTML.

export interface VisibleSegment {
  text: string;
  /** Marqueur d'un caractère invisible ou trompeur (à afficher en avertissement). */
  special: boolean;
}

const NAMED: Record<number, string> = {
  0x09: "TAB",
  0x0d: "CR",
  0x00: "NUL",
  0x1b: "ESC",
  0x7f: "DEL",
  0xa0: "NBSP",
  0xad: "SHY",
  0x200b: "ZWSP",
  0x200c: "ZWNJ",
  0x200d: "ZWJ",
  0x200e: "LRM",
  0x200f: "RLM",
  0x202a: "LRE",
  0x202b: "RLE",
  0x202c: "PDF",
  0x202d: "LRO",
  0x202e: "RLO",
  0x2066: "LRI",
  0x2067: "RLI",
  0x2068: "FSI",
  0x2069: "PDI",
  0xfeff: "BOM",
};

/** Caractère à signaler (le saut de ligne `\n` reste un vrai saut de ligne). */
export function isSuspicious(cp: number): boolean {
  if (cp === 0x0a) return false;
  return (
    cp < 0x20 || // C0
    (cp >= 0x7f && cp <= 0x9f) || // DEL + C1
    cp === 0xa0 || cp === 0xad || cp === 0x34f || cp === 0x61c || cp === 0x115f || cp === 0x1160 ||
    cp === 0x17b4 || cp === 0x17b5 || cp === 0x180e ||
    (cp >= 0x2000 && cp <= 0x200f) || // espaces typographiques, largeur nulle, LRM/RLM
    (cp >= 0x2028 && cp <= 0x202f) || // séparateurs, enchâssements bidi, espace insécable fine
    (cp >= 0x205f && cp <= 0x206f) || // joints invisibles, isolats bidi
    cp === 0x3000 || cp === 0x3164 ||
    (cp >= 0xfe00 && cp <= 0xfe0f) || // sélecteurs de variante
    cp === 0xfeff || cp === 0xffa0 ||
    (cp >= 0xfff9 && cp <= 0xfffb) ||
    (cp >= 0xe0000 && cp <= 0xe007f) || // étiquettes Unicode
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

/** Marqueur d'un caractère : `⟨TAB⟩`, `⟨U+202E RLO⟩`… */
export function marker(cp: number): string {
  const hex = "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
  const name = NAMED[cp];
  if (cp < 0x20 || cp === 0x7f) return `⟨${name ?? hex}⟩`;
  return name ? `⟨${hex} ${name}⟩` : `⟨${hex}⟩`;
}

/** Découpe le texte en segments normaux et marqueurs. */
export function visibleSegments(s: string): VisibleSegment[] {
  const out: VisibleSegment[] = [];
  let plain = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (isSuspicious(cp)) {
      if (plain) out.push({ text: plain, special: false });
      plain = "";
      out.push({ text: marker(cp), special: true });
    } else {
      plain += ch;
    }
  }
  if (plain) out.push({ text: plain, special: false });
  return out;
}

/** Texte entièrement visible (marqueurs inclus). */
export function visibleText(s: string): string {
  return visibleSegments(s).map((x) => x.text).join("");
}

/** Nombre de caractères signalés. */
export function suspiciousCount(s: string): number {
  let n = 0;
  for (const ch of s) if (isSuspicious(ch.codePointAt(0)!)) n++;
  return n;
}

/** Seuils des longues suites de blancs signalées dans une commande à approuver : du texte peut
 *  être repoussé hors de la zone visible (à droite ou plus bas) par des espaces ou des lignes vides. */
export const SPACE_RUN = 8;
export const BLANK_LINES_RUN = 3;

export interface RunLabels {
  /** Marqueur d'une suite de `n` espaces, p. ex. `⟨40 espaces⟩`. */
  spaces: (n: number) => string;
  /** Marqueur d'une suite de `n` lignes vides. */
  blankLines: (n: number) => string;
}

/** Comme {@link visibleSegments}, en remplaçant en plus les longues suites d'espaces (≥ 8) et de
 *  lignes vides (≥ 3, lignes d'espaces comprises) par un marqueur explicite. */
export function approvalSegments(s: string, labels: RunLabels): VisibleSegment[] {
  const re = new RegExp(`\\n(?:[ ]*\\n){${BLANK_LINES_RUN},}| {${SPACE_RUN},}`, "g");
  const out: VisibleSegment[] = [];
  for (const seg of visibleSegments(s)) {
    if (seg.special) {
      out.push(seg);
      continue;
    }
    let last = 0;
    for (const m of seg.text.matchAll(re)) {
      const i = m.index!;
      if (i > last) out.push({ text: seg.text.slice(last, i), special: false });
      const run = m[0];
      if (run.startsWith("\n")) {
        const blanks = run.split("\n").length - 2;
        out.push({ text: "\n", special: false }, { text: labels.blankLines(blanks), special: true }, { text: "\n", special: false });
      } else {
        out.push({ text: labels.spaces(run.length), special: true });
      }
      last = i + run.length;
    }
    if (last < seg.text.length) out.push({ text: seg.text.slice(last), special: false });
  }
  return out;
}

/** Nombre de longues suites de blancs signalées par {@link approvalSegments}. */
export function blankRunCount(s: string): number {
  const re = new RegExp(`\\n(?:[ ]*\\n){${BLANK_LINES_RUN},}| {${SPACE_RUN},}`, "g");
  return [...s.matchAll(re)].length;
}

/** Lignes et caractères (points de code) du texte réel. */
export function textStats(s: string): { lines: number; chars: number } {
  return { lines: s === "" ? 0 : s.split("\n").length, chars: [...s].length };
}

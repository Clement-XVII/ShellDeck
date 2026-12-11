// Glisser-déposer à la souris (événements pointeur).
// Le glisser-déposer HTML5 est bloqué sous Windows par la réception native de fichiers
// (dragDropEnabled, utilisée pour déposer des fichiers de l'Explorateur dans SFTP) :
// ce module le remplace pour les déplacements internes à l'application.
//
// Usage : onpointerdown={(e) => startDrag(e, "Libellé", (target) => …)} sur l'élément source,
// data-drop="<cible>" sur les zones de dépôt (la plus proche du curseur l'emporte).

export const dnd = $state({
  active: false,
  label: "",
  x: 0,
  y: 0,
  /** Cible de dépôt survolée (valeur de data-drop), null hors cible. */
  over: null as string | null,
});

let suppressClick = false;

/** À appeler en tête des gestionnaires de clic : ignore le clic qui termine un glisser. */
export function wasDragging(): boolean {
  if (!suppressClick) return false;
  suppressClick = false;
  return true;
}

function targetAt(x: number, y: number): string | null {
  const el = document.elementFromPoint(x, y) as HTMLElement | null;
  return el?.closest<HTMLElement>("[data-drop]")?.dataset.drop ?? null;
}

export function startDrag(
  e: PointerEvent,
  label: string,
  onDrop: (target: string) => void,
  accept: (target: string) => boolean = () => true,
) {
  if (e.button !== 0) return;
  const sx = e.clientX;
  const sy = e.clientY;
  const move = (ev: PointerEvent) => {
    if (!dnd.active) {
      if (Math.hypot(ev.clientX - sx, ev.clientY - sy) < 6) return;
      dnd.active = true;
      dnd.label = label;
      document.body.classList.add("dragging");
    }
    dnd.x = ev.clientX;
    dnd.y = ev.clientY;
    const t = targetAt(ev.clientX, ev.clientY);
    dnd.over = t !== null && accept(t) ? t : null;
  };
  const end = () => {
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", up);
    window.removeEventListener("keydown", esc, true);
    document.body.classList.remove("dragging");
  };
  const up = (ev: PointerEvent) => {
    end();
    if (!dnd.active) return;
    const t = dnd.over;
    dnd.active = false;
    dnd.over = null;
    suppressClick = true;
    setTimeout(() => (suppressClick = false), 0);
    ev.preventDefault();
    if (t !== null) onDrop(t);
  };
  const esc = (ev: KeyboardEvent) => {
    if (ev.key !== "Escape") return;
    end();
    dnd.active = false;
    dnd.over = null;
  };
  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", up);
  window.addEventListener("keydown", esc, true);
}

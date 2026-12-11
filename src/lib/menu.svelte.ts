// Menu contextuel global.
export type MenuItem =
  | "sep"
  | { label: string; icon?: string; action: () => void; danger?: boolean; disabled?: boolean };

export const menu = $state({ open: false, x: 0, y: 0, items: [] as MenuItem[] });

export function openMenu(e: MouseEvent, items: MenuItem[]) {
  e.preventDefault();
  e.stopPropagation();
  menu.items = items;
  menu.x = Math.min(e.clientX, window.innerWidth - 230);
  menu.y = Math.min(e.clientY, window.innerHeight - items.length * 30 - 16);
  menu.open = true;
}

export function closeMenu() {
  menu.open = false;
}

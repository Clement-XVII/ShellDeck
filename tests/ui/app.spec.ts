import { expect, test, type Page } from "@playwright/test";

const nav = (page: Page, name: RegExp) => page.locator("nav button, aside button").filter({ hasText: name }).first();

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("SRV-AD01").first()).toBeVisible();
});

test("éditeur d'hôte : le champ keep-alive garde une taille normale", async ({ page }) => {
  await page.getByText("web-01").first().click();
  const input = page.locator("label.field", { hasText: "Keep-alive" }).locator("input");
  // Section repliée par défaut : l'ouvrir si besoin.
  if (!(await input.isVisible())) await page.locator("details.adv > summary").first().click();
  await expect(input).toBeVisible();
  const box = (await input.boundingBox())!;
  expect(box.height).toBeGreaterThanOrEqual(28);
  expect(box.height).toBeLessThanOrEqual(36);
  expect(box.width).toBeGreaterThanOrEqual(80);
});

test("coffre : le mot de passe maître est redemandé avant l'affichage", async ({ page }) => {
  await nav(page, /^\s*Coffre/).click();
  await page.locator('button[title*="journalisé"]').first().click();
  const pw = page.locator('[role="alertdialog"] input[type="password"]');
  await expect(pw).toBeVisible();
  await pw.fill("mauvais");
  await pw.press("Enter");
  await expect(pw).toBeVisible();
  await pw.fill("test");
  await pw.press("Enter");
  await expect(page.getByText("s3cret!")).toBeVisible();
});

test("LAPS : mot de passe masqué puis affiché à la demande", async ({ page }) => {
  await page.getByText("SRV-AD01").first().click({ button: "right" });
  await page.getByText("Mot de passe LAPS").click();
  const dlg = page.locator('[role="alertdialog"]');
  await expect(dlg).toContainText("LAPS");
  await expect(dlg).not.toContainText("Lx9#mP2!vQ7z");
  await dlg.locator("button.icon").first().click();
  await expect(dlg).toContainText("Lx9#mP2!vQ7z");
});

test("paramètres : mise à jour proposée", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  await page.locator('input[placeholder*="latest.json"]').fill("https://maj.example/shelldeck/latest.json");
  await page.getByRole("button", { name: /Vérifier$/ }).click();
  await expect(page.locator("button.primary", { hasText: "0.4.1" })).toBeVisible();
  await expect(nav(page, /Paramètres/).locator(".badge")).toHaveText("0.4.1");
});

test("aide : F1 ouvre la fiche de l'écran et la recherche fonctionne", async ({ page }) => {
  await page.keyboard.press("F1");
  const help = page.locator("aside.help");
  await expect(help).toBeVisible();
  await expect(help.locator("h2")).not.toBeEmpty();
  await help.locator("input").fill("coffre");
  await expect(help.locator("button.topic").first()).toBeVisible();
  await page.keyboard.press("F1");
  await expect(help).toBeHidden();
});

test("anglais : aucun texte français restant sur les écrans principaux", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  await page.locator("select").filter({ has: page.locator('option[value="en"]') }).selectOption("en");
  const pages = [/Hosts/, /Mosaic/, /Bulk/, /Network/, /Status/, /Fleet/, /Audit/, /Tunnels/, /Vault/, /Host keys/, /Settings/];
  // Mots qui n'existent pas en anglais (les noms d'hôtes et données d'exemple n'en contiennent pas).
  const french = /[éèêàçù]|\b(le|la|les|des|du|une|avec|pour|dans|sur|aucun|aucune)\b/i;
  const leftovers: string[] = [];
  for (const p of pages) {
    await nav(page, p).click();
    await page.waitForTimeout(150);
    const texts = await page.evaluate(() => {
      const out: string[] = [];
      const main = document.querySelector("main") ?? document.body;
      const w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
      while (w.nextNode()) {
        const el = w.currentNode.parentElement;
        if (!el || el.closest("select, .mono, code, .xterm") || !el.checkVisibility()) continue;
        const s = w.currentNode.textContent!.trim();
        if (s) out.push(s);
      }
      for (const el of main.querySelectorAll<HTMLElement>("[title], [placeholder]")) {
        if (!el.checkVisibility()) continue;
        for (const a of ["title", "placeholder"]) { const v = el.getAttribute(a); if (v) out.push(v); }
      }
      return out;
    });
    for (const s of texts) if (french.test(s) && !/Français/.test(s)) leftovers.push(`${p.source}: ${s}`);
  }
  expect([...new Set(leftovers)]).toEqual([]);
});

test("langue : l'interface passe en anglais", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  await page.locator("select").filter({ has: page.locator('option[value="en"]') }).selectOption("en");
  await expect(nav(page, /Settings/)).toBeVisible();
  await expect(nav(page, /Vault/)).toBeVisible();
});

test("onglets d'accueil : chaque onglet garde sa page", async ({ page }) => {
  await page.keyboard.press("Control+t");
  await nav(page, /^\s*Coffre/).click();
  const tabs = page.locator(".tabs .tab");
  await expect(tabs).toHaveCount(2);
  await expect(tabs.nth(1)).toContainText("Coffre");
  await tabs.nth(0).click();
  await expect(nav(page, /^\s*Hôtes/)).toHaveClass(/on/);
  await tabs.nth(1).click();
  await expect(nav(page, /^\s*Coffre/)).toHaveClass(/on/);
  await page.locator('.tabs button[title*="Ctrl+T"]').click();
  await expect(tabs).toHaveCount(3);
});

test("onglets d'accueil : la fiche hôte ouverte reste propre à son onglet", async ({ page }) => {
  const tabs = page.locator(".tabs .tab");
  await page.getByText("SRV-AD01").first().click();
  await expect(page.locator(".editor")).toBeVisible();
  await page.keyboard.press("Control+t");
  await expect(tabs).toHaveCount(2);
  // Nouvel onglet : liste des hôtes, sans fiche ouverte.
  await expect(page.locator(".editor")).toHaveCount(0);
  await page.getByText("web-01").first().click();
  await expect(page.locator(".editor input").first()).toHaveValue("web-01");
  await tabs.nth(0).click();
  await expect(page.locator(".editor input").first()).toHaveValue("SRV-AD01");
  await tabs.nth(1).click();
  await expect(page.locator(".editor input").first()).toHaveValue("web-01");
});

test("F11 : plein écran de toute l'application", async ({ page }) => {
  const calls: string[] = [];
  await page.exposeFunction("__ipcSeen", (c: string) => calls.push(c));
  await page.evaluate(() => {
    const ipc = (window as any).__TAURI_INTERNALS__;
    const orig = ipc.invoke;
    ipc.invoke = (cmd: string, args: any, o: any) => {
      (window as any).__ipcSeen(cmd + (args?.value !== undefined ? ":" + args.value : ""));
      return orig(cmd, args, o);
    };
  });
  await page.keyboard.press("F11");
  await expect(page.locator(".fshint")).toBeVisible();
  expect(calls.some((c) => c.includes("set_fullscreen"))).toBe(true);
});

test("fichiers : bouton SMB et onglet de partages", async ({ page }) => {
  await page.getByText("SW-CORE").first().click();
  await expect(page.locator(".quick button", { hasText: "SMB" })).toHaveCount(0);
  await page.getByText("SRV-AD01").first().click();
  await page.locator(".quick button", { hasText: "SMB" }).click();
  await expect(page.locator(".tabs .tab", { hasText: "SRV-AD01 (SMB)" })).toBeVisible();
  await expect(page.getByText("Partage").first()).toBeVisible();
});

test("RDP : client choisi dans les paramètres, les deux au clic droit", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  await expect(page.locator("select").filter({ has: page.locator('option[value="system"]') })).toHaveValue("builtin");
  await nav(page, /^\s*Hôtes/).click();
  await page.getByText("SRV-AD01").first().click({ button: "right" });
  await expect(page.getByText("Bureau à distance (intégré)")).toBeVisible();
  await expect(page.getByText(/Bureau à distance \((mstsc|FreeRDP)/)).toBeVisible();
});

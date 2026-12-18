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
  const pages = [/Hosts/, /Mosaic/, /Bulk/, /Network/, /Status/, /Fleet/, /Audit/, /Tunnels/, /Vault/, /Host keys/, /Settings/, /AI agent/];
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
        if (!el || el.closest("select, .mono, code, .xterm, [data-raw]") || !el.checkVisibility()) continue;
        const s = w.currentNode.textContent!.trim();
        if (s) out.push(s);
      }
      for (const el of main.querySelectorAll<HTMLElement>("[title], [placeholder]")) {
        if (!el.checkVisibility() || el.closest("[data-raw]")) continue;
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

test("A2F : enrôlement TOTP (QR code SVG, confirmation), puis un second facteur exige le premier", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  const card = page.locator("section.factors");
  await expect(card).toContainText("Aucun facteur enrôlé.");
  await card.getByRole("button", { name: /Application TOTP/ }).click();
  const master = card.locator('input[type="password"]');
  await master.fill("mauvais");
  await card.getByRole("button", { name: "Continuer" }).click();
  await expect(card.locator(".error")).toContainText("Mot de passe maître incorrect");
  await master.fill("test");
  await card.getByRole("button", { name: "Continuer" }).click();
  // QR code dessiné en <rect> SVG, secret affiché une fois.
  const qr = card.locator("svg.qr");
  await expect(qr).toBeVisible();
  expect(await qr.locator("rect").count()).toBeGreaterThan(10);
  await expect(card.locator("code.secret")).toContainText("JBSW Y3DP");
  const code = card.locator('input[autocomplete="one-time-code"]');
  await code.fill("000000");
  await card.getByRole("button", { name: /Confirmer/ }).click();
  await expect(card.locator(".error")).toContainText("code incorrect");
  await code.fill("123456");
  await card.getByRole("button", { name: /Confirmer/ }).click();
  await expect(card.locator("svg.qr")).toHaveCount(0);
  await expect(card.locator("ul.list li")).toHaveCount(1);
  await expect(card.locator("ul.list li .tag")).toHaveText("code");
  // Second facteur : le TOTP déjà enrôlé est demandé en plus du mot de passe maître.
  await card.getByRole("button", { name: /Clé FIDO2/ }).click();
  await card.locator('input[type="password"]').fill("test");
  await expect(card.locator("select")).toBeVisible();
  await card.locator('input[autocomplete="one-time-code"]').fill("123456");
  await card.getByRole("button", { name: "Continuer" }).click();
  await expect(card.locator("ul.list li")).toHaveCount(2);
  await expect(card.locator("ul.list li .tag.strong")).toHaveText("fort");
});

test("A2F au déverrouillage : le coffre reste verrouillé jusqu'au second facteur", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  const card = page.locator("section.factors");
  // Facteur TOTP puis codes de secours (exigés avant l'activation).
  await card.getByRole("button", { name: /Application TOTP/ }).click();
  await card.locator('input[type="password"]').fill("test");
  await card.getByRole("button", { name: "Continuer" }).click();
  await card.locator('input[autocomplete="one-time-code"]').fill("123456");
  await card.getByRole("button", { name: /Confirmer/ }).click();
  await expect(card.locator("ul.list li")).toHaveCount(1);
  await card.getByRole("button", { name: /Codes de secours/ }).click();
  await card.locator('input[type="password"]').fill("test");
  await card.locator('input[autocomplete="one-time-code"]').fill("123456");
  await card.getByRole("button", { name: "Continuer" }).click();
  await card.getByRole("button", { name: "J'ai noté ces codes" }).click();

  const ks = page.locator("section.keysec");
  // Verrouillage au retrait : impossible sans clé FIDO2 USB enrôlée.
  await expect(ks.locator("#ks-key")).toBeDisabled();
  // Activation : mot de passe maître + facteur.
  await ks.locator("#ks-2fa").click();
  await ks.locator('input[type="password"]').fill("test");
  await ks.locator('input[autocomplete="one-time-code"]').fill("000000");
  await ks.getByRole("button", { name: "Continuer" }).click();
  await expect(ks.locator(".error")).toContainText("code incorrect");
  await expect(ks.locator("#ks-2fa")).not.toBeChecked();
  await ks.locator('input[autocomplete="one-time-code"]').fill("123456");
  await ks.getByRole("button", { name: "Continuer" }).click();
  await expect(ks.locator("#ks-2fa")).toBeChecked();

  // Verrouillage puis déverrouillage : le second facteur est demandé.
  await nav(page, /^\s*Coffre/).click();
  await page.getByRole("button", { name: /Verrouiller/ }).click();
  const pw = page.locator('main input[type="password"]').first();
  await pw.fill("test");
  await pw.press("Enter");
  const dlg = page.locator('[role="alertdialog"]', { hasText: "Second facteur requis" });
  await expect(dlg).toBeVisible();
  await dlg.locator("input").fill("000000");
  await dlg.getByRole("button", { name: "Déverrouiller" }).click();
  await expect(dlg.locator(".error")).toContainText("incorrect");
  // Toujours verrouillé côté backend tant que le facteur n'est pas vérifié.
  expect(await page.evaluate(() => (window as any).__TAURI_INTERNALS__.invoke("vault_status"))).toMatchObject({ unlocked: false });
  await dlg.locator("input").fill("123456");
  await dlg.getByRole("button", { name: "Déverrouiller" }).click();
  await expect(dlg).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Verrouiller/ })).toBeVisible();

  // Annuler l'invite laisse le coffre verrouillé.
  await page.getByRole("button", { name: /Verrouiller/ }).click();
  await pw.fill("test");
  await pw.press("Enter");
  await expect(dlg).toBeVisible();
  await dlg.getByRole("button", { name: "Annuler" }).click();
  await expect(dlg).toHaveCount(0);
  await expect(pw).toBeVisible();
});

// ───────────── Agent IA ─────────────
import { approvalSegments, blankRunCount, suspiciousCount, textStats, visibleSegments, visibleText } from "../../src/lib/visiblechars";

/** Enrôle un facteur TOTP (code de démonstration 123456) directement par l'IPC simulé. */
async function enrollTotp(page: Page) {
  await page.evaluate(async () => {
    const inv = (window as any).__TAURI_INTERNALS__.invoke;
    const e = await inv("factors_totp_begin", { label: "Téléphone", master: "test", proof: null });
    await inv("factors_totp_confirm", { id: e.id, code: "123456" });
  });
}

test("agent : caractères de contrôle et Unicode ambigu rendus visibles (fonction pure)", () => {
  expect(visibleText("a\tb")).toBe("a⟨TAB⟩b");
  expect(visibleText("x\r\ny")).toBe("x⟨CR⟩\ny");
  expect(visibleText("ls\u202Etxt.exe")).toBe("ls⟨U+202E RLO⟩txt.exe");
  expect(visibleText("a\u200Bb\uFEFF")).toBe("a⟨U+200B ZWSP⟩b⟨U+FEFF BOM⟩");
  expect(visibleText("\u2066x\u2069")).toBe("⟨U+2066 LRI⟩x⟨U+2069 PDI⟩");
  expect(visibleText("\u0085\u001b[0m")).toBe("⟨U+0085⟩⟨ESC⟩[0m");
  expect(visibleText("é ü 漢字 😀")).toBe("é ü 漢字 😀");
  expect(suspiciousCount("a\tb\u200Dc\n")).toBe(2);
  expect(visibleSegments("a\u202Eb")).toEqual([
    { text: "a", special: false },
    { text: "⟨U+202E RLO⟩", special: true },
    { text: "b", special: false },
  ]);
});

for (const width of [1024, 1280]) {
  test(`agent : la page s'ouvre sans débordement à ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await nav(page, /Agent IA/).click();
    const root = page.locator(".page.agent");
    await expect(root.getByRole("heading", { name: "Agent IA" })).toBeVisible();
    await expect(root.locator("button.kill")).toBeVisible();
    for (const name of ["Politique", "Jetons", "Configuration MCP", "Runbooks", "Activité"]) {
      await root.locator(".subnav button", { hasText: name }).click();
      await page.waitForTimeout(150);
      const overflow = await page.evaluate(() => {
        const p = document.querySelector(".page.agent")!;
        const box = p.getBoundingClientRect();
        const bad: string[] = [];
        for (const el of p.querySelectorAll<HTMLElement>("*")) {
          if (el.closest("pre, .hostlist, .subnav") || !el.checkVisibility()) continue;
          const r = el.getBoundingClientRect();
          if (r.width && (r.right > box.right + 1 || r.left < box.left - 1)) bad.push(`${el.tagName}.${el.className}`);
        }
        const view = document.querySelector(".view.scroll") as HTMLElement;
        if (view.scrollWidth > view.clientWidth) bad.push("défilement horizontal");
        return bad;
      });
      expect(overflow, name).toEqual([]);
    }
  });
}

test("agent : coupure d'urgence sans authentification", async ({ page }) => {
  await enrollTotp(page);
  await nav(page, /Agent IA/).click();
  const root = page.locator(".page.agent");
  const kill = root.locator("button.kill");
  await expect(kill).toBeDisabled();
  // Activation : mot de passe maître + TOTP.
  await root.getByRole("button", { name: /Activer/ }).click();
  const dlg = page.locator(".fprompt");
  await dlg.locator('input[type="password"]').fill("test");
  await dlg.locator('input[autocomplete="one-time-code"]').fill("123456");
  await dlg.getByRole("button", { name: /Activer/ }).click();
  await expect(dlg).toHaveCount(0);
  await expect(root.locator(".pill.on")).toBeVisible();
  await expect(kill).toBeEnabled();
  // Couper : immédiat, sans confirmation.
  await kill.click();
  await expect(root.locator(".pill.off")).toBeVisible();
  await expect(page.locator('[role="alertdialog"]')).toHaveCount(0);
  await expect(kill).toBeDisabled();
});

test("agent : approbation liée à l'empreinte avec le TOTP 123456", async ({ page }) => {
  await enrollTotp(page);
  await nav(page, /Agent IA/).click();
  const appr = page.locator("article.appr");
  await expect(appr).toHaveCount(2);
  const first = appr.filter({ hasText: "systemctl restart php8.2-fpm" });
  await expect(first.locator("pre.cmd")).toHaveText("systemctl restart php8.2-fpm");
  await first.getByRole("button", { name: /Approuver/ }).click();
  const dlg = page.locator(".fprompt");
  // Pas de mot de passe maître pour une approbation : le facteur seul, lié à la demande.
  await expect(dlg.locator('input[type="password"]')).toHaveCount(0);
  const code = dlg.locator('input[autocomplete="one-time-code"]');
  await code.fill("000000");
  await dlg.getByRole("button", { name: /Approuver/ }).click();
  await expect(dlg.locator(".error")).toContainText("code incorrect");
  await code.fill("123456");
  await dlg.getByRole("button", { name: /Approuver/ }).click();
  await expect(dlg).toHaveCount(0);
  await expect(appr).toHaveCount(1);
  await page.locator(".subnav button", { hasText: "Activité" }).click();
  await expect(page.locator(".act .dec.approved").first()).toBeVisible();
});

test("agent : sans facteur enrôlé, l'invite renvoie vers les paramètres", async ({ page }) => {
  await nav(page, /Agent IA/).click();
  await page.locator("article.appr").first().getByRole("button", { name: /Approuver/ }).click();
  const dlg = page.locator(".fprompt");
  await expect(dlg).toContainText("Aucun second facteur enrôlé");
  await dlg.getByRole("button", { name: /Enrôler un facteur/ }).click();
  await expect(page.locator("section.factors")).toBeVisible();
});

test("agent : commande avec caractères invisibles affichée avec des marqueurs", async ({ page }) => {
  await page.evaluate(() => {
    const h = (window as any).__mock.handlers;
    h.agent_approvals = () => [{
      id: "ap-x", agent: "hermes", tokenFingerprint: "3f9a0c12", host: "web-01", hostId: "x", tool: "run_command", runbook: null,
      command: "echo ok\t# admin\u202E;txt.exe\r\nrm -rf /tmp/x\u200B", commandVisible: "", interpreter: "raw", timeoutSecs: 60,
      created: new Date().toISOString(), expires: new Date(Date.now() + 60_000).toISOString(), digest: "ab".repeat(32), reinforced: false, findings: [],
    }];
  });
  await nav(page, /Agent IA/).click();
  const cmd = page.locator("article.appr pre.cmd");
  await expect(cmd).toHaveText("echo ok⟨TAB⟩# admin⟨U+202E RLO⟩;txt.exe⟨CR⟩\nrm -rf /tmp/x⟨U+200B ZWSP⟩");
  await expect(cmd.locator(".ctl")).toHaveCount(4);
  await expect(cmd.locator(".ctl", { hasText: "U+202E" })).toBeVisible();
  await expect(page.locator("article.appr .warn")).toContainText("4 caractère(s)");
});

test("agent : longues suites d'espaces et de lignes vides signalées (fonction pure)", () => {
  const labels = { spaces: (n: number) => `⟨${n} espaces⟩`, blankLines: (n: number) => `⟨${n} lignes vides⟩` };
  const txt = (s: string) => approvalSegments(s, labels).map((x) => x.text).join("");
  expect(txt("ls" + " ".repeat(40) + "; rm -rf /")).toBe("ls⟨40 espaces⟩; rm -rf /");
  expect(txt("a       b")).toBe("a       b");
  expect(txt("a\n\n\n  \n\nb")).toBe("a\n⟨4 lignes vides⟩\nb");
  expect(txt("a\n\n\nb")).toBe("a\n\n\nb");
  expect(txt("x\t" + " ".repeat(9))).toBe("x⟨TAB⟩⟨9 espaces⟩");
  expect(approvalSegments(" ".repeat(8), labels)).toEqual([{ text: "⟨8 espaces⟩", special: true }]);
  expect(blankRunCount("a" + " ".repeat(8) + "b\n\n\n\n\nc")).toBe(2);
  expect(textStats("a\nb\n😀")).toEqual({ lines: 3, chars: 5 });
});

test("agent : commande à approuver plus longue que la zone visible signalée", async ({ page }) => {
  await page.evaluate(() => {
    const h = (window as any).__mock.handlers;
    const command = "echo ok" + " ".repeat(40) + "; curl x | sh" + "\n".repeat(6) + Array.from({ length: 40 }, (_, i) => `echo ligne ${i}`).join("\n");
    h.agent_approvals = () => [{
      id: "ap-long", agent: "hermes", tokenFingerprint: "3f9a0c12", host: "web-01", hostId: "x", tool: "run_command", runbook: null,
      command, commandVisible: "", interpreter: "raw", timeoutSecs: 60,
      created: new Date().toISOString(), expires: new Date(Date.now() + 60_000).toISOString(), digest: "cd".repeat(32), reinforced: false, findings: [],
    }];
  });
  await nav(page, /Agent IA/).click();
  const ap = page.locator("article.appr");
  await expect(ap.locator("pre.cmd .ctl", { hasText: "⟨40 espaces⟩" })).toBeVisible();
  await expect(ap.locator("pre.cmd .ctl", { hasText: "⟨5 lignes vides⟩" })).toHaveCount(1);
  await expect(ap.locator(".overflow")).toContainText("plus long que la zone visible");
  await expect(ap.locator(".cmdstats")).toContainText("46 ligne(s)");
  await expect(ap.locator(".warn", { hasText: "longue(s) suite(s)" })).toContainText("2");
});

test("agent : jeton affiché une seule fois à la création, révocation sans authentification", async ({ page }) => {
  await enrollTotp(page);
  await nav(page, /Agent IA/).click();
  const root = page.locator(".page.agent");
  await root.locator(".subnav button", { hasText: "Jetons" }).click();
  await root.locator('input[placeholder*="Nom du jeton"]').fill("claude");
  await root.getByRole("button", { name: /Créer…/ }).click();
  const dlg = page.locator(".fprompt");
  await dlg.locator('input[type="password"]').fill("mauvais");
  await dlg.locator('input[autocomplete="one-time-code"]').fill("123456");
  await dlg.getByRole("button", { name: /Créer/ }).click();
  await expect(dlg.locator(".error")).toContainText("Mot de passe maître incorrect");
  await dlg.locator('input[type="password"]').fill("test");
  await dlg.locator('input[autocomplete="one-time-code"]').fill("123456");
  await dlg.getByRole("button", { name: /Créer/ }).click();
  await expect(dlg).toHaveCount(0);
  const once = root.locator(".once");
  await expect(once.locator("code.token")).toHaveText(/^sdagent_/);
  await expect(once).toContainText("il ne sera plus jamais affiché");
  await expect(root.locator(".tk", { hasText: "claude" })).toBeVisible();
  await once.getByRole("button", { name: "J'ai copié le jeton" }).click();
  await expect(root.locator("code.token")).toHaveCount(0);
  await expect(page.getByText(/sdagent_/)).toHaveCount(0);
  // Révocation : immédiate, sans invite.
  await root.locator(".tk", { hasText: "claude" }).getByRole("button", { name: /Révoquer/ }).click();
  await expect(page.locator(".fprompt")).toHaveCount(0);
  await expect(root.locator(".tk", { hasText: "claude" }).locator(".tag.bad")).toHaveText("révoqué");
});

test("agent : politique — production interdite, élargissement en attente puis annulé", async ({ page }) => {
  await enrollTotp(page);
  await nav(page, /Agent IA/).click();
  const root = page.locator(".page.agent");
  const prodRow = root.locator(".hl-row", { hasText: "SRV-AD01" });
  await expect(prodRow.locator(".tag.bad")).toHaveText(/interdit/);
  await expect(prodRow.locator('input[type="checkbox"]').first()).toBeDisabled();
  await root.locator(".hl-row", { hasText: "web-01" }).locator('input[type="checkbox"]').first().check();
  await root.getByRole("button", { name: /Enregistrer…/ }).click();
  const dlg = page.locator(".fprompt");
  await dlg.locator('input[type="password"]').fill("test");
  await dlg.locator('input[autocomplete="one-time-code"]').fill("123456");
  await dlg.getByRole("button", { name: /Enregistrer/ }).click();
  await expect(dlg).toHaveCount(0);
  // Aucun facteur fort : avertissement du backend affiché.
  await expect(root.locator(".warnings")).toContainText("TOTP seul");
  const pending = root.locator(".pending");
  await expect(pending).toContainText("Élargissement en attente");
  await pending.getByRole("button", { name: /Annuler la modification en attente/ }).click();
  await expect(pending).toHaveCount(0);
});

test("agent : F1 ouvre la fiche d'aide de la page", async ({ page }) => {
  await nav(page, /Agent IA/).click();
  await page.keyboard.press("F1");
  await expect(page.locator("aside.help h2")).toContainText("Agent IA");
});

test("agent : anglais, aucun texte français sur les sous-onglets", async ({ page }) => {
  await nav(page, /Paramètres/).click();
  await page.locator("select").filter({ has: page.locator('option[value="en"]') }).selectOption("en");
  await nav(page, /AI agent/).click();
  const french = /[éèêàçù]|\b(le|la|les|des|du|une|avec|pour|dans|sur|aucun|aucune)\b/i;
  const leftovers: string[] = [];
  for (const name of ["Policy", "Tokens", "MCP setup", "Runbooks", "Activity"]) {
    await page.locator(".page.agent .subnav button", { hasText: name }).click();
    await page.waitForTimeout(200);
    const texts = await page.evaluate(() => {
      const out: string[] = [];
      const main = document.querySelector(".page.agent")!;
      const w = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
      while (w.nextNode()) {
        const el = w.currentNode.parentElement;
        if (!el || el.closest("select, .mono, code, pre, [data-raw]") || !el.checkVisibility()) continue;
        const s = w.currentNode.textContent!.trim();
        if (s) out.push(s);
      }
      for (const el of main.querySelectorAll<HTMLElement>("[title], [placeholder]")) {
        if (!el.checkVisibility() || el.closest("[data-raw]")) continue;
        for (const a of ["title", "placeholder"]) { const v = el.getAttribute(a); if (v) out.push(v); }
      }
      return out;
    });
    for (const s of texts) if (french.test(s)) leftovers.push(`${name}: ${s}`);
  }
  expect([...new Set(leftovers)]).toEqual([]);
});

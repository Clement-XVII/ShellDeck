import { mount } from "svelte";
import { getCurrentWindow } from "@tauri-apps/api/window";
import "./app.css";
import App from "./App.svelte";
import DetachedApp from "./DetachedApp.svelte";
import { DETACH_LABEL_PREFIX } from "./lib/detach.svelte";

async function start() {
  // Backend simulé (navigateur, tests d'interface) : jamais présent dans l'application compilée.
  if (import.meta.env.VITE_MOCK === "1") (await import("./dev/mock")).installMock();
  // Les fenêtres « terminal détaché » n'affichent que le ou les shells.
  const Root = getCurrentWindow().label.startsWith(DETACH_LABEL_PREFIX) ? DetachedApp : App;
  mount(Root, { target: document.getElementById("app")! });
}

start();

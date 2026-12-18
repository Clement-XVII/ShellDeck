<script lang="ts">
  // Icônes d'interface et de type de machine (SVG maison, trait 1.6px, couleur héritée).
  let { name, size = 16 }: { name: string; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"
  stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  {#if name === "windows"}
    <path d="M3 5.5 10.5 4.5v7H3zM12.5 4.2 21 3v8.5h-8.5zM3 13h7.5v6.5L3 18.5zM12.5 13H21v8l-8.5-1.2z" fill="currentColor" stroke="none" />
  {:else if name === "linux" || name === "ubuntu" || name === "debian"}
    <path d="M12 3c-2.2 0-3.5 1.8-3.5 4.2 0 1.6-.6 2.6-1.6 4-1.2 1.6-2.2 3.4-1.7 5.6.3 1.2-1.7 1.8-1.2 3 .5 1.1 3 .4 4.4 1.2h7.2c1.4-.8 3.9-.1 4.4-1.2.5-1.2-1.5-1.8-1.2-3 .5-2.2-.5-4-1.7-5.6-1-1.4-1.6-2.4-1.6-4C15.5 4.8 14.2 3 12 3z" />
    <circle cx="10.4" cy="7.6" r=".7" fill="currentColor" /><circle cx="13.6" cy="7.6" r=".7" fill="currentColor" />
    <path d="M10.6 9.6 12 10.6l1.4-1" />
  {:else if name === "cisco"}
    <path d="M4 10v4M8 7v10M12 9v6M16 7v10M20 10v4" />
  {:else if name === "stormshield"}
    <path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.2 7.5 9.5 4.4-1.3 7.5-4.9 7.5-9.5V6z" /><path d="M9 12.5 11 14.5 15.5 10" />
  {:else if name === "network"}
    <rect x="3" y="14" width="18" height="6" rx="1.5" /><path d="M7 17h.01M10.5 17h.01M14 17h.01M12 14V9M7 9V6h10v3" />
  {:else if name === "serial"}
    <path d="M5 8h14l-2 8H7z" /><circle cx="9" cy="11" r=".6" fill="currentColor" /><circle cx="12" cy="11" r=".6" fill="currentColor" /><circle cx="15" cy="11" r=".6" fill="currentColor" /><path d="M10 13.5h4" />
  {:else if name === "unknown" || name === "host"}
    <rect x="3" y="4" width="18" height="12" rx="1.5" /><path d="M8 20h8M12 16v4" />
  {:else if name === "folder"}
    <path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2h8.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z" />
  {:else if name === "folder-plus"}
    <path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2h8.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z" /><path d="M12 10v6M9 13h6" />
  {:else if name === "external"}
    <path d="M14 4h6v6M20 4l-8.5 8.5M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />
  {:else if name === "fullscreen"}
    <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" />
  {:else if name === "check"}
    <path d="M5 12.5 10 17.5 19 7" />
  {:else if name === "plus"}
    <path d="M12 5v14M5 12h14" />
  {:else if name === "search"}
    <circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" />
  {:else if name === "key"}
    <circle cx="8" cy="15" r="4" /><path d="m11 12 9-9M17 6l2 2M15 8l2 2" />
  {:else if name === "lock"}
    <rect x="5" y="11" width="14" height="9" rx="1.5" /><path d="M8 11V8a4 4 0 0 1 8 0v3" />
  {:else if name === "unlock"}
    <rect x="5" y="11" width="14" height="9" rx="1.5" /><path d="M8 11V8a4 4 0 0 1 7.7-1.5" />
  {:else if name === "shield"}
    <path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.2 7.5 9.5 4.4-1.3 7.5-4.9 7.5-9.5V6z" />
  {:else if name === "settings"}
    <circle cx="12" cy="12" r="3" /><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1" />
  {:else if name === "terminal"}
    <rect x="3" y="4" width="18" height="16" rx="1.5" /><path d="m7 9 3 3-3 3M12 15h5" />
  {:else if name === "files"}
    <path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z" /><path d="M14 3v5h5" />
  {:else if name === "activity"}
    <path d="M3 12h4l2.5-6 4 12 2.5-6H21" />
  {:else if name === "server"}
    <rect x="4" y="3.5" width="16" height="7" rx="1.5" /><rect x="4" y="13.5" width="16" height="7" rx="1.5" /><path d="M7.5 7h.01M7.5 17h.01M11 7h5.5M11 17h5.5" />
  {:else if name === "backup"}
    <rect x="4" y="3.5" width="16" height="6" rx="1.5" /><path d="M7.5 6.5h.01M11 6.5h5.5" /><path d="M8.5 15.5a4 4 0 1 0 1.2-2.9" /><path d="M8.5 11.5v2.3h2.3" />
  {:else if name === "database"}
    <ellipse cx="12" cy="5.5" rx="7" ry="2.5" /><path d="M5 5.5v13c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5v-13M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5" />
  {:else if name === "router"}
    <rect x="3" y="13" width="18" height="7" rx="1.5" /><path d="M7 16.5h.01M10.5 16.5h.01M8 13l-2-6M16 13l2-6M9.5 6.5a3.5 3.5 0 0 1 5 0M7.5 4.5a6.5 6.5 0 0 1 9 0" />
  {:else if name === "firewall"}
    <rect x="3" y="4" width="18" height="16" rx="1.5" /><path d="M3 9.3h18M3 14.7h18M9 4v5.3M15 9.3v5.4M9 14.7V20" />
  {:else if name === "switch"}
    <rect x="2.5" y="8" width="19" height="8" rx="1.5" /><path d="M6 12h.01M9 12h.01M12 12h.01M15 12h.01M18 12h.01" />
  {:else if name === "wifi"}
    <path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.3a9.5 9.5 0 0 1 13 0M8.6 15.5a5 5 0 0 1 6.8 0" /><circle cx="12" cy="19" r="1" fill="currentColor" />
  {:else if name === "laptop"}
    <rect x="5" y="5" width="14" height="10" rx="1.2" /><path d="M2.5 18.5h19l-1.5-3.5H4z" />
  {:else if name === "mail"}
    <rect x="3" y="5.5" width="18" height="13" rx="1.5" /><path d="m3.5 6.5 8.5 6.5 8.5-6.5" />
  {:else if name === "cloud"}
    <path d="M7 18.5a4.5 4.5 0 0 1-.6-9 6 6 0 0 1 11.4 1.6A3.8 3.8 0 0 1 17.5 18.5z" />
  {:else if name === "power"}
    <path d="M12 3v8M7.1 6.3a7.5 7.5 0 1 0 9.8 0" />
  {:else if name === "globe"}
    <circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.4 2.5 3.5 5.3 3.5 8.5s-1.1 6-3.5 8.5c-2.4-2.5-3.5-5.3-3.5-8.5s1.1-6 3.5-8.5z" />
  {:else if name === "desktop"}
    <rect x="3" y="4" width="18" height="12" rx="1.5" /><path d="M8 20h8M12 16v4M7 8l3 3-3 3" />
  {:else if name === "eye"}
    <path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z" /><circle cx="12" cy="12" r="2.8" />
  {:else if name === "eye-off"}
    <path d="M2.5 12S6 5.5 12 5.5c1.7 0 3.2.5 4.5 1.2M21.5 12s-1.2 2.2-3.4 4M12 18.5c-1.7 0-3.2-.5-4.5-1.2M4 4l16 16" />
  {:else if name === "menu"}
    <circle cx="12" cy="5.5" r="1.3" fill="currentColor" stroke="none" /><circle cx="12" cy="12" r="1.3" fill="currentColor" stroke="none" /><circle cx="12" cy="18.5" r="1.3" fill="currentColor" stroke="none" />
  {:else if name === "user"}
    <circle cx="12" cy="8" r="4" /><path d="M4.5 20.5c.8-3.8 3.8-6 7.5-6s6.7 2.2 7.5 6" />
  {:else if name === "star"}
    <path d="m12 3.5 2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9z" />
  {:else if name === "star-fill"}
    <path d="m12 3.5 2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9z" fill="currentColor" />
  {:else if name === "chevron-right"}
    <path d="m9 6 6 6-6 6" />
  {:else if name === "chevron-down"}
    <path d="m6 9 6 6 6-6" />
  {:else if name === "close"}
    <path d="M6 6l12 12M18 6 6 18" />
  {:else if name === "split-h"}
    <rect x="3" y="4" width="18" height="16" rx="1.5" /><path d="M12 4v16" />
  {:else if name === "split-v"}
    <rect x="3" y="4" width="18" height="16" rx="1.5" /><path d="M3 12h18" />
  {:else if name === "upload"}
    <path d="M12 16V4M7 9l5-5 5 5M4 20h16" />
  {:else if name === "download"}
    <path d="M12 4v12M7 11l5 5 5-5M4 20h16" />
  {:else if name === "up"}
    <path d="M12 19V5M6 11l6-6 6 6" />
  {:else if name === "refresh"}
    <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" />
  {:else if name === "trash"}
    <path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" />
  {:else if name === "edit"}
    <path d="M4 20h4L19 9l-4-4L4 16z" />
  {:else if name === "copy"}
    <rect x="8" y="8" width="12" height="12" rx="1.5" /><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8" />
  {:else if name === "import"}
    <path d="M12 3v12M7 10l5 5 5-5M5 21h14" />
  {:else if name === "warning"}
    <path d="M12 3 2 20h20z" /><path d="M12 10v4M12 17h.01" />
  {:else if name === "home"}
    <path d="M4 11 12 4l8 7v9h-5v-6H9v6H4z" />
  {:else if name === "sun"}
    <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
  {:else if name === "moon"}
    <path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" />
  {:else if name === "broadcast"}
    <circle cx="12" cy="12" r="2" /><path d="M8.5 15.5a5 5 0 0 1 0-7M15.5 8.5a5 5 0 0 1 0 7M5.6 18.4a9 9 0 0 1 0-12.8M18.4 5.6a9 9 0 0 1 0 12.8" />
  {:else if name === "layers"}
    <path d="m12 3 9 5-9 5-9-5z" /><path d="m3 13 9 5 9-5" />
  {:else if name === "radar"}
    <circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="5" /><path d="M12 12 18 6" /><circle cx="12" cy="12" r="1" fill="currentColor" />
  {:else if name === "play"}
    <path d="M7 5v14l12-7z" />
  {:else if name === "stop"}
    <rect x="6" y="6" width="12" height="12" rx="1.5" />
  {:else if name === "grid"}
    <rect x="3" y="3" width="8" height="8" rx="1" /><rect x="13" y="3" width="8" height="8" rx="1" /><rect x="3" y="13" width="8" height="8" rx="1" /><rect x="13" y="13" width="8" height="8" rx="1" />
  {:else if name === "history"}
    <path d="M3 12a9 9 0 1 0 3-6.7L3 8" /><path d="M3 3v5h5M12 7v5l3 3" />
  {:else if name === "update"}
    <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" /><path d="M12 8v4l2 2" />
  {:else if name === "printer"}
    <path d="M7 9V3h10v6" /><rect x="3" y="9" width="18" height="8" rx="1.5" /><path d="M7 14h10v7H7z" />
  {:else if name === "phone"}
    <path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2" />
  {:else if name === "camera"}
    <rect x="3" y="7" width="13" height="10" rx="1.5" /><path d="m16 11 5-3v8l-5-3" />
  {:else if name === "plc"}
    <rect x="4" y="4" width="16" height="16" rx="1.5" /><path d="M8 8h3v3H8zM13 8h3M13 11h3M8 15h8" />
  {:else if name === "iot"}
    <rect x="7" y="7" width="10" height="10" rx="1" /><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4" />
  {:else if name === "nas"}
    <rect x="5" y="3" width="14" height="18" rx="1.5" /><path d="M8 7h8M8 11h8" /><circle cx="12" cy="16" r="1" fill="currentColor" />
  {:else if name === "virtual"}
    <rect x="3" y="4" width="18" height="12" rx="1.5" stroke-dasharray="3 2" /><path d="M8 20h8M12 16v4" />
  {:else if name === "bot"}
    <rect x="4" y="8" width="16" height="12" rx="2.5" /><path d="M12 8V4.5M9 13v1.5M15 13v1.5M2 13v3M22 13v3" /><circle cx="12" cy="3.5" r="1" />
  {:else}
    <circle cx="12" cy="12" r="8" />
  {/if}
</svg>

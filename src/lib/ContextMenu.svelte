<script lang="ts">
  import Icon from "./Icon.svelte";
  import { closeMenu, menu } from "./menu.svelte";
</script>

<svelte:window onclick={closeMenu} onblur={closeMenu} onkeydown={(e) => e.key === "Escape" && closeMenu()} />

{#if menu.open}
  <div class="menu" style="left:{menu.x}px;top:{menu.y}px" role="menu">
    {#each menu.items as it}
      {#if it === "sep"}
        <div class="sep"></div>
      {:else}
        <button class="item" class:danger={it.danger} disabled={it.disabled} role="menuitem"
          onclick={() => { closeMenu(); it.action(); }}>
          {#if it.icon}<Icon name={it.icon} size={14} />{/if}{it.label}
        </button>
      {/if}
    {/each}
  </div>
{/if}

<style>
  .menu {
    position: fixed;
    z-index: 200;
    min-width: 210px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    box-shadow: var(--shadow);
    padding: 4px;
  }
  .item {
    display: flex;
    gap: 9px;
    align-items: center;
    width: 100%;
    text-align: left;
    background: transparent;
    border: none;
    padding: 6px 10px;
  }
  .item.danger {
    color: var(--danger);
  }
  .sep {
    height: 1px;
    background: var(--border);
    margin: 4px 0;
  }
</style>

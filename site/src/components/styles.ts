/** Shared class strings (Lapboard's). A plain module so server components can use them. */
const base =
  "inline-flex min-h-9 items-center justify-center gap-2 whitespace-nowrap rounded-md px-3.5 text-sm font-medium transition-colors duration-150";
/** The one primary action on a screen. */
export const btnCls = `${base} bg-accent text-accent-ink hover:bg-[color-mix(in_srgb,var(--accent)_86%,var(--fg))]`;
/** Secondary actions. */
export const btnGhost = `${base} border border-line-strong bg-panel text-fg hover:border-dim hover:bg-panel-2`;
/** Inline text action. */
export const linkCls = "font-medium text-accent underline-offset-4 hover:underline";

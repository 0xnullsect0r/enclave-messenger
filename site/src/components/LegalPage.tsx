import type { ReactNode } from "react";
import { PublicFrame } from "./PublicFrame";

/** A text page on the public frame: privacy, account deletion. */
export function LegalPage({ title, updated, intro, children }: { title: string; updated?: string; intro?: ReactNode; children: ReactNode }) {
  return (
    <PublicFrame>
      <article className="mx-auto max-w-[44rem] px-5 py-12 sm:px-8 sm:py-16">
        <h1 className="text-[30px] font-semibold leading-tight">{title}</h1>
        {updated && <p className="mt-2 text-[13px] text-muted">Last updated: {updated}</p>}
        {intro && <div className="mt-4 text-[16px] leading-relaxed text-fg">{intro}</div>}
        <div className="mt-8 grid gap-4 text-[15px] leading-relaxed text-muted [&_a]:font-medium [&_a]:text-accent [&_a:hover]:underline [&_h2]:mt-6 [&_h2]:scroll-mt-6 [&_h2]:text-[18px] [&_h2]:font-semibold [&_h2]:text-fg [&_li]:ml-5 [&_li]:list-disc [&_ol>li]:list-decimal [&_ol]:grid [&_ol]:gap-2 [&_strong]:text-fg [&_td]:border-t [&_td]:border-line [&_td]:py-2 [&_td]:pr-4 [&_td]:align-top [&_th]:pb-2 [&_th]:pr-4 [&_th]:text-left [&_th]:font-semibold [&_th]:text-fg [&_ul]:grid [&_ul]:gap-2">
          {children}
        </div>
      </article>
    </PublicFrame>
  );
}

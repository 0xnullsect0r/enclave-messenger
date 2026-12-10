import type { ReactNode } from "react";
import { site } from "@/lib/site";
import { InstallBanner } from "./InstallBanner";
import { btnCls } from "./styles";
import { Wordmark } from "./ui";

/** Header and footer of every page. `banner`: the "Get the Android app" strip (the landing only). */
export function PublicFrame({ children, banner = false }: { children: ReactNode; banner?: boolean }) {
  return (
    <div className="flex min-h-dvh flex-col">
      <a href="#main" className="sr-only z-50 rounded-md bg-accent px-3 py-2 text-accent-ink focus:not-sr-only focus:fixed focus:left-3 focus:top-3">
        Skip to content
      </a>
      <header className="border-b border-line">
        <div className="mx-auto flex h-14 max-w-[1180px] items-center gap-3 px-5 pt-[env(safe-area-inset-top)] sm:px-8">
          <a href="/" aria-label="Enclave home" className="flex min-h-11 items-center">
            <Wordmark />
          </a>
          <nav aria-label="Main" className="ml-auto flex items-center gap-1 sm:gap-2">
            <a href="/download" className="flex min-h-11 items-center rounded-md px-3 text-sm font-medium text-muted hover:text-fg">
              Download
            </a>
            <a href={site.repo} className="hidden min-h-11 items-center rounded-md px-3 text-sm font-medium text-muted hover:text-fg sm:flex" rel="noopener">
              Source
            </a>
            <a href="/app" className={`${btnCls} hidden sm:inline-flex`}>
              Get the app
            </a>
          </nav>
        </div>
      </header>
      {banner && (
        <div className="mx-auto w-full max-w-[1180px] px-5 sm:px-8">
          <InstallBanner className="mt-4" />
        </div>
      )}
      <main id="main" className="flex-1">
        {children}
      </main>
      <footer className="border-t border-line">
        <div className="mx-auto grid max-w-[1180px] gap-6 px-5 py-8 text-[13px] text-muted sm:grid-cols-[1fr_auto] sm:px-8">
          <div className="grid gap-2">
            <Wordmark />
            <p className="max-w-md leading-relaxed">
              A free, open-source messenger. No phone number, no ads, no trackers. Made by{" "}
              <a href={site.makerUrl} className="hover:text-fg">
                {site.maker}
              </a>
              .
            </p>
          </div>
          <nav aria-label="Footer" className="flex flex-wrap items-start gap-x-6 gap-y-2">
            <a href="/app" className="min-h-6 hover:text-fg">
              App
            </a>
            <a href="/download" className="min-h-6 hover:text-fg">
              Download
            </a>
            <a href={site.repo} className="min-h-6 hover:text-fg" rel="noopener">
              Source code
            </a>
            <a href={site.operators} className="min-h-6 hover:text-fg" rel="noopener">
              Run a server
            </a>
            <a href="/privacy" className="min-h-6 hover:text-fg">
              Privacy
            </a>
            <a href="/delete-account" className="min-h-6 hover:text-fg">
              Delete account
            </a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

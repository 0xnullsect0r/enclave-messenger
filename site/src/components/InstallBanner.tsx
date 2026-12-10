"use client";

import { useEffect, useState } from "react";
import { Icon } from "./ui";

const KEY = "enclave.installBanner.dismissed";

/**
 * "Get the Android app": a dismissible strip pointing at /app while the app is in Google Play's
 * closed test. Renders nothing until mounted (so no flash for someone who closed it, and no
 * inline script), and nothing on iPhones and iPads.
 */
export function InstallBanner({ className = "" }: { className?: string }) {
  const [show, setShow] = useState(false);
  useEffect(() => {
    const ios = /iPhone|iPad|iPod/.test(navigator.userAgent);
    let dismissed = false;
    try {
      dismissed = localStorage.getItem(KEY) === "1";
    } catch {}
    setShow(!ios && !dismissed);
  }, []);
  if (!show) return null;
  const close = () => {
    try {
      localStorage.setItem(KEY, "1");
    } catch {}
    setShow(false);
  };
  return (
    <div className={`flex items-center gap-3 rounded-md border border-line-strong bg-panel px-4 py-2.5 text-[14px] ${className}`}>
      <Icon name="phone" className="text-accent" />
      <a href="/app" className="min-w-0 flex-1 hover:underline">
        <strong className="font-semibold">Get the Android app</strong> <span className="text-muted">— join the test on Google Play</span>
      </a>
      <button type="button" onClick={close} aria-label="Close" className="grid size-9 place-items-center rounded-md text-muted hover:bg-panel-2 hover:text-fg">
        <Icon name="close" size={16} />
      </button>
    </div>
  );
}

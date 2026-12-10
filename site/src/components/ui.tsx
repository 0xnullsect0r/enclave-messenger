import type { ReactNode } from "react";

const PATHS: Record<string, ReactNode> = {
  "arrow-right": <path d="M5 12h14M13 6l6 6-6 6" />,
  download: <path d="M12 4v11m0 0l-4.5-4.5M12 15l4.5-4.5M5 19h14" />,
  external: <path d="M14 5h5v5M19 5l-8 8M17 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1h4" />,
  close: <path d="M6 6l12 12M18 6L6 18" />,
  phone: <path d="M8 3h8a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM11 18h2" />,
};

export function Icon({ name, size = 18, className = "" }: { name: keyof typeof PATHS | string; size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden className={`shrink-0 ${className}`}>
      {PATHS[name]}
    </svg>
  );
}

/** The mark, as the app icon draws it (design/icon/enclave.svg): a sealed letter in Pine. */
export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="64 64 896 896" aria-hidden>
      <defs>
        <clipPath id="enclave-card">
          <rect x="64" y="64" width="896" height="896" rx="200" />
        </clipPath>
      </defs>
      <g clipPath="url(#enclave-card)">
        <rect x="64" y="64" width="896" height="896" fill="#1D5646" />
        <path d="M 64 64 L 960 64 L 960 236 L 512 596 L 64 236 Z" fill="#327D66" />
      </g>
      <circle cx="512" cy="596" r="176" fill="#F6F3EC" />
      <circle cx="512" cy="596" r="122" fill="none" stroke="#D6CFC0" strokeWidth="20" />
    </svg>
  );
}

export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <span className={`flex items-center gap-2.5 ${className}`}>
      <Logo />
      <span className="font-display text-[17px] font-semibold tracking-[0.14em] text-fg">ENCLAVE</span>
    </span>
  );
}

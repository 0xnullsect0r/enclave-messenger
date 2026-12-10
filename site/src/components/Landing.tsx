import { site } from "@/lib/site";
import { PublicFrame } from "./PublicFrame";
import { btnCls, btnGhost } from "./styles";
import { Icon } from "./ui";

const STEPS = [
  {
    n: "01",
    t: "Install",
    d: "Android (a test on Google Play anyone can join, or the APK), iPhone through TestFlight, and Windows, macOS and Linux from the downloads page.",
  },
  {
    n: "02",
    t: "Make your account",
    d: "Pick a name to show. Your account is a set of keys made on your device: no phone number, no email, nothing to verify. Write down the recovery words.",
  },
  {
    n: "03",
    t: "Add people",
    d: "Scan each other's code, send a link, or look up a username if they chose one. Compare a few words in person and Enclave remembers you checked.",
  },
];

const FEATURES: { t: string; d: string }[] = [
  { t: "Chats and groups", d: "Replies, reactions, mentions and polls. Photos, videos, files up to 100 MB, voice notes and stickers." },
  { t: "Voice and video calls", d: "One-to-one and group calls, and screen sharing, end-to-end encrypted like everything else." },
  { t: "Post-quantum encryption", d: "Every conversation combines three independent key exchanges, two of them built to resist future quantum computers, from the first message." },
  { t: "Hides who you talk to", d: "The app reaches servers through Tor. Every message is the same size and cover traffic hides when you are talking." },
  { t: "Several devices", d: "Link a laptop or a second phone to the same account with a code. Each device has its own keys." },
  { t: "Disappearing messages", d: "Timers per conversation, view-once photos, an app lock, an emergency PIN and encrypted backups." },
];

/** "/": what Enclave is, plainly, and how to get it. */
export function Landing() {
  return (
    <PublicFrame banner>
      <section className="border-b border-line">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-10 px-5 pb-16 pt-14 sm:px-8 sm:pt-20 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] lg:pb-24">
          <div className="min-w-0">
            <p className="label">Free · Open source · Android, iPhone, desktop</p>
            <h1 className="mt-4 font-display text-[44px] font-semibold uppercase leading-[0.95] tracking-[-0.01em] text-balance sm:text-[68px] lg:text-[80px]">
              A messenger that hides who you talk to.
            </h1>
            <p className="mt-6 max-w-xl text-[17px] leading-relaxed text-muted">
              Enclave encrypts what you say, like other private messengers, and also hides who you say it to and when. No phone number, no email, no ads. Your
              account is a set of keys on your own device.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <a href="/app" className={`${btnCls} min-h-11 px-5 text-[15px]`}>
                Get the Android app
              </a>
              <a href="/download" className={`${btnGhost} min-h-11 px-5 text-[15px]`}>
                <Icon name="download" size={17} />
                Other platforms
              </a>
            </div>
            <p className="mt-4 text-[13px] text-muted">
              The Android app is in a test on Google Play that anyone can join. iPhone is on TestFlight; Windows, macOS and Linux are on the downloads page.
            </p>
          </div>

          {/* what the network sees: the one graphic on the page */}
          <figure className="self-end">
            <p className="label">What you send</p>
            <div className="mt-2 grid grid-cols-12 gap-1" aria-hidden>
              {[1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0].map((m, i) => (
                <span key={i} className={`h-10 rounded-[3px] ${m ? "bg-accent" : "border border-dashed border-line-strong"}`} />
              ))}
            </div>
            <p className="label mt-5">What the network sees</p>
            <div className="mt-2 grid grid-cols-12 gap-1" aria-hidden>
              {Array.from({ length: 12 }, (_, i) => (
                <span key={i} className="h-10 rounded-[3px] bg-panel-2" />
              ))}
            </div>
            <figcaption className="mt-5 grid gap-3 text-[14px]">
              <p className="flex items-baseline gap-3">
                <span aria-hidden className="size-2.5 shrink-0 rounded-[2px] bg-accent" />
                <span>
                  <strong className="font-semibold text-fg">Your messages</strong> <span className="text-muted">sealed, every one the same size</span>
                </span>
              </p>
              <p className="flex items-baseline gap-3">
                <span aria-hidden className="size-2.5 shrink-0 rounded-[2px] bg-panel-2 ring-1 ring-line-strong" />
                <span>
                  <strong className="font-semibold text-fg">Cover traffic</strong> <span className="text-muted">fills the gaps at a steady rate</span>
                </span>
              </p>
              <p className="text-[13px] leading-relaxed text-muted">
                Everything travels through Tor, so the server sees the Tor network, never your address, and can&apos;t tell when you are talking.
              </p>
            </figcaption>
          </figure>
        </div>
      </section>

      <section className="border-b border-line" aria-labelledby="how">
        <div className="mx-auto max-w-[1180px] px-5 py-16 sm:px-8 lg:py-20">
          <h2 id="how" className="label">
            How it works
          </h2>
          <ol className="mt-6 grid border-t border-line-strong md:grid-cols-3">
            {STEPS.map((s, i) => (
              <li key={s.n} className={`grid content-start gap-3 border-b border-line py-6 md:border-b-0 md:py-8 ${i > 0 ? "md:border-l md:pl-8" : ""} ${i < 2 ? "md:pr-8" : ""}`}>
                <span className="timing text-[15px] text-accent">{s.n}</span>
                <h3 className="text-[19px] font-semibold">{s.t}</h3>
                <p className="text-[14px] leading-relaxed text-muted">{s.d}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="border-b border-line" aria-labelledby="what">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-8 px-5 py-16 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)] lg:py-20">
          <div>
            <h2 id="what" className="text-[26px] font-semibold leading-tight">
              What you get
            </h2>
            <p className="mt-3 text-[14px] leading-relaxed text-muted">Everything people expect from a messenger. Free, with no paid tier.</p>
          </div>
          <dl className="grid gap-x-12 sm:grid-cols-2">
            {FEATURES.map((f) => (
              <div key={f.t} className="border-t border-line py-5">
                <dt className="text-[15px] font-semibold">{f.t}</dt>
                <dd className="mt-1.5 text-[14px] leading-relaxed text-muted">{f.d}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section className="border-b border-line" aria-labelledby="fine">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-8 px-5 py-16 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)] lg:py-20">
          <h2 id="fine" className="text-[26px] font-semibold leading-tight">
            The fine print, up front
          </h2>
          <ul className="grid gap-4 text-[14px] leading-relaxed text-muted [&_strong]:font-semibold [&_strong]:text-fg">
            <li>
              <strong>Not audited yet.</strong> Enclave is new and hasn&apos;t had an independent security audit. Until it has, don&apos;t rely on it to protect
              anyone&apos;s life or freedom.
            </li>
            <li>
              <strong>Tor takes a moment.</strong> The first connection can take from a few seconds to a minute or two. On a network that blocks Tor, built-in
              bridges are one tap away.
            </li>
            <li>
              <strong>Servers you don&apos;t have to trust.</strong> Independent operators run them. They store only sealed messages they can&apos;t open, and every
              key change goes into a public log other operators watch. See the{" "}
              <a href="/privacy" className="font-medium text-accent hover:underline">
                privacy notice
              </a>
              .
            </li>
            <li>
              <strong>Run your own.</strong> The apps and the server are open source; anyone can{" "}
              <a href={site.operators} className="font-medium text-accent hover:underline" rel="noopener">
                run a server
              </a>{" "}
              or read every line in the{" "}
              <a href={site.repo} className="font-medium text-accent hover:underline" rel="noopener">
                GitHub repository
              </a>
              .
            </li>
          </ul>
        </div>
      </section>

      <section aria-labelledby="start">
        <div className="mx-auto flex max-w-[1180px] flex-wrap items-end justify-between gap-6 px-5 py-16 sm:px-8 lg:py-20">
          <h2 id="start" className="font-display text-[34px] font-semibold uppercase leading-none sm:text-[44px]">
            Say it. Leave no trail.
          </h2>
          <div className="flex flex-wrap gap-3">
            <a href="/app" className={`${btnCls} min-h-11 px-5 text-[15px]`}>
              Get the Android app
            </a>
            <a href="/download" className={`${btnGhost} min-h-11 px-5 text-[15px]`}>
              Other platforms
            </a>
          </div>
        </div>
      </section>

      {/* phones: the one main action stays in reach */}
      <div className="sticky bottom-0 z-20 border-t border-line bg-bg/95 px-5 py-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] backdrop-blur sm:hidden">
        <a href="/app" className={`${btnCls} min-h-11 w-full text-[15px]`}>
          Get the app
        </a>
      </div>
    </PublicFrame>
  );
}

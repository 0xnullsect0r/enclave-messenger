import type { Metadata } from "next";
import type { ReactNode } from "react";
import { PublicFrame } from "@/components/PublicFrame";
import { btnCls, btnGhost } from "@/components/styles";
import { Icon } from "@/components/ui";
import { play, site, testflight } from "@/lib/site";

export const metadata: Metadata = {
  title: "Get the Enclave app",
  description: "The Enclave Android app is in a closed test on Google Play that anyone can join in three steps, or install the APK directly.",
};

const STEPS: { n: string; t: string; d: ReactNode; href: string; cta: string }[] = [
  {
    n: "01",
    t: "Join the testers group",
    d: (
      <>
        Open the Enclave testers group on Google Groups and press <strong className="font-semibold text-fg">Join group</strong>. Use the Google account that is
        signed in on your phone&apos;s Play Store. The group is only the list of testers: nobody posts in it.
      </>
    ),
    href: play.testersGroup,
    cta: "Open the testers group",
  },
  {
    n: "02",
    t: "Become a tester",
    d: (
      <>
        On Google Play&apos;s testing page, press <strong className="font-semibold text-fg">Become a tester</strong>. It can take a few minutes after joining the
        group before Google lets you in: if it says the app isn&apos;t available, wait a little and try again.
      </>
    ),
    href: play.optIn,
    cta: "Become a tester",
  },
  {
    n: "03",
    t: "Install from Google Play",
    d: <>Install Enclave from its Play Store page like any other app. It updates through Google Play from then on.</>,
    href: play.listing,
    cta: "Open in Google Play",
  },
];

const FAQ: { q: string; a: ReactNode }[] = [
  {
    q: "Why a closed test?",
    a: (
      <>
        Google requires a new developer&apos;s app to be tested by at least 12 people for 14 days before it can be released publicly on Google Play. Joining
        helps get Enclave there. If you can, keep the app installed for 14 days and send a message or two.
      </>
    ),
  },
  { q: "Does it cost anything?", a: <>No. The app is free, with every feature, and there are no ads.</> },
  {
    q: "Do I need an account, a phone number or an email?",
    a: <>No. You make your account in the app; it is a set of keys on your phone. Joining the test uses your Google account, but Enclave never sees it.</>,
  },
  {
    q: "Does Google see my messages?",
    a: (
      <>
        No. Google sees that you installed the app, as for any Play app. Your messages, contacts and calls are end-to-end encrypted and go through Tor; see
        the{" "}
        <a href="/privacy" className="font-medium text-accent hover:underline">
          privacy notice
        </a>
        .
      </>
    ),
  },
  {
    q: "It says “Connecting” for a while.",
    a: (
      <>
        The first connection through Tor can take a minute or two. If your network blocks Tor (some schools, workplaces and countries do), tap <strong className="font-semibold text-fg">Use a bridge</strong> on the home screen,
        or pick one in Settings → Tor bridges.
      </>
    ),
  },
  {
    q: "Is there an iPhone app?",
    a: testflight ? (
      <>
        Yes, as a beta on{" "}
        <a href={testflight} className="font-medium text-accent hover:underline" rel="noopener">
          TestFlight
        </a>
        .
      </>
    ) : (
      <>
        Yes, as a beta on TestFlight. Invitations are by request for now:{" "}
        <a href={site.issues} className="font-medium text-accent hover:underline" rel="noopener">
          ask on GitHub
        </a>
        .
      </>
    ),
  },
  {
    q: "Found a bug?",
    a: (
      <>
        Tell us in Google Play&apos;s test feedback, or open an issue on{" "}
        <a href={site.issues} className="font-medium text-accent hover:underline" rel="noopener">
          GitHub
        </a>
        . Security problems go privately: see the{" "}
        <a href={site.security} className="font-medium text-accent hover:underline" rel="noopener">
          security policy
        </a>
        .
      </>
    ),
  },
];

/** /app: how to get the Android app while it is in Google Play's closed test. */
export default function AppPage() {
  return (
    <PublicFrame>
      <section className="border-b border-line">
        <div className="mx-auto max-w-[1180px] px-5 pb-12 pt-14 sm:px-8 sm:pt-20">
          <p className="label">Android · Beta on Google Play</p>
          <h1 className="mt-4 max-w-3xl font-display text-[40px] font-semibold uppercase leading-[0.95] tracking-[-0.01em] text-balance sm:text-[60px]">
            Get the Enclave app
          </h1>
          <p className="mt-6 max-w-2xl text-[17px] leading-relaxed text-muted">
            The Enclave Android app is in a closed test on Google Play. Anyone can join: it takes three steps and a couple of minutes, and you get the same app and
            updates as everyone else.
          </p>
        </div>
      </section>

      <section className="border-b border-line" aria-labelledby="steps">
        <div className="mx-auto max-w-[1180px] px-5 py-14 sm:px-8 lg:py-16">
          <h2 id="steps" className="label">
            Three steps
          </h2>
          <ol className="mt-6 grid border-t border-line-strong md:grid-cols-3">
            {STEPS.map((s, i) => (
              <li key={s.n} className={`grid content-start gap-3 border-b border-line py-6 md:border-b-0 md:py-8 ${i > 0 ? "md:border-l md:pl-8" : ""} ${i < 2 ? "md:pr-8" : ""}`}>
                <span className="timing text-[15px] text-accent">{s.n}</span>
                <h3 className="text-[19px] font-semibold">{s.t}</h3>
                <p className="text-[14px] leading-relaxed text-muted">{s.d}</p>
                <a href={s.href} className={`${i === 0 ? btnCls : btnGhost} mt-2 min-h-11 justify-self-start px-5 text-[15px]`} rel="noopener">
                  {s.cta}
                  <Icon name="arrow-right" size={16} />
                </a>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="border-b border-line" aria-labelledby="apk">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-6 px-5 py-14 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)] lg:py-16">
          <h2 id="apk" className="text-[26px] font-semibold leading-tight">
            Or install the APK directly
          </h2>
          <div className="grid content-start gap-4 text-[14px] leading-relaxed text-muted">
            <p>
              No Google Play needed: download the APK from the downloads page and open it on your phone (Android asks you to allow installs from your browser).
              Android 9 or later. Every file is checksummed and signed by the project&apos;s release workflow.
            </p>
            <p>
              If you switch between the APK and the Google Play version later, Android may ask you to uninstall the other one first. Your account lives on
              your phone, so have your recovery words written down before you uninstall.
            </p>
            <a href="/download#android" className={`${btnGhost} min-h-11 justify-self-start px-5 text-[15px]`}>
              <Icon name="download" size={17} />
              Download the APK
            </a>
          </div>
        </div>
      </section>

      <section aria-labelledby="faq">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-8 px-5 py-14 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)] lg:py-16">
          <h2 id="faq" className="text-[26px] font-semibold leading-tight">
            Questions
          </h2>
          <dl className="grid">
            {FAQ.map((f) => (
              <div key={f.q} className="border-t border-line py-5">
                <dt className="text-[15px] font-semibold">{f.q}</dt>
                <dd className="mt-1.5 text-[14px] leading-relaxed text-muted">{f.a}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>
    </PublicFrame>
  );
}

import type { Metadata } from "next";
import { PublicFrame } from "@/components/PublicFrame";
import { btnCls, btnGhost } from "@/components/styles";
import { Icon } from "@/components/ui";
import { group, latest, megabytes } from "@/lib/releases";
import { site } from "@/lib/site";

export const metadata: Metadata = {
  title: "Download",
  description: "Enclave for Android, Windows, macOS and Linux, from the latest signed release.",
};

/** /download: every platform's files from the latest GitHub release. */
export default async function DownloadPage() {
  const release = await latest();
  const platforms = release ? group(release.assets) : [];
  const version = release?.tag_name.replace(/^v/, "");
  return (
    <PublicFrame>
      <section className="border-b border-line">
        <div className="mx-auto max-w-[1180px] px-5 pb-12 pt-14 sm:px-8 sm:pt-20">
          <p className="label">{version ? `Version ${version}` : "Latest release"}</p>
          <h1 className="mt-4 font-display text-[40px] font-semibold uppercase leading-[0.95] tracking-[-0.01em] sm:text-[60px]">Download Enclave</h1>
          <p className="mt-6 max-w-2xl text-[17px] leading-relaxed text-muted">
            Every file comes from the project&apos;s release workflow on GitHub, with checksums signed through Sigstore. On Android, the{" "}
            <a href="/app" className="font-medium text-accent hover:underline">
              Google Play test
            </a>{" "}
            keeps the app updated for you.
          </p>
        </div>
      </section>

      {release ? (
        platforms.map((p) => (
          <section key={p.id} id={p.id} className="scroll-mt-4 border-b border-line" aria-labelledby={`${p.id}-h`}>
            <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-5 px-5 py-12 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)]">
              <div>
                <h2 id={`${p.id}-h`} className="text-[26px] font-semibold leading-tight">
                  {p.name}
                </h2>
                <p className="mt-2 text-[13px] leading-relaxed text-muted">{p.needs}.</p>
              </div>
              <ul className="grid content-start gap-x-8 sm:grid-cols-2">
                {p.id === "android" && (
                  <li className="border-t border-line py-4 sm:col-span-2">
                    <a href="/app" className={`${btnCls} min-h-11 px-5 text-[15px]`}>
                      Get it on Google Play (beta)
                      <Icon name="arrow-right" size={16} />
                    </a>
                  </li>
                )}
                {p.files.map((f) => (
                  <li key={f.name} className="border-t border-line py-4">
                    <a href={f.url} className="group flex items-start gap-3" rel="noopener">
                      <Icon name="download" className="mt-0.5 text-accent" />
                      <span className="grid">
                        <span className="text-[15px] font-semibold group-hover:underline">{f.label}</span>
                        <span className="text-[13px] text-muted">
                          {f.note ? `${f.note} · ` : ""}
                          {megabytes(f.size)}
                        </span>
                      </span>
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          </section>
        ))
      ) : (
        <section className="border-b border-line">
          <div className="mx-auto max-w-[1180px] px-5 py-12 sm:px-8">
            <p className="text-[15px] text-muted">The list of files couldn&apos;t be loaded just now. They are all on GitHub:</p>
            <a href={site.releases} className={`${btnCls} mt-5 min-h-11 px-5 text-[15px]`} rel="noopener">
              Open the latest release
              <Icon name="external" size={16} />
            </a>
          </div>
        </section>
      )}

      <section className="border-b border-line" aria-labelledby="ios">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-4 px-5 py-12 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)]">
          <h2 id="ios" className="text-[26px] font-semibold leading-tight">
            iPhone and iPad
          </h2>
          <p className="text-[14px] leading-relaxed text-muted">
            A beta on TestFlight until Enclave is on the App Store; see{" "}
            <a href="/app" className="font-medium text-accent hover:underline">
              Get the app
            </a>
            . iOS 16 or later.
          </p>
        </div>
      </section>

      <section aria-labelledby="verify">
        <div className="mx-auto grid max-w-[1180px] gap-x-16 gap-y-4 px-5 py-12 sm:px-8 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)]">
          <h2 id="verify" className="text-[26px] font-semibold leading-tight">
            Check what you downloaded
          </h2>
          <div className="grid gap-4 text-[14px] leading-relaxed text-muted">
            <p>
              <code>SHA256SUMS</code> lists every file of the release, and its Sigstore bundle proves it was made by the repository&apos;s release workflow. The
              commands are in the{" "}
              <a href={`${site.repo}#check-what-you-downloaded`} className="font-medium text-accent hover:underline" rel="noopener">
                README
              </a>
              .
            </p>
            <a href={release?.html_url ?? site.releases} className={`${btnGhost} min-h-11 justify-self-start px-5 text-[15px]`} rel="noopener">
              All files on GitHub
              <Icon name="external" size={16} />
            </a>
          </div>
        </div>
      </section>
    </PublicFrame>
  );
}

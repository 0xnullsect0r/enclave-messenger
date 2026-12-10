import { PublicFrame } from "@/components/PublicFrame";
import { btnCls } from "@/components/styles";

export default function NotFound() {
  return (
    <PublicFrame>
      <section className="mx-auto max-w-[1180px] px-5 py-20 sm:px-8">
        <p className="label">404</p>
        <h1 className="mt-3 font-display text-[40px] font-semibold uppercase leading-none">Nothing here</h1>
        <p className="mt-4 text-[15px] text-muted">That page doesn&apos;t exist.</p>
        <a href="/" className={`${btnCls} mt-8 min-h-11 px-5 text-[15px]`}>
          Enclave home
        </a>
      </section>
    </PublicFrame>
  );
}

# Enclave's website (`site/`)

Public pages for Enclave, in the design of Lapboard's public pages (layout, type, buttons) with
Enclave's own dark palette (`design/tokens.toml`). Next.js 16, React 19, Tailwind 4, no database,
no secrets, no volumes.

| Page | What |
| --- | --- |
| `/` | What Enclave is, how to start, what you get, the fine print (not audited yet) |
| `/app` | The Google Play closed test in three steps (testers group → opt in → install), the APK, FAQ |
| `/download` | Every platform's files from GitHub's latest release (fetched on the server, kept 10 min) |
| `/privacy` | `PRIVACY.md` as a page (a test keeps the date and sections in step) |
| `/delete-account` | Google Play's "Delete account URL": how to delete, what goes, what stays, `#data` |
| `/healthz` | `ok`, for the container's health check |

Links and the closed test's URLs are in `src/lib/site.ts`; the closed test itself is
`docs/closed-test.md`.

## Not a stack of its own

It is built to sit in aricummings.com's single compose stack the way `apps/perimeter-web` does:
one more read-only container on the private network, behind the API's edge, which forwards this
site's origin with `x-site-surface: enclave` (`src/proxy.ts` 404s any other surface and the staff
paths, and sets a nonce CSP). The integration (origin, edge surface, admin page) is the planner's
to define; nothing here assumes more than the above. The one outside call is the download page's
`https://api.github.com`, so the container needs egress to it (without it the page links to the
releases page instead).

```sh
bun install && bun run dev        # http://localhost:8330
bun run test && bun run typecheck && bun run build
docker build -t enclave-web .     # node server.js on :3000
```

## Moving

Per Ari's unification plan (aricummings.com `docs/unification.md`), this site is being ported
into aricummings.com's `apps/projects-web` as the `enclave` tenant, restyled to the shared design
system (the Lapboard look and Fira faces here don't carry over). The copy and the page set carry
over, and the signup form moves to the shared tester system at `/test`. Don't style or deploy
this copy; once the port ships, this folder is removed.

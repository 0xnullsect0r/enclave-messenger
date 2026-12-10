import type { NextConfig } from "next";

// Enclave's site. Shaped like aricummings.com's apps/perimeter-web so it can sit in that stack
// as one more container (behind the API's edge on an "enclave" surface); nothing here needs a
// database, a secret or a volume. The download page reads GitHub's latest release on the server.
const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  images: { unoptimized: true },
  skipTrailingSlashRedirect: true,
  outputFileTracingRoot: __dirname,
  turbopack: { root: __dirname },
};

export default nextConfig;

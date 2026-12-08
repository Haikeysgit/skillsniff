import type { NextConfig } from "next";

const engine = ["./bin/**"];

const nextConfig: NextConfig = {
  devIndicators: false,
  // Ship the skillsniff binary with every server route that scans.
  outputFileTracingIncludes: {
    "/api/scan": engine,
    "/r/[...slug]": engine,
    "/badge/[...slug]": engine,
  },
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "X-Frame-Options", value: "DENY" },
        ],
      },
    ];
  },
};

export default nextConfig;

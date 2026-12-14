import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // No "X-Powered-By: Next.js" banner (phase 8 deploy headers).
  poweredByHeader: false,
  // Let the phone reach the dev server through a Cloudflare quick tunnel (docs/setup.md).
  allowedDevOrigins: ["*.trycloudflare.com"],
  // No framing, also without Caddy (dev, `npm start`, the tunnel): /wallet?reset=demo and the
  // other wallet buttons must not be clickjackable.
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Content-Security-Policy", value: "frame-ancestors 'none'" },
        ],
      },
    ];
  },
};

export default nextConfig;

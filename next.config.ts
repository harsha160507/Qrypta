import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // No "X-Powered-By: Next.js" banner (phase 8 deploy headers).
  poweredByHeader: false,
  // Let the phone reach the dev server through a Cloudflare quick tunnel (docs/setup.md).
  allowedDevOrigins: ["*.trycloudflare.com"],
};

export default nextConfig;

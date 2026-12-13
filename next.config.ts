import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // Let the phone reach the dev server through a Cloudflare quick tunnel (docs/setup.md).
  allowedDevOrigins: ["*.trycloudflare.com"],
};

export default nextConfig;

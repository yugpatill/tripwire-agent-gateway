import type { NextConfig } from "next";

// NEXT_PUBLIC_DEMO=1 builds the static, gateway-free demo (GitHub Pages): a
// static export under NEXT_PUBLIC_BASE_PATH, answered from public/demo.
const demo = process.env.NEXT_PUBLIC_DEMO === "1";
const basePath = (process.env.NEXT_PUBLIC_BASE_PATH ?? "").replace(/\/$/, "");

const nextConfig: NextConfig = {
  ...(demo && {
    output: "export" as const,
    basePath: basePath || undefined,
    trailingSlash: true,
    images: { unoptimized: true },
  }),
  // Cache Components implies PPR, which a static export cannot use.
  cacheComponents: !demo,
  // Not supported by a static export (the demo build).
  partialPrefetching: !demo,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;

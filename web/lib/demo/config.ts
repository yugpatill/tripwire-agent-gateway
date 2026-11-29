/**
 * Demo mode: a static build (GitHub Pages) with no gateway behind it. Chosen at
 * build time with NEXT_PUBLIC_DEMO=1; NEXT_PUBLIC_BASE_PATH is the site's path
 * prefix (the same value next.config.ts uses as basePath).
 */
export const DEMO = process.env.NEXT_PUBLIC_DEMO === "1";
export const BASE_PATH = (process.env.NEXT_PUBLIC_BASE_PATH ?? "").replace(/\/$/, "");

/** URL of a file in the recorded snapshot (public/demo). */
export const demoAsset = (path: string) => `${BASE_PATH}/demo/${path}`;

export const REPO_URL = "https://github.com/yugpatill/tripwire-agent-gateway";
export const QUICKSTART_URL = `${REPO_URL}#quickstart`;
export const LIVE_NOTE = "Live runs need the self-hosted gateway, see Quickstart.";
export const READ_ONLY_NOTE = "Recorded demo, read-only";

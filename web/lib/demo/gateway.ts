/**
 * A recorded gateway in the browser, for the static demo. The typed API client
 * calls this instead of `fetch` when DEMO is set; it answers the gateway's read
 * endpoints from the snapshot in public/demo (exported by
 * gateway/scripts/export_demo_snapshot.py as the read-only demo account) and
 * refuses every write with a 403, like the real read-only account.
 *
 * Timestamps are shifted so the newest recorded event reads as a minute ago,
 * keeping relative times, chart windows and the pending approval's countdown
 * meaningful; the "Recorded demo" badge says the data is not live.
 */
import { DEMO, demoAsset, LIVE_NOTE, READ_ONLY_NOTE } from "./config";

interface Meta {
  exported_at: string;
  newest_event_at: string | null;
}

type Json = unknown;

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const cache = new Map<string, Promise<Json>>();
let offsetMs: Promise<number> | null = null;

async function raw(path: string): Promise<Json> {
  let p = cache.get(path);
  if (!p) {
    p = fetch(demoAsset(path)).then((r) => {
      if (!r.ok) throw new Response(null, { status: 404 });
      return r.json() as Promise<Json>;
    });
    cache.set(path, p);
    p.catch(() => cache.delete(path));
  }
  return p;
}

function offset(): Promise<number> {
  offsetMs ??= (raw("meta.json") as Promise<Meta>).then((m) =>
    m.newest_event_at ? Date.now() - 60_000 - new Date(m.newest_event_at).getTime() : 0,
  );
  return offsetMs;
}

/** Deep copy with every ISO timestamp moved by `ms`. */
export function shiftTimes<T>(value: T, ms: number): T {
  if (typeof value === "string") {
    return (ISO.test(value) ? new Date(new Date(value).getTime() + ms).toISOString() : value) as T;
  }
  if (Array.isArray(value)) return value.map((v) => shiftTimes(v, ms)) as T;
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shiftTimes(v, ms)])) as T;
  }
  return value;
}

/** A console file with recorded times moved to the present. */
async function data<T = Json>(path: string): Promise<T> {
  const [d, ms] = await Promise.all([raw(path), offset()]);
  return shiftTimes(d as T, ms);
}

const json = (body: Json, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const refuse = (detail: string, status = 403) => json({ detail }, status);

interface EventRow {
  kind: string;
  enforced_action: string;
  tool: string;
  rule_id: string | null;
  session_id: string;
  created_at: string;
}

async function events(q: URLSearchParams): Promise<Json> {
  const all = await data<EventRow[]>("console/events.json");
  const limit = Math.min(Number(q.get("limit") ?? 50), 200);
  const tool = q.get("tool")?.toLowerCase();
  const before = q.get("before") ? new Date(q.get("before")!).getTime() : null;
  const rows = all
    .filter(
      (e) =>
        (!q.get("kind") || e.kind === q.get("kind")) &&
        (!q.get("action") || e.enforced_action === q.get("action")) &&
        (!tool || e.tool.toLowerCase().includes(tool)) &&
        (!q.get("rule_id") || e.rule_id === q.get("rule_id")) &&
        (!q.get("session_id") || e.session_id === q.get("session_id")) &&
        (before === null || new Date(e.created_at).getTime() < before),
    )
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
  const page = rows.slice(0, limit);
  return { items: page, next_before: rows.length > limit ? page[page.length - 1].created_at : null };
}

/**
 * The recorded summary, with the per-hour series and totals recounted from the
 * shifted events (the shift is not a whole number of hours, so the recorded hour
 * buckets would no longer line up with the chart's).
 */
async function summary(hours: number): Promise<Json> {
  const h = [24, 168, 720].includes(hours) ? hours : 168;
  const [rec, all] = await Promise.all([
    data<Record<string, Json>>(`console/summary-${h}.json`),
    data<EventRow[]>("console/events.json"),
  ]);
  const since = Date.now() - h * 3_600_000;
  const inWindow = all.filter((e) => new Date(e.created_at).getTime() >= since);
  const buckets = new Map<number, Record<string, number>>();
  const totals: Record<string, number> = {};
  for (const e of inWindow) {
    const d = new Date(e.created_at);
    d.setUTCMinutes(0, 0, 0);
    const b = buckets.get(d.getTime()) ?? {};
    b[e.enforced_action] = (b[e.enforced_action] ?? 0) + 1;
    buckets.set(d.getTime(), b);
    totals[e.enforced_action] = (totals[e.enforced_action] ?? 0) + 1;
  }
  const series = [...buckets.entries()]
    .sort(([a], [b]) => a - b)
    .map(([t, counts]) => ({ hour: new Date(t).toISOString(), ...counts }));
  return { ...rec, series, totals };
}

async function route(method: string, path: string, q: URLSearchParams, body: string): Promise<Response> {
  const m = (re: RegExp) => path.match(re);
  let hit: RegExpMatchArray | null;

  if (method === "GET") {
    if (path === "/v1/auth/me") return json({ username: "recorded demo", role: "readonly", can_write: false });
    if (path === "/v1/metrics/summary") return json(await summary(Number(q.get("hours") ?? 168)));
    if (path === "/v1/events") return json(await events(q));
    if (path === "/v1/sessions") {
      const all = await data<Json[]>("console/sessions.json");
      return json(all.slice(0, Number(q.get("limit") ?? 50)));
    }
    if ((hit = m(/^\/v1\/sessions\/([0-9a-f-]{36})\/trace$/))) {
      return json(await data(`console/traces/${hit[1]}.json`));
    }
    if (path === "/v1/approvals") {
      const all = await data<{ status: string }[]>("console/approvals.json");
      const status = q.get("status");
      return json(all.filter((a) => !status || a.status === status).slice(0, Number(q.get("limit") ?? 100)));
    }
    if (path === "/v1/tools") return json(await data("console/tools.json"));
    if (path === "/v1/policies/active") return json(await data("console/policy-active.json"));
    if (path === "/v1/policies/schema") return json(await raw("console/policy-schema.json"));
    if (path === "/v1/policies/mode") return json(await data("console/policy-mode.json"));
    if (path === "/v1/evals") return json(await data("console/evals.json"));
    if (path === "/v1/playground/scenarios") return json(await raw("playground/scenarios.json"));
    if ((hit = m(/^\/v1\/playground\/runs\/(replay-[a-z_]+(?:-scripted|-live)?)$/))) {
      return json(await raw(`playground/runs/${hit[1]}.json`));
    }
    return refuse("Not part of the recorded demo", 404);
  }

  if (method === "POST" && path === "/v1/policies/test") {
    // The test table as recorded, for the recorded policy only.
    const active = await data<{ yaml: string }>("console/policy-active.json");
    const sent = (JSON.parse(body || "{}") as { yaml?: string }).yaml;
    if (sent !== active.yaml) {
      return refuse("Testing an edited policy needs the self-hosted gateway. The recorded demo can only replay the test of the recorded policy.");
    }
    return json(await data("console/policy-test.json"));
  }
  if (method === "POST" && path === "/v1/playground/run") return refuse(LIVE_NOTE);
  if (method === "POST" && path === "/v1/auth/logout") return new Response(null, { status: 204 });
  return refuse(`${READ_ONLY_NOTE}: nothing can be changed here.`);
}

/** Drop-in `fetch` for the typed client: answers from the recorded snapshot. */
export async function demoFetch(input: Request): Promise<Response> {
  const url = new URL(input.url);
  const body = input.method === "GET" ? "" : await input.text();
  try {
    return await route(input.method, url.pathname, url.searchParams, body);
  } catch (e) {
    if (e instanceof Response) return refuse("Not part of the recorded demo", e.status);
    return refuse("The recorded demo data could not be loaded", 500);
  }
}

/** A recorded playground run (for the in-browser replay player). */
export async function demoRun(runId: string): Promise<Json> {
  return raw(`playground/runs/${runId}.json`);
}

export { DEMO };

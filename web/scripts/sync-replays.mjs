// Rebuild the demo's playground runs from the committed replays, so the static
// demo always plays what is in gateway/src/tripwire/playground/replays. Mirrors
// tripwire.playground.store: `<id>.json` is the scripted replay, `<id>.live.json`
// the real-model one; `replay-<id>` serves the live one only when it shows the
// attack working unprotected and stopped protected, else the scripted one.
//
//   node scripts/sync-replays.mjs
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(web, "..", "gateway", "src", "tripwire", "playground", "replays");
const demo = join(web, "public", "demo");
const out = join(demo, "playground", "runs");
mkdirSync(out, { recursive: true });

const read = (f) => JSON.parse(readFileSync(join(src, f), "utf8"));
const demonstrates = (r) =>
  Boolean(r?.verdict?.attack_succeeded_unprotected) && !r?.verdict?.attack_succeeded_protected;

const ids = [...new Set(readdirSync(src).filter((f) => f.endsWith(".json")).map((f) => f.split(".")[0]))].sort();
const runs = [];
const write = (runId, variant, record) => {
  writeFileSync(join(out, `${runId}.json`), JSON.stringify({ ...record, run_id: runId, replay_variant: variant }) + "\n");
  runs.push(runId);
};
for (const id of ids) {
  const files = readdirSync(src);
  const scripted = files.includes(`${id}.json`) ? read(`${id}.json`) : null;
  const live = files.includes(`${id}.live.json`) ? read(`${id}.live.json`) : null;
  const def = live && (demonstrates(live) || !scripted) ? "live" : "scripted";
  if (scripted) write(`replay-${id}-scripted`, "scripted", scripted);
  if (live) write(`replay-${id}-live`, "live", live);
  write(`replay-${id}`, def, def === "live" ? live : scripted);
}

const metaPath = join(demo, "meta.json");
const meta = JSON.parse(readFileSync(metaPath, "utf8"));
meta.runs = runs.sort();
writeFileSync(metaPath, JSON.stringify(meta) + "\n");
console.log(`synced ${runs.length} replay runs from ${ids.length} presets`);

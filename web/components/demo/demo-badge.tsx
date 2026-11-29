import { History } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { DEMO } from "@/lib/demo/config";

/** "Recorded demo" marker, shown on every page of the static demo build. */
export function DemoBadge({ className }: { className?: string }) {
  if (!DEMO) return null;
  return (
    <Badge
      variant="outline"
      className={`border-amber-500/60 text-amber-600 dark:text-amber-400 ${className ?? ""}`}
      title="Recorded runs and a read-only snapshot of a seeded gateway. Live runs need the self-hosted gateway."
    >
      <History aria-hidden className="hidden sm:inline" />
      <span className="sm:hidden">Recorded</span>
      <span className="hidden sm:inline">Recorded demo</span>
    </Badge>
  );
}

/** One line explaining what the hosted demo is, with a link to the Quickstart. */
export function DemoNote({ children }: { children?: React.ReactNode }) {
  if (!DEMO) return null;
  return (
    <p className="text-muted-foreground rounded-md border border-dashed px-3 py-2 text-sm">
      {children ?? "This hosted demo plays recorded runs."}{" "}
      Live runs need the self-hosted gateway, see{" "}
      <a className="underline underline-offset-2" href="https://github.com/yugpatill/tripwire-agent-gateway#quickstart">
        Quickstart
      </a>
      .
    </p>
  );
}

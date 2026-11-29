import Link from "next/link";

import { ShieldCheck } from "lucide-react";

import { DemoBadge } from "@/components/demo/demo-badge";

export function SiteHeader() {
  return (
    <header className="border-b">
      <nav className="mx-auto flex h-14 w-full max-w-7xl items-center gap-4 px-4 sm:gap-6 md:px-6" aria-label="Main">
        <Link href="/" className="flex items-center gap-2 font-semibold">
          <ShieldCheck className="size-5 text-green-500" aria-hidden />
          Tripwire
        </Link>
        <DemoBadge className="-ml-3 sm:ml-0" />
        <div className="text-muted-foreground ml-auto flex items-center gap-3 text-sm sm:gap-5">
          <Link href="/#scenarios" className="hover:text-foreground hidden sm:inline">
            Playground
          </Link>
          <a href="https://github.com/yugpatill/tripwire-agent-gateway" className="hover:text-foreground">
            GitHub
          </a>
          <Link href="/console" prefetch={false} className="hover:text-foreground">
            Console
          </Link>
        </div>
      </nav>
    </header>
  );
}

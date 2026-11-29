"use client";

import { usePathname, useRouter } from "next/navigation";
import { Eye, LogOut } from "lucide-react";
import { createContext, Suspense, useContext, useEffect } from "react";

import { DemoBadge } from "@/components/demo/demo-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { type Me, useLogout, useMe } from "@/lib/console/auth";
import { DEMO } from "@/lib/demo/config";

const MeContext = createContext<Me | null>(null);

/** The signed-in user, or null while loading / when not signed in. Gate queries on it. */
export function useConsoleUser(): Me | null {
  return useContext(MeContext);
}

/**
 * Sends visitors who are not signed in to /login. It always renders its
 * children (so the console route stays instantly navigable); pages wait for a
 * user before fetching. The API enforces access either way.
 */
export function ConsoleGate({ children }: { children: React.ReactNode }) {
  const { data: me, isLoading } = useMe();
  return (
    <MeContext.Provider value={me ?? null}>
      {/* The current path is request data: read it inside Suspense. */}
      {!DEMO && (
        <Suspense fallback={null}>
          <LoginRedirect signedOut={!isLoading && me === null} />
        </Suspense>
      )}
      {children}
    </MeContext.Provider>
  );
}

function LoginRedirect({ signedOut }: { signedOut: boolean }) {
  const router = useRouter();
  const pathname = usePathname();
  useEffect(() => {
    if (signedOut) router.replace(`/login?next=${encodeURIComponent(pathname)}`);
  }, [signedOut, pathname, router]);
  return null;
}

export function UserMenu() {
  const me = useConsoleUser();
  const logout = useLogout();
  const router = useRouter();
  if (DEMO) {
    return (
      <div className="ml-auto flex items-center gap-2 text-sm">
        <DemoBadge />
        <Badge variant="outline" title="Nothing can be changed in the recorded demo">
          <Eye aria-hidden /> Read-only
        </Badge>
      </div>
    );
  }
  if (!me) return <div className="ml-auto" />;
  return (
    <div className="ml-auto flex items-center gap-2 text-sm">
      {!me.can_write && (
        <Badge variant="outline" title="The demo account can look but not change anything">
          <Eye aria-hidden /> Read-only
        </Badge>
      )}
      <span className="text-muted-foreground hidden sm:inline">{me.username}</span>
      <Button
        variant="ghost"
        size="sm"
        onClick={async () => {
          await logout();
          router.replace("/login");
        }}
      >
        <LogOut aria-hidden /> Sign out
      </Button>
    </div>
  );
}

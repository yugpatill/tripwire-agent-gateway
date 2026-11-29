import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";

import { SiteHeader } from "@/components/site-header";
import { DEMO } from "@/lib/demo/config";

import { LoginForm } from "./login-form";

export const metadata: Metadata = { title: "Sign in · Tripwire" };

export default function LoginPage() {
  return (
    <>
      <SiteHeader />
      <main className="flex flex-1 items-start justify-center px-4 py-16">
        {DEMO ? (
          <p className="text-muted-foreground max-w-md text-center text-sm">
            The recorded demo needs no sign-in.{" "}
            <Link href="/console" className="text-foreground underline underline-offset-2">
              Open the console
            </Link>
            .
          </p>
        ) : (
          <Suspense>
            <LoginForm />
          </Suspense>
        )}
      </main>
    </>
  );
}

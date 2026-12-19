"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { useEffect } from "react"
import { FlaskConical, LayoutDashboard, RotateCcw, ShieldAlert, ShieldCheck, Siren } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import { useDemo } from "@/lib/store"
import { AboutDialog } from "./about-dialog"
import { EventDrawer } from "./event-drawer"

const NAV = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/incidents", label: "Incidents", icon: Siren },
  { href: "/response", label: "Response Center", icon: ShieldCheck },
]

function StreamRunner() {
  const streaming = useDemo((s) => s.streaming)
  const speed = useDemo((s) => s.speed)
  const tick = useDemo((s) => s.tick)
  useEffect(() => {
    void useDemo.persist.rehydrate()
  }, [])
  useEffect(() => {
    if (!streaming) return
    const id = window.setInterval(tick, 1000 / speed)
    return () => window.clearInterval(id)
  }, [streaming, speed, tick])
  return null
}

function useNavCounts() {
  const openIncidents = useDemo((s) => s.incidents.filter((i) => i.status !== "Resolved").length)
  const pending = useDemo((s) => s.actions.filter((a) => a.status === "Pending").length)
  return { "/incidents": openIncidents, "/response": pending } as Record<string, number>
}

function NavLinks({ compact }: { compact?: boolean }) {
  const pathname = usePathname()
  const counts = useNavCounts()
  return (
    <>
      {NAV.map(({ href, label, icon: Icon }) => {
        const active = href === "/" ? pathname === "/" : pathname.startsWith(href)
        const count = counts[href]
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors",
              active
                ? "bg-sidebar-accent text-sidebar-accent-foreground"
                : "text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-foreground",
              compact && "shrink-0 py-1.5",
            )}
          >
            <Icon className="size-4" aria-hidden="true" />
            <span>{label}</span>
            {count ? (
              <span
                className={cn(
                  "ml-auto rounded bg-primary/15 px-1.5 font-mono text-[11px] text-primary",
                  compact && "ml-1",
                )}
              >
                {count}
              </span>
            ) : null}
          </Link>
        )
      })}
    </>
  )
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const reset = useDemo((s) => s.reset)
  const streaming = useDemo((s) => s.streaming)

  return (
    <div className="flex min-h-dvh">
      <StreamRunner />
      <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r border-sidebar-border bg-sidebar md:flex">
        <div className="flex h-14 items-center gap-2 border-b border-sidebar-border px-4">
          <div className="flex size-7 items-center justify-center rounded-md bg-primary text-primary-foreground">
            <ShieldAlert className="size-4" aria-hidden="true" />
          </div>
          <span className="font-semibold tracking-tight">TriageIQ</span>
        </div>
        <nav aria-label="Primary" className="flex flex-col gap-1 p-3">
          <NavLinks />
        </nav>
        <div className="mt-auto flex flex-col gap-2 border-t border-sidebar-border p-3 text-xs text-muted-foreground">
          <AboutDialog />
          <p className="px-1 leading-relaxed">Rule-based detection. Every response needs human approval.</p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-background/90 px-4 backdrop-blur md:px-6">
          <div className="flex items-center gap-2 md:hidden">
            <ShieldAlert className="size-5 text-primary" aria-hidden="true" />
            <span className="font-semibold">TriageIQ</span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-md border border-sev-medium/40 bg-sev-medium/10 px-2 py-1 font-mono text-[11px] font-medium tracking-wide text-sev-medium">
            <FlaskConical className="size-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">SYNTHETIC DATA - SIMULATED RESPONSES</span>
            <span className="sm:hidden">SYNTHETIC</span>
          </span>
          <div className="ml-auto flex items-center gap-3">
            <span className="hidden items-center gap-2 text-xs text-muted-foreground lg:flex" aria-live="polite">
              <span
                className={cn("size-2 rounded-full", streaming ? "animate-pulse bg-sev-low" : "bg-muted-foreground/50")}
                aria-hidden="true"
              />
              {streaming ? "Ingesting logs" : "Stream idle"}
            </span>
            <Button variant="outline" size="sm" onClick={reset}>
              <RotateCcw data-icon="inline-start" aria-hidden="true" />
              Reset demo
            </Button>
          </div>
        </header>
        <nav aria-label="Primary mobile" className="flex gap-1 overflow-x-auto border-b border-border px-3 py-2 md:hidden">
          <NavLinks compact />
        </nav>
        <main className="flex-1 p-4 md:p-6">{children}</main>
      </div>
      <EventDrawer />
    </div>
  )
}

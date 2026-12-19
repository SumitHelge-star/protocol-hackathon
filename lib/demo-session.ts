"use client"

const STORAGE_KEY = "triageiq-demo-session"
const SESSION_PATTERN = /^demo-[a-zA-Z0-9_-]{6,48}$/

let memoryFallbackId: string | null = null

function generateSessionId(): string {
  const raw =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID().replace(/-/g, "").slice(0, 12)
      : Math.random().toString(36).slice(2, 14).padEnd(12, "0")
  return `demo-${raw}`
}

/**
 * Returns a stable per-browser-tab demo session ID (`demo-<short-uuid>`),
 * persisted in sessionStorage so each visitor gets isolated Supabase rows.
 */
export function getDemoSessionId(): string {
  if (typeof window === "undefined") {
    return "demo-server0000"
  }
  try {
    const existing = window.sessionStorage.getItem(STORAGE_KEY)
    if (existing && SESSION_PATTERN.test(existing)) {
      return existing
    }
    const created = generateSessionId()
    window.sessionStorage.setItem(STORAGE_KEY, created)
    return created
  } catch {
    if (!memoryFallbackId) {
      memoryFallbackId = generateSessionId()
    }
    return memoryFallbackId
  }
}

export function getDemoSessionHeaders(extra?: HeadersInit): HeadersInit {
  return {
    ...(extra ?? {}),
    "x-demo-session": getDemoSessionId(),
  }
}

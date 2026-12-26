/** @type {import('next').NextConfig} */
const cspMode =
  process.env.CSP_MODE?.trim().toLowerCase() === "enforce"
    ? "enforce"
    : "report-only"

// NOTE: Next.js App Router runtime/hydration injects small inline scripts and
// Recharts/Tailwind v4 apply inline styles. Without per-request middleware nonces
// on static prerendered pages, 'unsafe-inline' is required for static demo routes;
// report-only mode + /api/csp-report allows auditing before enforcing.
const cspDirectives = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://va.vercel-scripts.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https://*.supabase.co https://va.vercel-scripts.com https://vitals.vercel-insights.com",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "report-uri /api/csp-report",
].join("; ")

const cspHeaderKey =
  cspMode === "enforce"
    ? "Content-Security-Policy"
    : "Content-Security-Policy-Report-Only"

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: cspHeaderKey, value: cspDirectives },
]

const nextConfig = {
  allowedDevOrigins: ["localhost", "127.0.0.1"],
  typescript: {
    ignoreBuildErrors: false,
  },
  images: {
    unoptimized: true,
  },
  outputFileTracingExcludes: {
    "/**": ["./agent-service/.venv/**"],
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: securityHeaders,
      },
    ]
  },
}

export default nextConfig

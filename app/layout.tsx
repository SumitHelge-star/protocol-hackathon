import { Analytics } from '@vercel/analytics/next'
import type { Metadata, Viewport } from 'next'
import { AppShell } from '@/components/triage/app-shell'
import './globals.css'

export const metadata: Metadata = {
  title: 'TriageIQ - Incident Triage & Response',
  description:
    'AI-assisted cybersecurity incident triage: synthetic logs, rule-based detection, alert correlation, evidence-linked investigation and human-gated simulated response.',
  generator: 'v0.app',
  icons: {
    icon: [
      { url: '/icon-light-32x32.png', media: '(prefers-color-scheme: light)' },
      { url: '/icon-dark-32x32.png', media: '(prefers-color-scheme: dark)' },
      { url: '/icon.svg', type: 'image/svg+xml' },
    ],
    apple: '/apple-icon.png',
  },
}

export const viewport: Viewport = {
  colorScheme: 'dark',
  themeColor: '#16191f',
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  const liveModeEnabled = process.env.LIVE_MODE_ENABLED?.trim().toLowerCase() === 'true'
  return (
    <html lang="en" className="dark bg-background">
      <body className="font-sans antialiased">
        <AppShell liveModeEnabled={liveModeEnabled}>{children}</AppShell>
        {process.env.VERCEL === '1' && <Analytics />}
      </body>
    </html>
  )
}

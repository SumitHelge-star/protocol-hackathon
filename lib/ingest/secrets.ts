import type { SecretMatchPreview } from "@/lib/types"

interface SecretPatternDef {
  name: string
  regex: RegExp
  redact: (match: string) => string
}

const SECRET_PATTERNS: SecretPatternDef[] = [
  {
    name: "AWS Access Key ID",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    redact: (m) => `${m.slice(0, 4)}****************`,
  },
  {
    name: "GitHub Token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    redact: (m) => {
      const idx = m.indexOf("_")
      const prefix = idx > 0 ? m.slice(0, idx + 1) : m.slice(0, 4)
      return `${prefix}***[REDACTED]`
    },
  },
  {
    name: "Private Key Header",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    redact: (m) => `${m.slice(0, 20)}...[REDACTED]`,
  },
]

export function scanTextForSecrets(text: string, filePath?: string): SecretMatchPreview[] {
  if (!text) return []
  const findings: SecretMatchPreview[] = []
  const seen = new Set<string>()

  for (const def of SECRET_PATTERNS) {
    def.regex.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = def.regex.exec(text)) !== null) {
      const key = `${def.name}|${filePath ?? ""}`
      if (!seen.has(key)) {
        seen.add(key)
        findings.push({
          patternName: def.name,
          redactedPreview: def.redact(match[0]),
          ...(filePath ? { filePath } : {}),
        })
      }
      if (match.index === def.regex.lastIndex) def.regex.lastIndex++
    }
  }
  return findings
}

export function redactSecretsInText(text: string): string {
  let out = text
  for (const def of SECRET_PATTERNS) {
    def.regex.lastIndex = 0
    out = out.replace(def.regex, () => `[REDACTED:${def.name}]`)
  }
  return out
}

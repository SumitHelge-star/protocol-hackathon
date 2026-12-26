import { readFileSync } from "node:fs"
import path from "node:path"
import { BookOpen, ExternalLink, FileCheck2, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import type { KBDocType } from "@/lib/ai/contracts"

interface KBManifestDoc {
  doc_id: string
  title: string
  type: KBDocType
  tags: string[]
  mitre_ids: string[]
  version: string
  source_path: string
  url?: string | null
  chunks: { chunk_id: string; section: string; snippet: string }[]
}

interface KBManifest {
  total_documents: number
  total_chunks: number
  documents: KBManifestDoc[]
}

function loadCorpusManifest(): KBManifest | null {
  try {
    const manifestPath = path.join(process.cwd(), "contracts", "knowledge_corpus.json")
    const raw = readFileSync(/*turbopackIgnore: true*/ manifestPath, "utf8")
    return JSON.parse(raw) as KBManifest
  } catch {
    return null
  }
}

const SECTION_META: Record<KBDocType, { label: string; badgeClass: string }> = {
  attack_technique: {
    label: "MITRE ATT&CK® Techniques",
    badgeClass: "border-primary/40 bg-primary/10 text-primary",
  },
  playbook: {
    label: "Response Playbooks (Simulated)",
    badgeClass: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  },
  past_incident: {
    label: "Synthetic Past Incidents",
    badgeClass: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
}

export default function KnowledgePage() {
  const manifest = loadCorpusManifest()

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <div>
        <h1 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
          <BookOpen className="size-5 text-primary" aria-hidden="true" />
          SOC Knowledge Base (Phase 2 RAG Corpus)
        </h1>
        <p className="text-sm text-muted-foreground">
          Read-only corpus indexed via hybrid BM25 + vector search and curated into{" "}
          <code className="font-mono">agent-service/kb/</code>. All playbooks remain advisory and simulated.
        </p>
        <div className="mt-2 rounded-md border border-sev-medium/40 bg-sev-medium/5 px-3 py-1.5 text-xs text-muted-foreground">
          <strong className="text-foreground">Index status:</strong> offline build uses{" "}
          <code className="font-mono">FakeHashEmbedder</code> ({" "}
          <strong>FAKE MODE: harness check, not model or retrieval quality</strong>). Live{" "}
          <code className="font-mono">gemini-embedding-001</code> retrieval ablations:{" "}
          <code className="font-mono">not run</code>.
        </div>
      </div>

      {!manifest ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Knowledge corpus manifest not found</CardTitle>
            <CardDescription>
              Run <code className="font-mono">python -m app.rag.build_index --fake-embeddings</code> inside{" "}
              <code className="font-mono">agent-service/</code> to export{" "}
              <code className="font-mono">contracts/knowledge_corpus.json</code>.
            </CardDescription>
          </CardHeader>
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Card className="gap-1 px-4 py-3.5">
              <span className="text-xs text-muted-foreground">Documents</span>
              <span className="font-mono text-2xl font-medium tabular-nums">
                {manifest.total_documents}
              </span>
              <span className="text-xs text-muted-foreground">Original curated markdown files</span>
            </Card>
            <Card className="gap-1 px-4 py-3.5">
              <span className="text-xs text-muted-foreground">Indexed Chunks</span>
              <span className="font-mono text-2xl font-medium tabular-nums">
                {manifest.total_chunks}
              </span>
              <span className="text-xs text-muted-foreground">Stable `doc_id#section` citations</span>
            </Card>
            <Card className="gap-1 px-4 py-3.5">
              <span className="text-xs text-muted-foreground">Playbooks & Techniques</span>
              <span className="font-mono text-2xl font-medium tabular-nums">
                {
                  manifest.documents.filter(
                    (d) => d.type === "playbook" || d.type === "attack_technique",
                  ).length
                }
              </span>
              <span className="text-xs text-muted-foreground">R1–R7 & G1–G6 coverage</span>
            </Card>
            <Card className="gap-1 px-4 py-3.5">
              <span className="text-xs text-muted-foreground">Past Incidents</span>
              <span className="font-mono text-2xl font-medium tabular-nums">
                {manifest.documents.filter((d) => d.type === "past_incident").length}
              </span>
              <span className="text-xs text-muted-foreground">Synthetic resolved references</span>
            </Card>
          </div>

          {(["attack_technique", "playbook", "past_incident"] as KBDocType[]).map((docType) => {
            const docs = manifest.documents.filter((d) => d.type === docType)
            const meta = SECTION_META[docType]
            return (
              <Card key={docType} className="gap-3">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    {docType === "attack_technique" ? (
                      <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
                    ) : (
                      <FileCheck2 className="size-4 text-primary" aria-hidden="true" />
                    )}
                    {meta.label} ({docs.length})
                  </CardTitle>
                </CardHeader>
                <CardContent className="grid gap-3 md:grid-cols-2">
                  {docs.map((doc) => (
                    <div
                      key={doc.doc_id}
                      className="flex flex-col gap-2 rounded-md border border-border bg-background p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${meta.badgeClass}`}>
                          {doc.doc_id}
                        </span>
                        <div className="flex flex-wrap items-center gap-1">
                          {doc.mitre_ids.map((m) => (
                            <span
                              key={m}
                              className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                            >
                              {m}
                            </span>
                          ))}
                          {doc.url ? (
                            <a
                              href={doc.url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-0.5 text-[11px] text-primary hover:underline"
                            >
                              ATT&CK
                              <ExternalLink className="size-3" aria-hidden="true" />
                            </a>
                          ) : null}
                        </div>
                      </div>
                      <p className="text-sm font-medium text-pretty">{doc.title}</p>
                      <div className="flex flex-wrap gap-1">
                        {doc.chunks.map((ch) => (
                          <span
                            key={ch.chunk_id}
                            className="rounded border border-border/70 bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                          >
                            #{ch.section}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </CardContent>
              </Card>
            )
          })}

          <p className="text-xs text-muted-foreground">
            MITRE ATT&amp;CK® attribution: © 2026 The MITRE Corporation. Original summaries reference
            official ATT&amp;CK technique IDs under MITRE usage guidelines.
          </p>
        </>
      )}
    </div>
  )
}

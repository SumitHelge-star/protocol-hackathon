import type {
  AiInvestigationResult,
  KBDocType,
  KnowledgeCitation,
  RetrievalReasonCode,
  RetrievedChunkSummary,
} from "./contracts"

export interface KnowledgeDrawerItem {
  doc_id: string
  chunk_id: string
  title: string
  doc_type: KBDocType
  section: string
  snippet: string
  url?: string | null
  mitre_ids: string[]
  bm25_score?: number
  vector_score?: number
  rrf_score?: number
  rerank_score?: number | null
}

export interface KnowledgePanelState {
  status: "empty" | "ready"
  isKeywordOnly: boolean
  retrievalMode: string
  fallbackReason: RetrievalReasonCode | null
  playbooksAndTechniques: KnowledgeDrawerItem[]
  pastIncidents: KnowledgeDrawerItem[]
}

export function deriveKnowledgePanelState(
  result: AiInvestigationResult | null | undefined,
): KnowledgePanelState {
  if (!result) {
    return {
      status: "empty",
      isKeywordOnly: false,
      retrievalMode: "none",
      fallbackReason: null,
      playbooksAndTechniques: [],
      pastIncidents: [],
    }
  }

  const debug = result.retrieval_debug ?? null
  const retrievedById = new Map<string, RetrievedChunkSummary>()
  for (const r of debug?.results ?? []) {
    retrievedById.set(r.chunk_id, r)
  }

  const seen = new Set<string>()
  const playbooksAndTechniques: KnowledgeDrawerItem[] = []
  const pastIncidents: KnowledgeDrawerItem[] = []

  const addItem = (item: KnowledgeDrawerItem) => {
    if (seen.has(item.chunk_id)) return
    seen.add(item.chunk_id)
    if (item.doc_type === "past_incident") {
      pastIncidents.push(item)
    } else {
      playbooksAndTechniques.push(item)
    }
  }

  const citations: KnowledgeCitation[] =
    result.knowledge_citations ?? result.report.knowledge_citations ?? []
  for (const cit of citations) {
    const full = retrievedById.get(cit.chunk_id)
    addItem({
      doc_id: cit.doc_id,
      chunk_id: cit.chunk_id,
      title: cit.title,
      doc_type: cit.doc_type,
      section: cit.section,
      snippet: full?.snippet ?? cit.quote_span,
      url: full?.url ?? null,
      mitre_ids: full?.mitre_ids ?? [],
      bm25_score: full?.bm25_score,
      vector_score: full?.vector_score,
      rrf_score: full?.rrf_score ?? cit.score,
      rerank_score: full?.rerank_score,
    })
  }

  for (const r of debug?.results ?? []) {
    addItem({
      doc_id: r.doc_id,
      chunk_id: r.chunk_id,
      title: r.title,
      doc_type: r.doc_type,
      section: r.section,
      snippet: r.snippet,
      url: r.url ?? null,
      mitre_ids: r.mitre_ids,
      bm25_score: r.bm25_score,
      vector_score: r.vector_score,
      rrf_score: r.rrf_score,
      rerank_score: r.rerank_score,
    })
  }

  const retrievalMode = debug?.mode ?? "none"
  const fallbackReason = debug?.fallback_reason ?? null
  const isKeywordOnly = retrievalMode === "keyword_only"

  return {
    status: playbooksAndTechniques.length + pastIncidents.length > 0 ? "ready" : "empty",
    isKeywordOnly,
    retrievalMode,
    fallbackReason,
    playbooksAndTechniques,
    pastIncidents,
  }
}

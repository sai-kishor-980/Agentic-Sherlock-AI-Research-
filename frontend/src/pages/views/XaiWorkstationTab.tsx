import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Binary,
  CheckCircle2,
  Clock,
  GitBranch,
  Scale,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { ByteInspectDrawer } from '@/components/ByteInspectDrawer'
import { XaiFocusTarget } from '@/components/ExplainXAIModal'
import { formatUtc, shortHash } from '@/lib/utils'

const TAXONOMY_CARDS = [
  {
    key: 'CAUSAL_DEPENDENCY',
    title: 'CAUSAL DEPENDENCY',
    subtitle: 'Verified multi-factor identity / lineage proof',
    style: 'border-emerald-200 bg-emerald-50 text-emerald-900',
    accent: 'text-emerald-700',
  },
  {
    key: 'CORRELATIONAL_ASSOCIATION',
    title: 'CORRELATIONAL ASSOC.',
    subtitle: 'Shared entity or temporal co-occurrence (non-causal)',
    style: 'border-blue-200 bg-blue-50 text-blue-900',
    accent: 'text-blue-700',
  },
  {
    key: 'COINCIDENTAL_NOISE',
    title: 'COINCIDENTAL NOISE',
    subtitle: 'Background telemetry without causal link',
    style: 'border-slate-200 bg-slate-100 text-slate-900',
    accent: 'text-slate-700',
  },
  {
    key: 'AMBIGUOUS_UNKNOWN',
    title: 'AMBIGUOUS UNKNOWN',
    subtitle: 'Requires examiner judgment or additional collection',
    style: 'border-amber-200 bg-amber-50 text-amber-900',
    accent: 'text-amber-700',
  },
] as const

export function XaiWorkstationTab({
  activeCase,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  onOpenExplainXai: (target: XaiFocusTarget) => void
}) {
  const [viewMode, setViewMode] = useState<'findings' | 'correlations'>('findings')
  const [taxonomyFilter, setTaxonomyFilter] = useState<string>('ALL')
  const [searchTerm, setSearchTerm] = useState('')
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null)
  const [selectedCorrId, setSelectedCorrId] = useState<string | null>(null)
  const [inspectArtifact, setInspectArtifact] = useState<any | null>(null)

  const dossierQuery = useQuery({
    queryKey: ['xai-dossier', activeCase?.id],
    queryFn: () => api.getXaiDossier(activeCase!.id),
    enabled: !!activeCase,
  })
  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })

  const artifactsById = useMemo(
    () => new Map<string, any>((artifactsQuery.data || []).map((a: any) => [a.id, a])),
    [artifactsQuery.data],
  )

  if (!activeCase) {
    return (
      <EmptyNotice
        title="No Case Selected"
        detail="Select an investigation case to launch the Explainable AI (xAI) Workstation."
      />
    )
  }

  const dossier = dossierQuery.data
  const findings: any[] = dossier?.findings || []
  const correlations: any[] = dossier?.correlations || []
  const tax = dossier?.epistemic_taxonomy || {}
  const tiers = dossier?.evidence_tier_breakdown || {}

  const filteredFindings = findings.filter((f) => {
    const q = searchTerm.trim().toLowerCase()
    if (!q) return true
    return (
      String(f.title || '').toLowerCase().includes(q) ||
      String(f.statement || '').toLowerCase().includes(q) ||
      String(f.agent_name || '').toLowerCase().includes(q)
    )
  })

  const filteredCorrelations = correlations.filter((c) => {
    if (taxonomyFilter !== 'ALL' && c.epistemic_label !== taxonomyFilter) return false
    const q = searchTerm.trim().toLowerCase()
    if (!q) return true
    return (
      String(c.rationale || '').toLowerCase().includes(q) ||
      String(c.link_type || '').toLowerCase().includes(q) ||
      String(c.matching_method || '').toLowerCase().includes(q)
    )
  })

  const activeFinding =
    filteredFindings.find((f) => f.id === selectedFindingId) || filteredFindings[0] || null
  const activeCorr =
    filteredCorrelations.find((c) => c.id === selectedCorrId) || filteredCorrelations[0] || null

  return (
    <div className="space-y-6">
      {/* Executive Obsidian Header Frame inside Light Shell */}
      <div className="obsidian-3d-frame rounded-2xl p-6 text-white">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-violet-400/40 bg-violet-500/15 px-3 py-1 font-mono text-[10px] uppercase tracking-widest text-violet-200">
              <Sparkles className="h-3.5 w-3.5 text-violet-300" /> Station 08 · Explainable AI (xAI) Workstation
            </div>
            <h2 className="mt-2 font-display text-2xl font-bold tracking-tight text-white">
              Causality Admissibility &amp; Provenance Engine
            </h2>
            <p className="mt-1 max-w-3xl text-xs text-slate-300">
              Separates verified Observed Facts from Correlated Evidence, Agent Hypotheses, and Unresolved Conclusions
              under Daubert / FRE-702 traceability. Zero fabricated metrics or coerced UTC timestamps.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-lg border border-emerald-400/40 bg-emerald-500/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-emerald-300">
              Audit: {dossier?.audit_status || 'CHECKING'}
            </span>
            <span className="rounded-lg border border-violet-400/40 bg-violet-500/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-violet-200">
              {dossier?.sis_version ? `SIS v${dossier.sis_version} (${dossier.sis_status})` : 'No SIS Built'}
            </span>
            {dossier?.barrier_status && (
              <span className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-cyan-200">
                Barrier: {dossier.barrier_status}
              </span>
            )}
          </div>
        </div>
      </div>

      {dossierQuery.isLoading ? (
        <Panel>
          <div className="p-8 text-center font-mono text-xs text-slate-500">
            Computing grounded XAI provenance dossier from Vault &amp; SIS snapshot...
          </div>
        </Panel>
      ) : (
        <>
          {/* 5-Tier Epistemic Distinction Breakdown (100% Backend Counted) */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <div className="rounded-xl border border-emerald-200 bg-white p-4 shadow-sm">
              <div className="font-mono text-[10px] font-semibold uppercase text-emerald-700">Observed Facts</div>
              <div className="mt-1 font-display text-2xl font-bold text-slate-900">{tiers.observed_facts ?? 0}</div>
              <div className="mt-0.5 text-[11px] text-slate-500">Deterministic extractor outputs</div>
            </div>
            <div className="rounded-xl border border-blue-200 bg-white p-4 shadow-sm">
              <div className="font-mono text-[10px] font-semibold uppercase text-blue-700">Correlated Chains</div>
              <div className="mt-1 font-display text-2xl font-bold text-slate-900">{tiers.correlated_evidence ?? 0}</div>
              <div className="mt-0.5 text-[11px] text-slate-500">Causal + Associative links</div>
            </div>
            <div className="rounded-xl border border-violet-200 bg-white p-4 shadow-sm">
              <div className="font-mono text-[10px] font-semibold uppercase text-violet-700">Agent Inferences</div>
              <div className="mt-1 font-display text-2xl font-bold text-slate-900">{tiers.agent_inferences ?? 0}</div>
              <div className="mt-0.5 text-[11px] text-slate-500">Domain model syntheses</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="font-mono text-[10px] font-semibold uppercase text-slate-600">SIS Hypotheses &amp; Claims</div>
              <div className="mt-1 font-display text-2xl font-bold text-slate-900">{tiers.hypotheses ?? 0}</div>
              <div className="mt-0.5 text-[11px] text-slate-500">Challengeable XAI claims</div>
            </div>
            <div className="rounded-xl border border-amber-200 bg-white p-4 shadow-sm">
              <div className="font-mono text-[10px] font-semibold uppercase text-amber-700">Unresolved Conclusions</div>
              <div className="mt-1 font-display text-2xl font-bold text-slate-900">
                {tiers.unresolved_conclusions ?? 0}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500">Ambiguous TS / Offline / Gaps</div>
            </div>
          </div>

          {/* 4-Tier Epistemic Correlation Taxonomy Filter Strip */}
          <Panel>
            <PanelHeader
              title="4-Tier Epistemic Correlation Taxonomy"
              subtitle="Click any classification card to audit specific correlation proof chains; temporal proximity alone never asserts causation"
              right={
                <button
                  type="button"
                  onClick={() => {
                    setViewMode('correlations')
                    setTaxonomyFilter('ALL')
                  }}
                  className="font-mono text-[11px] font-semibold text-blue-600 hover:underline"
                >
                  Show All Correlations ({correlations.length})
                </button>
              }
            />
            <div className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4">
              {TAXONOMY_CARDS.map((card) => {
                const count = tax[card.key] ?? 0
                const isSelected = viewMode === 'correlations' && taxonomyFilter === card.key
                return (
                  <button
                    key={card.key}
                    type="button"
                    onClick={() => {
                      setViewMode('correlations')
                      setTaxonomyFilter(taxonomyFilter === card.key ? 'ALL' : card.key)
                    }}
                    className={`rounded-xl border p-4 text-left transition ${card.style} ${
                      isSelected ? 'ring-2 ring-blue-600 ring-offset-1' : 'hover:shadow-sm'
                    }`}
                  >
                    <div className={`font-mono text-[10px] font-bold ${card.accent}`}>{card.title}</div>
                    <div className="mt-1 font-display text-2xl font-bold">{count}</div>
                    <div className="mt-1 text-[11px] opacity-80">{card.subtitle}</div>
                  </button>
                )
              })}
            </div>
          </Panel>

          {/* Searchable Interactive Audit & Counterfactual Proof Workstation */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Left Selector */}
            <Panel className="lg:col-span-5">
              <div className="border-b border-slate-200 bg-slate-50 p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs font-semibold">
                    <button
                      type="button"
                      onClick={() => setViewMode('findings')}
                      className={`rounded-md px-3 py-1.5 transition ${
                        viewMode === 'findings' ? 'bg-blue-600 text-white' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      Agent Findings ({filteredFindings.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setViewMode('correlations')}
                      className={`rounded-md px-3 py-1.5 transition ${
                        viewMode === 'correlations' ? 'bg-blue-600 text-white' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      Correlations ({filteredCorrelations.length})
                    </button>
                  </div>
                </div>
                <div className="relative mt-3">
                  <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
                  <input
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    placeholder="Filter findings, domains, or link methods..."
                    className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-blue-500"
                  />
                </div>
              </div>

              <div className="max-h-[520px] divide-y divide-slate-200 overflow-y-auto">
                {viewMode === 'findings' ? (
                  filteredFindings.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-500">
                      No matching findings found. Run Multi-Agent Pipeline to generate domain findings.
                    </div>
                  ) : (
                    filteredFindings.map((f) => {
                      const active = activeFinding?.id === f.id
                      return (
                        <button
                          key={f.id}
                          type="button"
                          onClick={() => setSelectedFindingId(f.id)}
                          className={`block w-full px-4 py-3 text-left transition ${
                            active ? 'bg-blue-50/90 border-l-4 border-l-blue-600' : 'hover:bg-slate-50'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1.5">
                            <span className="font-mono text-[10px] font-semibold text-blue-700">{f.agent_name}</span>
                            <StatusPill status={f.source_kind} />
                          </div>
                          <div className="mt-1 text-xs font-semibold text-slate-900">{f.title}</div>
                          <div className="mt-0.5 line-clamp-2 text-[11px] text-slate-600">{f.statement}</div>
                        </button>
                      )
                    })
                  )
                ) : filteredCorrelations.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No matching correlation links under this filter.
                  </div>
                ) : (
                  filteredCorrelations.map((c) => {
                    const active = activeCorr?.id === c.id
                    return (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setSelectedCorrId(c.id)}
                        className={`block w-full px-4 py-3 text-left transition ${
                          active ? 'bg-blue-50/90 border-l-4 border-l-blue-600' : 'hover:bg-slate-50'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <StatusPill status={c.epistemic_label} />
                          <span className="font-mono text-[10px] text-slate-500">
                            conf={Number(c.confidence).toFixed(2)} · unc={Number(c.uncertainty_score).toFixed(2)}
                          </span>
                        </div>
                        <div className="mt-1 font-mono text-xs font-semibold text-slate-900">{c.link_type}</div>
                        <div className="mt-0.5 line-clamp-2 text-[11px] text-slate-600">{c.rationale}</div>
                      </button>
                    )
                  })
                )}
              </div>
            </Panel>

            {/* Right Deep Inspector */}
            <Panel className="lg:col-span-7">
              <PanelHeader
                title={
                  viewMode === 'findings'
                    ? activeFinding?.title || 'Select Finding for Proof Inspection'
                    : activeCorr
                    ? `${activeCorr.link_type} · Causal Proof Chain`
                    : 'Select Correlation for Proof Inspection'
                }
                subtitle="Full provenance verification, alternative explanations, and working-copy byte inspection"
                right={
                  (viewMode === 'findings' ? activeFinding : activeCorr) && (
                    <ActionButton
                      variant="secondary"
                      onClick={() =>
                        onOpenExplainXai(
                          viewMode === 'findings'
                            ? { kind: 'finding', id: activeFinding.id, rawItem: activeFinding }
                            : { kind: 'correlation', id: activeCorr.id, rawItem: activeCorr },
                        )
                      }
                    >
                      <Sparkles className="h-3.5 w-3.5 text-violet-600" /> Full Deep-Dive Modal
                    </ActionButton>
                  )
                }
              />

              <div className="space-y-4 p-5 text-xs">
                {viewMode === 'findings' && activeFinding ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusPill status={activeFinding.source_kind} />
                        <span className="font-mono text-[11px] font-semibold text-slate-800">
                          {activeFinding.epistemic_category}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-600">
                        conf={Number(activeFinding.confidence ?? 0).toFixed(2)} · provider=
                        {activeFinding.model_metadata?.provider || 'deterministic'}
                      </span>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-4 leading-relaxed text-slate-800">
                      {activeFinding.statement}
                    </div>

                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                        <div className="font-mono text-[10px] font-semibold uppercase text-blue-700">
                          Counterfactual / Alternative Hypothesis
                        </div>
                        <p className="mt-1.5 text-slate-700">{activeFinding.counterfactual_analysis}</p>
                      </div>
                      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                        <div className="font-mono text-[10px] font-semibold uppercase text-slate-700">
                          Execution &amp; Adapter Lineage
                        </div>
                        <div className="mt-1.5 space-y-1 font-mono text-[11px] text-slate-600">
                          <div>Agent Status: {activeFinding.agent_status}</div>
                          <div>Adapter: {activeFinding.model_metadata?.adapter_name || 'N/A (Deterministic Parser)'}</div>
                          <div>Run ID: {shortHash(activeFinding.model_metadata?.investigation_run_id, 14)}</div>
                        </div>
                      </div>
                    </div>

                    <SupportingArtifactsBox
                      artifacts={(activeFinding.supporting_artifacts || []).map(
                        (sa: any) => artifactsById.get(sa.id) || sa,
                      )}
                      onInspectBytes={(art) => setInspectArtifact(art)}
                    />
                  </>
                ) : viewMode === 'correlations' && activeCorr ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
                      <div className="flex items-center gap-2">
                        <StatusPill status={activeCorr.epistemic_label} />
                        <span className="font-mono text-[11px] text-slate-700">
                          method={activeCorr.matching_method}
                        </span>
                      </div>
                      <span
                        className={`font-mono text-[11px] font-semibold ${
                          activeCorr.causation_established ? 'text-emerald-700' : 'text-amber-700'
                        }`}
                      >
                        causation_established={String(activeCorr.causation_established)}
                      </span>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-4 text-slate-800">
                      <div className="font-mono text-[10px] font-semibold uppercase text-slate-500">Rationale</div>
                      <p className="mt-1 leading-relaxed">{activeCorr.rationale}</p>
                    </div>

                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                        <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-blue-700">
                          <Scale className="h-3.5 w-3.5" /> Causal Gate Proof
                        </div>
                        <p className="mt-1.5 text-slate-700">{activeCorr.why_causal_or_blocked}</p>
                      </div>
                      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                        <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-amber-700">
                          <AlertTriangle className="h-3.5 w-3.5" /> Counterfactual &amp; Missing Factors
                        </div>
                        <p className="mt-1.5 text-slate-700">{activeCorr.counterfactual}</p>
                        {(activeCorr.missing_factors || []).length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {activeCorr.missing_factors.map((mf: string, i: number) => (
                              <span
                                key={i}
                                className="rounded border border-amber-200 bg-amber-100/70 px-1.5 py-0.5 font-mono text-[10px] text-amber-900"
                              >
                                {mf}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>

                    <SupportingArtifactsBox
                      artifacts={[
                        artifactsById.get(activeCorr.source_artifact_id),
                        artifactsById.get(activeCorr.target_artifact_id),
                      ].filter(Boolean)}
                      onInspectBytes={(art) => setInspectArtifact(art)}
                    />
                  </>
                ) : (
                  <EmptyNotice
                    title="Nothing to Audit Yet"
                    detail="Run Extraction, Agents, and Correlation from Overview to populate XAI proofs."
                  />
                )}
              </div>
            </Panel>
          </div>
        </>
      )}

      <ByteInspectDrawer
        caseId={activeCase.id}
        artifact={inspectArtifact}
        onClose={() => setInspectArtifact(null)}
      />
    </div>
  )
}

function SupportingArtifactsBox({
  artifacts,
  onInspectBytes,
}: {
  artifacts: any[]
  onInspectBytes: (art: any) => void
}) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-slate-700">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" /> Anchored Vault Evidence ({artifacts.length})
        </span>
        <span className="font-mono text-[10px] text-slate-500">Working-Copy Only Inspection</span>
      </div>
      {artifacts.length === 0 ? (
        <div className="mt-2 text-slate-500">No artifact bytes mapped directly to this item.</div>
      ) : (
        <div className="mt-3 space-y-2">
          {artifacts.map((art) => (
            <div
              key={art.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill status={art.artifact_domain || art.domain} />
                  <span className="font-mono font-semibold text-slate-900">{art.source_filename}</span>
                  <span className="font-mono text-[10px] text-slate-500">{art.source_locator}</span>
                </div>
                <div className="mt-0.5 truncate text-slate-600">{art.summary}</div>
              </div>
              <ActionButton
                variant="secondary"
                className="px-2.5 py-1 text-[11px]"
                onClick={() => onInspectBytes(art)}
              >
                <Binary className="h-3.5 w-3.5 text-violet-600" /> Inspect Working-Copy Bytes
              </ActionButton>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}


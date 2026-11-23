import React, { Suspense, useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Download,
  Eye,
  Filter,
  GitBranch,
  Layers,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { CytoscapeGraph } from '@/components/CytoscapeGraph'
import { XaiFocusTarget } from '@/components/ExplainXAIModal'
import { formatUtc, shortHash } from '@/lib/utils'

const ThreeGraphCanvas = React.lazy(() =>
  import('@/components/three/ThreeForensicCanvases').then((m) => ({ default: m.ThreeGraphCanvas })),
)

export function AgentsTab({
  activeCase,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  onOpenExplainXai?: (target: XaiFocusTarget) => void
}) {
  const [openPromptAuditId, setOpenPromptAuditId] = useState<string | null>(null)
  const [expandedBatchKey, setExpandedBatchKey] = useState<string | null>(null)

  const agentsQuery = useQuery({
    queryKey: ['agents', activeCase?.id],
    queryFn: () => api.listAgents(activeCase!.id),
    enabled: !!activeCase,
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect domain agent executions and batch accounting." />
  }

  const runs = agentsQuery.data || []

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="H-MACFR Hierarchical Multi-Agent Executions"
          subtitle="5 isolated domain experts + Supervisor coordination with bounded observation accounting and prompt hashes"
          right={
            runs[0]?.investigation_run_id && (
              <div className="font-mono text-[11px] font-semibold text-blue-700">
                run={shortHash(runs[0].investigation_run_id, 14)} · ev_ver={shortHash(runs[0].evidence_version_hash, 12)}
              </div>
            )
          }
        />
        {runs.length === 0 ? (
          <div className="p-4">
            <EmptyNotice
              title="No Agent Executions Recorded"
              detail="Run Full Reconstruction from Overview / Case Portfolio to invoke Supervisor + the 5 domain agents."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {runs.map((ag: any) => {
              const out = ag.structured_output || {}
              const manifest = ag.batch_manifest || {}
              const acct = manifest.observation_accounting
              const promptAudit = Array.isArray(manifest.prompt_audit) ? manifest.prompt_audit : []
              const detFindings = Array.isArray(out.deterministic_findings) ? out.deterministic_findings : []
              const aiInterp = out.ai_interpretation || out.ai_synthesis
              const aiFindings = Array.isArray(aiInterp?.findings) ? aiInterp.findings : []
              const isPromptOpen = openPromptAuditId === ag.id

              return (
                <div key={ag.id} className="space-y-3 p-5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display text-base font-bold text-slate-900">{ag.agent_name}</span>
                      <span className="font-mono text-[11px] font-semibold text-blue-700">v{ag.version}</span>
                      <StatusPill status={ag.status} />
                      {ag.provider && (
                        <span className="rounded border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-700">
                          {ag.provider}
                        </span>
                      )}
                      {ag.adapter_name && (
                        <span className="rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700">
                          adapter={ag.adapter_name}
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">
                      exec_id={shortHash(ag.execution_id, 12)} · model={ag.model_name || 'N/A'}
                      {ag.quantization ? ` (${ag.quantization})` : ''}
                    </div>
                  </div>

                  {ag.failure_details && (
                    <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-700">
                      Failure Details: {ag.failure_details}
                    </div>
                  )}

                  {acct && (
                    <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] sm:grid-cols-4 lg:grid-cols-7">
                      <div>
                        <div className="text-[10px] text-slate-500">Total</div>
                        <div className="font-bold text-slate-900">{acct.total_artifacts}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Analyzed</div>
                        <div className="font-bold text-blue-700">{acct.analyzed_count}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Model Assessed</div>
                        <div className="font-bold text-emerald-700">{acct.model_assessed_count}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Unassessed</div>
                        <div className="font-bold text-amber-700">{acct.unassessed_by_model_count}</div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Skipped Cap</div>
                        <div className={acct.skipped_count > 0 ? 'font-bold text-amber-700' : 'text-slate-800'}>
                          {acct.skipped_count}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Failed Batches</div>
                        <div className={acct.failed_batch_count > 0 ? 'font-bold text-rose-700' : 'text-slate-800'}>
                          {acct.failed_batch_count}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Unknown / Dup</div>
                        <div className="text-slate-800">
                          {(acct.quarantined_unknown_ids || []).length} / {(acct.duplicate_artifact_ids || []).length}
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                    <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-700">
                        Observed Facts · Deterministic ({detFindings.length})
                      </div>
                      {detFindings.length === 0 ? (
                        <div className="mt-1.5 text-slate-500">No deterministic findings in this domain scope.</div>
                      ) : (
                        <ul className="mt-2 space-y-2 text-slate-700">
                          {detFindings.slice(0, 6).map((f: any, idx: number) => (
                            <li key={f.finding_id || idx} className="rounded-lg border border-slate-200 bg-white p-2.5">
                              <div className="flex items-start justify-between gap-2">
                                <div>
                                  <span className="font-semibold text-slate-900">{f.title}: </span>
                                  {f.statement}
                                </div>
                                {onOpenExplainXai && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onOpenExplainXai({
                                        kind: 'finding',
                                        id: f.finding_id || `${ag.agent_name}-DET-${idx + 1}`,
                                        rawItem: { ...f, agent_name: ag.agent_name, source_kind: 'OBSERVED_FACT' },
                                      })
                                    }
                                    className="inline-flex shrink-0 items-center gap-1 rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
                                  >
                                    <Sparkles className="h-2.5 w-2.5" /> Explain
                                  </button>
                                )}
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-violet-700">
                        Agent Hypotheses ({aiFindings.length}) · status={out.model_reasoning_status || ag.status}
                      </div>
                      {aiFindings.length === 0 ? (
                        <div className="mt-1.5 text-slate-500">
                          {ag.status === 'NOT_IN_SCOPE'
                            ? 'Domain outside investigation evidence scope (honest NOT_IN_SCOPE).'
                            : 'No model-generated hypotheses persisted (offline hardware or non-JSON response never coerced into fabricated facts).'}
                        </div>
                      ) : (
                        <ul className="mt-2 space-y-2 text-slate-700">
                          {aiFindings.slice(0, 6).map((f: any, idx: number) => (
                            <li key={idx} className="rounded-lg border border-violet-200 bg-white p-2.5">
                              <div className="flex items-start justify-between gap-2">
                                <div>
                                  <span className="font-semibold text-slate-900">{f.title || 'Hypothesis'}: </span>
                                  {f.statement || JSON.stringify(f)}
                                </div>
                                {onOpenExplainXai && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onOpenExplainXai({
                                        kind: 'finding',
                                        id: f.finding_id || `${ag.agent_name}-AI-${idx + 1}`,
                                        rawItem: { ...f, agent_name: ag.agent_name, source_kind: 'MODEL_HYPOTHESIS' },
                                      })
                                    }
                                    className="inline-flex shrink-0 items-center gap-1 rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
                                  >
                                    <Sparkles className="h-2.5 w-2.5" /> Explain
                                  </button>
                                )}
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  {Array.isArray(ag.limitations) && ag.limitations.length > 0 && (
                    <div className="text-[11px] text-amber-800">
                      Limitations: {ag.limitations.join(' | ')}
                    </div>
                  )}

                  {promptAudit.length > 0 && (
                    <div className="overflow-hidden rounded-xl border border-slate-200 bg-slate-50">
                      <button
                        onClick={() => setOpenPromptAuditId(isPromptOpen ? null : ag.id)}
                        className="flex w-full items-center justify-between px-3.5 py-2 text-left font-mono text-[11px] font-semibold text-slate-800 hover:bg-slate-100"
                      >
                        <span className="flex items-center gap-2">
                          <Terminal className="h-3.5 w-3.5 text-blue-600" />
                          Prompt Audit Trace ({promptAudit.length} batches · exhaustive={String(!!manifest.exhaustive)})
                        </span>
                        {isPromptOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                      </button>
                      {isPromptOpen && (
                        <div className="divide-y divide-slate-200 border-t border-slate-200 bg-white">
                          {promptAudit.map((b: any) => {
                            const bKey = `${ag.id}-${b.batch_index}`
                            const showPrev = expandedBatchKey === bKey
                            return (
                              <div key={bKey} className="p-3">
                                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="font-semibold text-slate-900">
                                      Batch {b.batch_index}/{b.batch_total}
                                    </span>
                                    <StatusPill status={b.status} />
                                    <span className="text-slate-600">{b.artifact_count} artifacts</span>
                                    <span className="text-slate-500">sha256={shortHash(b.prompt_sha256, 14)}</span>
                                    <span className="text-slate-500">remote_ok={String(b.remote_transfer_authorized)}</span>
                                  </div>
                                  <button
                                    onClick={() => setExpandedBatchKey(showPrev ? null : bKey)}
                                    className="font-semibold text-blue-600 hover:underline"
                                  >
                                    {showPrev ? 'Hide Sanitized Preview' : 'Show Sanitized Preview'}
                                  </button>
                                </div>
                                {showPrev && (
                                  <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-violet-500/20 bg-[#090912] p-2.5 font-mono text-[10px] text-emerald-300">
                                    {b.prompt_preview}
                                  </pre>
                                )}
                              </div>
                            )
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </Panel>
    </div>
  )
}

export function TimelineTab({
  activeCase,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  onOpenExplainXai?: (target: XaiFocusTarget) => void
}) {
  const [mode, setMode] = useState<'incident_chain' | 'all'>('incident_chain')
  const [domainFilter, setDomainFilter] = useState('all')
  const [searchTerm, setSearchTerm] = useState('')
  const [timestompOnly, setTimestompOnly] = useState(false)
  const [page, setPage] = useState(1)
  const [unresolvedPage, setUnresolvedPage] = useState(1)
  const [unresolvedSearch, setUnresolvedSearch] = useState('')

  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })

  const correlationsQuery = useQuery({
    queryKey: ['correlations', activeCase?.id],
    queryFn: () => api.listCorrelations(activeCase!.id),
    enabled: !!activeCase,
  })

  const correlatedArtifactIds = useMemo(() => {
    const set = new Set<string>()
    for (const c of correlationsQuery.data || []) {
      if (c.source_artifact_id) set.add(c.source_artifact_id)
      if (c.target_artifact_id) set.add(c.target_artifact_id)
    }
    return set
  }, [correlationsQuery.data])

  const { anchored, unresolved } = useMemo(() => {
    const anch: any[] = []
    const unres: any[] = []
    for (const a of artifactsQuery.data || []) {
      if (a.event_timestamp) {
        anch.push(a)
      } else {
        unres.push(a)
      }
    }
    anch.sort((x, y) => String(x.event_timestamp).localeCompare(String(y.event_timestamp)))
    return { anchored: anch, unresolved: unres }
  }, [artifactsQuery.data])

  const domainCounts = useMemo(() => {
    const counts: Record<string, number> = { all: anchored.length }
    for (const a of anchored) {
      counts[a.artifact_domain] = (counts[a.artifact_domain] || 0) + 1
    }
    return counts
  }, [anchored])

  const availableDomains = useMemo(() => {
    const base = ['all', 'logs', 'network', 'disk', 'registry', 'email', 'memory', 'host']
    const set = new Set(base)
    for (const d of Object.keys(domainCounts)) set.add(d)
    return Array.from(set).filter((d) => d === 'all' || (domainCounts[d] || 0) > 0)
  }, [domainCounts])

  const filteredAnchored = useMemo(() => {
    const q = searchTerm.trim().toLowerCase()
    return anchored.filter((a) => {
      const isCorrelated = correlatedArtifactIds.has(a.id)
      const isTimestomp = !!a.payload?._time_provenance?.is_timestomp_suspect
      const isLogonOrProcess =
        a.artifact_domain === 'logs' &&
        (String(a.summary).toLowerCase().includes('logon') ||
          String(a.summary).toLowerCase().includes('process') ||
          String(a.summary).toLowerCase().includes('rdp'))

      if (mode === 'incident_chain' && !isCorrelated && !isTimestomp && !isLogonOrProcess) {
        return false
      }
      if (domainFilter !== 'all' && a.artifact_domain !== domainFilter) return false
      if (timestompOnly && !isTimestomp) return false
      if (!q) return true

      return (
        String(a.summary || '').toLowerCase().includes(q) ||
        String(a.artifact_type || '').toLowerCase().includes(q) ||
        String(a.source_locator || '').toLowerCase().includes(q) ||
        String(a.source_filename || '').toLowerCase().includes(q) ||
        String(a.id || '').toLowerCase().includes(q)
      )
    })
  }, [anchored, correlatedArtifactIds, mode, domainFilter, timestompOnly, searchTerm])

  const filteredUnresolved = useMemo(() => {
    const q = unresolvedSearch.trim().toLowerCase()
    if (!q) return unresolved
    return unresolved.filter(
      (a) =>
        String(a.summary || '').toLowerCase().includes(q) ||
        String(a.artifact_type || '').toLowerCase().includes(q) ||
        String(a.artifact_domain || '').toLowerCase().includes(q) ||
        String(a.source_locator || '').toLowerCase().includes(q),
    )
  }, [unresolved, unresolvedSearch])

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect timezone-provenanced reconstruction timelines." />
  }

  const PAGE_SIZE = 30
  const totalPages = Math.max(1, Math.ceil(filteredAnchored.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pagedAnchored = filteredAnchored.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)

  const UNRES_PAGE_SIZE = 15
  const totalUnresPages = Math.max(1, Math.ceil(filteredUnresolved.length / UNRES_PAGE_SIZE))
  const safeUnresPage = Math.min(unresolvedPage, totalUnresPages)
  const pagedUnresolved = filteredUnresolved.slice((safeUnresPage - 1) * UNRES_PAGE_SIZE, safeUnresPage * UNRES_PAGE_SIZE)

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Anchored Chronological UTC Timeline"
          subtitle="Strictly sorted artifacts carrying verified UTC designations or explicit offsets; ambiguous timestamps are segregated"
          right={
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-semibold text-emerald-700">
                {filteredAnchored.length} / {anchored.length} Anchored UTC Events
              </span>
            </div>
          }
        />

        {/* Forensic Triage Header: Signal vs Noise Toggle & Search */}
        <div className="border-b border-slate-200 bg-slate-50 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            {/* View Mode: Incident Chain vs Full Raw Timeline */}
            <div className="flex rounded-xl border border-slate-300 bg-white p-1 shadow-sm text-xs font-semibold">
              <button
                type="button"
                onClick={() => {
                  setMode('incident_chain')
                  setPage(1)
                }}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition ${
                  mode === 'incident_chain'
                    ? 'bg-violet-600 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Zap className="h-3.5 w-3.5 text-cyan-300" />
                Incident Attack Chain Only ({correlatedArtifactIds.size} correlated)
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('all')
                  setPage(1)
                }}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition ${
                  mode === 'all'
                    ? 'bg-blue-600 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Layers className="h-3.5 w-3.5" />
                Full Raw Timeline ({anchored.length})
              </button>
            </div>

            {/* Timestomp / Suspect Filter Toggle */}
            <label className="flex items-center gap-2 text-xs font-semibold text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={timestompOnly}
                onChange={(e) => {
                  setTimestompOnly(e.target.checked)
                  setPage(1)
                }}
                className="rounded border-slate-300 text-rose-600 focus:ring-rose-500"
              />
              <span className="flex items-center gap-1 text-rose-700">
                <AlertTriangle className="h-3.5 w-3.5" /> Suspect Timestomp Only
              </span>
            </label>
          </div>

          {/* Domain Pills & Search Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-1.5">
              {availableDomains.map((d) => (
                <button
                  key={d}
                  onClick={() => {
                    setDomainFilter(d)
                    setPage(1)
                  }}
                  className={`rounded-lg border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase transition ${
                    domainFilter === d
                      ? 'border-blue-600 bg-blue-600 text-white'
                      : 'border-slate-300 bg-white text-slate-600 hover:border-blue-400 hover:text-slate-900'
                  }`}
                >
                  {d} ({domainCounts[d] || 0})
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value)
                  setPage(1)
                }}
                placeholder="Search event, IP, user, locator..."
                className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-blue-500"
              />
            </div>
          </div>
        </div>

        {filteredAnchored.length === 0 ? (
          <div className="p-6">
            <EmptyNotice
              title="No Timeline Events Match Filters"
              detail={
                mode === 'incident_chain'
                  ? 'No correlated attack chain events match current filter. Switch to "Full Raw Timeline" or clear search.'
                  : 'No timeline events found.'
              }
            />
          </div>
        ) : (
          <>
            <div className="divide-y divide-slate-200">
              {pagedAnchored.map((a: any) => {
                const tprov = a.payload?._time_provenance || {}
                const isCorrelated = correlatedArtifactIds.has(a.id)
                return (
                  <div
                    key={a.id}
                    className={`flex flex-wrap items-start justify-between gap-4 px-5 py-3.5 text-xs transition ${
                      isCorrelated
                        ? 'bg-violet-50/40 hover:bg-violet-50/80 border-l-4 border-l-violet-600'
                        : 'hover:bg-slate-50/70'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center gap-1 font-mono font-semibold text-emerald-700">
                          <Clock className="h-3 w-3" /> {formatUtc(a.event_timestamp)}
                        </span>
                        {isCorrelated && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-violet-400/50 bg-violet-600/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-violet-800">
                            <Zap className="h-3 w-3 text-violet-600" /> Correlated Milestone
                          </span>
                        )}
                        <StatusPill status={tprov.timezone_confidence || 'EXACT_UTC'} />
                        <StatusPill status={a.artifact_domain} />
                        <span className="font-mono text-[10px] text-slate-500">
                          {tprov.precision || 'UNKNOWN'} · {tprov.filesystem_semantics || 'GENERIC'}
                        </span>
                        {tprov.is_timestomp_suspect && (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                            <AlertTriangle className="h-3 w-3" /> TIMESTOMP_SUSPECT
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-medium text-slate-900">{a.summary}</div>
                      <div className="mt-1 font-mono text-[10px] text-slate-500">
                        raw='{tprov.raw_timestamp || a.event_timestamp}' · {a.source_filename} ({a.source_locator})
                      </div>
                    </div>
                    {onOpenExplainXai && (
                      <ActionButton
                        variant="secondary"
                        className="px-2.5 py-1 text-[11px]"
                        onClick={() => onOpenExplainXai({ kind: 'timeline', id: a.id, rawItem: a })}
                      >
                        <Sparkles className="h-3 w-3 text-violet-600" /> Explain with XAI
                      </ActionButton>
                    )}
                  </div>
                )
              })}
            </div>

            {/* Pagination Controls */}
            {totalPages > 1 && (
              <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-5 py-3 text-xs text-slate-600">
                <div className="font-mono text-[11px]">
                  Showing {(safePage - 1) * PAGE_SIZE + 1}–{Math.min(safePage * PAGE_SIZE, filteredAnchored.length)} of{' '}
                  <span className="font-semibold text-slate-900">{filteredAnchored.length}</span> events (Page {safePage} of {totalPages})
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" /> Previous
                  </button>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    Next <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </Panel>

      {/* Segregated Unresolved Events Panel (Paginated & Filterable) */}
      <Panel>
        <PanelHeader
          title="Segregated Unresolved / Ambiguous / Drift Events"
          subtitle="FAT32 local unspecified timestamps, DST-ambiguous hours, or uncalibrated clock drift preserved honestly outside UTC ordering"
          right={
            <div className="flex items-center gap-3">
              <span className="font-mono text-xs font-semibold text-amber-700">
                {filteredUnresolved.length} / {unresolved.length} Unresolved Events
              </span>
            </div>
          }
        />
        <div className="border-b border-slate-200 bg-slate-50 px-4 py-2.5 flex items-center justify-between gap-3">
          <span className="text-xs text-slate-500 font-mono">
            Ambiguous/unanchored records are quarantined here to prevent temporal corruption of courtroom timelines.
          </span>
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-2 top-2 h-3 w-3 text-slate-400" />
            <input
              value={unresolvedSearch}
              onChange={(e) => {
                setUnresolvedSearch(e.target.value)
                setUnresolvedPage(1)
              }}
              placeholder="Search unresolved..."
              className="w-full rounded-md border border-slate-300 bg-white py-1 pl-7 pr-2.5 text-xs text-slate-900 outline-none focus:border-amber-500"
            />
          </div>
        </div>

        {filteredUnresolved.length === 0 ? (
          <div className="p-4 text-xs text-slate-600">
            All extracted artifacts in this case had verified UTC designations or absent timestamps matching filters.
          </div>
        ) : (
          <>
            <div className="divide-y divide-slate-200">
              {pagedUnresolved.map((a: any) => {
                const tprov = a.payload?._time_provenance || {}
                return (
                  <div key={a.id} className="flex flex-wrap items-start justify-between gap-4 bg-amber-50/40 px-5 py-3.5 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusPill status={tprov.timezone_confidence || 'UNSPECIFIED'} />
                        <StatusPill status={a.artifact_domain} />
                        <span className="font-mono font-semibold text-blue-700">{a.artifact_type}</span>
                        <span className="font-mono text-[10px] text-slate-600">
                          FS={tprov.filesystem_semantics || 'GENERIC'} · raw='{tprov.raw_timestamp ?? 'None'}'
                        </span>
                      </div>
                      <div className="mt-1 font-medium text-slate-900">{a.summary}</div>
                      {tprov.ambiguity_reason && (
                        <div className="mt-1 text-[11px] font-medium text-amber-800">Ambiguity: {tprov.ambiguity_reason}</div>
                      )}
                    </div>
                    {onOpenExplainXai && (
                      <ActionButton
                        variant="secondary"
                        className="px-2.5 py-1 text-[11px]"
                        onClick={() => onOpenExplainXai({ kind: 'timeline', id: a.id, rawItem: a })}
                      >
                        <Sparkles className="h-3 w-3 text-violet-600" /> Explain with XAI
                      </ActionButton>
                    )}
                  </div>
                )
              })}
            </div>
            {totalUnresPages > 1 && (
              <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-5 py-2.5 text-xs text-slate-600">
                <span className="font-mono text-[11px]">
                  Showing {(safeUnresPage - 1) * UNRES_PAGE_SIZE + 1}–{Math.min(safeUnresPage * UNRES_PAGE_SIZE, filteredUnresolved.length)} of {filteredUnresolved.length} (Page {safeUnresPage} of {totalUnresPages})
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safeUnresPage <= 1}
                    onClick={() => setUnresolvedPage((p) => Math.max(1, p - 1))}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <button
                    type="button"
                    disabled={safeUnresPage >= totalUnresPages}
                    onClick={() => setUnresolvedPage((p) => Math.min(totalUnresPages, p + 1))}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </Panel>
    </div>
  )
}

export function GraphTab({
  activeCase,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  onOpenExplainXai?: (target: XaiFocusTarget) => void
}) {
  const [viewMode, setViewMode] = useState<'3d' | '2d'>('3d')
  const [graphFilterMode, setGraphFilterMode] = useState<'attack_path' | 'full_mesh'>('attack_path')
  const [showEntities, setShowEntities] = useState(true)
  const [showArtifacts, setShowArtifacts] = useState(true)
  const [domainFilter, setDomainFilter] = useState('all')
  const [cypherText, setCypherText] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const graphQuery = useQuery({
    queryKey: ['graph', activeCase?.id],
    queryFn: () => api.getGraph(activeCase!.id),
    enabled: !!activeCase,
  })
  const corrQuery = useQuery({
    queryKey: ['correlations', activeCase?.id],
    queryFn: () => api.listCorrelations(activeCase!.id),
    enabled: !!activeCase,
  })

  const cypherMut = useMutation({
    mutationFn: () => api.exportGraphCypher(activeCase!.id),
    onSuccess: (res) => {
      setCypherText(res.cypher || '')
      setCopied(false)
    },
  })

  const g = graphQuery.data
  const correlations = corrQuery.data || []

  // Dynamic clean graph triage: filter nodes and edges based on user focus mode
  const { filteredNodes, filteredEdges } = useMemo(() => {
    if (!g) return { filteredNodes: [], filteredEdges: [] }
    const rawNodes: any[] = g.nodes || []
    const rawEdges: any[] = g.edges || []

    const validNodeMap = new Map<string, any>()
    for (const n of rawNodes) {
      if (graphFilterMode === 'attack_path') {
        const isCore = n.kind === 'Case' || n.kind === 'Evidence' || n.is_correlated === true
        if (!isCore) continue
      }
      if (!showEntities && n.kind === 'Entity') continue
      if (!showArtifacts && n.kind === 'Artifact') continue
      if (domainFilter !== 'all' && n.kind === 'Artifact' && n.domain !== domainFilter) continue
      validNodeMap.set(n.id, n)
    }

    const filteredE = rawEdges.filter(
      (e) => validNodeMap.has(e.source) && validNodeMap.has(e.target),
    )

    return { filteredNodes: Array.from(validNodeMap.values()), filteredEdges: filteredE }
  }, [g, graphFilterMode, showEntities, showArtifacts, domainFilter])

  const handleDownloadCypher = () => {
    if (!cypherText || !activeCase) return
    const blob = new Blob([cypherText], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${activeCase.case_number}_epistemic_graph.cypher`
    a.click()
    URL.revokeObjectURL(url)
  }

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect epistemic correlations and export Neo4j Cypher." />
  }

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Epistemic Correlation & Provenance Graph"
          subtitle="Causal dependencies strictly gated by multi-factor identity; temporal proximity alone never asserts causation"
          right={
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md border border-slate-300 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                Filtered: {filteredNodes.length} nodes · {filteredEdges.length} edges
              </span>
              <div className="flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-[11px] font-semibold">
                <button
                  type="button"
                  onClick={() => setViewMode('3d')}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                    viewMode === '3d' ? 'bg-[#090912] text-violet-200 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Box className="h-3 w-3" /> 3D Mesh
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('2d')}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                    viewMode === '2d' ? 'bg-blue-600 text-white shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  2D Cytoscape
                </button>
              </div>
              <ActionButton onClick={() => cypherMut.mutate()} disabled={cypherMut.isPending}>
                <GitBranch className="h-3.5 w-3.5" />
                {cypherMut.isPending ? 'Generating Cypher...' : 'Export Cypher'}
              </ActionButton>
            </div>
          }
        />

        {/* Forensic Graph Triage Controls */}
        <div className="border-b border-slate-200 bg-slate-50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            {/* Mode Switcher: Attack Path vs Full Mesh */}
            <div className="flex rounded-xl border border-slate-300 bg-white p-1 shadow-sm text-xs font-semibold">
              <button
                type="button"
                onClick={() => setGraphFilterMode('attack_path')}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition ${
                  graphFilterMode === 'attack_path'
                    ? 'bg-violet-600 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Zap className="h-3.5 w-3.5 text-cyan-300" />
                Attack Path Only (High-Signal Correlated Threats)
              </button>
              <button
                type="button"
                onClick={() => setGraphFilterMode('full_mesh')}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition ${
                  graphFilterMode === 'full_mesh'
                    ? 'bg-blue-600 text-white shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Layers className="h-3.5 w-3.5" />
                Full Evidence Mesh (Total: {g?.node_count ?? 0} nodes)
              </button>
            </div>

            {/* Layer Visibility Toggles */}
            <div className="flex flex-wrap items-center gap-4 text-xs font-semibold text-slate-700">
              <label className="flex items-center gap-1.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={showEntities}
                  onChange={(e) => setShowEntities(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>Entities (IP, User, Domain, File)</span>
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={showArtifacts}
                  onChange={(e) => setShowArtifacts(e.target.checked)}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>Artifact Nodes</span>
              </label>

              {/* Domain Filter Dropdown */}
              <div className="flex items-center gap-1.5 font-mono text-[11px]">
                <Filter className="h-3 w-3 text-slate-500" />
                <select
                  value={domainFilter}
                  onChange={(e) => setDomainFilter(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 outline-none focus:border-blue-500"
                >
                  <option value="all">All Domains</option>
                  <option value="logs">Logs (EVTX)</option>
                  <option value="network">Network (PCAP)</option>
                  <option value="disk">Disk / MFT</option>
                  <option value="registry">Registry</option>
                  <option value="email">Email</option>
                </select>
              </div>
            </div>
          </div>
        </div>

        {/* Interactive 3D Mesh OR 2D Cytoscape Canvas */}
        {g && (
          <div className="border-b border-slate-200 p-4">
            {viewMode === '3d' ? (
              <Suspense
                fallback={
                  <div className="obsidian-3d-frame flex h-[440px] items-center justify-center rounded-xl font-mono text-xs text-violet-200">
                    Rendering 3D Attack &amp; Correlation Mesh...
                  </div>
                }
              >
                <ThreeGraphCanvas
                  nodes={filteredNodes}
                  edges={filteredEdges}
                  onExplainXai={(el) =>
                    onOpenExplainXai?.({ kind: 'graph_element', id: el.artifact_id || el.id, rawItem: el })
                  }
                />
              </Suspense>
            ) : (
              <CytoscapeGraph
                nodes={filteredNodes}
                edges={filteredEdges}
                onExplainXai={(el) =>
                  onOpenExplainXai?.({ kind: 'graph_element', id: el.artifact_id || el.id, rawItem: el })
                }
              />
            )}
          </div>
        )}

        {g && (
          <div className="grid grid-cols-1 divide-y divide-slate-200 border-b border-slate-200 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
            <div className="bg-white p-4 lg:col-span-5">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">Graph Layer Status</div>
              <div className="mt-1.5 text-xs font-medium text-slate-800">{g.neo4j_status}</div>
              <div className="mt-3 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Top Degree Entities ({(g.top_entities || []).length})
              </div>
              <div className="mt-2 space-y-1.5">
                {(g.top_entities || []).slice(0, 8).map((ent: any, idx: number) => (
                  <div key={idx} className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs">
                    <span className="truncate font-mono text-slate-800">{ent.label || ent.node_id}</span>
                    <span className="ml-2 font-mono text-[10px] font-semibold text-blue-700">
                      deg={ent.degree} ({ent.kind})
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white p-4 lg:col-span-7">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">
                Graph Nodes Sample ({filteredNodes.length} filtered / {(g.nodes || []).length} total)
              </div>
              <div className="mt-2 grid max-h-60 grid-cols-1 gap-2 overflow-y-auto sm:grid-cols-2">
                {filteredNodes.slice(0, 24).map((n: any) => (
                  <div key={n.id} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <StatusPill status={n.kind} />
                      {n.domain && <span className="font-mono text-[10px] text-slate-500">{n.domain}</span>}
                    </div>
                    <div className="mt-1 truncate font-semibold text-slate-900">{n.label || n.id}</div>
                    {n.sha256 && <div className="font-mono text-[10px] text-slate-500">sha256={shortHash(n.sha256, 12)}</div>}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {cypherText !== null && (
          <div className="border-b border-slate-200 bg-[#090912] p-4 text-white">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-[11px] uppercase tracking-wider text-violet-300">
                Idempotent Neo4j Cypher MERGE Export (Audited)
              </span>
              <div className="flex gap-2">
                <ActionButton
                  variant="secondary"
                  onClick={() => {
                    navigator.clipboard?.writeText(cypherText)
                    setCopied(true)
                  }}
                >
                  <Copy className="h-3 w-3" /> {copied ? 'Copied' : 'Copy'}
                </ActionButton>
                <ActionButton variant="secondary" onClick={handleDownloadCypher}>
                  <Download className="h-3 w-3" /> Save .cypher
                </ActionButton>
              </div>
            </div>
            <pre className="max-h-64 overflow-auto rounded-lg border border-violet-500/25 bg-[#05050A] p-3 font-mono text-[11px] text-emerald-300">
              {cypherText}
            </pre>
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title="Epistemic Correlations Breakdown"
          subtitle="CAUSAL_DEPENDENCY vs CORRELATIONAL_ASSOCIATION · Causal dependencies strictly gated by multi-factor identity; temporal proximity alone never asserts causation"
          right={
            <div className="flex flex-wrap items-center gap-2">
              {g && (
                <span className="font-mono text-[11px] font-semibold text-slate-600">
                  nodes={g.node_count} · edges={g.edge_count}
                </span>
              )}
              <div className="flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-[11px] font-semibold">
                <button
                  type="button"
                  onClick={() => setViewMode('3d')}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                    viewMode === '3d' ? 'bg-[#090912] text-violet-200 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <Box className="h-3 w-3" /> 3D Mesh
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('2d')}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 ${
                    viewMode === '2d' ? 'bg-blue-600 text-white shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  2D Cytoscape
                </button>
              </div>
              <ActionButton onClick={() => cypherMut.mutate()} disabled={cypherMut.isPending}>
                <GitBranch className="h-3.5 w-3.5" />
                {cypherMut.isPending ? 'Generating Cypher...' : 'Export Cypher'}
              </ActionButton>
            </div>
          }
        />

        {/* Interactive 3D Mesh OR 2D Cytoscape Canvas */}
        {g && (
          <div className="border-b border-slate-200 p-4">
            {viewMode === '3d' ? (
              <Suspense
                fallback={
                  <div className="obsidian-3d-frame flex h-[440px] items-center justify-center rounded-xl font-mono text-xs text-violet-200">
                    Rendering 3D Attack &amp; Correlation Mesh...
                  </div>
                }
              >
                <ThreeGraphCanvas
                  nodes={g.nodes || []}
                  edges={g.edges || []}
                  onExplainXai={(el) =>
                    onOpenExplainXai?.({ kind: 'graph_element', id: el.artifact_id || el.id, rawItem: el })
                  }
                />
              </Suspense>
            ) : (
              <CytoscapeGraph
                nodes={g.nodes || []}
                edges={g.edges || []}
                onExplainXai={(el) =>
                  onOpenExplainXai?.({ kind: 'graph_element', id: el.artifact_id || el.id, rawItem: el })
                }
              />
            )}
          </div>
        )}

        {g && (
          <div className="grid grid-cols-1 divide-y divide-slate-200 border-b border-slate-200 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
            <div className="bg-white p-4 lg:col-span-5">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">Graph Layer Status</div>
              <div className="mt-1.5 text-xs font-medium text-slate-800">{g.neo4j_status}</div>
              <div className="mt-3 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Top Degree Entities ({(g.top_entities || []).length})
              </div>
              <div className="mt-2 space-y-1.5">
                {(g.top_entities || []).slice(0, 8).map((ent: any, idx: number) => (
                  <div key={idx} className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs">
                    <span className="truncate font-mono text-slate-800">{ent.label || ent.node_id}</span>
                    <span className="ml-2 font-mono text-[10px] font-semibold text-blue-700">
                      deg={ent.degree} ({ent.kind})
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white p-4 lg:col-span-7">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">
                Graph Nodes Sample ({(g.nodes || []).length} total)
              </div>
              <div className="mt-2 grid max-h-60 grid-cols-1 gap-2 overflow-y-auto sm:grid-cols-2">
                {(g.nodes || []).slice(0, 24).map((n: any) => (
                  <div key={n.id} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <StatusPill status={n.kind} />
                      {n.domain && <span className="font-mono text-[10px] text-slate-500">{n.domain}</span>}
                    </div>
                    <div className="mt-1 truncate font-semibold text-slate-900">{n.label || n.id}</div>
                    {n.sha256 && <div className="font-mono text-[10px] text-slate-500">sha256={shortHash(n.sha256, 12)}</div>}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {cypherText !== null && (
          <div className="border-b border-slate-200 bg-[#090912] p-4 text-white">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-[11px] uppercase tracking-wider text-violet-300">
                Idempotent Neo4j Cypher MERGE Export (Audited)
              </span>
              <div className="flex gap-2">
                <ActionButton
                  variant="secondary"
                  onClick={() => {
                    navigator.clipboard?.writeText(cypherText)
                    setCopied(true)
                  }}
                >
                  <Copy className="h-3 w-3" /> {copied ? 'Copied' : 'Copy'}
                </ActionButton>
                <ActionButton variant="secondary" onClick={handleDownloadCypher}>
                  <Download className="h-3 w-3" /> Save .cypher
                </ActionButton>
              </div>
            </div>
            <pre className="max-h-64 overflow-auto rounded-lg border border-violet-500/25 bg-[#05050A] p-3 font-mono text-[11px] text-emerald-300">
              {cypherText}
            </pre>
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title="Epistemic Correlations Breakdown"
          subtitle="CAUSAL_DEPENDENCY vs CORRELATIONAL_ASSOCIATION vs COINCIDENTAL_NOISE vs AMBIGUOUS_UNKNOWN"
          right={<span className="font-mono text-xs font-semibold text-blue-700">{correlations.length} Links</span>}
        />
        {correlations.length === 0 ? (
          <div className="p-4">
            <EmptyNotice title="No Correlations Computed" detail="Run Correlation or Full Reconstruction on extracted artifacts." />
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {correlations.map((c: any) => (
              <div key={c.id} className="space-y-2 p-4 text-xs hover:bg-slate-50/70">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill status={c.epistemic_label || 'AMBIGUOUS_UNKNOWN'} />
                    <span className="font-mono font-semibold text-blue-700">{c.link_type}</span>
                    <span className="rounded border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-700">
                      method={c.matching_method || 'UNSPECIFIED'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                    <span className={c.causation_established ? 'font-bold text-emerald-700' : 'font-bold text-amber-700'}>
                      causation={String(c.causation_established)}
                    </span>
                    <span className="text-slate-600">
                      conf={Number(c.confidence).toFixed(2)} · uncertainty={Number(c.uncertainty_score ?? 0.5).toFixed(2)}
                    </span>
                    {onOpenExplainXai && (
                      <ActionButton
                        variant="secondary"
                        className="px-2.5 py-1 text-[10px]"
                        onClick={() => onOpenExplainXai({ kind: 'correlation', id: c.id, rawItem: c })}
                      >
                        <Sparkles className="h-3 w-3 text-violet-600" /> Explain with XAI
                      </ActionButton>
                    )}
                  </div>
                </div>
                <div className="text-slate-700">{c.rationale}</div>
                {Array.isArray(c.missing_factors) && c.missing_factors.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    <span className="font-mono text-[10px] font-semibold uppercase text-amber-700">Missing Factors:</span>
                    {c.missing_factors.map((mf: string, i: number) => (
                      <span
                        key={i}
                        className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[10px] text-amber-800"
                      >
                        {mf}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  )
}

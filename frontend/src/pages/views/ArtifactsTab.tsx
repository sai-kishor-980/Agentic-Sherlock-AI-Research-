import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Binary, ChevronDown, ChevronRight, Clock, Loader2, RefreshCw, Search } from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { ByteInspectDrawer } from '@/components/ByteInspectDrawer'
import { formatUtc, shortHash } from '@/lib/utils'

const PAGE_SIZE = 25
const BASE_DOMAINS = ['all', 'logs', 'email', 'disk', 'network', 'registry', 'memory', 'host']

export function ArtifactsTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const [domainFilter, setDomainFilter] = useState('all')
  const [searchTerm, setSearchTerm] = useState('')
  const [page, setPage] = useState(1)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [inspectArtifact, setInspectArtifact] = useState<any | null>(null)

  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
    refetchOnWindowFocus: true,
  })
  const agentsQuery = useQuery({
    queryKey: ['agents', activeCase?.id],
    queryFn: () => api.listAgents(activeCase!.id),
    enabled: !!activeCase,
  })

  const assessmentByArtifactId = useMemo(() => {
    const map = new Map<string, { agentName: string; verdict: string; confidence?: number; rationale?: string }>()
    const rows = agentsQuery.data || []
    for (const ag of rows) {
      if (ag.agent_name === 'supervisor_agent') continue
      const assessments = ag.structured_output?.artifact_assessments
      if (assessments && typeof assessments === 'object') {
        for (const [aid, entry] of Object.entries<any>(assessments)) {
          if (!map.has(aid) && entry) {
            map.set(aid, {
              agentName: ag.agent_name,
              verdict: String(entry.verdict || 'UNASSESSED_BY_MODEL'),
              confidence: entry.confidence,
              rationale: entry.rationale,
            })
          }
        }
      }
    }
    return map
  }, [agentsQuery.data])

  const filtered = useMemo(() => {
    const list = artifactsQuery.data || []
    const q = searchTerm.trim().toLowerCase()
    return list.filter((a: any) => {
      if (domainFilter !== 'all' && a.artifact_domain !== domainFilter) return false
      if (!q) return true
      return (
        String(a.summary || '').toLowerCase().includes(q) ||
        String(a.artifact_type || '').toLowerCase().includes(q) ||
        String(a.source_locator || '').toLowerCase().includes(q) ||
        String(a.source_filename || '').toLowerCase().includes(q) ||
        String(a.id || '').toLowerCase().includes(q)
      )
    })
  }, [artifactsQuery.data, domainFilter, searchTerm])

  const domainCounts = useMemo(() => {
    const list = artifactsQuery.data || []
    const counts: Record<string, number> = { all: list.length }
    for (const a of list) {
      counts[a.artifact_domain] = (counts[a.artifact_domain] || 0) + 1
    }
    return counts
  }, [artifactsQuery.data])

  const availableDomains = useMemo(() => {
    const list = artifactsQuery.data || []
    const set = new Set<string>(BASE_DOMAINS)
    for (const a of list) {
      if (a.artifact_domain) set.add(a.artifact_domain)
    }
    // Retain only domains that either are 'all' or have > 0 items or are core
    return Array.from(set).filter((d) => d === 'all' || (domainCounts[d] || 0) > 0 || ['logs', 'disk', 'network', 'email'].includes(d))
  }, [artifactsQuery.data, domainCounts])

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select an investigation case to explore normalized forensic artifacts." />
  }

  const totalCount = (artifactsQuery.data || []).length
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const slice = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Forensic Artifacts Explorer"
          subtitle="Complete normalized extraction inventory with timezone provenance, per-artifact agent verdict, and bounded working-copy byte inspection"
          right={
            <div className="flex flex-wrap items-center gap-3">
              <div className="font-mono text-xs font-semibold text-blue-700">
                {artifactsQuery.isLoading
                  ? 'Querying artifacts...'
                  : `Showing ${filtered.length} / ${totalCount} artifacts`}
              </div>
              <ActionButton
                variant="secondary"
                disabled={artifactsQuery.isFetching}
                onClick={() => {
                  artifactsQuery.refetch()
                  agentsQuery.refetch()
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 text-blue-600 ${artifactsQuery.isFetching ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </ActionButton>
            </div>
          }
        />

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
          <div className="flex flex-wrap gap-1.5">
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
              placeholder="Filter summary, type, locator, ID..."
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
          </div>
        </div>

        {artifactsQuery.isLoading ? (
          <div className="flex flex-col items-center justify-center p-12 text-slate-500 space-y-3">
            <Loader2 className="h-8 w-8 animate-spin text-blue-600" />
            <div className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-700">
              Loading Normalized Forensic Artifacts...
            </div>
            <div className="text-xs text-slate-400">Fetching evidentiary records from authorized case vault</div>
          </div>
        ) : artifactsQuery.isError ? (
          <div className="m-4 rounded-xl border border-rose-300 bg-rose-50 p-6 text-center space-y-3">
            <AlertTriangle className="h-8 w-8 text-rose-600 mx-auto" />
            <div className="font-semibold text-rose-900">Failed to Load Artifacts</div>
            <div className="text-xs text-rose-700 font-mono">
              {(artifactsQuery.error as any)?.message || 'An unexpected error occurred while querying forensic artifacts.'}
            </div>
            <ActionButton onClick={() => artifactsQuery.refetch()}>Retry Query</ActionButton>
          </div>
        ) : slice.length === 0 ? (
          <div className="p-4">
            <EmptyNotice
              title={totalCount === 0 ? 'No Artifacts Extracted Yet' : 'No Matching Artifacts'}
              detail={
                totalCount === 0
                  ? 'Upload authorized evidence in Evidence & Vault and click "Run Full Investigation" to trigger extraction and multi-agent reconstruction.'
                  : 'Clear or adjust the domain filter or search term above.'
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {slice.map((a: any) => {
              const tprov = a.payload?._time_provenance || {}
              const tzConf = tprov.timezone_confidence || (a.event_timestamp ? 'EXACT_UTC' : 'UNSPECIFIED')
              const assess = assessmentByArtifactId.get(a.id)
              const isExpanded = expandedId === a.id
              return (
                <div key={a.id} className="bg-white transition hover:bg-slate-50/70">
                  <div className="flex flex-wrap items-start justify-between gap-4 px-4 py-3.5 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() => setExpandedId(isExpanded ? null : a.id)}
                          aria-label="Toggle artifact details"
                          className="text-slate-500 hover:text-slate-900"
                        >
                          {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </button>
                        <StatusPill status={a.artifact_domain} />
                        <span className="font-mono font-semibold text-blue-700">{a.artifact_type}</span>
                        <StatusPill status={tzConf} />
                        {assess ? (
                          <StatusPill status={assess.verdict} />
                        ) : (
                          <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                            NO_AGENT_RUN
                          </span>
                        )}
                        {tprov.is_timestomp_suspect && (
                          <span className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                            <AlertTriangle className="h-3 w-3" /> TIMESTOMP_SUSPECT
                          </span>
                        )}
                      </div>

                      <div className="mt-1.5 text-sm font-medium text-slate-900">{a.summary}</div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px] text-slate-500">
                        <span>id={shortHash(a.id, 10)}</span>
                        <span>src={a.source_filename} ({a.source_locator})</span>
                        <span>tool={a.extraction_tool}</span>
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3 text-slate-400" />
                          {a.event_timestamp ? formatUtc(a.event_timestamp) : `RAW: ${tprov.raw_timestamp || 'None'}`}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <ActionButton variant="secondary" onClick={() => setInspectArtifact(a)}>
                        <Binary className="h-3.5 w-3.5 text-violet-600" /> Inspect Bytes
                      </ActionButton>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="space-y-3 border-t border-slate-200 bg-slate-50 px-6 py-4 text-xs">
                      {assess && (
                        <div className="rounded-lg border border-slate-200 bg-white p-3">
                          <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">
                            Agent Assessment ({assess.agentName}) · verdict={assess.verdict}
                            {assess.confidence !== undefined ? ` · conf=${assess.confidence}` : ''}
                          </div>
                          <div className="mt-1 text-slate-700">{assess.rationale}</div>
                        </div>
                      )}

                      {Object.keys(tprov).length > 0 && (
                        <div className="grid grid-cols-2 gap-2 rounded-lg border border-slate-200 bg-white p-3 font-mono text-[11px] sm:grid-cols-4">
                          <div>
                            <div className="text-[10px] text-slate-500">Raw Timestamp</div>
                            <div className="mt-0.5 font-semibold text-slate-900">{String(tprov.raw_timestamp ?? '—')}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500">Precision</div>
                            <div className="mt-0.5 font-semibold text-blue-700">{String(tprov.precision ?? 'UNKNOWN')}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500">FS Semantics</div>
                            <div className="mt-0.5 text-slate-800">{String(tprov.filesystem_semantics ?? 'GENERIC')}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500">Source Timezone</div>
                            <div className="mt-0.5 text-slate-800">{String(tprov.source_timezone ?? 'UNSPECIFIED')}</div>
                          </div>
                          {tprov.ambiguity_reason && (
                            <div className="col-span-full font-medium text-amber-800">Ambiguity: {tprov.ambiguity_reason}</div>
                          )}
                        </div>
                      )}

                      <div>
                        <div className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          Normalized Payload
                        </div>
                        <pre className="max-h-56 overflow-auto rounded-lg border border-violet-500/25 bg-[#090912] p-3 font-mono text-[11px] text-emerald-300">
                          {JSON.stringify(a.payload, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}

        {filtered.length > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-3 text-xs">
            <span className="font-mono text-slate-600">
              Page {safePage} of {totalPages}
            </span>
            <div className="flex gap-2">
              <ActionButton variant="secondary" disabled={safePage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                Previous
              </ActionButton>
              <ActionButton
                variant="secondary"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Next
              </ActionButton>
            </div>
          </div>
        )}
      </Panel>

      <ByteInspectDrawer
        caseId={activeCase.id}
        artifact={inspectArtifact}
        onClose={() => setInspectArtifact(null)}
      />
    </div>
  )
}

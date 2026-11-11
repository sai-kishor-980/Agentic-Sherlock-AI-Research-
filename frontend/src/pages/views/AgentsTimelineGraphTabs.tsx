import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, CaseRecord } from '@/lib/api'
import { CytoscapeGraph } from '@/components/CytoscapeGraph'
import { EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { formatUtc } from '@/lib/utils'

export function AgentsTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const agentsQuery = useQuery({
    queryKey: ['agents', activeCase?.id],
    queryFn: () => api.listAgents(activeCase!.id),
    enabled: !!activeCase,
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect H-MACFR domain agent executions." />
  }

  const runs = agentsQuery.data || []

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader
          title="H-MACFR Multi-Agent & Supervisor Executions"
          subtitle="Domain isolation · Explicit model/adapter provenance · Zero fabricated missing inference"
        />
        {runs.length === 0 ? (
          <div className="p-4">
            <EmptyNotice title="No Agent Executions Recorded" detail="Trigger the H-MACFR reconstruction pipeline from Dashboard & Cases." />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-px bg-[#292936] md:grid-cols-2">
            {runs.map((r: any) => (
              <div key={r.id} className="bg-[#12121B] p-4">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold text-white">{r.agent_name}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-[#A1A1AA]">
                      provider={r.provider || '—'} · model={r.model_name || '—'} · adapter={r.adapter_name || '—'}
                    </div>
                  </div>
                  <StatusPill status={r.status} />
                </div>

                {r.failure_details && (
                  <div className="mt-3 border border-rose-500/40 bg-rose-950/30 px-3 py-2 font-mono text-[11px] text-rose-200">
                    {r.failure_details}
                  </div>
                )}

                {r.limitations?.length > 0 && (
                  <div className="mt-2 text-[11px] text-amber-300/90">
                    Note: {r.limitations.join(' ')}
                  </div>
                )}

                <div className="mt-3 border-t border-[#292936] pt-2 text-xs text-[#E4E4E7]">
                  <div className="font-mono text-[10px] uppercase text-[#A78BFA]">
                    Deterministic Extracted Baseline ({r.structured_output?.deterministic_findings?.length || 0} facts)
                  </div>
                  <div className="mt-1 text-xs text-[#A1A1AA]">
                    {r.structured_output?.deterministic_summary || 'No observations in this domain.'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  )
}

export function TimelineTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const [domainFilter, setDomainFilter] = useState('all')
  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect chronological timeline artifacts." />
  }

  const events = (artifactsQuery.data || []).filter(
    (a: any) => a.event_timestamp && (domainFilter === 'all' || a.artifact_domain === domainFilter),
  )

  return (
    <Panel>
      <PanelHeader
        title={`Chronological Forensic Timeline (${events.length} timestamped events)`}
        subtitle="Constructed strictly from extracted artifact timestamps & provenance locators"
        right={
          <div className="flex gap-1">
            {['all', 'email', 'network', 'disk', 'logs', 'registry', 'memory'].map((d) => (
              <button
                key={d}
                onClick={() => setDomainFilter(d)}
                className={`border px-2 py-1 font-mono text-[10px] uppercase ${
                  domainFilter === d
                    ? 'border-[#8B5CF6] bg-[#8B5CF6]/20 text-white'
                    : 'border-[#292936] bg-[#0B0B10] text-[#A1A1AA]'
                }`}
              >
                {d}
              </button>
            ))}
          </div>
        }
      />
      <div className="divide-y divide-[#292936]">
        {events.length === 0 ? (
          <div className="p-4">
            <EmptyNotice title="No Timestamped Events" detail="Run extraction pipeline on evidence containing timestamps." />
          </div>
        ) : (
          events.map((ev: any) => (
            <div key={ev.id} className="grid grid-cols-12 gap-4 px-4 py-3 text-xs">
              <div className="col-span-3 font-mono text-[11px] text-[#A78BFA]">{formatUtc(ev.event_timestamp)}</div>
              <div className="col-span-2">
                <StatusPill status={ev.artifact_domain} />
              </div>
              <div className="col-span-7">
                <div className="font-medium text-white">{ev.summary}</div>
                <div className="mt-0.5 font-mono text-[10px] text-[#6B6B7B]">
                  {ev.source_filename} · {ev.source_locator} · {ev.extraction_tool}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </Panel>
  )
}

export function GraphTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const graphQuery = useQuery({
    queryKey: ['graph', activeCase?.id],
    queryFn: () => api.getGraph(activeCase!.id),
    enabled: !!activeCase,
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to explore its Cytoscape investigation graph." />
  }

  const g = graphQuery.data

  return (
    <Panel>
      <PanelHeader
        title="Investigation Evidence & Entity Graph"
        subtitle={
          g
            ? `${g.node_count} nodes · ${g.edge_count} edges · Neo4j: ${g.neo4j_status}`
            : 'Loading graph...'
        }
      />
      <div className="p-4">
        {g && g.nodes?.length > 0 ? (
          <CytoscapeGraph nodes={g.nodes} edges={g.edges} />
        ) : (
          <EmptyNotice title="Graph Empty" detail="Extract and correlate evidence to populate the investigation graph." />
        )}
      </div>
    </Panel>
  )
}


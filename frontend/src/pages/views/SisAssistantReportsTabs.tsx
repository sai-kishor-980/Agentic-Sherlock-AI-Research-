import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Download, FilePlus2, Send, ShieldCheck } from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { formatUtc, shortHash } from '@/lib/utils'

export function SisXaiTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const qc = useQueryClient()
  const [selectedIdx, setSelectedIdx] = useState(0)
  const [targetClaimId, setTargetClaimId] = useState('tl-1')
  const [reason, setReason] = useState('')
  const [altHyp, setAltHyp] = useState('')
  const [sisErr, setSisErr] = useState<string | null>(null)

  const sisQuery = useQuery({
    queryKey: ['sis', activeCase?.id],
    queryFn: () => api.listSis(activeCase!.id),
    enabled: !!activeCase,
  })
  const challengesQuery = useQuery({
    queryKey: ['challenges', activeCase?.id],
    queryFn: () => api.listChallenges(activeCase!.id),
    enabled: !!activeCase,
  })

  const buildSisMut = useMutation({
    mutationFn: () => api.buildSis(activeCase!.id),
    onSuccess: () => {
      setSisErr(null)
      setSelectedIdx(0)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed to build SIS snapshot'),
  })

  const submitReviewMut = useMutation({
    mutationFn: (sisId: string) => api.submitSisReview(activeCase!.id, sisId),
    onSuccess: () => {
      setSisErr(null)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['audit', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed submitting SIS for review'),
  })

  const challengeMut = useMutation({
    mutationFn: (sisId: string) =>
      api.createChallenge(activeCase!.id, {
        sis_version_id: sisId,
        target_claim_id: targetClaimId,
        challenge_reason: reason,
        alternative_hypothesis: altHyp,
      }),
    onSuccess: () => {
      setSisErr(null)
      setReason('')
      setAltHyp('')
      qc.invalidateQueries({ queryKey: ['challenges', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed raising challenge'),
  })

  const resolveMut = useMutation({
    mutationFn: (cid: string) =>
      api.resolveChallenge(activeCase!.id, cid, {
        status: 'RESOLVED',
        resolution_notes: 'Reviewed and verified by investigator.',
      }),
    onSuccess: () => {
      setSisErr(null)
      qc.invalidateQueries({ queryKey: ['challenges', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed resolving challenge'),
  })

  const versions = sisQuery.data || []
  const current = versions[selectedIdx]
  const prior = versions[selectedIdx + 1]
  const diffQuery = useQuery({
    queryKey: ['sis-diff', activeCase?.id, prior?.version_number, current?.version_number],
    queryFn: () => api.diffSis(activeCase!.id, prior!.version_number, current!.version_number),
    enabled: !!activeCase && !!prior && !!current,
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to view versioned SIS, XAI claims, and challenges." />
  }

  const state = current?.state_payload || {}
  const xaiClaims = current?.xai_trace?.claims || []

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Shared Investigation State (SIS) Versions"
          subtitle="Immutable SHA-256 hashed reconstruction state separating established facts from unknowns & hypotheses"
          right={
            <div className="flex gap-2">
              {current?.status === 'DRAFT' && (
                <ActionButton
                  variant="secondary"
                  onClick={() => submitReviewMut.mutate(current.id)}
                  disabled={submitReviewMut.isPending}
                >
                  Submit v{current.version_number} for Review
                </ActionButton>
              )}
              <ActionButton onClick={() => buildSisMut.mutate()} disabled={buildSisMut.isPending}>
                Rebuild New SIS Snapshot
              </ActionButton>
            </div>
          }
        />
        {sisErr && (
          <div className="border-b border-rose-500/40 bg-rose-950/30 px-4 py-2 text-xs text-rose-200">{sisErr}</div>
        )}
        {versions.length === 0 ? (
          <div className="p-4">
            <EmptyNotice title="No SIS Snapshots" detail="Run pipeline or click Rebuild New SIS Snapshot." />
          </div>
        ) : (
          <div className="p-4 space-y-4">
            <div className="flex flex-wrap gap-2">
              {versions.map((v: any, idx: number) => (
                <button
                  key={v.id}
                  onClick={() => setSelectedIdx(idx)}
                  className={`flex items-center gap-2 border px-3 py-1.5 text-xs ${
                    idx === selectedIdx
                      ? 'border-[#8B5CF6] bg-[#8B5CF6]/15 text-white'
                      : 'border-[#292936] bg-[#0B0B10] text-[#A1A1AA]'
                  }`}
                >
                  <span className="font-mono">v{v.version_number}</span>
                  <StatusPill status={v.status} />
                </button>
              ))}
            </div>

            {diffQuery.data && (
              <div className="border border-[#8B5CF6]/40 bg-[#8B5CF6]/5 px-3 py-2 font-mono text-[11px] text-[#C4B5FD]">
                Diff v{diffQuery.data.from_version} → v{diffQuery.data.to_version}: findings Δ
                {diffQuery.data.findings_delta >= 0 ? '+' : ''}
                {diffQuery.data.findings_delta} · timeline Δ{diffQuery.data.timeline_delta >= 0 ? '+' : ''}
                {diffQuery.data.timeline_delta} · correlations Δ
                {diffQuery.data.correlations_delta >= 0 ? '+' : ''}
                {diffQuery.data.correlations_delta} · entities Δ{diffQuery.data.entities_delta >= 0 ? '+' : ''}
                {diffQuery.data.entities_delta}
              </div>
            )}

            {current && (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="space-y-3 border border-[#292936] bg-[#0B0B10] p-4 lg:col-span-7">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[#A78BFA]">
                    Findings &amp; Correlations (v{current.version_number} · {shortHash(current.snapshot_hash, 16)})
                  </div>
                  {(state.correlations || []).map((c: any) => (
                    <div key={c.id} className="border border-[#292936] bg-[#12121B] p-3 text-xs">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="text-[#A78BFA]">{c.link_type}</span>
                        <span className={c.causation_established ? 'text-emerald-300' : 'text-amber-300'}>
                          causation_established={String(c.causation_established)} · conf={c.confidence}
                        </span>
                      </div>
                      <div className="mt-1 text-white">{c.rationale}</div>
                      {c.supporting_evidence_ids?.length > 0 && (
                        <div className="mt-1 font-mono text-[10px] text-[#6B6B7B]">
                          Evidence Refs: {c.supporting_evidence_ids.join(', ')}
                        </div>
                      )}
                    </div>
                  ))}
                  {(state.findings || []).slice(0, 12).map((f: any) => (
                    <div key={f.finding_id} className="border border-[#292936] bg-[#12121B] p-3 text-xs">
                      <div className="flex items-center justify-between font-mono text-[10px]">
                        <span className="text-[#A78BFA]">{f.finding_id} · {f.agent}</span>
                        <StatusPill status={f.classification} />
                      </div>
                      <div className="mt-1 font-medium text-white">{f.statement}</div>
                      {f.supporting_evidence_ids?.length > 0 && (
                        <div className="mt-1 font-mono text-[10px] text-[#6B6B7B]">
                          Cited Evidence: {f.supporting_evidence_ids.join(', ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                <div className="space-y-3 border border-[#292936] bg-[#0B0B10] p-4 lg:col-span-5">
                  <div className="text-xs font-semibold uppercase tracking-wider text-amber-300">
                    Contradictions, Unknowns &amp; Limitations
                  </div>
                  {(state.contradictions || []).map((ct: any, i: number) => (
                    <div key={i} className="border border-rose-500/40 bg-rose-950/30 p-2.5 text-xs text-rose-200">
                      {ct.type}: {ct.detail}
                    </div>
                  ))}
                  {(state.unknowns || []).map((u: string, i: number) => (
                    <div key={i} className="text-xs text-[#A1A1AA]">• Unknown: {u}</div>
                  ))}
                  {(state.limitations || []).slice(0, 8).map((l: string, i: number) => (
                    <div key={i} className="text-xs text-[#6B6B7B]">• Limitation: {l}</div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Panel>

      {/* XAI Trace & Investigator Challenges */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel className="lg:col-span-6">
          <PanelHeader title={`XAI Claim Provenance Trace (${xaiClaims.length})`} />
          <div className="max-h-72 overflow-y-auto divide-y divide-[#292936]">
            {xaiClaims.slice(0, 20).map((xc: any) => (
              <div key={xc.claim_id} className="p-3 text-xs">
                <div className="font-mono text-[11px] text-[#A78BFA]">
                  {xc.claim_id} · {xc.source} · conf={xc.confidence}
                </div>
                <div className="mt-1 text-white">{xc.claim}</div>
                {xc.alternative_explanation && (
                  <div className="mt-1 text-[11px] text-[#A1A1AA]">Alt: {xc.alternative_explanation}</div>
                )}
              </div>
            ))}
          </div>
        </Panel>

        <Panel className="lg:col-span-6">
          <PanelHeader title="Investigator Challenges" subtitle="Open challenges block SIS approval until resolved" />
          <div className="space-y-3 p-4">
            {current && (
              <form
                className="space-y-2 border-b border-[#292936] pb-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  challengeMut.mutate(current.id)
                }}
              >
                <div className="grid grid-cols-2 gap-2">
                  <input
                    required
                    value={targetClaimId}
                    onChange={(e) => setTargetClaimId(e.target.value)}
                    placeholder="Claim ID (e.g. tl-1)"
                    className="border border-[#292936] bg-[#0B0B10] px-2.5 py-1.5 text-xs text-white"
                  />
                  <input
                    value={altHyp}
                    onChange={(e) => setAltHyp(e.target.value)}
                    placeholder="Alternative hypothesis"
                    className="border border-[#292936] bg-[#0B0B10] px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
                <div className="flex gap-2">
                  <input
                    required
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Challenge rationale..."
                    className="flex-1 border border-[#292936] bg-[#0B0B10] px-2.5 py-1.5 text-xs text-white"
                  />
                  <ActionButton type="submit" disabled={challengeMut.isPending}>
                    Raise
                  </ActionButton>
                </div>
              </form>
            )}
            <div className="space-y-2">
              {(challengesQuery.data || []).map((ch: any) => (
                <div key={ch.id} className="flex items-center justify-between gap-2 border border-[#292936] bg-[#0B0B10] p-2.5 text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[#A78BFA]">{ch.target_claim_id}</span>
                      <StatusPill status={ch.status} />
                    </div>
                    <div className="mt-1 text-white">{ch.challenge_reason}</div>
                  </div>
                  {ch.status === 'OPEN' && (
                    <ActionButton variant="secondary" className="px-2 py-1 text-[10px]" onClick={() => resolveMut.mutate(ch.id)}>
                      <Check className="h-3 w-3" /> Resolve
                    </ActionButton>
                  )}
                </div>
              ))}
            </div>
          </div>
        </Panel>
      </div>
    </div>
  )
}

export function AssistantTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const [question, setQuestion] = useState('')
  const [history, setHistory] = useState<any[]>([])
  const [askErr, setAskErr] = useState<string | null>(null)

  const askMut = useMutation({
    mutationFn: (q: string) => api.queryAssistant(activeCase!.id, q),
    onSuccess: (res, q) => {
      setAskErr(null)
      setHistory((prev) => [...prev, { question: q, ...res }])
      setQuestion('')
    },
    onError: (e: any) => setAskErr(e?.message || 'Assistant query failed'),
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to query the RAG-grounded Investigator Assistant." />
  }

  return (
    <Panel>
      <PanelHeader
        title="Evidence-Grounded Investigator Assistant"
        subtitle="Case-scoped ChromaDB vector retrieval with exact artifact citations — zero cross-case leakage"
      />
      <div className="space-y-4 p-4">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            if (question.trim().length >= 3) askMut.mutate(question)
          }}
        >
          <input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask about domains, attachments, event logons, or correlations in this case..."
            className="flex-1 border border-[#292936] bg-[#0B0B10] px-3 py-2 text-xs text-white outline-none focus:border-[#8B5CF6]"
          />
          <ActionButton type="submit" disabled={askMut.isPending}>
            <Send className="h-3.5 w-3.5" /> Query RAG
          </ActionButton>
        </form>
        {askErr && (
          <div className="border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">{askErr}</div>
        )}

        <div className="space-y-3">
          {history.map((item, idx) => (
            <div key={idx} className="border border-[#292936] bg-[#0B0B10] p-4 text-xs">
              <div className="font-semibold text-[#A78BFA]">Q: {item.question}</div>
              <pre className="mt-2 whitespace-pre-wrap font-sans text-xs leading-relaxed text-white">{item.answer}</pre>
              {item.grounded_evidence_ids?.length > 0 && (
                <div className="mt-2 font-mono text-[11px] text-emerald-300">
                  Cited Evidence IDs: {item.grounded_evidence_ids.join(', ')}
                </div>
              )}
              {item.retrieval_trace?.length > 0 && (
                <div className="mt-2 border-t border-[#292936] pt-2 font-mono text-[10px] text-[#6B6B7B]">
                  Retrieved {item.retrieval_trace.length} vector chunks (case-scoped ChromaDB)
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </Panel>
  )
}

export function ReportsAuditTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const qc = useQueryClient()
  const [actionErr, setActionErr] = useState<string | null>(null)

  const sisQuery = useQuery({
    queryKey: ['sis', activeCase?.id],
    queryFn: () => api.listSis(activeCase!.id),
    enabled: !!activeCase,
  })
  const reportsQuery = useQuery({
    queryKey: ['reports', activeCase?.id],
    queryFn: () => api.listReports(activeCase!.id),
    enabled: !!activeCase,
  })
  const auditQuery = useQuery({
    queryKey: ['audit', activeCase?.id],
    queryFn: () => api.getCaseAudit(activeCase!.id),
    enabled: !!activeCase,
  })

  const approveMut = useMutation({
    mutationFn: (sisId: string) => api.approveSis(activeCase!.id, sisId),
    onSuccess: () => {
      setActionErr(null)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['audit', activeCase?.id] })
    },
    onError: (e: any) => setActionErr(e?.message || 'Approval blocked'),
  })

  const genReportMut = useMutation({
    mutationFn: (sisId?: string) => api.generateReport(activeCase!.id, sisId),
    onSuccess: () => {
      setActionErr(null)
      qc.invalidateQueries({ queryKey: ['reports', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['audit', activeCase?.id] })
    },
    onError: (e: any) => setActionErr(e?.message || 'Report generation failed'),
  })

  const handleDownload = async (reportId: string, fmt: 'json' | 'pdf') => {
    const blob = await api.downloadReportBlob(activeCase!.id, reportId, fmt)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${activeCase!.case_number}_report.${fmt}`
    a.click()
    URL.revokeObjectURL(url)
  }

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to manage approval gates and immutable reports." />
  }

  const latestSis = sisQuery.data?.[0]

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Human Review Gate & Immutable Report Export"
          subtitle="Requires Lead Investigator / Reviewer role & zero OPEN challenges for APPROVED reports"
          right={
            latestSis && (
              <div className="flex gap-2">
                {latestSis.status !== 'APPROVED' && (
                  <ActionButton variant="secondary" onClick={() => approveMut.mutate(latestSis.id)}>
                    <ShieldCheck className="h-3.5 w-3.5" /> Approve SIS v{latestSis.version_number}
                  </ActionButton>
                )}
                <ActionButton onClick={() => genReportMut.mutate(latestSis.id)}>
                  <FilePlus2 className="h-3.5 w-3.5" /> Generate JSON + PDF Snapshot
                </ActionButton>
              </div>
            )
          }
        />
        {actionErr && (
          <div className="border-b border-rose-500/40 bg-rose-950/30 px-4 py-2 text-xs text-rose-200">{actionErr}</div>
        )}
        <div className="divide-y divide-[#292936]">
          {(reportsQuery.data || []).map((r: any) => (
            <div key={r.id} className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 text-xs">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[#A78BFA]">SIS v{r.sis_version_number}</span>
                  <StatusPill status={r.is_approved_snapshot ? 'APPROVED' : 'DRAFT'} />
                  <span className="font-mono text-[10px] text-[#6B6B7B]">SHA-256: {shortHash(r.report_hash, 18)}</span>
                </div>
                {r.unreviewed_disclosure && (
                  <div className="mt-1 text-[11px] text-amber-300">{r.unreviewed_disclosure}</div>
                )}
              </div>
              <div className="flex gap-2">
                <ActionButton variant="secondary" onClick={() => handleDownload(r.id, 'json')}>
                  <Download className="h-3 w-3" /> JSON
                </ActionButton>
                <ActionButton onClick={() => handleDownload(r.id, 'pdf')}>
                  <Download className="h-3 w-3" /> PDF
                </ActionButton>
              </div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="Case Audit Trail" subtitle="Append-only record of custody, pipeline, review & export actions" />
        <div className="max-h-72 overflow-y-auto divide-y divide-[#292936]">
          {(auditQuery.data || []).map((a: any) => (
            <div key={a.id} className="flex items-center justify-between gap-4 px-4 py-2 text-xs">
              <div>
                <span className="font-mono text-[#A78BFA]">{a.action}</span>
                <span className="ml-2 text-[#A1A1AA]">by {a.actor_role}</span>
              </div>
              <div className="flex items-center gap-2">
                <StatusPill status={a.outcome} />
                <span className="font-mono text-[10px] text-[#6B6B7B]">{formatUtc(a.created_at)}</span>
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  )
}


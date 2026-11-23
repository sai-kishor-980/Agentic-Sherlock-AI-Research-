import React, { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Binary,
  Bot,
  CheckCircle2,
  Cpu,
  Download,
  ExternalLink,
  FileCheck2,
  MessageSquare,
  RefreshCw,
  Scale,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
} from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { ByteInspectDrawer } from '@/components/ByteInspectDrawer'
import { XaiFocusTarget } from '@/components/ExplainXAIModal'
import { ChatbotMarkdownText, ChatTurn, QUICK_CHAT_PROMPTS } from '@/components/ForensicChatbotModal'
import { WorkspaceSection } from '@/components/WorkspaceLayout'
import { formatUtc, shortHash } from '@/lib/utils'
import { useAuthStore } from '@/store/authStore'

export function SisXaiTab({
  activeCase,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  onOpenExplainXai?: (target: XaiFocusTarget) => void
}) {
  const qc = useQueryClient()
  const { user } = useAuthStore()
  const [selectedIdx, setSelectedIdx] = useState(0)
  const [claimId, setClaimId] = useState('')
  const [reason, setReason] = useState('')
  const [altHypothesis, setAltHypothesis] = useState('')
  const [forcePartial, setForcePartial] = useState(false)
  const [resolveNotes, setResolveNotes] = useState<Record<string, string>>({})
  const [sisErr, setSisErr] = useState<string | null>(null)
  const [inspectArtifact, setInspectArtifact] = useState<any | null>(null)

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
  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })

  const artifactMap = useMemo(
    () => new Map<string, any>((artifactsQuery.data || []).map((a: any) => [a.id, a])),
    [artifactsQuery.data],
  )

  const versions = sisQuery.data || []
  const current = versions[selectedIdx] || versions[0] || null
  const prevVersion = versions[selectedIdx + 1] || null

  const diffQuery = useQuery({
    queryKey: ['sis-diff', activeCase?.id, prevVersion?.version_number, current?.version_number],
    queryFn: () => api.diffSis(activeCase!.id, prevVersion.version_number, current.version_number),
    enabled: !!activeCase && !!current && !!prevVersion,
  })

  const buildSisMut = useMutation({
    mutationFn: () => api.buildSis(activeCase!.id, 'Manual investigator SIS rebuild'),
    onSuccess: () => {
      setSisErr(null)
      setSelectedIdx(0)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['case-audit', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'SIS build blocked by pre-SIS barrier'),
  })

  const submitReviewMut = useMutation({
    mutationFn: (sisId: string) => api.submitSisReview(activeCase!.id, sisId),
    onSuccess: () => {
      setSisErr(null)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['case-audit', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Submit for review failed'),
  })

  const approveMut = useMutation({
    mutationFn: (vars: { sisId: string; force: boolean }) => api.approveSis(activeCase!.id, vars.sisId, vars.force),
    onSuccess: () => {
      setSisErr(null)
      setForcePartial(false)
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['case-audit', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'SIS approval blocked'),
  })

  const challengeMut = useMutation({
    mutationFn: () =>
      api.createChallenge(activeCase!.id, {
        sis_version_id: current.id,
        target_claim_id: claimId.trim(),
        challenge_reason: reason.trim(),
        alternative_hypothesis: altHypothesis.trim() || undefined,
      }),
    onSuccess: () => {
      setSisErr(null)
      setClaimId('')
      setReason('')
      setAltHypothesis('')
      qc.invalidateQueries({ queryKey: ['challenges', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed to submit challenge'),
  })

  const resolveMut = useMutation({
    mutationFn: (vars: { chId: string; status: 'ACCEPTED' | 'REJECTED'; notes: string }) =>
      api.resolveChallenge(activeCase!.id, vars.chId, { status: vars.status, resolution_notes: vars.notes }),
    onSuccess: () => {
      setSisErr(null)
      qc.invalidateQueries({ queryKey: ['challenges', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] })
    },
    onError: (e: any) => setSisErr(e?.message || 'Failed to resolve challenge'),
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to inspect versioned Shared Investigation State (SIS) snapshots." />
  }

  const state = current?.state_payload || {}
  const xaiTrace = current?.xai_trace || {}
  const xaiClaims = Array.isArray(xaiTrace.claims) ? xaiTrace.claims : []
  const acctSum = state.observation_accounting_summary || {}
  const tsSum = state.timestamp_provenance_summary || {}
  const canApprove = user?.role === 'lead_investigator' || user?.role === 'reviewer'
  const barrierIncomplete = state.barrier_status === 'BARRIER_INCOMPLETE'

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Shared Investigation State (SIS) Snapshots & Challenges"
          subtitle="Immutable reconstruction state guarded by Pre-SIS Execution Barrier, epistemic rigor, & challenge resolution"
          right={
            <div className="flex flex-wrap gap-2">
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
                {buildSisMut.isPending ? 'Synthesizing...' : 'Rebuild New SIS Snapshot'}
              </ActionButton>
            </div>
          }
        />

        {sisErr && (
          <div className="border-b border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-700">{sisErr}</div>
        )}

        {versions.length === 0 ? (
          <div className="p-4">
            <EmptyNotice title="No SIS Snapshots" detail="Run pipeline or click Rebuild New SIS Snapshot." />
          </div>
        ) : (
          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-2">
                {versions.map((v: any, idx: number) => (
                  <button
                    key={v.id}
                    onClick={() => setSelectedIdx(idx)}
                    className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                      idx === selectedIdx
                        ? 'border-blue-600 bg-blue-50 font-semibold text-blue-900'
                        : 'border-slate-300 bg-white text-slate-600 hover:border-blue-300'
                    }`}
                  >
                    <span className="font-mono">v{v.version_number}</span>
                    <StatusPill status={v.status} />
                  </button>
                ))}
              </div>
              {state.barrier_status && (
                <div className="flex items-center gap-2 font-mono text-[11px]">
                  <span className="text-slate-600">Barrier:</span>
                  <StatusPill status={state.barrier_status} />
                </div>
              )}
            </div>

            {diffQuery.data && (
              <div className="rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-2 font-mono text-[11px] font-medium text-blue-900">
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
              <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 font-mono text-[11px] sm:grid-cols-3 lg:grid-cols-6">
                <div>
                  <div className="text-[10px] text-slate-500">Run ID / Ev Hash</div>
                  <div className="font-semibold text-slate-900">
                    {shortHash(state.investigation_run_id, 10)} / {shortHash(state.evidence_version_hash, 10)}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Analyzed / Total</div>
                  <div className="font-bold text-blue-700">
                    {acctSum.analyzed_count ?? 0} / {acctSum.total_artifacts ?? 0}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Model / Unassessed</div>
                  <div className="font-semibold text-slate-900">
                    {acctSum.model_assessed_count ?? 0} / {acctSum.unassessed_by_model_count ?? 0}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Skipped Cap</div>
                  <div className={Number(acctSum.skipped_count) > 0 ? 'font-bold text-amber-700' : 'font-semibold text-emerald-700'}>
                    {acctSum.skipped_count ?? 0}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Anchored / Ambiguous TS</div>
                  <div className="font-semibold text-slate-900">
                    {tsSum.anchored_utc_count ?? (state.timeline || []).length} /{' '}
                    {tsSum.unresolved_ambiguous_count ?? (state.unresolved_timeline_events || []).length}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Audit At Build</div>
                  <div className="font-semibold text-slate-900">{state.audit_integrity_at_build?.status || '—'}</div>
                </div>
              </div>
            )}

            {current && current.status !== 'APPROVED' && canApprove && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs">
                <div className="space-y-1">
                  <div className="font-bold text-slate-900">SIS Approval Governance</div>
                  <div className="text-slate-600">
                    Open Challenges: {state.open_challenges_count ?? 0} · Audit Chain Checked Server-Side Before Sign-Off
                  </div>
                  {barrierIncomplete && (
                    <label className="flex items-center gap-2 pt-1 font-medium text-amber-800">
                      <input
                        type="checkbox"
                        checked={forcePartial}
                        onChange={(e) => setForcePartial(e.target.checked)}
                        className="accent-amber-600"
                      />
                      Confirm force_partial approval despite skipped/partial agent batches (`BARRIER_INCOMPLETE`)
                    </label>
                  )}
                </div>
                <ActionButton
                  disabled={approveMut.isPending || (barrierIncomplete && !forcePartial)}
                  onClick={() => approveMut.mutate({ sisId: current.id, force: forcePartial })}
                >
                  <FileCheck2 className="h-3.5 w-3.5" />
                  {approveMut.isPending ? 'Approving...' : `Approve SIS v${current.version_number}`}
                </ActionButton>
              </div>
            )}

            {current && (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 lg:col-span-7">
                  <div className="text-xs font-bold uppercase tracking-wider text-blue-700">
                    Epistemic Correlations &amp; XAI Claims (v{current.version_number} · {shortHash(current.snapshot_hash, 16)})
                  </div>
                  {(state.correlations || []).map((c: any) => (
                    <div key={c.id} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                        <div className="flex items-center gap-2">
                          <StatusPill status={c.epistemic_label || 'AMBIGUOUS_UNKNOWN'} />
                          <span className="font-semibold text-blue-700">{c.link_type}</span>
                        </div>
                        <span className={c.causation_established ? 'font-bold text-emerald-700' : 'font-bold text-amber-700'}>
                          causation={String(c.causation_established)} · conf={c.confidence} · unc={c.uncertainty_score ?? 0.5}
                        </span>
                      </div>
                      <div className="mt-1.5 text-slate-700">{c.rationale}</div>
                      <div className="mt-2 flex flex-wrap gap-2">
                        {onOpenExplainXai && (
                          <button
                            onClick={() => onOpenExplainXai({ kind: 'correlation', id: c.id, rawItem: c })}
                            className="inline-flex items-center gap-1 rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
                          >
                            <Sparkles className="h-3 w-3" /> Explain with XAI
                          </button>
                        )}
                        {c.source_artifact_id && artifactMap.has(c.source_artifact_id) && (
                          <button
                            onClick={() => setInspectArtifact(artifactMap.get(c.source_artifact_id))}
                            className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700 hover:border-blue-300"
                          >
                            <Binary className="h-3 w-3" /> Inspect Source Bytes
                          </button>
                        )}
                        {c.target_artifact_id && artifactMap.has(c.target_artifact_id) && (
                          <button
                            onClick={() => setInspectArtifact(artifactMap.get(c.target_artifact_id))}
                            className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700 hover:border-blue-300"
                          >
                            <Binary className="h-3 w-3" /> Inspect Target Bytes
                          </button>
                        )}
                      </div>
                    </div>
                  ))}

                  <div className="pt-2 text-xs font-bold uppercase tracking-wider text-blue-700">
                    Explainable Evidence-Linked Claims ({xaiClaims.length})
                  </div>
                  {xaiClaims.slice(0, 12).map((cl: any) => {
                    const firstArtId = (cl.supporting_artifact_ids || [])[0]
                    const matchedArt = firstArtId ? artifactMap.get(firstArtId) : null
                    return (
                      <div key={cl.claim_id} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                          <span className="font-semibold text-blue-700">{cl.claim_id}</span>
                          <span className="text-slate-500">
                            {cl.source} · conf={cl.confidence}
                          </span>
                        </div>
                        <div className="mt-1 font-medium text-slate-900">{cl.claim}</div>
                        <div className="mt-1 text-[11px] text-slate-600">
                          Alt Explanation: {cl.alternative_explanation}
                        </div>
                        <div className="mt-2 flex flex-wrap gap-2">
                          <button
                            onClick={() => setClaimId(cl.claim_id)}
                            className="rounded border border-blue-200 bg-blue-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-blue-700 hover:bg-blue-100"
                          >
                            Challenge This Claim
                          </button>
                          {onOpenExplainXai && (
                            <button
                              onClick={() => onOpenExplainXai({ kind: 'claim', id: cl.claim_id, rawItem: cl })}
                              className="inline-flex items-center gap-1 rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
                            >
                              <Sparkles className="h-3 w-3" /> Explain with XAI
                            </button>
                          )}
                          {matchedArt && (
                            <button
                              onClick={() => setInspectArtifact(matchedArt)}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700 hover:border-blue-300"
                            >
                              <Binary className="h-3 w-3 text-violet-600" /> Inspect Supporting Bytes
                            </button>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>

                {/* Right Column */}
                <div className="space-y-4 lg:col-span-5">
                  <div className="rounded-xl border border-amber-200 bg-amber-50/60 p-4 text-xs">
                    <div className="font-bold uppercase tracking-wider text-amber-800">
                      Explicit Unknowns &amp; Limitations
                    </div>
                    <ul className="mt-2 space-y-1.5 text-slate-800">
                      {(state.unknowns || []).map((u: string, i: number) => (
                        <li key={`u-${i}`} className="border-l-2 border-amber-400 pl-2">
                          {u}
                        </li>
                      ))}
                      {(state.limitations || []).map((l: string, i: number) => (
                        <li key={`l-${i}`} className="border-l-2 border-slate-300 pl-2 text-slate-600">
                          {l}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <form
                    className="space-y-2.5 rounded-xl border border-slate-200 bg-white p-4 text-xs"
                    onSubmit={(e) => {
                      e.preventDefault()
                      if (claimId && reason) challengeMut.mutate()
                    }}
                  >
                    <div className="flex items-center gap-2 font-bold uppercase tracking-wider text-blue-700">
                      <Scale className="h-3.5 w-3.5" /> Raise Investigator Challenge
                    </div>
                    <input
                      required
                      value={claimId}
                      onChange={(e) => setClaimId(e.target.value)}
                      placeholder="Target claim_id (click 'Challenge This Claim' left)"
                      className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900"
                    />
                    <textarea
                      required
                      minLength={5}
                      rows={2}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="Challenge rationale (min 5 chars)..."
                      className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
                    />
                    <input
                      value={altHypothesis}
                      onChange={(e) => setAltHypothesis(e.target.value)}
                      placeholder="Optional alternative hypothesis..."
                      className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
                    />
                    <ActionButton type="submit" disabled={challengeMut.isPending} className="w-full">
                      Submit Challenge
                    </ActionButton>
                  </form>
                </div>
              </div>
            )}
          </div>
        )}
      </Panel>

      {/* Active & Historical Challenges */}
      <Panel>
        <PanelHeader
          title="Investigator Challenges & Review Resolution"
          subtitle="All OPEN challenges must be ACCEPTED or REJECTED prior to Lead Investigator approval"
        />
        {(challengesQuery.data || []).length === 0 ? (
          <div className="p-4 text-xs text-slate-500">No challenges filed on this case.</div>
        ) : (
          <div className="divide-y divide-slate-200">
            {(challengesQuery.data || []).map((ch: any) => (
              <div key={ch.id} className="space-y-2 p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusPill status={ch.status} />
                    <span className="font-mono font-semibold text-blue-700">{ch.target_claim_id}</span>
                  </div>
                  <span className="font-mono text-[10px] text-slate-500">{formatUtc(ch.created_at)}</span>
                </div>
                <div className="font-medium text-slate-900">{ch.challenge_reason}</div>
                {ch.alternative_hypothesis && (
                  <div className="text-slate-600">Alternative Hypothesis: {ch.alternative_hypothesis}</div>
                )}
                {ch.resolution_notes && (
                  <div className="font-medium text-emerald-700">Resolution Notes: {ch.resolution_notes}</div>
                )}
                {ch.status === 'OPEN' && canApprove && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    <input
                      value={resolveNotes[ch.id] || ''}
                      onChange={(e) => setResolveNotes({ ...resolveNotes, [ch.id]: e.target.value })}
                      placeholder="Resolution rationale (min 3 chars)..."
                      className="flex-1 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs text-slate-900"
                    />
                    <ActionButton
                      variant="secondary"
                      disabled={resolveMut.isPending}
                      onClick={() =>
                        resolveMut.mutate({
                          chId: ch.id,
                          status: 'ACCEPTED',
                          notes: resolveNotes[ch.id] || 'Accepted upon corroborating review',
                        })
                      }
                    >
                      Accept
                    </ActionButton>
                    <ActionButton
                      variant="danger"
                      disabled={resolveMut.isPending}
                      onClick={() =>
                        resolveMut.mutate({
                          chId: ch.id,
                          status: 'REJECTED',
                          notes: resolveNotes[ch.id] || 'Rejected with corroborating artifact verification',
                        })
                      }
                    >
                      Reject
                    </ActionButton>
                  </div>
                )}
              </div>
            ))}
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

export function AssistantTab({
  activeCase,
  messages,
  onMessagesChange,
  onNavigateTab,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  messages: ChatTurn[]
  onMessagesChange: React.Dispatch<React.SetStateAction<ChatTurn[]>>
  onNavigateTab?: (tab: WorkspaceSection) => void
  onOpenExplainXai?: (target: XaiFocusTarget) => void
}) {
  const [question, setQuestion] = useState('')
  const [errMsg, setErrMsg] = useState<string | null>(null)

  const askMut = useMutation({
    mutationFn: (q: string) =>
      api.queryAssistant(
        activeCase!.id,
        q,
        messages.slice(-6).map((m) => ({ role: m.role, content: m.content.slice(0, 600) })),
        true,
      ),
    onSuccess: (res) => {
      setErrMsg(null)
      const now = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      onMessagesChange((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: res.answer,
          timestamp: now,
          meta: {
            grounded: (res.retrieval_trace || []).length > 0 || (res.grounded_evidence_ids || []).length > 0,
            mode: res.mode || (res.inference_used ? 'llm_refined' : 'deterministic'),
            inference_used: res.inference_used,
            provider: res.provider,
            sis_version: res.sis_version,
            citations: res.retrieval_trace || [],
            limitations: res.limitations || [],
            recommended_xai_targets: res.recommended_xai_targets || [],
          },
        },
      ])
    },
    onError: (e: any) => setErrMsg(e?.message || 'Forensic Chatbot query failed'),
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to converse with the case-isolated Sherlock Forensic Chatbot." />
  }

  const sendQuery = (text: string) => {
    const clean = text.trim()
    if (clean.length < 3 || askMut.isPending) return
    const now = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    onMessagesChange((prev) => [
      ...prev,
      { id: `u-${Date.now()}`, role: 'user', content: clean, timestamp: now },
    ])
    setQuestion('')
    askMut.mutate(clean)
  }

  return (
    <div className="space-y-4">
      <Panel>
        <PanelHeader
          title="Sherlock Forensic Assistant · Case-Grounded Conversational Chatbot"
          subtitle="Synthesizes Case Overview, Evidence Custody, Timeline, Multi-Agent Facts, Epistemic Proofs, & Case-Scoped RAG Hits"
          right={
            <div className="flex items-center gap-2">
              <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-700">
                Case-Isolated · Zero Fabrication
              </span>
              {messages.length > 0 && (
                <ActionButton variant="secondary" onClick={() => onMessagesChange([])} className="px-2.5 py-1 text-[11px]">
                  <RefreshCw className="h-3 w-3" /> Reset Thread
                </ActionButton>
              )}
            </div>
          }
        />

        {/* Quick Prompts */}
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3">
          <span className="font-mono text-[10px] font-semibold uppercase text-slate-500">Suggested Prompts:</span>
          {QUICK_CHAT_PROMPTS.map((qp) => (
            <button
              key={qp}
              type="button"
              disabled={askMut.isPending}
              onClick={() => sendQuery(qp)}
              className="rounded-full border border-blue-200 bg-white px-3 py-1 text-[11px] font-medium text-blue-700 transition hover:border-blue-400 hover:bg-blue-50"
            >
              {qp}
            </button>
          ))}
        </div>

        {/* Messages Area */}
        <div className="max-h-[520px] min-h-[300px] space-y-4 overflow-y-auto bg-slate-50/50 p-5">
          {messages.length === 0 ? (
            <div className="rounded-xl border border-slate-200 bg-white p-6 text-xs text-slate-600">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <MessageSquare className="h-4 w-4 text-blue-600" />
                Ready to inspect {activeCase.case_number}
              </div>
              <p className="mt-1.5">
                Click <strong>“Explain about this case”</strong> above or ask any investigative question below. Also accessible anywhere from the floating bottom-right <strong>Ask Sherlock AI</strong> launcher.
              </p>
            </div>
          ) : (
            messages.map((m) => (
              <div key={m.id} className={`flex gap-3 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                {m.role === 'assistant' && (
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[#0B0B14] text-violet-300">
                    <Bot className="h-4 w-4" />
                  </div>
                )}
                <div
                  className={`max-w-[84%] rounded-2xl px-4 py-3 shadow-sm ${
                    m.role === 'user'
                      ? 'bg-blue-600 text-white'
                      : 'border border-slate-200 bg-white text-slate-800'
                  }`}
                >
                  {m.role === 'user' ? (
                    <div className="text-xs font-medium">{m.content}</div>
                  ) : (
                    <div className="space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
                        <span className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700">
                          <Cpu className="h-3 w-3 text-blue-600" />
                          {m.meta?.inference_used
                            ? `Qwen LLM-Refined (${m.meta?.provider})`
                            : 'Grounded Deterministic Synthesis'}
                        </span>
                        {m.meta?.sis_version && (
                          <span className="font-mono text-[10px] text-slate-500">SIS v{m.meta.sis_version}</span>
                        )}
                      </div>

                      <ChatbotMarkdownText text={m.content} />

                      {(m.meta?.limitations || []).length > 0 && (
                        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-800">
                          <span className="inline-flex items-center gap-1 font-semibold">
                            <AlertTriangle className="h-3 w-3" /> Disclosure:
                          </span>{' '}
                          {m.meta!.limitations!.join(' | ')}
                        </div>
                      )}

                      {((m.meta?.citations || []).length > 0 || (m.meta?.recommended_xai_targets || []).length > 0) && (
                        <div className="space-y-2 border-t border-slate-100 pt-2">
                          {(m.meta?.citations || []).length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {m.meta!.citations!.slice(0, 4).map((c: any, ci: number) => (
                                <button
                                  key={ci}
                                  type="button"
                                  onClick={() => onNavigateTab?.('artifacts')}
                                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700 hover:border-blue-300 hover:text-blue-700"
                                >
                                  [{c.domain}] {c.source_locator}
                                  <ExternalLink className="h-2.5 w-2.5" />
                                </button>
                              ))}
                            </div>
                          )}
                          {(m.meta?.recommended_xai_targets || []).length > 0 && onOpenExplainXai && (
                            <div className="flex flex-wrap gap-1.5">
                              {m.meta!.recommended_xai_targets!.slice(0, 3).map((xt: any, xi: number) => (
                                <button
                                  key={xi}
                                  type="button"
                                  onClick={() =>
                                    onOpenExplainXai({
                                      kind: xt.target_type === 'correlation' ? 'correlation' : 'finding',
                                      id: xt.target_id,
                                      rawItem: xt,
                                    })
                                  }
                                  className="inline-flex items-center gap-1 rounded-md border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
                                >
                                  <Sparkles className="h-2.5 w-2.5" /> Explain with XAI: {xt.label}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                  <div
                    className={`mt-1 text-right font-mono text-[9px] ${
                      m.role === 'user' ? 'text-blue-100' : 'text-slate-400'
                    }`}
                  >
                    {m.timestamp}
                  </div>
                </div>
                {m.role === 'user' && (
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-blue-600 text-white">
                    <User className="h-4 w-4" />
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        {/* Input Form */}
        <form
          className="flex flex-wrap gap-2 border-t border-slate-200 bg-white p-4"
          onSubmit={(e) => {
            e.preventDefault()
            sendQuery(question)
          }}
        >
          <input
            required
            minLength={3}
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Ask: Explain about this case, spoofing indicators, DNS queries, persistence keys, or unknown gaps..."
            className="min-w-[260px] flex-1 rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs text-slate-900 outline-none focus:border-blue-500 focus:bg-white"
          />
          <ActionButton type="submit" disabled={askMut.isPending}>
            <Send className="h-3.5 w-3.5" /> {askMut.isPending ? 'Thinking...' : 'Ask Sherlock AI'}
          </ActionButton>
        </form>
        {errMsg && (
          <div className="border-t border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-700">{errMsg}</div>
        )}
      </Panel>
    </div>
  )
}

export function ReportsAuditTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const qc = useQueryClient()
  const { user } = useAuthStore()
  const [repErr, setRepErr] = useState<string | null>(null)
  const [verifyByReportId, setVerifyByReportId] = useState<Record<string, any>>({})

  const reportsQuery = useQuery({
    queryKey: ['reports', activeCase?.id],
    queryFn: () => api.listReports(activeCase!.id),
    enabled: !!activeCase,
  })
  const auditQuery = useQuery({
    queryKey: ['case-audit', activeCase?.id],
    queryFn: () => api.getCaseAudit(activeCase!.id),
    enabled: !!activeCase,
  })
  const ledgerVerifyQuery = useQuery({
    queryKey: ['audit-verify'],
    queryFn: api.verifyAuditLedger,
  })

  const genMut = useMutation({
    mutationFn: () => api.generateReport(activeCase!.id),
    onSuccess: () => {
      setRepErr(null)
      qc.invalidateQueries({ queryKey: ['reports', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['case-audit', activeCase?.id] })
    },
    onError: (e: any) => setRepErr(e?.message || 'Report generation failed'),
  })

  const verifyRepMut = useMutation({
    mutationFn: (reportId: string) => api.verifyReport(activeCase!.id, reportId),
    onSuccess: (res, reportId) => {
      setVerifyByReportId((prev) => ({ ...prev, [reportId]: res }))
    },
    onError: (e: any) => setRepErr(e?.message || 'Report integrity verification failed'),
  })

  const reconcileMut = useMutation({
    mutationFn: api.reconcileAuditMirror,
    onSuccess: () => {
      setRepErr(null)
      qc.invalidateQueries({ queryKey: ['audit-verify'] })
      qc.invalidateQueries({ queryKey: ['case-audit', activeCase?.id] })
    },
    onError: (e: any) => setRepErr(e?.message || 'Audit mirror reconciliation failed'),
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select a case to export verified two-pass PDF/JSON reports and audit trails." />
  }

  const handleDownload = async (reportId: string, fmt: 'json' | 'pdf') => {
    try {
      const blob = await api.downloadReportBlob(activeCase.id, reportId, fmt)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${activeCase.case_number}_${reportId.slice(0, 8)}.${fmt}`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e: any) {
      setRepErr(e?.message || 'Download failed')
    }
  }

  const ledger = ledgerVerifyQuery.data
  const isTampered = ledger?.status === 'TAMPER_DETECTED'
  const isRecoverable =
    ledger?.status === 'MIRROR_LAGGING_RECOVERABLE' || ledger?.status === 'RECOVERABLE_TRAILING_CRASH_TAIL'
  const isAdmin = user?.role === 'org_admin' || user?.role === 'platform_admin'

  return (
    <div className="space-y-6">
      {ledger && (
        <div
          className={`rounded-xl border p-4 text-xs shadow-sm ${
            isTampered
              ? 'border-rose-300 bg-rose-50 text-rose-900'
              : ledger.status === 'INTACT'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900'
              : 'border-amber-300 bg-amber-50 text-amber-900'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 font-semibold">
              {isTampered ? (
                <ShieldAlert className="h-5 w-5 text-rose-600" />
              ) : (
                <ShieldCheck className="h-5 w-5 text-emerald-600" />
              )}
              <span>
                Tamper-Evident Audit Ledger Status: {ledger.status} · DB={ledger.db_row_count} · JSONL=
                {ledger.jsonl_row_count} · Mismatches={ledger.mismatch_count}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <ActionButton variant="secondary" onClick={() => ledgerVerifyQuery.refetch()}>
                <RefreshCw className="h-3 w-3" /> Re-Verify
              </ActionButton>
              {isRecoverable && isAdmin && (
                <ActionButton onClick={() => reconcileMut.mutate()} disabled={reconcileMut.isPending}>
                  Reconcile Mirror
                </ActionButton>
              )}
            </div>
          </div>
          {Array.isArray(ledger.recovery_instructions) && ledger.recovery_instructions.length > 0 && (
            <div className="mt-2 space-y-1 border-t border-black/10 pt-2 font-mono text-[11px]">
              {ledger.recovery_instructions.map((step: string) => (
                <div key={step}>{step}</div>
              ))}
            </div>
          )}
        </div>
      )}

      <Panel>
        <PanelHeader
          title="Immutable Forensic Reports (Two-Pass PDF & Canonical JSON)"
          subtitle="Post-render PDF SHA-256 + JSON SHA-256 anchored in external report_manifest.json; preserves unreviewed-draft disclosures"
          right={
            <ActionButton
              disabled={genMut.isPending || isTampered}
              onClick={() => genMut.mutate()}
            >
              {genMut.isPending ? 'Generating...' : 'Generate Immutable Report'}
            </ActionButton>
          }
        />
        {repErr && (
          <div className="border-b border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-700">{repErr}</div>
        )}
        <div className="divide-y divide-slate-200">
          {(reportsQuery.data || []).length === 0 ? (
            <div className="p-4">
              <EmptyNotice title="No Reports Generated" detail="Generate a formal forensic report snapshot from the latest SIS version." />
            </div>
          ) : (
            (reportsQuery.data || []).map((r: any) => {
              const verRes = verifyByReportId[r.id]
              return (
                <div key={r.id} className="space-y-2 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-blue-700">SIS v{r.sis_version_number}</span>
                        <StatusPill status={r.is_approved_snapshot ? 'APPROVED' : 'DRAFT'} />
                        <span className="font-mono text-[10px] text-slate-500">{formatUtc(r.created_at)}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-x-4 font-mono text-[10px] text-slate-600">
                        <span>report_hash={shortHash(r.report_hash, 16)}</span>
                        {r.json_hash && <span>json_hash={shortHash(r.json_hash, 14)}</span>}
                        {r.pdf_hash && <span>pdf_hash={shortHash(r.pdf_hash, 14)}</span>}
                      </div>
                      {r.unreviewed_disclosure && (
                        <div className="mt-1 font-medium text-amber-700">{r.unreviewed_disclosure}</div>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <ActionButton
                        variant="secondary"
                        disabled={verifyRepMut.isPending}
                        onClick={() => verifyRepMut.mutate(r.id)}
                      >
                        <CheckCircle2 className="h-3 w-3" /> Verify Integrity
                      </ActionButton>
                      <ActionButton variant="secondary" onClick={() => handleDownload(r.id, 'json')}>
                        <Download className="h-3 w-3" /> JSON
                      </ActionButton>
                      <ActionButton onClick={() => handleDownload(r.id, 'pdf')}>
                        <Download className="h-3 w-3" /> PDF
                      </ActionButton>
                    </div>
                  </div>
                  {verRes && (
                    <div
                      className={`rounded-lg border px-3 py-2 font-mono text-[11px] ${
                        verRes.intact
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                          : 'border-rose-200 bg-rose-50 text-rose-800'
                      }`}
                    >
                      Manifest Verification: intact={String(verRes.intact)} · json_ok={String(verRes.json_intact)} ·
                      pdf_ok={String(verRes.pdf_intact)} · manifest_ok={String(verRes.manifest_intact)}
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="Case Cryptographic Audit Trail"
          subtitle="Per-org sequence_number + previous_hash + HMAC-signed immutable case events"
        />
        <div className="max-h-72 divide-y divide-slate-200 overflow-y-auto">
          {(auditQuery.data || []).map((a: any) => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-4 px-5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[10px] font-semibold text-blue-700">#{a.sequence_number ?? '?'}</span>
                <span className="font-mono font-semibold text-slate-900">{a.action}</span>
                <span className="text-slate-600">by {a.actor_role}</span>
                {a.row_hash && <span className="font-mono text-[10px] text-slate-500">{shortHash(a.row_hash, 12)}</span>}
              </div>
              <div className="flex items-center gap-2">
                {a.ledger_sync_state && <StatusPill status={a.ledger_sync_state} />}
                <StatusPill status={a.outcome} />
                <span className="font-mono text-[10px] text-slate-500">{formatUtc(a.created_at)}</span>
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  )
}

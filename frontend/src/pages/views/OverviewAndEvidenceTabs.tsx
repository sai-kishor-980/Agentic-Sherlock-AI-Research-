import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Play, Plus, RefreshCw, Shield, Upload } from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { useAuthStore } from '@/store/authStore'
import { formatUtc, shortHash } from '@/lib/utils'

export function OverviewTab({
  cases,
  activeCase,
  onSelectCase,
}: {
  cases: CaseRecord[]
  activeCase: CaseRecord | null
  onSelectCase: (id: string) => void
}) {
  const qc = useQueryClient()
  const provider = useAuthStore((s) => s.provider)
  const [caseNumber, setCaseNumber] = useState('')
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [scenarioType, setScenarioType] = useState('phishing')
  const [errMsg, setErrMsg] = useState<string | null>(null)
  const [pipelineOutput, setPipelineOutput] = useState<any>(null)

  const providersQuery = useQuery({
    queryKey: ['inference-providers'],
    queryFn: api.getProviders,
  })
  const jobsQuery = useQuery({
    queryKey: ['jobs', activeCase?.id],
    queryFn: () => api.listJobs(activeCase!.id),
    enabled: !!activeCase,
  })
  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })
  const sisQuery = useQuery({
    queryKey: ['sis', activeCase?.id],
    queryFn: () => api.listSis(activeCase!.id),
    enabled: !!activeCase,
  })

  const createCaseMut = useMutation({
    mutationFn: () =>
      api.createCase({
        case_number: caseNumber,
        title,
        description,
        scenario_type: scenarioType,
        selected_inference_provider: provider,
      }),
    onSuccess: (created) => {
      setCaseNumber('')
      setTitle('')
      setDescription('')
      setErrMsg(null)
      qc.invalidateQueries({ queryKey: ['cases'] })
      onSelectCase(created.id)
    },
    onError: (e: any) => setErrMsg(e?.message || 'Failed to create case'),
  })

  const runPipelineMut = useMutation({
    mutationFn: () =>
      api.runPipeline(activeCase!.id, {
        provider,
        run_agents: true,
        run_correlation: true,
        run_graph: true,
        run_rag: true,
        update_sis: true,
      }),
    onSuccess: (res) => {
      setErrMsg(null)
      setPipelineOutput(res)
      qc.invalidateQueries({ queryKey: ['jobs', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['artifacts', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['agents', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['correlations', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['graph', activeCase?.id] })
    },
    onError: (e: any) => setErrMsg(e?.message || 'Pipeline execution failed'),
  })

  const latestSis = sisQuery.data?.[0]

  return (
    <div className="space-y-6">
      {/* Live KPI strip */}
      <div className="grid grid-cols-2 gap-px bg-[#292936] md:grid-cols-4">
        <div className="bg-[#12121B] p-4">
          <div className="font-mono text-[10px] uppercase tracking-widest text-[#A1A1AA]">Accessible Cases</div>
          <div className="mt-1 font-display text-2xl font-semibold text-white">{cases.length}</div>
        </div>
        <div className="bg-[#12121B] p-4">
          <div className="font-mono text-[10px] uppercase tracking-widest text-[#A1A1AA]">Normalized Artifacts</div>
          <div className="mt-1 font-display text-2xl font-semibold text-[#A78BFA]">
            {activeCase ? artifactsQuery.data?.length ?? '…' : '—'}
          </div>
        </div>
        <div className="bg-[#12121B] p-4">
          <div className="font-mono text-[10px] uppercase tracking-widest text-[#A1A1AA]">Executed Jobs</div>
          <div className="mt-1 font-display text-2xl font-semibold text-white">
            {activeCase ? jobsQuery.data?.length ?? '…' : '—'}
          </div>
        </div>
        <div className="bg-[#12121B] p-4">
          <div className="font-mono text-[10px] uppercase tracking-widest text-[#A1A1AA]">Latest SIS Version</div>
          <div className="mt-1 flex items-center gap-2 font-display text-2xl font-semibold text-white">
            {latestSis ? `v${latestSis.version_number}` : '—'}
            {latestSis && <StatusPill status={latestSis.status} />}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Case List + Pipeline Trigger */}
        <Panel className="lg:col-span-7">
          <PanelHeader
            title="Investigation Cases"
            subtitle="Tenant-isolated cases backed by PostgreSQL & versioned SIS snapshots"
            right={
              activeCase && (
                <ActionButton
                  onClick={() => runPipelineMut.mutate()}
                  disabled={runPipelineMut.isPending}
                >
                  <Play className="h-3.5 w-3.5" />
                  {runPipelineMut.isPending ? 'Running H-MACFR Pipeline...' : 'Run Full Reconstruction'}
                </ActionButton>
              )
            }
          />
          <div className="divide-y divide-[#292936]">
            {cases.length === 0 ? (
              <div className="p-4">
                <EmptyNotice title="No Cases Yet" detail="Create your first forensic investigation case using the panel on the right." />
              </div>
            ) : (
              cases.map((c) => (
                <div
                  key={c.id}
                  onClick={() => onSelectCase(c.id)}
                  className={`flex cursor-pointer items-center justify-between gap-4 px-4 py-3 transition ${
                    activeCase?.id === c.id ? 'bg-[#8B5CF6]/10' : 'hover:bg-[#191925]'
                  }`}
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-[#A78BFA]">{c.case_number}</span>
                      <span className="text-sm font-medium text-white">{c.title}</span>
                    </div>
                    <div className="mt-1 text-xs text-[#A1A1AA]">{c.description || 'No description'}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusPill status={c.scenario_type} />
                    <StatusPill status={c.status} />
                  </div>
                </div>
              ))
            )}
          </div>
          {pipelineOutput && (
            <div className="border-t border-[#292936] bg-[#0B0B10] p-4 font-mono text-xs text-[#E4E4E7]">
              Pipeline Run Completed: Extraction={pipelineOutput.extraction_job?.status} · Correlations=
              {pipelineOutput.correlation_count} · SIS v{pipelineOutput.sis_version_number}
            </div>
          )}
          {errMsg && (
            <div className="border-t border-rose-500/40 bg-rose-950/30 px-4 py-2 text-xs text-rose-200">{errMsg}</div>
          )}
        </Panel>

        {/* Create Case Form */}
        <Panel className="lg:col-span-5">
          <PanelHeader title="Create Investigation Case" subtitle="Register a new forensic workspace" />
          <form
            className="space-y-3 p-4"
            onSubmit={(e) => {
              e.preventDefault()
              createCaseMut.mutate()
            }}
          >
            <input
              required
              value={caseNumber}
              onChange={(e) => setCaseNumber(e.target.value)}
              placeholder="Case Number (e.g. CASE-2026-PHISH-01)"
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-xs text-white outline-none focus:border-[#8B5CF6]"
            />
            <input
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Incident Title"
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-xs text-white outline-none focus:border-[#8B5CF6]"
            />
            <textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Scope and investigative summary..."
              rows={2}
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-xs text-white outline-none focus:border-[#8B5CF6]"
            />
            <select
              value={scenarioType}
              onChange={(e) => setScenarioType(e.target.value)}
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-xs text-white outline-none focus:border-[#8B5CF6]"
            >
              <option value="phishing">Scenario: Phishing</option>
              <option value="ransomware">Scenario: Ransomware</option>
              <option value="unauthorized_access">Scenario: Unauthorized Access</option>
              <option value="general">Scenario: General</option>
            </select>
            {errMsg && <div className="text-xs text-rose-400">{errMsg}</div>}
            <ActionButton type="submit" disabled={createCaseMut.isPending} className="w-full">
              <Plus className="h-3.5 w-3.5" /> Create Case
            </ActionButton>
          </form>
        </Panel>
      </div>

      {/* Live Inference Providers Status */}
      <Panel>
        <PanelHeader
          title="Inference Providers & Adapter Runtime Status"
          subtitle="Explicit hardware/endpoint verification — never auto-switches or fabricates model inference"
          right={
            <ActionButton variant="secondary" onClick={() => providersQuery.refetch()}>
              <RefreshCw className="h-3 w-3" /> Refresh
            </ActionButton>
          }
        />
        <div className="grid grid-cols-1 gap-px bg-[#292936] md:grid-cols-3">
          {(providersQuery.data?.providers || []).map((p: any) => (
            <div key={p.provider} className="bg-[#0B0B10] p-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold uppercase text-white">{p.provider}</span>
                <StatusPill status={p.available ? 'COMPLETED' : 'FAILED'} />
              </div>
              <div className="mt-2 text-xs text-[#A1A1AA]">{p.details}</div>
              <div className="mt-2 font-mono text-[10px] text-[#6B6B7B]">
                Adapters: {(p.available_adapters || []).join(', ') || 'None'}
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  )
}

export function EvidenceTab({ activeCase }: { activeCase: CaseRecord | null }) {
  const qc = useQueryClient()
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [declaredType, setDeclaredType] = useState('')
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null)
  const [verifyRes, setVerifyRes] = useState<any>(null)
  const [evidenceErr, setEvidenceErr] = useState<string | null>(null)

  const evQuery = useQuery({
    queryKey: ['evidence', activeCase?.id],
    queryFn: () => api.listEvidence(activeCase!.id),
    enabled: !!activeCase,
  })
  const artifactsQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase,
  })
  const custodyQuery = useQuery({
    queryKey: ['custody', activeCase?.id, selectedEvidenceId],
    queryFn: () => api.listCustodyEvents(activeCase!.id, selectedEvidenceId!),
    enabled: !!activeCase && !!selectedEvidenceId,
  })

  const uploadMut = useMutation({
    mutationFn: () => api.uploadEvidence(activeCase!.id, selectedFile!, declaredType || undefined),
    onSuccess: () => {
      setEvidenceErr(null)
      setSelectedFile(null)
      setDeclaredType('')
      qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
    },
    onError: (e: any) => setEvidenceErr(e?.message || 'Evidence upload failed'),
  })

  const verifyMut = useMutation({
    mutationFn: (evId: string) => api.verifyEvidence(activeCase!.id, evId),
    onSuccess: (res) => {
      setEvidenceErr(null)
      setVerifyRes(res)
      qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['custody', activeCase?.id, selectedEvidenceId] })
    },
    onError: (e: any) => setEvidenceErr(e?.message || 'Integrity verification failed'),
  })

  const authMut = useMutation({
    mutationFn: (vars: { evId: string; exam: boolean; remote: boolean }) =>
      api.authorizeEvidence(activeCase!.id, vars.evId, {
        examination_authorized: vars.exam,
        remote_transfer_authorized: vars.remote,
        notes: 'Authorized in console',
      }),
    onSuccess: () => {
      setEvidenceErr(null)
      qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
      qc.invalidateQueries({ queryKey: ['custody', activeCase?.id, selectedEvidenceId] })
    },
    onError: (e: any) => setEvidenceErr(e?.message || 'Authorization failed'),
  })

  if (!activeCase) {
    return <EmptyNotice title="No Case Selected" detail="Select or create a case in Dashboard & Cases to register evidence." />
  }

  return (
    <div className="space-y-6">
      <Panel>
        <PanelHeader
          title="Register Evidence Into Immutable Vault"
          subtitle="Computes SHA-256, preserves read-only original, and creates an isolated working copy"
        />
        <div className="flex flex-wrap items-center gap-3 p-4">
          <input
            type="file"
            onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            className="text-xs text-[#A1A1AA] file:mr-3 file:border file:border-[#292936] file:bg-[#191925] file:px-3 file:py-1.5 file:text-xs file:text-white"
          />
          <input
            value={declaredType}
            onChange={(e) => setDeclaredType(e.target.value)}
            placeholder="Optional declared type (pcap, email, eventlog, registry, disk...)"
            className="w-72 border border-[#292936] bg-[#0B0B10] px-3 py-1.5 text-xs text-white"
          />
          <ActionButton disabled={!selectedFile || uploadMut.isPending} onClick={() => uploadMut.mutate()}>
            <Upload className="h-3.5 w-3.5" /> {uploadMut.isPending ? 'Preserving...' : 'Upload & Preserve Original'}
          </ActionButton>
        </div>
        {evidenceErr && (
          <div className="border-t border-rose-500/40 bg-rose-950/30 px-4 py-2 text-xs text-rose-200">{evidenceErr}</div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title="Chain-of-Custody Evidence Registry"
          subtitle="Click a row to inspect custody log events"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#292936] bg-[#0B0B10] font-mono text-[10px] uppercase text-[#A1A1AA]">
              <tr>
                <th className="px-4 py-2.5">UID</th>
                <th className="px-4 py-2.5">Filename</th>
                <th className="px-4 py-2.5">Detected</th>
                <th className="px-4 py-2.5">SHA-256</th>
                <th className="px-4 py-2.5">Integrity</th>
                <th className="px-4 py-2.5">Auth Gates</th>
                <th className="px-4 py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#292936]">
              {(evQuery.data || []).map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => setSelectedEvidenceId(ev.id)}
                  className={`cursor-pointer ${selectedEvidenceId === ev.id ? 'bg-[#8B5CF6]/10' : 'hover:bg-[#191925]'}`}
                >
                  <td className="px-4 py-2.5 font-mono text-[#A78BFA]">{ev.evidence_uid}</td>
                  <td className="px-4 py-2.5 font-medium text-white">{ev.filename}</td>
                  <td className="px-4 py-2.5 font-mono text-[#A1A1AA]">{ev.detected_type}</td>
                  <td className="px-4 py-2.5 font-mono text-[#A1A1AA]">{shortHash(ev.sha256, 18)}</td>
                  <td className="px-4 py-2.5">
                    <StatusPill status={ev.integrity_verified ? 'COMPLETED' : 'FAILED'} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px]">
                    Exam: {ev.examination_authorized ? 'YES' : 'NO'} · Remote:{' '}
                    {ev.remote_transfer_authorized ? 'YES' : 'NO'}
                  </td>
                  <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                    <div className="flex gap-1.5">
                      <ActionButton variant="secondary" className="px-2 py-1 text-[10px]" onClick={() => verifyMut.mutate(ev.id)}>
                        <CheckCircle2 className="h-3 w-3" /> Verify
                      </ActionButton>
                      {!ev.examination_authorized && (
                        <ActionButton
                          className="px-2 py-1 text-[10px]"
                          onClick={() => authMut.mutate({ evId: ev.id, exam: true, remote: ev.remote_transfer_authorized })}
                        >
                          <Shield className="h-3 w-3" /> Auth Exam
                        </ActionButton>
                      )}
                      {!ev.remote_transfer_authorized && (
                        <ActionButton
                          variant="secondary"
                          className="px-2 py-1 text-[10px]"
                          onClick={() => authMut.mutate({ evId: ev.id, exam: true, remote: true })}
                        >
                          Auth Remote
                        </ActionButton>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {verifyRes && (
          <div className="border-t border-[#292936] bg-[#0B0B10] px-4 py-2 font-mono text-xs text-emerald-300">
            Integrity check: original_intact={String(verifyRes.original_intact)} · working_copy_intact=
            {String(verifyRes.working_copy_intact)} ({shortHash(verifyRes.observed_original_sha256, 24)})
          </div>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel className="lg:col-span-5">
          <PanelHeader title="Custody Events" subtitle={selectedEvidenceId ? 'Immutable append-only ledger' : 'Select evidence above'} />
          <div className="max-h-72 overflow-y-auto divide-y divide-[#292936] p-3">
            {(custodyQuery.data || []).map((ce: any) => (
              <div key={ce.id} className="py-2 text-xs">
                <div className="flex justify-between font-mono text-[11px] text-[#A78BFA]">
                  <span>{ce.action}</span>
                  <span>{formatUtc(ce.created_at)}</span>
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-[#A1A1AA]">SHA-256: {shortHash(ce.sha256_observed, 28)}</div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel className="lg:col-span-7">
          <PanelHeader
            title={`Normalized Forensic Artifacts (${artifactsQuery.data?.length || 0})`}
            subtitle="Output produced by integrated prot1-main parsers on isolated working copies"
          />
          <div className="max-h-72 overflow-y-auto divide-y divide-[#292936]">
            {(artifactsQuery.data || []).slice(0, 60).map((a: any) => (
              <div key={a.id} className="px-4 py-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-[#A78BFA]">
                    [{a.artifact_domain}] {a.artifact_type}
                  </span>
                  <span className="font-mono text-[10px] text-[#6B6B7B]">{a.source_locator}</span>
                </div>
                <div className="mt-1 text-white">{a.summary}</div>
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  )
}


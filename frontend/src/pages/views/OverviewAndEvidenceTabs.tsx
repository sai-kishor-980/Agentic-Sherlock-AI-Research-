import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowRight,
  Binary,
  Bot,
  CheckCircle2,
  Cpu,
  FileKey2,
  FileSearch,
  GitBranch,
  KeyRound,
  Lock,
  LockOpen,
  MessageSquare,
  Play,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  Users,
  X,
} from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { ManageCaseAccessModal } from '@/components/GovernanceModals'
import { WorkspaceSection } from '@/components/WorkspaceLayout'
import { formatUtc, shortHash } from '@/lib/utils'
import { useAuthStore } from '@/store/authStore'

const EVIDENCE_TYPES = [
  { value: '', label: 'Auto-Detect Type (Recommended)' },
  { value: 'disk', label: 'Disk Image (.e01, .raw, .dd, .img)' },
  { value: 'memory', label: 'Memory Dump (.mem, .dmp, .vmem)' },
  { value: 'pcap', label: 'Network Capture (.pcap, .pcapng)' },
  { value: 'eventlog', label: 'Windows Event Log (.evtx)' },
  { value: 'registry', label: 'Registry Hive (.reg, NTUSER.DAT, SYSTEM)' },
  { value: 'lnk', label: 'Windows LNK Shortcut (.lnk)' },
  { value: 'prefetch', label: 'Prefetch (.pf)' },
  { value: 'email', label: 'Email Archive (.eml, .msg, .mbox)' },
  { value: 'mft', label: 'NTFS Master File Table ($MFT)' },
  { value: 'jumplist', label: 'Jump List (*destinations-ms)' },
  { value: 'recyclebin', label: 'Recycle Bin ($I / $R)' },
]

export function OverviewTab({
  onSelectCase,
}: {
  cases?: CaseRecord[]
  activeCase?: CaseRecord | null
  onSelectCase: (c: CaseRecord) => void
  onNavigateTab?: (tab: WorkspaceSection) => void
}) {
  return (
    <EmptyNotice
      title="Portfolio View Active"
      detail="Portfolio overview is handled by PortfolioDashboard; click a case tile to open its Forensic Lab."
    />
  )
}

export function EvidenceTab({
  activeCase,
  activeProvider,
  onNavigateTab,
}: {
  activeCase: CaseRecord | null
  activeProvider: string
  onNavigateTab?: (tab: WorkspaceSection) => void
}) {
  const qc = useQueryClient()
  const { user } = useAuthStore()

  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [declaredType, setDeclaredType] = useState('')
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null)
  const [statusBanner, setStatusBanner] = useState<{ ok: boolean; text: string } | null>(null)

  const [lockModalOpen, setLockModalOpen] = useState(false)
  const [lockAuthorizeExam, setLockAuthorizeExam] = useState(true)
  const [lockAuthorizeRemote, setLockAuthorizeRemote] = useState(() => activeProvider === 'colab_gpu')
  const [lockNotes, setLockNotes] = useState('All initial incident artifacts preserved; locking evidence vault for full H-MACFR execution.')

  const [unlockModalOpen, setUnlockModalOpen] = useState(false)
  const [unlockReason, setUnlockReason] = useState('')

  const [accessModalOpen, setAccessModalOpen] = useState(false)
  const [pipelineResult, setPipelineResult] = useState<any | null>(null)

  const canOperate =
    user?.role === 'org_admin' ||
    user?.role === 'lead_investigator' ||
    user?.role === 'investigator'
  const canUnlock = user?.role === 'org_admin' || user?.role === 'lead_investigator'

  const evidenceQuery = useQuery({
    queryKey: ['evidence', activeCase?.id],
    queryFn: () => api.listEvidence(activeCase!.id),
    enabled: !!activeCase,
  })

  const custodyQuery = useQuery({
    queryKey: ['custody', activeCase?.id, selectedEvidenceId],
    queryFn: () => api.listCustodyEvents(activeCase!.id, selectedEvidenceId!),
    enabled: !!activeCase && !!selectedEvidenceId,
  })

  const refreshCaseState = async () => {
    await qc.invalidateQueries({ queryKey: ['cases'] })
    await qc.invalidateQueries({ queryKey: ['case-stats'] })
    await qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
  }

  const uploadMut = useMutation({
    mutationFn: () => api.uploadEvidence(activeCase!.id, selectedFile!, declaredType || undefined),
    onSuccess: async (ev) => {
      setSelectedFile(null)
      setSelectedEvidenceId(ev.id)
      await refreshCaseState()
      setStatusBanner({
        ok: true,
        text: `Ingested ${ev.filename} (${ev.detected_type}) under ${ev.custody_status} with SHA-256 ${shortHash(ev.sha256, 16)}.`,
      })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Evidence upload failed' }),
  })

  const verifyMut = useMutation({
    mutationFn: (evId: string) => api.verifyEvidence(activeCase!.id, evId),
    onSuccess: async (res) => {
      await qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
      if (selectedEvidenceId) await qc.invalidateQueries({ queryKey: ['custody', activeCase?.id, selectedEvidenceId] })
      const ok = !!(res.original_intact && res.working_copy_intact)
      setStatusBanner({
        ok,
        text: ok
          ? `Cryptographic integrity VERIFIED (original SHA-256 + working copy + vault ciphertext intact).`
          : `Integrity mismatch detected: ${res.failure_reason || 'Inspect custody log immediately.'}`,
      })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Verification failed' }),
  })

  const authorizeMut = useMutation({
    mutationFn: (vars: { evId: string; exam: boolean; remote: boolean; notes: string }) =>
      api.authorizeEvidence(activeCase!.id, vars.evId, {
        examination_authorized: vars.exam,
        remote_transfer_authorized: vars.remote,
        notes: vars.notes,
      }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] })
      if (selectedEvidenceId) await qc.invalidateQueries({ queryKey: ['custody', activeCase?.id, selectedEvidenceId] })
      setStatusBanner({ ok: true, text: 'Evidence authorization flags recorded in cryptographic audit ledger.' })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Authorization update failed' }),
  })

  const lockVaultMut = useMutation({
    mutationFn: () =>
      api.lockCaseVault(activeCase!.id, {
        authorize_examination: lockAuthorizeExam,
        authorize_remote_transfer: lockAuthorizeRemote,
        notes: lockNotes,
      }),
    onSuccess: async () => {
      setLockModalOpen(false)
      await refreshCaseState()
      setStatusBanner({
        ok: true,
        text: 'Evidence Vault sealed. Uploads are now frozen and Run Full Investigation is unlocked.',
      })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Failed to seal evidence vault' }),
  })

  const unlockVaultMut = useMutation({
    mutationFn: () => api.unlockCaseVault(activeCase!.id, unlockReason.trim()),
    onSuccess: async () => {
      setUnlockModalOpen(false)
      setUnlockReason('')
      setPipelineResult(null)
      await refreshCaseState()
      setStatusBanner({
        ok: true,
        text: 'Evidence Vault reopened with audited rationale. Prior findings marked stale until re-sealed and re-run.',
      })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Failed to unlock vault' }),
  })

  const runFullInvestigationMut = useMutation({
    mutationFn: () =>
      api.runPipeline(activeCase!.id, {
        provider: activeProvider,
        run_agents: true,
        run_correlation: true,
        run_graph: true,
        run_rag: true,
        update_sis: true,
        exhaustive_batches: false,
        require_vault_lock: true,
      }),
    onSuccess: async (res) => {
      setPipelineResult(res)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['cases'] }),
        qc.invalidateQueries({ queryKey: ['case-stats'] }),
        qc.invalidateQueries({ queryKey: ['evidence', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['jobs', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['artifacts', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['agents', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['correlations', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['graph', activeCase?.id] }),
        qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] }),
      ])
      await Promise.all([
        qc.refetchQueries({ queryKey: ['artifacts', activeCase?.id] }),
        qc.refetchQueries({ queryKey: ['cases'] }),
        qc.refetchQueries({ queryKey: ['evidence', activeCase?.id] }),
        qc.refetchQueries({ queryKey: ['graph', activeCase?.id] }),
        qc.refetchQueries({ queryKey: ['sis', activeCase?.id] }),
        qc.refetchQueries({ queryKey: ['agents', activeCase?.id] }),
        qc.refetchQueries({ queryKey: ['correlations', activeCase?.id] }),
      ])
      setStatusBanner({
        ok: true,
        text: `Full investigation completed. Identified scenario: ${String(res.scenario_type || 'unidentified').toUpperCase()} | SIS v${res.sis_version_number ?? '—'}.`,
      })
    },
    onError: (e: any) => setStatusBanner({ ok: false, text: e?.message || 'Investigation pipeline execution failed' }),
  })

  if (!activeCase) {
    return (
      <EmptyNotice
        title="No Case Active"
        detail="Return to the Cases Board and click a case tile to enter its Forensic Lab."
      />
    )
  }

  const evidenceItems = evidenceQuery.data || []
  const isLocked = !!activeCase.vault_locked
  const isUnidentified = (activeCase.scenario_type || 'unidentified').toLowerCase() === 'unidentified'

  return (
    <div className="space-y-6">
      {/* Full-Screen Non-Dismissible Forensic HUD Blocking Modal during Pipeline Execution */}
      {runFullInvestigationMut.isPending && (
        <div className="fixed inset-0 z-[9999] flex flex-col items-center justify-center bg-slate-950/90 backdrop-blur-md p-6 text-white select-none">
          <div className="relative w-full max-w-xl rounded-2xl border border-cyan-500/40 bg-gradient-to-b from-[#0B0F19] to-[#05070D] p-8 shadow-2xl shadow-cyan-950/60 text-center">
            {/* Glowing corner ambients */}
            <div className="pointer-events-none absolute -top-12 -left-12 h-40 w-40 rounded-full bg-cyan-500/20 blur-3xl" />
            <div className="pointer-events-none absolute -bottom-12 -right-12 h-40 w-40 rounded-full bg-violet-500/20 blur-3xl" />

            <div className="flex items-center justify-center gap-3">
              <span className="relative flex h-3.5 w-3.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-cyan-500" />
              </span>
              <span className="font-mono text-xs uppercase tracking-widest text-cyan-300 font-bold">
                FORENSIC LAB LOCKED — PIPELINE RUNNING
              </span>
            </div>

            <h3 className="mt-4 font-display text-2xl font-bold tracking-tight text-white">
              H-MACFR Cognitive Investigation in Progress
            </h3>
            <p className="mt-2 text-xs text-slate-300 font-mono">
              Analyzing Case: <span className="text-cyan-300 font-semibold">{activeCase.case_number}</span> — {activeCase.title}
            </p>

            {/* Stage Progress Tracker */}
            <div className="mt-6 space-y-3 text-left">
              <div className="rounded-xl border border-white/10 bg-white/5 p-4 space-y-2.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="flex items-center gap-2 text-slate-200">
                    <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                    1. Vault Integrity &amp; Working Copy Verification
                  </span>
                  <span className="text-emerald-400 font-semibold">VERIFIED</span>
                </div>
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="flex items-center gap-2 text-cyan-300">
                    <span className="h-2 w-2 rounded-full bg-cyan-400 animate-pulse" />
                    2. Multi-Engine Forensic Extraction (PCAP, EVTX, Disk, MFT)
                  </span>
                  <span className="text-cyan-400 font-semibold animate-pulse">EXTRACTING</span>
                </div>
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="flex items-center gap-2 text-violet-300">
                    <span className="h-2 w-2 rounded-full bg-violet-400 animate-pulse" />
                    3. Domain Specialist AI Reasoning &amp; Epistemic Audit
                  </span>
                  <span className="text-violet-400 font-semibold">PROCESSING</span>
                </div>
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="flex items-center gap-2 text-blue-300">
                    <span className="h-2 w-2 rounded-full bg-blue-400 animate-pulse" />
                    4. Cross-Domain Cognitive Correlation &amp; Threat Graph
                  </span>
                  <span className="text-blue-400 font-semibold">SYNTHESIZING</span>
                </div>
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="flex items-center gap-2 text-amber-300">
                    <span className="h-2 w-2 rounded-full bg-amber-400 animate-pulse" />
                    5. SIS Ledger Generation &amp; Daubert Standard Packaging
                  </span>
                  <span className="text-amber-400 font-semibold">ASSEMBLING</span>
                </div>
              </div>

              {/* Infinite animated scan progress bar */}
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div className="h-full w-1/2 rounded-full bg-gradient-to-r from-cyan-500 via-blue-500 to-violet-500 animate-[pulse_1s_ease-in-out_infinite]" />
              </div>
            </div>

            <p className="mt-5 text-[11px] text-slate-400 leading-relaxed font-sans">
              Execution locks all workspace controls to preserve cryptographic chain-of-custody and prevent state corruption. All forensic results will automatically unlock and refresh upon completion.
            </p>
          </div>
        </div>
      )}

      {/* 1. Obsidian Case Lab Command Center — Vault Lock & Full Investigation Gate */}
      <div className="relative overflow-hidden rounded-2xl border border-violet-500/30 bg-[#090B16] p-6 text-white shadow-xl">
        <div className="pointer-events-none absolute -right-12 -top-12 h-64 w-64 rounded-full bg-blue-600/15 blur-3xl" />

        <div className="relative flex flex-wrap items-start justify-between gap-6">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md border border-cyan-400/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-bold text-cyan-300">
                {activeCase.case_number}
              </span>
              <StatusPill status={activeCase.status} />
              <span
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                  isLocked
                    ? 'border-emerald-400/40 bg-emerald-500/15 text-emerald-300'
                    : 'border-amber-400/40 bg-amber-500/15 text-amber-200'
                }`}
              >
                {isLocked ? <Lock className="h-3 w-3" /> : <LockOpen className="h-3 w-3" />}
                {isLocked ? 'Evidence Vault Sealed' : 'Vault Open for Intake'}
              </span>
            </div>

            <h2 className="font-display text-2xl font-bold tracking-tight text-white">
              {activeCase.title}
            </h2>
            {activeCase.description && (
              <p className="text-xs leading-relaxed text-slate-300">{activeCase.description}</p>
            )}

            {/* Auto-Identified Scenario Summary */}
            <div className="mt-3 rounded-xl border border-white/10 bg-white/5 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-violet-300">
                  <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
                  Automated Scenario Identification
                </div>
                <span className="rounded-md border border-violet-400/35 bg-violet-500/15 px-2.5 py-0.5 font-mono text-[11px] font-bold uppercase text-white">
                  {isUnidentified
                    ? 'PENDING IDENTIFICATION'
                    : `${activeCase.scenario_type.replace(/_/g, ' ')} ${
                        activeCase.identified_scenario_confidence != null
                          ? `(${Math.round(activeCase.identified_scenario_confidence * 100)}%)`
                          : ''
                      }`}
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                {activeCase.scenario_identification_rationale ||
                  'No manual scenario tag required. Upload artifacts below, seal the Evidence Vault, and execute Run Full Investigation to classify the incident automatically.'}
              </p>
            </div>
          </div>

          {/* Command Buttons Right Column */}
          <div className="flex w-full flex-col gap-2.5 sm:w-auto sm:min-w-[270px]">
            {canUnlock && (
              <button
                type="button"
                onClick={() => setAccessModalOpen(true)}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/15 bg-white/5 px-4 py-2 text-xs font-semibold text-white transition hover:border-cyan-400/50 hover:bg-white/10"
              >
                <Users className="h-3.5 w-3.5 text-cyan-300" />
                Manage Case Access &amp; Collaborators
              </button>
            )}

            {!isLocked ? (
              <button
                type="button"
                disabled={!canOperate || evidenceItems.length === 0}
                onClick={() => {
                  setLockAuthorizeRemote(activeProvider === 'colab_gpu')
                  setLockModalOpen(true)
                }}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-amber-400/50 bg-amber-500/20 px-4 py-2.5 text-xs font-semibold text-amber-100 transition hover:bg-amber-500/30 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Lock className="h-4 w-4 text-amber-300" />
                Lock Evidence Vault ({evidenceItems.length} item{evidenceItems.length === 1 ? '' : 's'})
              </button>
            ) : (
              canUnlock && (
                <button
                  type="button"
                  onClick={() => setUnlockModalOpen(true)}
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/15 bg-white/5 px-4 py-2 font-mono text-[11px] font-medium text-slate-300 transition hover:border-rose-400/50 hover:bg-rose-500/15 hover:text-rose-200"
                >
                  <LockOpen className="h-3.5 w-3.5" /> Reopen Vault (Audited Reason)
                </button>
              )
            )}

            <button
              type="button"
              disabled={!isLocked || runFullInvestigationMut.isPending}
              onClick={() => {
                setStatusBanner(null)
                runFullInvestigationMut.mutate()
              }}
              className="blue-cta-gradient inline-flex items-center justify-center gap-2 rounded-xl border border-blue-400/40 px-4 py-3 text-xs font-bold tracking-wide text-white shadow-lg transition disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Play className="h-4 w-4 fill-current" />
              {runFullInvestigationMut.isPending
                ? 'Running H-MACFR Full Pipeline...'
                : 'Run Full Investigation'}
            </button>

            <div className="flex items-center justify-between px-1 font-mono text-[10px] text-slate-400">
              <span className="flex items-center gap-1">
                <Cpu className="h-3 w-3 text-cyan-300" /> Provider: {activeProvider}
              </span>
              {!isLocked && (
                <span className="text-amber-300">Lock vault first</span>
              )}
            </div>
          </div>
        </div>

        {/* Live Running / Completion Feedback Banner inside Obsidian Header */}
        {runFullInvestigationMut.isPending && (
          <div className="mt-5 rounded-xl border border-cyan-400/30 bg-cyan-500/10 p-4 text-xs text-cyan-100">
            <div className="flex items-center gap-2 font-mono font-semibold">
              <Sparkles className="h-4 w-4 animate-spin text-cyan-300" />
              Executing H-MACFR End-to-End Investigation on Locked Evidence...
            </div>
            <p className="mt-1 font-mono text-[11px] text-cyan-200/80">
              Extracting artifacts -&gt; 5 Domain Forensic Agents -&gt; Cross-Evidence Correlation -&gt; Auto Scenario Classification -&gt; Threat Graph &amp; RAG -&gt; SIS Draft
            </p>
          </div>
        )}

        {pipelineResult && !runFullInvestigationMut.isPending && (
          <div className="mt-5 rounded-xl border border-emerald-400/30 bg-emerald-500/10 p-4 text-xs text-emerald-100">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-white">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                Full Investigation Complete — SIS v{pipelineResult.sis_version_number ?? '?'} |{' '}
                {pipelineResult.extraction_reports_count ?? 0} reports extracted |{' '}
                {(pipelineResult.agent_executions || []).length} agent executions |{' '}
                {pipelineResult.correlation_count ?? 0} correlations
              </div>
              {onNavigateTab && (
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onNavigateTab('artifacts')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/50 bg-cyan-600/30 px-3 py-1 font-mono text-[11px] font-bold text-cyan-200 hover:bg-cyan-500/40 shadow-sm"
                  >
                    <Binary className="h-3.5 w-3.5 text-cyan-300" /> View Extracted Artifacts
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('xai')}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 font-mono text-[11px] text-white hover:bg-white/20"
                  >
                    <Sparkles className="h-3 w-3 text-cyan-300" /> xAI Rationale
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('graph')}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 font-mono text-[11px] text-white hover:bg-white/20"
                  >
                    <GitBranch className="h-3 w-3 text-violet-300" /> Threat Graph
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('assistant')}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/20 bg-white/10 px-2.5 py-1 font-mono text-[11px] text-white hover:bg-white/20"
                  >
                    <MessageSquare className="h-3 w-3 text-blue-300" /> Forensic Chat
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('sis')}
                    className="inline-flex items-center gap-1 rounded-lg border border-blue-400/40 bg-blue-600 px-2.5 py-1 font-mono text-[11px] text-white hover:bg-blue-500"
                  >
                    <Scale className="h-3 w-3" /> SIS &amp; Approval <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {statusBanner && (
        <div
          className={`flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs ${
            statusBanner.ok
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900'
              : 'border-rose-300 bg-rose-50 text-rose-900'
          }`}
        >
          {statusBanner.ok ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
          ) : (
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
          )}
          <span className="font-mono leading-relaxed">{statusBanner.text}</span>
        </div>
      )}

      {/* 2. Evidence Vault Intake Panel (Frozen while Vault Locked) */}
      <Panel>
        <PanelHeader
          title="Evidence Vault Acquisition & Intake"
          subtitle="Immutable AES-256-GCM envelope encryption + SHA-256 / SHA-512 / SHA3-256 / BLAKE2b chain-of-custody"
          right={
            <span className="font-mono text-[11px] text-slate-500">
              {evidenceItems.length} evidence item{evidenceItems.length === 1 ? '' : 's'} registered
            </span>
          }
        />

        {isLocked ? (
          <div className="flex flex-wrap items-center justify-between gap-4 bg-emerald-50/60 p-5 text-xs text-emerald-950">
            <div className="flex items-start gap-3">
              <Lock className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
              <div>
                <div className="font-semibold">Evidence Intake Frozen — Vault Cryptographically Sealed</div>
                <p className="mt-0.5 text-slate-600">
                  Sealed {formatUtc(activeCase.vault_locked_at)}. New evidence uploads are blocked (`409 Conflict`) to preserve chain-of-custody stability during full H-MACFR execution.
                </p>
              </div>
            </div>
            {canUnlock && (
              <ActionButton variant="secondary" onClick={() => setUnlockModalOpen(true)}>
                <LockOpen className="h-3.5 w-3.5" /> Reopen Vault
              </ActionButton>
            )}
          </div>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (selectedFile) uploadMut.mutate()
            }}
            className="grid grid-cols-1 gap-3 p-5 md:grid-cols-12"
          >
            <div className="md:col-span-6">
              <label className="mb-1 block font-mono text-[10px] uppercase text-slate-500">
                Forensic Artifact File
              </label>
              <input
                type="file"
                disabled={!canOperate}
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                className="block w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-700 file:mr-3 file:rounded-md file:border-0 file:bg-blue-50 file:px-2.5 file:py-1 file:font-mono file:text-[11px] file:font-semibold file:text-blue-700 hover:file:bg-blue-100"
              />
            </div>

            <div className="md:col-span-4">
              <label className="mb-1 block font-mono text-[10px] uppercase text-slate-500">
                Evidence Type Hint (Optional)
              </label>
              <select
                value={declaredType}
                onChange={(e) => setDeclaredType(e.target.value)}
                disabled={!canOperate}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
              >
                {EVIDENCE_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-end md:col-span-2">
              <ActionButton
                type="submit"
                disabled={!canOperate || !selectedFile || uploadMut.isPending}
                className="w-full"
              >
                <Upload className="h-3.5 w-3.5" />
                {uploadMut.isPending ? 'Sealing...' : 'Ingest'}
              </ActionButton>
            </div>
          </form>
        )}
      </Panel>

      {/* 3. Registered Evidence Items & Chain of Custody Ledger */}
      <Panel>
        <PanelHeader
          title="Registered Vault Artifacts & Custody Verification"
          subtitle="Verify original & encrypted ciphertext hashes, inspect examination/remote transfer flags, and audit custody events"
          right={
            evidenceItems.length > 0 && !isLocked && canOperate ? (
              <ActionButton
                onClick={() => {
                  setLockAuthorizeRemote(activeProvider === 'colab_gpu')
                  setLockModalOpen(true)
                }}
              >
                <Lock className="h-3.5 w-3.5" /> Seal Vault to Investigate
              </ActionButton>
            ) : undefined
          }
        />

        {evidenceItems.length === 0 ? (
          <div className="p-6">
            <EmptyNotice
              title="No Evidence Registered"
              detail="Upload disk, memory, PCAP, event log, registry, or email artifacts above to populate the Evidence Vault."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {evidenceItems.map((ev) => {
              const isSelected = selectedEvidenceId === ev.id
              return (
                <div key={ev.id} className="p-4 transition hover:bg-slate-50/70">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-bold text-blue-700">
                          {ev.evidence_uid}
                        </span>
                        <span className="text-sm font-semibold text-slate-900">{ev.filename}</span>
                        <span className="rounded border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-700">
                          {ev.detected_type}
                        </span>
                        <StatusPill status={ev.custody_status} />
                        {ev.is_encrypted_at_rest && (
                          <span className="inline-flex items-center gap-1 rounded border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-[10px] text-violet-700">
                            <FileKey2 className="h-3 w-3" /> AES-GCM ({ev.vault_key_id || 'dek'})
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] text-slate-500">
                        <span>Size: {(ev.file_size_bytes / 1024).toFixed(1)} KB</span>
                        <span>SHA-256: {shortHash(ev.sha256, 20)}</span>
                        <span>
                          Exam:{' '}
                          <strong className={ev.examination_authorized ? 'text-emerald-700' : 'text-amber-700'}>
                            {ev.examination_authorized ? 'AUTHORIZED' : 'PENDING'}
                          </strong>
                        </span>
                        <span>
                          Remote GPU:{' '}
                          <strong className={ev.remote_transfer_authorized ? 'text-cyan-700' : 'text-slate-500'}>
                            {ev.remote_transfer_authorized ? 'ALLOWED' : 'LOCAL ONLY'}
                          </strong>
                        </span>
                        <span>Ingested: {formatUtc(ev.registered_at)}</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <ActionButton
                        variant="secondary"
                        disabled={verifyMut.isPending}
                        onClick={() => verifyMut.mutate(ev.id)}
                      >
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" /> Verify SHA
                      </ActionButton>

                      {canOperate && !ev.examination_authorized && (
                        <ActionButton
                          variant="secondary"
                          disabled={authorizeMut.isPending}
                          onClick={() =>
                            authorizeMut.mutate({
                              evId: ev.id,
                              exam: true,
                              remote: ev.remote_transfer_authorized,
                              notes: 'Authorized via Evidence Lab',
                            })
                          }
                        >
                          Authorize Exam
                        </ActionButton>
                      )}

                      {canOperate && !ev.remote_transfer_authorized && (
                        <ActionButton
                          variant="secondary"
                          disabled={authorizeMut.isPending}
                          onClick={() =>
                            authorizeMut.mutate({
                              evId: ev.id,
                              exam: true,
                              remote: true,
                              notes: 'Authorized extracted observations for Colab/Remote GPU inference',
                            })
                          }
                        >
                          Allow Remote GPU
                        </ActionButton>
                      )}

                      <ActionButton
                        variant={isSelected ? 'primary' : 'ghost'}
                        onClick={() => setSelectedEvidenceId(isSelected ? null : ev.id)}
                      >
                        <FileSearch className="h-3.5 w-3.5" />
                        {isSelected ? 'Hide Custody' : 'Custody Log'}
                      </ActionButton>
                    </div>
                  </div>

                  {isSelected && (
                    <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                      <div className="mb-2 flex items-center justify-between font-mono text-[10px] font-semibold uppercase text-slate-500">
                        <span>Immutable Chain-of-Custody History ({ev.evidence_uid})</span>
                        <span>All Hashes Preserved Read-Only</span>
                      </div>
                      <div className="space-y-1.5 font-mono text-[11px]">
                        {(custodyQuery.data || []).map((ce: any) => (
                          <div
                            key={ce.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2"
                          >
                            <div className="flex items-center gap-2">
                              <StatusPill status={ce.action} />
                              <span className="text-slate-700">{shortHash(ce.sha256_observed, 18)}</span>
                            </div>
                            <span className="text-slate-400">{formatUtc(ce.occurred_at || ce.created_at)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </Panel>

      {/* Lock Evidence Vault Confirmation Modal */}
      {lockModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#090B16]/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-200 bg-[#090B16] px-6 py-4 text-white first:rounded-t-2xl">
              <div className="flex items-center gap-2.5">
                <Lock className="h-4 w-4 text-amber-300" />
                <div>
                  <h3 className="text-sm font-semibold">Lock Case Evidence Vault</h3>
                  <p className="font-mono text-[10px] text-slate-400">
                    Seal intake &amp; authorize full H-MACFR investigation
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setLockModalOpen(false)}
                className="rounded-lg border border-white/15 bg-white/5 p-1.5 text-slate-300 hover:bg-white/15 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6 text-xs">
              <p className="leading-relaxed text-slate-600">
                Sealing the vault freezes new artifact uploads for <strong>{activeCase.case_number}</strong> and unlocks <strong>Run Full Investigation</strong> across all {evidenceItems.length} preserved evidence items.
              </p>

              <label className="flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3">
                <input
                  type="checkbox"
                  checked={lockAuthorizeExam}
                  onChange={(e) => setLockAuthorizeExam(e.target.checked)}
                  className="mt-0.5 accent-blue-600"
                />
                <div>
                  <div className="font-semibold text-slate-900">Authorize Forensic Examination</div>
                  <div className="text-[11px] text-slate-500">
                    Allows domain parsers and isolated working copies to extract structured artifacts.
                  </div>
                </div>
              </label>

              <label className="flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3">
                <input
                  type="checkbox"
                  checked={lockAuthorizeRemote}
                  onChange={(e) => setLockAuthorizeRemote(e.target.checked)}
                  className="mt-0.5 accent-blue-600"
                />
                <div>
                  <div className="font-semibold text-slate-900">
                    Authorize Remote GPU Transfer (Extracted Observations Only)
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Required when using <code>colab_gpu</code> / Kaggle remote bridge. Raw binaries never leave local storage.
                  </div>
                </div>
              </label>

              <div>
                <label className="mb-1 block font-mono text-[10px] uppercase text-slate-500">
                  Seal Audit Notes
                </label>
                <input
                  value={lockNotes}
                  onChange={(e) => setLockNotes(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs outline-none focus:border-blue-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <ActionButton variant="secondary" onClick={() => setLockModalOpen(false)}>
                  Cancel
                </ActionButton>
                <ActionButton disabled={lockVaultMut.isPending} onClick={() => lockVaultMut.mutate()}>
                  <Lock className="h-3.5 w-3.5" />
                  {lockVaultMut.isPending ? 'Sealing Vault...' : 'Confirm & Seal Vault'}
                </ActionButton>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Reopen Vault Rationale Modal */}
      {unlockModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#090B16]/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
              <div className="flex items-center gap-2 font-semibold">
                <KeyRound className="h-4 w-4 text-rose-600" /> Reopen Sealed Evidence Vault
              </div>
              <button
                type="button"
                onClick={() => setUnlockModalOpen(false)}
                className="rounded-lg border border-slate-200 p-1 text-slate-500 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                unlockVaultMut.mutate()
              }}
              className="space-y-4 p-5 text-xs"
            >
              <p className="text-slate-600">
                Reopening the evidence vault for supplemental collection will mark prior agent executions stale until the vault is re-sealed and investigated again.
              </p>
              <div>
                <label className="mb-1 block font-mono text-[10px] uppercase text-slate-500">
                  Mandatory Audited Rationale (min 5 chars)
                </label>
                <textarea
                  required
                  minLength={5}
                  rows={3}
                  value={unlockReason}
                  onChange={(e) => setUnlockReason(e.target.value)}
                  placeholder="e.g. Received supplemental firewall PCAP from branch gateway..."
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs outline-none focus:border-blue-500"
                />
              </div>
              <div className="flex justify-end gap-2">
                <ActionButton type="button" variant="secondary" onClick={() => setUnlockModalOpen(false)}>
                  Cancel
                </ActionButton>
                <ActionButton type="submit" variant="danger" disabled={unlockVaultMut.isPending || unlockReason.trim().length < 5}>
                  <LockOpen className="h-3.5 w-3.5" />
                  {unlockVaultMut.isPending ? 'Reopening...' : 'Reopen Vault'}
                </ActionButton>
              </div>
            </form>
          </div>
        </div>
      )}

      <ManageCaseAccessModal
        open={accessModalOpen}
        activeCase={activeCase}
        currentUser={user}
        onClose={() => setAccessModalOpen(false)}
      />
    </div>
  )
}

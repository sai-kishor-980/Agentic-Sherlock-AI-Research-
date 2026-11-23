import React, { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowRight,
  Cpu,
  Database,
  FileCheck2,
  FolderOpen,
  Lock,
  LockOpen,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react'
import { api, CaseRecord, UserProfile } from '@/lib/api'
import { ActionButton, EmptyNotice, StatusPill } from '@/components/ui/Primitives'
import { TiltCard3D } from '@/components/TiltCard3D'
import { formatUtc } from '@/lib/utils'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'

const CAN_CREATE_ROLES = new Set(['org_admin', 'lead_investigator', 'investigator'])

function formatScenarioLabel(scenario?: string | null): string {
  const s = (scenario || 'unidentified').toLowerCase()
  if (s === 'unidentified') return 'PENDING IDENTIFICATION'
  return s.replace(/_/g, ' ').toUpperCase()
}

export function PortfolioDashboard({
  currentUser,
  cases,
  auditVerify,
  activeProvider,
  onOpenCaseLab,
  onOpenGpuModal,
  onOpenGovernance,
}: {
  currentUser: UserProfile | null
  cases: CaseRecord[]
  auditVerify: any
  activeProvider: string
  onOpenCaseLab: (c: CaseRecord) => void
  onOpenGpuModal: () => void
  onOpenGovernance: () => void
}) {
  const qc = useQueryClient()
  const [search, setSearch] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [caseNum, setCaseNum] = useState('')
  const [title, setTitle] = useState('')
  const [desc, setDesc] = useState('')
  const [createErr, setCreateErr] = useState<string | null>(null)

  const canCreate = !!currentUser && CAN_CREATE_ROLES.has(currentUser.role)

  const statsQuery = useQuery({
    queryKey: ['case-stats'],
    queryFn: api.getCaseStats,
    refetchInterval: 15000,
  })

  const createMut = useMutation({
    mutationFn: () =>
      api.createCase({
        case_number: caseNum.trim(),
        title: title.trim(),
        description: desc.trim(),
        selected_inference_provider: activeProvider || 'local_gpu',
      }),
    onSuccess: (created) => {
      setCreateErr(null)
      setCaseNum('')
      setTitle('')
      setDesc('')
      setCreateOpen(false)
      qc.invalidateQueries({ queryKey: ['cases'] })
      qc.invalidateQueries({ queryKey: ['case-stats'] })
      onOpenCaseLab(created)
    },
    onError: (e: any) => setCreateErr(e?.message || 'Failed to create case'),
  })

  const filteredCases = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return cases
    return cases.filter(
      (c) =>
        c.case_number.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        c.scenario_type.toLowerCase().includes(q),
    )
  }, [cases, search])

  const stats = statsQuery.data

  return (
    <div className="space-y-6">
      {/* Executive Obsidian Header Banner (No Lab Details on Portfolio Tier) */}
      <div className="relative overflow-hidden rounded-2xl border border-violet-500/25 bg-[#090B16] p-6 text-white shadow-xl">
        <div className="pointer-events-none absolute -right-12 -top-12 h-64 w-64 rounded-full bg-violet-600/20 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-12 left-1/3 h-48 w-48 rounded-full bg-cyan-500/10 blur-3xl" />

        <div className="relative flex flex-wrap items-center justify-between gap-6">
          <div className="flex items-center gap-4">
            <img
              src={sherlock3dImg}
              alt="Agentic Sherlock AI"
              className="h-14 w-14 shrink-0 rounded-xl border border-violet-400/40 bg-[#0D1020] object-cover shadow-lg"
            />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-full border border-cyan-400/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  H-MACFR Investigation Portfolio
                </span>
                <span className="rounded-full border border-white/15 bg-white/5 px-2.5 py-0.5 font-mono text-[10px] text-slate-300">
                  Zero-Detail Portfolio Separation
                </span>
              </div>
              <h1 className="mt-1.5 font-display text-2xl font-bold tracking-tight text-white">
                Forensic Cases &amp; Telemetry Overview
              </h1>
              <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-300">
                Select any case tile below to enter its isolated Forensic Lab, manage case access, seal the cryptographic evidence vault, and run full multi-agent reconstruction.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={onOpenGpuModal}
              className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/5 px-3.5 py-2.5 font-mono text-xs text-slate-200 transition hover:border-cyan-400/40 hover:bg-white/10"
            >
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              Compute: <span className="font-semibold text-white">{activeProvider}</span>
            </button>

            <button
              type="button"
              onClick={onOpenGovernance}
              className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/5 px-3.5 py-2.5 text-xs font-medium text-slate-200 transition hover:bg-white/10"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-violet-400" />
              Org, Vault &amp; Ledger
            </button>

            {canCreate && (
              <ActionButton
                onClick={() => {
                  setCreateErr(null)
                  setCreateOpen(true)
                }}
                className="px-4 py-2.5"
              >
                <Plus className="h-4 w-4" /> Create Case
              </ActionButton>
            )}
          </div>
        </div>
      </div>

      {/* Aggregate Portfolio Statistics Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-500">
            <span>Total Cases</span>
            <FolderOpen className="h-4 w-4 text-blue-600" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900">{stats?.total_cases ?? cases.length}</span>
            <span className="font-mono text-[11px] text-emerald-700">
              {stats?.open_cases ?? cases.filter((c) => c.status === 'OPEN').length} open
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-500">
            <span>Evidence Vaults</span>
            <Lock className="h-4 w-4 text-violet-600" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900">{stats?.vault_locked_cases ?? 0}</span>
            <span className="font-mono text-[11px] text-slate-500">
              sealed / {(stats?.total_cases ?? cases.length) - (stats?.vault_locked_cases ?? 0)} open
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-500">
            <span>Auto Scenario ID</span>
            <Sparkles className="h-4 w-4 text-cyan-600" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900">{stats?.identified_scenario_cases ?? 0}</span>
            <span className="font-mono text-[11px] text-amber-700">
              {stats?.unidentified_scenario_cases ?? 0} pending
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-500">
            <span>Vault Artifacts</span>
            <Database className="h-4 w-4 text-blue-600" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900">{stats?.total_evidence_items ?? '—'}</span>
            <span className="font-mono text-[11px] text-slate-500">
              {stats?.total_reports_generated ?? 0} signed reports
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-500">
            <span>Audit Chain</span>
            <FileCheck2 className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <StatusPill status={auditVerify?.chain_status || 'OPEN'} />
            <span className="font-mono text-[11px] text-slate-500">
              {auditVerify?.row_count ?? 0} events
            </span>
          </div>
        </div>
      </div>

      {/* Clickable Cases Board */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-4">
          <div>
            <h2 className="text-sm font-semibold uppercase tracking-[0.12em] text-slate-900">
              Investigation Cases Board
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Click any case card to launch its dedicated Forensic Lab workspace.
            </p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by case #, title, or scenario..."
              className="w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 outline-none focus:border-blue-500 focus:bg-white"
            />
          </div>
        </div>

        {filteredCases.length === 0 ? (
          <div className="mt-4">
            <EmptyNotice
              title={cases.length === 0 ? 'No Cases Created Yet' : 'No Matching Cases'}
              detail={
                cases.length === 0
                  ? 'Use Create Case above to initialize a new investigation enclave (scenario will be identified automatically from uploaded evidence).'
                  : 'Try clearing your search filter.'
              }
            />
          </div>
        ) : (
          <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {filteredCases.map((c) => {
              const isUnidentified = (c.scenario_type || 'unidentified').toLowerCase() === 'unidentified'
              const isLocked = !!c.vault_locked
              return (
                <TiltCard3D key={c.id}>
                  <button
                    type="button"
                    onClick={() => onOpenCaseLab(c)}
                    className="group flex h-full w-full flex-col justify-between rounded-xl border border-slate-200 bg-slate-50/50 p-5 text-left transition hover:border-blue-500 hover:bg-white hover:shadow-lg"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-bold tracking-wide text-blue-700">
                          {c.case_number}
                        </span>
                        <StatusPill status={c.status} />
                      </div>

                      <h3 className="mt-2.5 line-clamp-2 text-base font-semibold text-slate-900 group-hover:text-blue-700">
                        {c.title}
                      </h3>

                      <div className="mt-4 flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            isLocked
                              ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                              : 'border-amber-200 bg-amber-50 text-amber-800'
                          }`}
                        >
                          {isLocked ? <Lock className="h-3 w-3" /> : <LockOpen className="h-3 w-3" />}
                          {isLocked ? 'Vault Sealed' : 'Vault Open'}
                        </span>

                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            isUnidentified
                              ? 'border-slate-200 bg-slate-100 text-slate-600'
                              : 'border-violet-200 bg-violet-50 text-violet-700'
                          }`}
                        >
                          <Sparkles className="h-3 w-3" />
                          {formatScenarioLabel(c.scenario_type)}
                          {!isUnidentified && c.identified_scenario_confidence != null
                            ? ` (${Math.round(c.identified_scenario_confidence * 100)}%)`
                            : ''}
                        </span>
                      </div>
                    </div>

                    <div className="mt-5 flex items-center justify-between border-t border-slate-200/80 pt-3">
                      <span className="font-mono text-[10px] text-slate-400">
                        Updated {formatUtc(c.updated_at)}
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-blue-600 transition-transform group-hover:translate-x-0.5">
                        Enter Forensic Lab <ArrowRight className="h-3.5 w-3.5" />
                      </span>
                    </div>
                  </button>
                </TiltCard3D>
              )
            })}
          </div>
        )}
      </div>

      {/* Create Case Modal — NO Scenario Specification */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#090B16]/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-200 bg-[#090B16] px-6 py-4 text-white first:rounded-t-2xl">
              <div className="flex items-center gap-2.5">
                <FolderOpen className="h-4 w-4 text-cyan-400" />
                <div>
                  <h3 className="text-sm font-semibold">Create Investigation Case</h3>
                  <p className="font-mono text-[10px] text-slate-400">
                    Initialize chain-of-custody container
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                aria-label="Close create case modal"
                className="rounded-lg border border-white/15 bg-white/5 p-1.5 text-slate-300 transition hover:bg-white/15 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault()
                createMut.mutate()
              }}
              className="space-y-4 p-6"
            >
              <div className="rounded-xl border border-blue-200 bg-blue-50/70 px-3.5 py-2.5 text-xs leading-relaxed text-blue-900">
                <span className="font-semibold">Automated Scenario Discovery:</span> No manual scenario selection is needed. Lock your case evidence vault inside the lab and run the full H-MACFR investigation to classify the incident automatically from artifacts.
              </div>

              <div>
                <label className="mb-1 block font-mono text-[11px] font-semibold uppercase text-slate-600">
                  Case Number
                </label>
                <input
                  required
                  minLength={3}
                  maxLength={64}
                  value={caseNum}
                  onChange={(e) => setCaseNum(e.target.value)}
                  placeholder="e.g. CASE-2026-104"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-blue-500"
                />
              </div>

              <div>
                <label className="mb-1 block font-mono text-[11px] font-semibold uppercase text-slate-600">
                  Case Title
                </label>
                <input
                  required
                  minLength={3}
                  maxLength={255}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Finance Endpoint Suspicious Activity"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
                />
              </div>

              <div>
                <label className="mb-1 block font-mono text-[11px] font-semibold uppercase text-slate-600">
                  Intake Context (Optional)
                </label>
                <textarea
                  rows={3}
                  value={desc}
                  onChange={(e) => setDesc(e.target.value)}
                  placeholder="Brief scope notes or chain-of-custody source summary..."
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
                />
              </div>

              {createErr && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                  {createErr}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <ActionButton type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
                  Cancel
                </ActionButton>
                <ActionButton type="submit" disabled={createMut.isPending}>
                  <Plus className="h-3.5 w-3.5" />
                  {createMut.isPending ? 'Creating Case...' : 'Create & Open Lab'}
                </ActionButton>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}


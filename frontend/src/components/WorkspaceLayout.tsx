import React, { useState } from 'react'
import {
  Activity,
  ArrowLeft,
  Binary,
  BookOpen,
  Bot,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  FileCheck2,
  FolderKanban,
  GitBranch,
  HardDrive,
  Lock,
  LockOpen,
  LogOut,
  MessageSquare,
  Scale,
  Shield,
  ShieldCheck,
  Sparkles,
  UserCheck,
  Users,
} from 'lucide-react'
import { CaseRecord, UserProfile } from '@/lib/api'
import { cn, statusColorClasses } from '@/lib/utils'
import { ManageCaseAccessModal, UserProfileModal } from '@/components/GovernanceModals'
import { GPUSettingsModal } from '@/components/GPUSettingsModal'
import { useAuthStore } from '@/store/authStore'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'

export type WorkspaceSection =
  | 'overview'
  | 'evidence'
  | 'artifacts'
  | 'agents'
  | 'timeline'
  | 'graph'
  | 'xai'
  | 'sis'
  | 'assistant'
  | 'reports'
  | 'governance'

export interface LabStationDef {
  id: WorkspaceSection
  num: string
  label: string
  subtitle: string
  icon: React.FC<{ className?: string }>
}

export const LAB_STATIONS: LabStationDef[] = [
  { id: 'evidence', num: '01', label: 'Evidence & Vault', subtitle: 'Custody lock & pipeline', icon: HardDrive },
  { id: 'artifacts', num: '02', label: 'Artifacts', subtitle: 'Normalized records & hex', icon: Binary },
  { id: 'agents', num: '03', label: 'Agent Runs', subtitle: '5 domain agents & supervisor', icon: Bot },
  { id: 'timeline', num: '04', label: 'Timeline', subtitle: 'UTC & DST anomaly clock', icon: Clock },
  { id: 'graph', num: '05', label: 'Threat Graph', subtitle: '3D + 2D attack topology', icon: GitBranch },
  { id: 'xai', num: '06', label: 'xAI Rationale', subtitle: 'Causal audit & source proof', icon: Sparkles },
  { id: 'sis', num: '07', label: 'SIS & Challenges', subtitle: 'Claims, diffs & approvals', icon: Scale },
  { id: 'assistant', num: '08', label: 'Forensic Chat', subtitle: 'Evidence-grounded Q&A', icon: MessageSquare },
  { id: 'reports', num: '09', label: 'Reports & Audit', subtitle: 'Signed JSON, PDF & hash chain', icon: FileCheck2 },
]

export function WorkspaceLayout({
  user,
  tier,
  activeSection,
  onSelectSection,
  onBackToPortfolio,
  activeCase,
  auditVerify,
  providers,
  activeProvider,
  sseConnected,
  children,
}: {
  user: UserProfile | null
  tier: 'portfolio' | 'lab'
  activeSection: WorkspaceSection
  onSelectSection: (section: WorkspaceSection) => void
  onBackToPortfolio: () => void
  activeCase: CaseRecord | null
  auditVerify: any
  providers: any[]
  activeProvider: string
  sseConnected: boolean
  children: React.ReactNode
}) {
  const { logout } = useAuthStore()
  const [accessModalOpen, setAccessModalOpen] = useState(false)
  const [profileModalOpen, setProfileModalOpen] = useState(false)
  const [gpuModalOpen, setGpuModalOpen] = useState(false)

  const canManageTeam = user?.role === 'org_admin' || user?.role === 'lead_investigator'
  const activeProvMeta = providers.find((p) => p.provider === activeProvider)
  const activeProvAvailable = !!activeProvMeta?.available

  return (
    <div className="flex min-h-screen bg-[#F5F7FB] text-slate-900">
      {/* Left Navigation Sidebar — Strictly Scoped by Tier */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-200 bg-white shadow-sm">
        {/* Brand Emblem Header */}
        <div className="flex items-center gap-3 border-b border-violet-500/20 bg-[#090B16] px-4 py-4 text-white">
          <img
            src={sherlock3dImg}
            alt="Agentic Sherlock AI 3D Emblem"
            className="h-10 w-10 shrink-0 rounded-xl border border-violet-500/40 bg-[#0D1020] object-cover shadow-md"
          />
          <div className="min-w-0">
            <div className="truncate font-display text-sm font-bold tracking-tight text-white">
              Agentic Sherlock
            </div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-300">
              {tier === 'lab' ? 'Forensic Lab Enclave' : 'Investigation Portfolio'}
            </div>
          </div>
        </div>

        {/* Navigation Body */}
        <div className="flex-1 overflow-y-auto px-3 py-4">
          {tier === 'portfolio' ? (
            <div className="space-y-4">
              <div>
                <div className="mb-2 px-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Portfolio Workspace
                </div>
                <nav className="space-y-1">
                  <button
                    type="button"
                    onClick={() => onSelectSection('overview')}
                    className={cn(
                      'flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium transition',
                      activeSection === 'overview'
                        ? 'bg-blue-600 text-white shadow-sm'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                    )}
                  >
                    <FolderKanban className="h-4 w-4 shrink-0" />
                    <div>
                      <div className="font-semibold">Cases Board</div>
                      <div
                        className={cn(
                          'font-mono text-[10px]',
                          activeSection === 'overview' ? 'text-blue-100' : 'text-slate-400',
                        )}
                      >
                        Aggregate stats &amp; cases
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onSelectSection('governance')}
                    className={cn(
                      'flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-xs font-medium transition',
                      activeSection === 'governance'
                        ? 'bg-blue-600 text-white shadow-sm'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                    )}
                  >
                    <ShieldCheck className="h-4 w-4 shrink-0" />
                    <div>
                      <div className="font-semibold">Tenant Governance</div>
                      <div
                        className={cn(
                          'font-mono text-[10px]',
                          activeSection === 'governance' ? 'text-blue-100' : 'text-slate-400',
                        )}
                      >
                        Orgs, users, vault &amp; ledger
                      </div>
                    </div>
                  </button>
                </nav>
              </div>

              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-[11px] leading-relaxed text-slate-600">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase text-slate-500">
                  <BookOpen className="h-3 w-3 text-blue-600" />
                  Case Entry Policy
                </div>
                <p className="mt-1">
                  Click any case card on the Cases Board to unlock its dedicated forensic lab workstations (`01`–`09`).
                </p>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {/* Back to Portfolio */}
              <button
                type="button"
                onClick={onBackToPortfolio}
                className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:border-blue-400 hover:bg-blue-50 hover:text-blue-700"
              >
                <ArrowLeft className="h-3.5 w-3.5" /> Back to Cases Board
              </button>

              {/* Active Case Identity + Manage Access inside Lab */}
              {activeCase && (
                <div className="rounded-xl border border-violet-500/25 bg-[#090B16] p-3.5 text-white shadow-md">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-bold text-cyan-300">
                      {activeCase.case_number}
                    </span>
                    <span
                      className={cn(
                        'inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase',
                        activeCase.vault_locked
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-amber-500/20 text-amber-300',
                      )}
                    >
                      {activeCase.vault_locked ? (
                        <Lock className="h-2.5 w-2.5" />
                      ) : (
                        <LockOpen className="h-2.5 w-2.5" />
                      )}
                      {activeCase.vault_locked ? 'Sealed' : 'Open'}
                    </span>
                  </div>
                  <div className="mt-1.5 line-clamp-2 text-xs font-semibold text-white">
                    {activeCase.title}
                  </div>
                  <div className="mt-2 font-mono text-[10px] uppercase text-slate-400">
                    Scenario:{' '}
                    <span className="text-violet-300">
                      {activeCase.scenario_type === 'unidentified'
                        ? 'Pending ID'
                        : activeCase.scenario_type.replace(/_/g, ' ')}
                    </span>
                  </div>
                  {canManageTeam && (
                    <button
                      type="button"
                      onClick={() => setAccessModalOpen(true)}
                      className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/15 bg-white/10 px-2.5 py-1.5 font-mono text-[11px] font-semibold text-white transition hover:border-cyan-400/40 hover:bg-white/15"
                    >
                      <Users className="h-3.5 w-3.5 text-cyan-300" /> Manage Access
                    </button>
                  )}
                </div>
              )}

              {/* Lab Workstations 01-09 */}
              <div>
                <div className="mb-2 px-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Forensic Lab Workstations
                </div>
                <nav className="space-y-1">
                  {LAB_STATIONS.map((st) => {
                    const Icon = st.icon
                    const isActive = activeSection === st.id
                    return (
                      <button
                        key={st.id}
                        type="button"
                        onClick={() => onSelectSection(st.id)}
                        className={cn(
                          'flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left transition',
                          isActive
                            ? 'bg-blue-600 text-white shadow-sm'
                            : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                        )}
                      >
                        <span
                          className={cn(
                            'flex h-6 w-6 shrink-0 items-center justify-center rounded-lg font-mono text-[10px] font-bold',
                            isActive ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-500',
                          )}
                        >
                          {st.num}
                        </span>
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-xs font-semibold">{st.label}</div>
                          <div
                            className={cn(
                              'truncate font-mono text-[9px]',
                              isActive ? 'text-blue-100' : 'text-slate-400',
                            )}
                          >
                            {st.subtitle}
                          </div>
                        </div>
                      </button>
                    )
                  })}
                </nav>
              </div>

              <div className="border-t border-slate-100 pt-2">
                <button
                  type="button"
                  onClick={() => onSelectSection('governance')}
                  className={cn(
                    'flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-xs font-medium transition',
                    activeSection === 'governance'
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900',
                  )}
                >
                  <Shield className="h-3.5 w-3.5 shrink-0" />
                  <span>Tenant Governance</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Sidebar Footer: Telemetry + Profile & Sign Out (Moved cleanly to Side Nav) */}
        <div className="space-y-2.5 border-t border-slate-200 bg-slate-50/80 p-3">
          <div className="flex items-center justify-between px-1 font-mono text-[10px]">
            <span className="flex items-center gap-1.5 text-slate-500">
              <Database className="h-3 w-3 text-slate-400" />
              {tier === 'lab' ? 'SSE Event Stream' : 'Ledger Mirror'}
            </span>
            {tier === 'lab' ? (
              <span className={cn('flex items-center gap-1 font-semibold', sseConnected ? 'text-emerald-600' : 'text-slate-400')}>
                <Activity className="h-3 w-3" />
                {sseConnected ? 'Live' : 'Idle'}
              </span>
            ) : (
              <span className="font-semibold text-emerald-600">
                {auditVerify?.chain_status || 'READY'}
              </span>
            )}
          </div>

          {user && (
            <div className="rounded-xl border border-slate-200 bg-white p-2.5 shadow-sm">
              <button
                type="button"
                onClick={() => setProfileModalOpen(true)}
                className="flex w-full items-center gap-2.5 rounded-lg p-1 text-left transition hover:bg-slate-50"
                title="View Investigator Profile & Session Security"
              >
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-blue-200 bg-blue-50 text-blue-700">
                  <UserCheck className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-xs font-semibold text-slate-900">{user.full_name}</div>
                  <div className="truncate font-mono text-[10px] text-slate-500">{user.role}</div>
                </div>
                <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              </button>

              <button
                type="button"
                onClick={logout}
                className="mt-2 flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] font-medium text-slate-600 transition hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
              >
                <LogOut className="h-3.5 w-3.5" /> Sign Out
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Clean Minimal Top Nav (No Case Dropdown, No Profile/Logout Buttons) */}
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white/95 px-6 py-3 backdrop-blur-md">
          <div className="flex items-center gap-2.5 text-xs">
            <button
              type="button"
              onClick={onBackToPortfolio}
              className={cn(
                'font-mono font-semibold transition',
                tier === 'portfolio' ? 'text-slate-900' : 'text-blue-600 hover:underline',
              )}
            >
              Cases Board
            </button>

            {tier === 'lab' && activeCase && (
              <>
                <span className="text-slate-300">/</span>
                <span className="font-mono font-bold text-slate-900">{activeCase.case_number}</span>
                <span className="hidden max-w-xs truncate text-slate-500 md:inline">
                  {activeCase.title}
                </span>
                <span
                  className={cn(
                    'rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
                    activeCase.vault_locked
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                      : 'border-amber-200 bg-amber-50 text-amber-800',
                  )}
                >
                  {activeCase.vault_locked ? 'Vault Sealed' : 'Vault Open'}
                </span>
              </>
            )}

            {tier === 'portfolio' && activeSection === 'governance' && (
              <>
                <span className="text-slate-300">/</span>
                <span className="font-mono font-semibold text-slate-800">Tenant Governance</span>
              </>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            {/* Cryptographic Audit Status Badge */}
            <div className="hidden items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-[11px] sm:flex">
              <span className="text-slate-500">Audit Chain</span>
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 text-[10px] font-bold uppercase',
                  statusColorClasses(auditVerify?.chain_status),
                )}
              >
                {auditVerify?.chain_status || 'PENDING'}
              </span>
              <span className="text-slate-400">#{auditVerify?.row_count ?? 0}</span>
            </div>

            {/* Top-Nav GPU Provider Pill Button -> Opens GPUSettingsModal */}
            <button
              type="button"
              onClick={() => setGpuModalOpen(true)}
              className="inline-flex items-center gap-2 rounded-xl border border-violet-500/30 bg-[#090B16] px-3.5 py-2 font-mono text-xs text-white shadow-sm transition hover:border-cyan-400/60 hover:bg-[#101426]"
            >
              <span
                className={cn(
                  'h-2 w-2 rounded-full',
                  activeProvAvailable ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-amber-400',
                )}
              />
              <Cpu className="h-3.5 w-3.5 text-cyan-300" />
              <span className="text-slate-300">GPU Provider:</span>
              <span className="font-semibold text-white">{activeProvider}</span>
            </button>
          </div>
        </header>

        {/* Active Tier Content */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 p-6">{children}</main>
      </div>

      {/* Modals */}
      <ManageCaseAccessModal
        open={accessModalOpen}
        activeCase={activeCase}
        currentUser={user}
        onClose={() => setAccessModalOpen(false)}
      />
      <UserProfileModal
        open={profileModalOpen}
        user={user}
        onClose={() => setProfileModalOpen(false)}
      />
      <GPUSettingsModal
        open={gpuModalOpen}
        activeCase={tier === 'lab' ? activeCase : null}
        providers={providers}
        onClose={() => setGpuModalOpen(false)}
      />
    </div>
  )
}

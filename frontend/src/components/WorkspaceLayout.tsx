import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Bot,
  Clock,
  FileCheck,
  FolderKanban,
  GitBranch,
  HardDrive,
  LogOut,
  MessageSquare,
  ScrollText,
  ShieldAlert,
} from 'lucide-react'
import { API_BASE, CaseRecord } from '@/lib/api'
import { useAuthStore } from '@/store/authStore'
import { cn } from '@/lib/utils'

export type WorkspaceSection =
  | 'overview'
  | 'evidence'
  | 'agents'
  | 'timeline'
  | 'graph'
  | 'sis'
  | 'assistant'
  | 'reports'
  | 'audit'

const NAV_ITEMS: { id: WorkspaceSection; label: string; icon: any }[] = [
  { id: 'overview', label: 'Dashboard & Cases', icon: FolderKanban },
  { id: 'evidence', label: 'Evidence & Custody', icon: HardDrive },
  { id: 'agents', label: 'H-MACFR Agents', icon: Bot },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'graph', label: 'Investigation Graph', icon: GitBranch },
  { id: 'sis', label: 'SIS, XAI & Challenges', icon: ShieldAlert },
  { id: 'assistant', label: 'Investigator Assistant', icon: MessageSquare },
  { id: 'reports', label: 'Reports & Approval', icon: FileCheck },
  { id: 'audit', label: 'Audit Trail', icon: ScrollText },
]

export function WorkspaceLayout({
  activeTab,
  setActiveTab,
  cases,
  activeCase,
  children,
}: {
  activeTab: WorkspaceSection
  setActiveTab: (tab: WorkspaceSection) => void
  cases: CaseRecord[]
  activeCase: CaseRecord | null
  children: React.ReactNode
}) {
  const qc = useQueryClient()
  const { user, token, provider, setProvider, setActiveCaseId, logout } = useAuthStore()
  const [sseState, setSseState] = useState<{ status: 'idle' | 'live' | 'offline'; lastEvent?: string }>({
    status: 'idle',
  })

  useEffect(() => {
    if (!activeCase?.id || !token) {
      setSseState({ status: 'idle' })
      return
    }
    const controller = new AbortController()
    let active = true

    async function listenSse() {
      try {
        const res = await fetch(`${API_BASE}/cases/${activeCase!.id}/stream`, {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        })
        if (!res.ok || !res.body) {
          if (active) setSseState({ status: 'offline' })
          return
        }
        if (active) setSseState({ status: 'live', lastEvent: 'connected' })
        const reader = res.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ''
        while (active) {
          const { done, value } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const chunks = buffer.split(/\r?\n\r?\n/)
          buffer = chunks.pop() || ''
          for (const chunk of chunks) {
            const eventLine = chunk.split(/\r?\n/).find((l) => l.startsWith('event:'))
            if (eventLine) {
              const evt = eventLine.replace('event:', '').trim()
              if (evt !== 'heartbeat' && active) {
                setSseState({ status: 'live', lastEvent: evt })
                if (evt.startsWith('job.') || evt.startsWith('sis.') || evt.startsWith('evidence.')) {
                  qc.invalidateQueries({ queryKey: ['jobs', activeCase?.id] })
                  qc.invalidateQueries({ queryKey: ['artifacts', activeCase?.id] })
                  qc.invalidateQueries({ queryKey: ['agents', activeCase?.id] })
                  qc.invalidateQueries({ queryKey: ['sis', activeCase?.id] })
                }
              }
            }
          }
        }
      } catch {
        if (active && !controller.signal.aborted) {
          setSseState({ status: 'offline' })
        }
      }
    }

    listenSse()
    return () => {
      active = false
      controller.abort()
    }
  }, [activeCase?.id, token, qc])

  return (
    <div className="flex min-h-screen bg-[#0B0B10] text-white">
      {/* Left Rail */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-[#292936] bg-[#0D0D14]">
        <Link to="/" className="flex items-center gap-2.5 border-b border-[#292936] px-4 py-4">
          <svg viewBox="0 0 28 28" className="h-5 w-5 shrink-0">
            <polygon points="14,2 25,14 14,26 3,14" fill="none" stroke="#8B5CF6" strokeWidth="1.8" />
            <polygon points="14,8 20,14 14,20 8,14" fill="#FFFFFF" />
          </svg>
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold uppercase tracking-[0.14em] text-white">Agentic Sherlock AI</div>
            <div className="font-mono text-[10px] text-[#A78BFA]">H-MACFR CONSOLE</div>
          </div>
        </Link>

        <div className="border-b border-[#292936] p-3">
          <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-[#6B6B7B]">Active Investigation</div>
          <select
            value={activeCase?.id || ''}
            onChange={(e) => setActiveCaseId(e.target.value || null)}
            className="w-full border border-[#292936] bg-[#12121B] px-2 py-1.5 text-xs text-white outline-none focus:border-[#8B5CF6]"
          >
            <option value="">— Select Case —</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.case_number} · {c.title}
              </option>
            ))}
          </select>
        </div>

        <nav className="flex-1 space-y-0.5 p-2">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={cn(
                'flex w-full items-center gap-2.5 px-3 py-2 text-left text-xs transition',
                activeTab === id
                  ? 'border border-[#8B5CF6]/50 bg-[#8B5CF6]/15 font-medium text-white'
                  : 'border border-transparent text-[#A1A1AA] hover:bg-[#191925] hover:text-white',
              )}
            >
              <Icon className="h-3.5 w-3.5 shrink-0 text-[#A78BFA]" />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="border-t border-[#292936] p-3 text-xs">
          <div className="truncate font-medium text-white">{user?.full_name || user?.email}</div>
          <div className="mt-0.5 font-mono text-[10px] uppercase text-[#A78BFA]">{user?.role}</div>
          <button
            onClick={logout}
            className="mt-3 flex w-full items-center justify-center gap-1.5 border border-[#292936] bg-[#12121B] py-1.5 text-[11px] uppercase tracking-wider text-[#A1A1AA] hover:text-white"
          >
            <LogOut className="h-3 w-3" /> Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#292936] bg-[#12121B] px-6 py-3">
          <div className="flex items-center gap-3">
            <Activity className="h-4 w-4 text-[#8B5CF6]" />
            <span className="text-xs font-semibold uppercase tracking-wider text-white">
              {activeCase ? `${activeCase.case_number} — ${activeCase.title}` : 'Organization Case Overview'}
            </span>
            {activeCase && (
              <>
                <span className="border border-[#292936] bg-[#0B0B10] px-2 py-0.5 font-mono text-[10px] uppercase text-[#A78BFA]">
                  {activeCase.scenario_type}
                </span>
                <span
                  className={cn(
                    'inline-flex items-center gap-1.5 border px-2 py-0.5 font-mono text-[10px] uppercase',
                    sseState.status === 'live'
                      ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300'
                      : 'border-[#292936] bg-[#0B0B10] text-[#6B6B7B]',
                  )}
                >
                  <span
                    className={cn(
                      'h-1.5 w-1.5 rounded-full',
                      sseState.status === 'live' ? 'bg-emerald-400' : 'bg-[#6B6B7B]',
                    )}
                  />
                  SSE: {sseState.status === 'live' ? sseState.lastEvent || 'live' : sseState.status}
                </span>
              </>
            )}
          </div>

          <div className="flex items-center gap-3">
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#A1A1AA]">Inference Provider:</span>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as any)}
              className="border border-[#292936] bg-[#0B0B10] px-2.5 py-1 font-mono text-xs text-white outline-none focus:border-[#8B5CF6]"
            >
              <option value="local_gpu">local_gpu (RTX / On-Prem)</option>
              <option value="colab_gpu">colab_gpu (Colab Bridge)</option>
              <option value="prod_gpu">prod_gpu (Production Server)</option>
            </select>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-6">{children}</main>
      </div>
    </div>
  )
}


import React, { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import {
  AlertTriangle,
  Bot,
  Cpu,
  ExternalLink,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  User,
  X,
} from 'lucide-react'
import { api, CaseRecord } from '@/lib/api'
import { ActionButton, StatusPill } from '@/components/ui/Primitives'
import { WorkspaceSection } from '@/components/WorkspaceLayout'
import { XaiFocusTarget } from '@/components/ExplainXAIModal'

export interface ChatTurn {
  id: string
  role: 'user' | 'assistant'
  content: string
  timestamp: string
  meta?: {
    grounded?: boolean
    mode?: string
    inference_used?: boolean
    provider?: string | null
    sis_version?: number | null
    citations?: any[]
    limitations?: string[]
    recommended_xai_targets?: any[]
  }
}

export const QUICK_CHAT_PROMPTS = [
  'Explain about this case',
  'Walk through the anchored UTC timeline',
  'Why are items unresolved or blocked from causation?',
  'Check chain of custody, hashes & audit ledger integrity',
]

export function ChatbotMarkdownText({ text }: { text: string }) {
  const lines = text.split(/\r?\n/)
  return (
    <div className="space-y-1.5 text-xs leading-relaxed">
      {lines.map((raw, i) => {
        const line = raw.trim()
        if (!line) return <div key={i} className="h-1" />
        if (line === '---') return <hr key={i} className="my-2 border-slate-200" />
        if (line.startsWith('### ')) {
          return (
            <h4 key={i} className="pt-1.5 font-display text-xs font-bold uppercase tracking-wider text-blue-800">
              {line.slice(4)}
            </h4>
          )
        }
        if (line.startsWith('- ')) {
          return (
            <div key={i} className="flex items-start gap-2 pl-1">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-500" />
              <span>{renderInlineFormatting(line.slice(2))}</span>
            </div>
          )
        }
        return <p key={i}>{renderInlineFormatting(line)}</p>
      })}
    </div>
  )
}

function renderInlineFormatting(segment: string): React.ReactNode {
  const tokens = segment.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return tokens.map((tok, idx) => {
    if (tok.startsWith('**') && tok.endsWith('**')) {
      return (
        <strong key={idx} className="font-semibold text-slate-900">
          {tok.slice(2, -2)}
        </strong>
      )
    }
    if (tok.startsWith('`') && tok.endsWith('`')) {
      return (
        <code key={idx} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-violet-700">
          {tok.slice(1, -1)}
        </code>
      )
    }
    return <React.Fragment key={idx}>{tok}</React.Fragment>
  })
}

export function ForensicChatbotModal({
  activeCase,
  messages,
  onMessagesChange,
  onNavigateTab,
  onOpenExplainXai,
}: {
  activeCase: CaseRecord | null
  messages: ChatTurn[]
  onMessagesChange: React.Dispatch<React.SetStateAction<ChatTurn[]>>
  onNavigateTab: (tab: WorkspaceSection) => void
  onOpenExplainXai: (target: XaiFocusTarget) => void
}) {
  const [open, setOpen] = useState(false)
  const [input, setInput] = useState('')
  const [errMsg, setErrMsg] = useState<string | null>(null)

  const askMut = useMutation({
    mutationFn: (q: string) =>
      api.queryAssistant(
        activeCase!.id,
        q,
        messages.slice(-6).map((m) => ({ role: m.role, content: m.content.slice(0, 600) })),
        true,
      ),
    onSuccess: (res, q) => {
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
    onError: (e: any) => setErrMsg(e?.message || 'Chatbot query failed'),
  })

  const sendQuery = (text: string) => {
    const clean = text.trim()
    if (!activeCase || clean.length < 3 || askMut.isPending) return
    const now = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    onMessagesChange((prev) => [
      ...prev,
      { id: `u-${Date.now()}`, role: 'user', content: clean, timestamp: now },
    ])
    setInput('')
    askMut.mutate(clean)
  }

  return (
    <>
      {/* Persistent Floating Bottom-Right FAB */}
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Ask Sherlock AI"
        className="fixed bottom-6 right-6 z-40 inline-flex items-center gap-2.5 rounded-full border border-violet-400/50 bg-[#0D0D1A] px-5 py-3 text-xs font-semibold text-white shadow-xl shadow-blue-900/25 transition hover:-translate-y-0.5 hover:border-blue-400"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded-full bg-gradient-to-br from-blue-600 to-violet-600">
          <Sparkles className="h-3.5 w-3.5 text-white" />
        </span>
        <span>Ask Sherlock AI</span>
        <span className="h-2 w-2 rounded-full bg-emerald-400" />
      </button>

      {open && (
        <div className="fixed inset-0 z-50 flex items-end justify-end bg-slate-900/45 p-4 backdrop-blur-sm sm:items-center sm:justify-center">
          <div className="flex h-[84vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
            {/* Chatbot Header */}
            <div className="flex items-center justify-between border-b border-violet-500/30 bg-[#0B0B14] px-5 py-3.5 text-white">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-violet-600">
                  <Bot className="h-5 w-5 text-white" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-display text-sm font-bold tracking-wide">
                      SHERLOCK FORENSIC ASSISTANT
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                      <ShieldCheck className="h-3 w-3" /> Case-Grounded
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-slate-300">
                    {activeCase
                      ? `${activeCase.case_number} · ${activeCase.title} · provider=${activeCase.selected_inference_provider}`
                      : 'Select an investigation case to start asking grounded questions'}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {messages.length > 0 && (
                  <button
                    type="button"
                    onClick={() => onMessagesChange([])}
                    title="Reset Chat Thread"
                    className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:text-white"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  aria-label="Close Chatbot"
                  className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Quick Prompt Suggestions Bar */}
            {activeCase && (
              <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-200 bg-slate-50 px-5 py-2.5">
                <span className="mr-1 font-mono text-[10px] font-semibold uppercase text-slate-500">Quick Prompts:</span>
                {QUICK_CHAT_PROMPTS.map((qp) => (
                  <button
                    key={qp}
                    type="button"
                    disabled={askMut.isPending}
                    onClick={() => sendQuery(qp)}
                    className="rounded-full border border-blue-200 bg-white px-2.5 py-1 text-[11px] font-medium text-blue-700 transition hover:border-blue-400 hover:bg-blue-50"
                  >
                    {qp}
                  </button>
                ))}
              </div>
            )}

            {/* Conversational Messages Feed */}
            <div className="flex-1 space-y-4 overflow-y-auto bg-slate-50/60 p-5">
              {!activeCase ? (
                <div className="rounded-xl border border-slate-200 bg-white p-6 text-center text-xs text-slate-600">
                  No case selected. Choose or create a case in Portfolio &amp; Overview first.
                </div>
              ) : messages.length === 0 ? (
                <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-6 text-xs text-slate-600">
                  <div className="flex items-center gap-2 font-semibold text-slate-900">
                    <MessageSquare className="h-4 w-4 text-blue-600" />
                    Ask anything about {activeCase.case_number}
                  </div>
                  <p>
                    Try asking <strong>“Explain about this case”</strong> for a complete synthesis of Evidence Custody,
                    Reconstructed UTC Timeline, Multi-Agent Findings, Epistemic Correlations, and Unknowns — or ask about any
                    specific domain, hash, PID, or XAI decision.
                  </p>
                </div>
              ) : (
                messages.map((m) => (
                  <div
                    key={m.id}
                    className={`flex gap-3 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
                  >
                    {m.role === 'assistant' && (
                      <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-violet-200 bg-[#0B0B14] text-violet-300">
                        <Bot className="h-4 w-4" />
                      </div>
                    )}
                    <div
                      className={`max-w-[85%] rounded-2xl px-4 py-3 shadow-sm ${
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

                          {/* Limitations */}
                          {(m.meta?.limitations || []).length > 0 && (
                            <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-800">
                              <span className="inline-flex items-center gap-1 font-semibold">
                                <AlertTriangle className="h-3 w-3" /> Disclosure:
                              </span>{' '}
                              {m.meta!.limitations!.join(' | ')}
                            </div>
                          )}

                          {/* Citations & XAI Jump Buttons */}
                          {((m.meta?.citations || []).length > 0 || (m.meta?.recommended_xai_targets || []).length > 0) && (
                            <div className="space-y-2 border-t border-slate-100 pt-2">
                              {(m.meta?.citations || []).length > 0 && (
                                <div className="flex flex-wrap gap-1.5">
                                  {m.meta!.citations!.slice(0, 4).map((c: any, ci: number) => (
                                    <button
                                      key={ci}
                                      type="button"
                                      onClick={() => {
                                        setOpen(false)
                                        onNavigateTab('artifacts')
                                      }}
                                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-700 hover:border-blue-300 hover:text-blue-700"
                                    >
                                      [{c.domain}] {c.source_locator}
                                      <ExternalLink className="h-2.5 w-2.5" />
                                    </button>
                                  ))}
                                </div>
                              )}
                              {(m.meta?.recommended_xai_targets || []).length > 0 && (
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
                      <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-blue-600 text-white">
                        <User className="h-4 w-4" />
                      </div>
                    )}
                  </div>
                ))
              )}

              {askMut.isPending && (
                <div className="flex items-center gap-2 font-mono text-[11px] text-blue-700">
                  <Sparkles className="h-3.5 w-3.5 animate-pulse" /> Synthesizing grounded forensic answer...
                </div>
              )}
              {errMsg && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                  {errMsg}
                </div>
              )}
            </div>

            {/* Composer */}
            <form
              className="flex items-center gap-2 border-t border-slate-200 bg-white px-4 py-3"
              onSubmit={(e) => {
                e.preventDefault()
                sendQuery(input)
              }}
            >
              <input
                disabled={!activeCase}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Ask: Explain about this case, timeline sequence, or causal proof..."
                className="flex-1 rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs text-slate-900 outline-none focus:border-blue-500 focus:bg-white"
              />
              <ActionButton type="submit" disabled={!activeCase || input.trim().length < 3 || askMut.isPending}>
                <Send className="h-3.5 w-3.5" /> Send
              </ActionButton>
            </form>
          </div>
        </div>
      )}
    </>
  )
}

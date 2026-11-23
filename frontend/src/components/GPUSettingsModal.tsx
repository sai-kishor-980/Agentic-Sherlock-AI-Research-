import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle2,
  Cloud,
  Cpu,
  Download,
  ExternalLink,
  KeyRound,
  RefreshCw,
  Server,
  ShieldAlert,
  Sparkles,
  Wifi,
  X,
} from 'lucide-react'
import { api, CaseRecord, NotebookMetadata } from '@/lib/api'
import { ActionButton, StatusPill } from '@/components/ui/Primitives'
import { useAuthStore } from '@/store/authStore'

const PROVIDER_CARDS: {
  id: 'local_gpu' | 'colab_gpu' | 'prod_gpu'
  title: string
  badge: string
  icon: React.FC<{ className?: string }>
  desc: string
}[] = [
  {
    id: 'local_gpu',
    title: 'Local CUDA GPU',
    badge: 'Local Machine',
    icon: Cpu,
    desc: 'Runs Qwen3-8B + Qwen2.5-7B LoRA adapters directly inside your workstation/server VRAM. Keeps all observations on-premise.',
  },
  {
    id: 'colab_gpu',
    title: 'Colab / Kaggle Remote GPU',
    badge: 'Cloud Tunnel Bridge',
    icon: Cloud,
    desc: 'Connect via downloaded Jupyter notebook + Cloudflare HTTPS tunnel (T4 / L4 / P100 / A100). Requires explicit Remote Transfer Vault approval.',
  },
  {
    id: 'prod_gpu',
    title: 'Production GPU Cluster',
    badge: 'Enterprise Endpoint',
    icon: Server,
    desc: 'Dedicated organization GPU inference node serving multi-LoRA forensic adapters over internal TLS.',
  },
]

export function GPUSettingsModal({
  open,
  activeCase,
  providers,
  onClose,
}: {
  open: boolean
  activeCase: CaseRecord | null
  providers: any[]
  onClose: () => void
}) {
  const qc = useQueryClient()
  const { provider, setProvider } = useAuthStore()

  const colabStatus = providers.find((p) => p.provider === 'colab_gpu')
  const prodStatus = providers.find((p) => p.provider === 'prod_gpu')

  const [targetProvider, setTargetProvider] = useState<'colab_gpu' | 'prod_gpu'>(
    provider === 'prod_gpu' ? 'prod_gpu' : 'colab_gpu',
  )
  const [baseUrl, setBaseUrl] = useState<string>(
    () => (provider === 'prod_gpu' ? prodStatus?.endpoint : colabStatus?.endpoint) || '',
  )
  const [apiKey, setApiKey] = useState('')
  const [testBanner, setTestBanner] = useState<{ ok: boolean; text: string } | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)

  const notebooksQuery = useQuery({
    queryKey: ['inference-notebooks'],
    queryFn: api.listInferenceNotebooks,
    enabled: open,
  })

  const selectProviderMut = useMutation({
    mutationFn: async (nextProvider: 'local_gpu' | 'colab_gpu' | 'prod_gpu') => {
      setProvider(nextProvider)
      if (activeCase) {
        await api.updateCaseProvider(activeCase.id, nextProvider)
      }
      return nextProvider
    },
    onSuccess: (nextProvider) => {
      qc.invalidateQueries({ queryKey: ['cases'] })
      setTestBanner({
        ok: true,
        text: activeCase
          ? `Active inference backend switched to ${nextProvider} for case ${activeCase.case_number}.`
          : `Default workspace GPU backend switched to ${nextProvider}.`,
      })
    },
    onError: (e: any) => setTestBanner({ ok: false, text: e?.message || 'Failed to update inference provider' }),
  })

  const configureRemoteMut = useMutation({
    mutationFn: () =>
      api.configureRemoteInference({
        provider: targetProvider,
        base_url: baseUrl.trim(),
        api_key: apiKey.trim(),
      }),
    onSuccess: async (res) => {
      await qc.invalidateQueries({ queryKey: ['providers'] })
      if (res.reachable) {
        setProvider(targetProvider)
        if (activeCase) {
          await api.updateCaseProvider(activeCase.id, targetProvider)
          qc.invalidateQueries({ queryKey: ['cases'] })
        }
        setTestBanner({
          ok: true,
          text: `Connected to ${targetProvider}: ${res.details || res.endpoint}`,
        })
      } else {
        setTestBanner({
          ok: false,
          text: `Saved endpoint, but /health probe failed: ${res.details || 'Endpoint unreachable'}`,
        })
      }
    },
    onError: (e: any) => setTestBanner({ ok: false, text: e?.message || 'Remote GPU configuration failed' }),
  })

  const handleDownloadNotebook = async (nb: NotebookMetadata) => {
    setDownloadingId(nb.id)
    setTestBanner(null)
    try {
      await api.downloadInferenceNotebook(nb.id, nb.filename)
      setTestBanner({
        ok: true,
        text: `Downloaded ${nb.filename}. Upload to ${nb.id === 'kaggle' ? 'Kaggle' : 'Google Colab'} with GPU enabled, run Cells 1–4, then paste the Cloudflared URL & Token below.`,
      })
    } catch (e: any) {
      setTestBanner({ ok: false, text: e?.message || 'Notebook download failed' })
    } finally {
      setDownloadingId(null)
    }
  }

  if (!open) return null

  const notebooks = notebooksQuery.data?.notebooks || []

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#090B16]/70 p-4 backdrop-blur-sm">
      <div className="max-h-[92vh] w-full max-w-4xl overflow-y-auto rounded-2xl border border-slate-200 bg-[#F5F7FB] text-slate-900 shadow-2xl">
        {/* Obsidian Branded Modal Header */}
        <div className="flex items-center justify-between border-b border-violet-500/20 bg-[#090B16] px-6 py-4 text-white">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-violet-500/40 bg-violet-600/20 text-cyan-300">
              <Cpu className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold">
                GPU Inference Provider &amp; Remote Notebook Bridge
                <span className="rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                  No Silent Fallback
                </span>
              </div>
              <p className="font-mono text-[11px] text-slate-400">
                Select active compute target, download Colab/Kaggle GPU bridge notebooks, and verify Cloudflared HTTPS connectivity
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => qc.invalidateQueries({ queryKey: ['providers'] })}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/5 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 transition hover:bg-white/10"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Re-probe
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close GPU Provider modal"
              className="rounded-lg border border-white/15 bg-white/5 p-1.5 text-slate-300 transition hover:bg-white/15 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="space-y-5 p-6">
          {testBanner && (
            <div
              className={`flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs ${
                testBanner.ok
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-900'
                  : 'border-rose-300 bg-rose-50 text-rose-900'
              }`}
            >
              {testBanner.ok ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
              ) : (
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
              )}
              <span className="font-mono leading-relaxed">{testBanner.text}</span>
            </div>
          )}

          {/* Section 1: Active Compute Backend Selector */}
          <div>
            <div className="mb-2.5 flex items-center justify-between">
              <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                1. Select Active Inference Provider {activeCase ? `(Case ${activeCase.case_number})` : '(Workspace Default)'}
              </h3>
              <span className="font-mono text-[11px] text-blue-700">Current: {provider}</span>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {PROVIDER_CARDS.map((card) => {
                const live = providers.find((p) => p.provider === card.id)
                const isSelected = provider === card.id
                const Icon = card.icon
                return (
                  <button
                    key={card.id}
                    type="button"
                    disabled={selectProviderMut.isPending}
                    onClick={() => selectProviderMut.mutate(card.id)}
                    className={`flex flex-col justify-between rounded-xl border p-4 text-left transition ${
                      isSelected
                        ? 'border-blue-600 bg-white ring-2 ring-blue-600/20 shadow-md'
                        : 'border-slate-200 bg-white hover:border-blue-300 hover:shadow-sm'
                    }`}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`inline-flex h-8 w-8 items-center justify-center rounded-lg border ${
                            isSelected
                              ? 'border-blue-200 bg-blue-50 text-blue-700'
                              : 'border-slate-200 bg-slate-50 text-slate-600'
                          }`}
                        >
                          <Icon className="h-4 w-4" />
                        </span>
                        <StatusPill status={live?.available ? 'COMPLETED' : 'BLOCKED'} />
                      </div>
                      <div className="mt-3 text-sm font-semibold text-slate-900">{card.title}</div>
                      <div className="font-mono text-[10px] font-medium uppercase tracking-wide text-violet-700">
                        {card.badge}
                      </div>
                      <p className="mt-2 text-[11px] leading-relaxed text-slate-600">{card.desc}</p>
                    </div>
                    <div className="mt-3 border-t border-slate-100 pt-2.5 font-mono text-[10px] text-slate-500">
                      <div className="truncate">{live?.device_name || (live?.available ? 'Ready' : 'Offline / Unconfigured')}</div>
                      <div className="mt-0.5 truncate text-slate-400">
                        {live?.details || 'Awaiting runtime probe'}
                      </div>
                    </div>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Section 2: Download Remote GPU Bridge Notebooks (.ipynb) */}
          <div className="rounded-xl border border-slate-200 bg-white p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <Sparkles className="h-4 w-4 text-violet-600" />
                  2. Download Remote GPU Notebook Bridge (.ipynb)
                </h3>
                <p className="mt-0.5 text-xs text-slate-500">
                  Pre-configured FastAPI + PEFT Multi-LoRA + Cloudflared HTTPS tunnel notebooks ready for Google Colab or Kaggle GPUs.
                </p>
              </div>
              <span className="rounded-full border border-violet-200 bg-violet-50 px-2.5 py-0.5 font-mono text-[10px] text-violet-700">
                /health + /v1/generate Bearer Contract
              </span>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
              {notebooks.map((nb) => (
                <div
                  key={nb.id}
                  className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50/70 p-4"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-900">{nb.title}</span>
                      <span className="rounded border border-cyan-200 bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] text-cyan-800">
                        {nb.id.toUpperCase()}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-600">{nb.description}</p>
                    <div className="mt-2 font-mono text-[10px] text-slate-500">
                      File: <span className="text-slate-700">{nb.filename}</span>
                    </div>
                  </div>
                  <div className="mt-3 flex items-center justify-between gap-2 pt-2">
                    <ActionButton
                      variant="secondary"
                      disabled={!nb.available || downloadingId === nb.id}
                      onClick={() => handleDownloadNotebook(nb)}
                    >
                      <Download className="h-3.5 w-3.5" />
                      {downloadingId === nb.id ? 'Downloading...' : `Download ${nb.id === 'kaggle' ? 'Kaggle' : 'Colab'} .ipynb`}
                    </ActionButton>
                    <a
                      href={nb.id === 'kaggle' ? 'https://www.kaggle.com/code' : 'https://colab.research.google.com/'}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-blue-600 hover:underline"
                    >
                      Open {nb.id === 'kaggle' ? 'Kaggle' : 'Colab'} <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Section 3: Live Tunnel URL + Token Connection Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault()
              configureRemoteMut.mutate()
            }}
            className="rounded-xl border border-violet-500/30 bg-[#090B16] p-5 text-white"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-3">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold">
                  <Wifi className="h-4 w-4 text-cyan-400" />
                  3. Connect Running Remote GPU Tunnel (No Backend Restart Required)
                </h3>
                <p className="mt-0.5 text-xs text-slate-400">
                  Paste the <code className="text-cyan-300">https://...trycloudflare.com</code> URL and printed Bearer Token from Cell 4.
                </p>
              </div>
              <div className="flex rounded-lg border border-white/15 bg-white/5 p-0.5 font-mono text-[11px]">
                {(['colab_gpu', 'prod_gpu'] as const).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => {
                      setTargetProvider(p)
                      setBaseUrl((p === 'prod_gpu' ? prodStatus?.endpoint : colabStatus?.endpoint) || baseUrl)
                    }}
                    className={`rounded-md px-2.5 py-1 transition ${
                      targetProvider === p ? 'bg-blue-600 text-white' : 'text-slate-300 hover:text-white'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-12">
              <div className="sm:col-span-7">
                <label className="mb-1 block font-mono text-[10px] uppercase text-slate-400">
                  Tunnel / Cluster HTTPS Endpoint URL
                </label>
                <input
                  required
                  type="url"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="https://example-gpu-bridge.trycloudflare.com"
                  className="w-full rounded-lg border border-white/15 bg-white/5 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-400"
                />
              </div>
              <div className="sm:col-span-5">
                <label className="mb-1 flex items-center gap-1 font-mono text-[10px] uppercase text-slate-400">
                  <KeyRound className="h-3 w-3 text-violet-400" /> Bearer API Token
                </label>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Paste generated token (or leave blank if unchanged)"
                  className="w-full rounded-lg border border-white/15 bg-white/5 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-400"
                />
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <p className="font-mono text-[10px] text-slate-400">
                Note: Running agents via <span className="text-cyan-300">colab_gpu</span> requires authorizing Remote Transfer when locking the Case Evidence Vault.
              </p>
              <ActionButton type="submit" disabled={configureRemoteMut.isPending || !baseUrl.trim()}>
                <Wifi className="h-3.5 w-3.5" />
                {configureRemoteMut.isPending ? 'Testing /health...' : 'Save & Test Connection'}
              </ActionButton>
            </div>
          </form>
        </div>
      </div>
    </div>
  )
}

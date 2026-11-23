import React, { Suspense, useEffect, useState } from 'react'
import {
  Clock,
  Database,
  Layers,
  Lock,
  Pause,
  Play,
  ShieldCheck,
} from 'lucide-react'
import heroIsoImg from '@/assets/hero-iso.png'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'
import stageVaultImg from '@/assets/stage-vault.png'
import { TiltCard3D } from '@/components/TiltCard3D'
import {
  ASK_SHERLOCK_PRESETS,
  FORENSIC_ZONES,
  ILLUSTRATIVE_VAULT_ITEMS,
  PHISHING_RECON_EVENTS,
} from '@/components/landing/LandingData'

const ThreeVaultCanvas = React.lazy(() =>
  import('@/components/three/ThreeForensicCanvases').then((m) => ({ default: m.ThreeVaultCanvas })),
)

/* -------------------------------------------------------------------------- */
/* 1. H-MACFR ARCHITECTURE — UNIFIED 6-ZONE INTERACTIVE PIPELINE (Obsidian)   */
/* -------------------------------------------------------------------------- */
export function LandingArchitecturePipeline() {
  const [activeIdx, setActiveIdx] = useState(0)
  const [autoAdvance, setAutoAdvance] = useState<boolean>(() => {
    if (typeof window === 'undefined') return true
    return !(window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false)
  })

  useEffect(() => {
    if (!autoAdvance) return
    const timer = window.setInterval(() => {
      setActiveIdx((prev) => (prev + 1) % FORENSIC_ZONES.length)
    }, 4500)
    return () => window.clearInterval(timer)
  }, [autoAdvance])

  const activeZone = FORENSIC_ZONES[activeIdx]

  return (
    <section id="architecture" className="landing-obsidian relative overflow-hidden py-20 lg:py-24">
      <div className="obsidian-grid-bg pointer-events-none absolute inset-0 opacity-35" />
      <div className="relative mx-auto max-w-[1240px] px-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-violet-300">
              H-MACFR · Hierarchical Multi-Agent Cognitive Forensic Reconstruction
            </div>
            <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1] text-white">
              Complete 6-Zone Forensic Pipeline.
            </h2>
            <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-300">
              Click any zone to inspect its exact role in the implemented pipeline. Zones advance automatically until you take control.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setAutoAdvance((a) => !a)}
            className="landing-mono inline-flex items-center gap-1.5 rounded-xl border border-violet-400/40 bg-violet-950/60 px-3.5 py-2 text-xs text-violet-200 transition hover:bg-violet-900/70"
          >
            {autoAdvance ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {autoAdvance ? 'Auto-cycling' : 'Paused'}
          </button>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-7 lg:grid-cols-12">
          {/* Left Zone Selector */}
          <div className="flex flex-col gap-2.5 lg:col-span-5">
            {FORENSIC_ZONES.map((zone, idx) => {
              const selected = idx === activeIdx
              return (
                <button
                  key={zone.id}
                  type="button"
                  onClick={() => {
                    setAutoAdvance(false)
                    setActiveIdx(idx)
                  }}
                  className={`flex items-center gap-3.5 rounded-xl border px-4 py-3.5 text-left transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-white ${
                    selected
                      ? 'translate-x-1.5 border-transparent bg-gradient-to-r from-[#4C1D95] to-[#1D4ED8] text-white shadow-[0_14px_30px_-12px_#7C3AED]'
                      : 'border-white/15 bg-white/[0.04] text-slate-300 hover:border-violet-400/50'
                  }`}
                >
                  <span className="landing-mono shrink-0 text-xs font-semibold text-violet-300">
                    {zone.zoneCode}
                  </span>
                  <span className="text-sm font-semibold">{zone.title}</span>
                </button>
              )
            })}
          </div>

          {/* Right Inspection Panel reusing hero-iso.png layered stack */}
          <div className="relative overflow-hidden rounded-2xl border border-white/15 bg-white/[0.05] p-7 backdrop-blur-sm lg:col-span-7">
            <div className="pointer-events-none absolute -right-14 -top-14 h-52 w-52 rounded-full bg-violet-600/25 blur-3xl" />

            <div className="relative z-10 grid grid-cols-1 items-center gap-6 md:grid-cols-12">
              <div className="md:col-span-8">
                <div className="landing-mono text-xs font-semibold uppercase tracking-widest text-cyan-300">
                  {activeZone.zoneCode} OF 06
                </div>
                <h3 className="landing-display mt-2 text-2xl font-bold text-white sm:text-3xl">
                  {activeZone.title}
                </h3>
                <p className="mt-3 text-sm leading-relaxed text-violet-100">{activeZone.summary}</p>
                <p className="mt-3 text-sm leading-relaxed text-slate-300">{activeZone.detail}</p>

                <div className="mt-6 flex flex-wrap gap-2">
                  {activeZone.tags.map((tag) => (
                    <span
                      key={tag}
                      className="landing-mono rounded-lg border border-violet-400/40 bg-violet-500/15 px-3 py-1.5 text-xs text-violet-100"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex flex-col items-center justify-center rounded-xl border border-violet-400/25 bg-[#090B16]/75 p-4 md:col-span-4">
                <img
                  src={heroIsoImg}
                  alt="Isometric H-MACFR Layered Architecture Stack"
                  className="h-36 w-auto object-contain drop-shadow-[0_12px_24px_rgba(124,58,237,0.45)]"
                />
                <div className="landing-mono mt-3 text-center text-[10px] uppercase tracking-wider text-violet-200">
                  Isolated Layer Execution
                </div>
                <a
                  href={activeZone.sectionHref}
                  className="landing-mono mt-2 text-[11px] font-medium text-cyan-300 hover:underline"
                >
                  Inspect {activeZone.zoneCode} ↓
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* 2. ZONE 01 · EVIDENCE PRESERVATION & EXISTING 3D VAULT ASSETS               */
/* -------------------------------------------------------------------------- */
const CUSTODY_PILLARS = [
  {
    icon: Lock,
    title: 'Single-Pass Cryptographic Vault',
    desc: 'Computes SHA-256, SHA-512, SHA3-256, and BLAKE2b digests in a single streaming pass with AES-256-GCM envelope encryption and key-ID rotation.',
  },
  {
    icon: ShieldCheck,
    title: 'Original Lock & Working-Copy Isolation',
    desc: 'Originals remain read-only and write-blocked; extractors and <= 1024 B XAI byte inspectors touch verified working copies only.',
  },
  {
    icon: Clock,
    title: 'Timezone & NTFS Clock Provenance',
    desc: 'Preserves raw timestamps alongside precision markers, NTFS $SI/$FN timestomp verification, DST ambiguity flags, and FAT32 segregation.',
  },
  {
    icon: Database,
    title: 'HMAC-SHA256 Hash-Chained Ledger',
    desc: 'Per-organization hash chains and HMAC signatures synced with an external JSONL audit mirror and safe HTTP 423 mutation lockdown.',
  },
]

export function LandingCustodyVaultSection() {
  const [vaultMode, setVaultMode] = useState<'asset' | 'interactive'>('asset')

  return (
    <section id="custody" className="py-20 lg:py-24">
      <div className="mx-auto max-w-[1240px] px-6">
        <div className="grid grid-cols-1 items-start gap-10 lg:grid-cols-12">
          {/* Left: Existing 3D Vault Illustration + Optional Interactive ThreeVaultCanvas */}
          <div className="lg:col-span-6">
            <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--land-primary)]">
              Zone 01 · Evidence Ingestion &amp; Preservation
            </div>
            <h2 className="landing-display mt-3 text-[clamp(1.85rem,3.6vw,2.85rem)] font-bold leading-[1.1]">
              Zero silent fabrication.{' '}
              <span className="bg-gradient-to-r from-[#2457E6] to-[#7546F5] bg-clip-text text-transparent">
                Verifiable custody.
              </span>
            </h2>
            <p className="mt-4 text-base leading-relaxed text-[var(--land-muted)]">
              Evidence protection starts the moment a disk image, capture, hive, or mail file enters the vault — maintaining clear separation between immutable originals and inspected working copies.
            </p>

            {/* Interactive Switcher reusing existing stage-vault.png & ThreeVaultCanvas */}
            <div className="mt-6 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setVaultMode('asset')}
                className={`landing-mono rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  vaultMode === 'asset'
                    ? 'border-[var(--land-primary)] bg-[var(--land-primary)] text-white'
                    : 'landing-card hover:border-[var(--land-primary)]'
                }`}
              >
                3D Custody Vault View
              </button>
              <button
                type="button"
                onClick={() => setVaultMode('interactive')}
                className={`landing-mono rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  vaultMode === 'interactive'
                    ? 'border-[var(--land-secondary)] bg-[var(--land-secondary)] text-white'
                    : 'landing-card hover:border-[var(--land-secondary)]'
                }`}
              >
                Interactive 3D Orbit (Demo Items)
              </button>
            </div>

            <div className="mt-4">
              {vaultMode === 'asset' ? (
                <div className="obsidian-3d-frame overflow-hidden rounded-2xl p-4">
                  <img
                    src={stageVaultImg}
                    alt="3D Cryptographic Evidence Vault showing SHA-256, AES-256-GCM, and OS Write Protection"
                    className="h-auto w-full rounded-xl bg-white/95 object-contain p-3"
                  />
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-violet-500/25 pt-3 text-xs">
                    <span className="landing-mono text-violet-200">
                      Original Vault: Write-Blocked Read-Only
                    </span>
                    <span className="landing-mono text-emerald-300">
                      Working Copy Isolation: XAI Byte Bounds &le; 1024 B
                    </span>
                  </div>
                </div>
              ) : (
                <Suspense
                  fallback={
                    <div className="obsidian-3d-frame flex h-[320px] items-center justify-center rounded-2xl font-mono text-xs text-violet-200">
                      Loading Three.js Evidence Vault Constellation...
                    </div>
                  }
                >
                  <ThreeVaultCanvas
                    evidence={ILLUSTRATIVE_VAULT_ITEMS}
                    caseNumber="ILLUSTRATIVE-VAULT"
                  />
                </Suspense>
              )}
            </div>

            <p className="landing-mono mt-4 text-xs leading-relaxed text-[var(--land-muted)]">
              Custody controls are inspired by ISO/IEC 27037 digital evidence preservation principles to support technical provenance — they are not a legal certification or determination of admissibility.
            </p>
          </div>

          {/* Right: 4 Implemented Custody & Integrity Modules */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-6 lg:pt-12">
            {CUSTODY_PILLARS.map((item) => {
              const Icon = item.icon
              return (
                <article key={item.title} className="landing-card flex flex-col justify-between rounded-2xl p-6">
                  <div>
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[var(--land-line)] bg-[var(--land-surface-soft)] text-[var(--land-primary)]">
                      <Icon className="h-5 w-5" />
                    </div>
                    <h3 className="landing-display mt-4 text-lg font-bold">{item.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-[var(--land-muted)]">{item.desc}</p>
                  </div>
                  <div className="landing-mono mt-5 flex items-center gap-2 border-t border-[var(--land-line)] pt-3 text-[11px] text-[var(--land-primary)]">
                    <Layers className="h-3.5 w-3.5" />
                    <span>Zone 01 Verified Pipeline</span>
                  </div>
                </article>
              )
            })}
          </div>
        </div>
      </div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* 3. ZONE 04 · ATTACK RECONSTRUCTION WALKTHROUGH (Illustrative Obsidian)     */
/* -------------------------------------------------------------------------- */
function toneClass(tone: 'obs' | 'cor' | 'hyp' | 'unk') {
  if (tone === 'obs') return 'bg-emerald-500/20 text-emerald-300 border-emerald-400/40'
  if (tone === 'cor') return 'bg-blue-500/20 text-blue-300 border-blue-400/40'
  if (tone === 'hyp') return 'bg-amber-500/20 text-amber-300 border-amber-400/40'
  return 'bg-red-500/20 text-red-300 border-red-400/40'
}

export function LandingAttackReconstruction() {
  const [selectedEvIdx, setSelectedEvIdx] = useState(0)
  const activeEv = PHISHING_RECON_EVENTS[selectedEvIdx]

  return (
    <section id="reconstruction" className="landing-obsidian relative overflow-hidden py-20 lg:py-24">
      <div className="obsidian-grid-bg pointer-events-none absolute inset-0 opacity-30" />
      <div className="relative mx-auto max-w-[1240px] px-6">
        <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-cyan-300">
          Zone 04 · Knowledge Graph &amp; Correlation · Illustrative Scenario
        </div>
        <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1] text-white">
          Click any event. See why Sherlock links it.
        </h2>
        <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-300">
          Explore an illustrative walkthrough of the Phishing &amp; Credential Harvest validation scenario — from failed SPF/DKIM mail headers through PCAP HTTP matching and Zone 03 open unknowns.
        </p>

        <div className="mt-10 grid grid-cols-1 gap-8 lg:grid-cols-12">
          {/* Interactive Timeline Column */}
          <div className="relative pl-8 lg:col-span-7">
            <div className="absolute bottom-4 left-3 top-4 w-0.5 bg-gradient-to-b from-violet-500 via-blue-500 to-cyan-400" />
            <div className="space-y-3.5">
              {PHISHING_RECON_EVENTS.map((ev, idx) => {
                const isSelected = idx === selectedEvIdx
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setSelectedEvIdx(idx)}
                    className={`relative block w-full rounded-2xl border p-4 text-left transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-white ${
                      isSelected
                        ? 'border-violet-400 bg-violet-500/20 shadow-[0_0_24px_-8px_rgba(139,92,246,0.55)]'
                        : 'border-white/15 bg-white/[0.04] hover:border-violet-400/50'
                    }`}
                  >
                    <span
                      className={`absolute -left-[26px] top-6 h-3.5 w-3.5 rounded-full border-2 ${
                        isSelected
                          ? 'border-white bg-violet-400 shadow-[0_0_0_5px_rgba(139,92,246,0.3)]'
                          : 'border-violet-400 bg-[#090B16]'
                      }`}
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="landing-mono text-[11px] font-medium text-violet-300">
                        {ev.refCode} · {ev.sublabel}
                      </span>
                      <span className={`landing-mono rounded border px-2 py-0.5 text-[10px] ${toneClass(ev.badgeTone)}`}>
                        {ev.epistemicBadge}
                      </span>
                    </div>
                    <div className="mt-1.5 text-base font-bold text-white">{ev.title}</div>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Sticky Inspector Panel */}
          <div className="lg:col-span-5">
            <div className="sticky top-24 rounded-2xl border border-white/15 bg-white/[0.06] p-7 backdrop-blur-md">
              <div className="flex items-center justify-between gap-2">
                <span className={`landing-mono rounded-md border px-2.5 py-1 text-[11px] font-semibold ${toneClass(activeEv.badgeTone)}`}>
                  {activeEv.epistemicBadge}
                </span>
                <span className="landing-mono text-xs text-cyan-300">{activeEv.refCode}</span>
              </div>

              <h3 className="landing-display mt-4 text-2xl font-bold text-white">{activeEv.title}</h3>
              <div className="landing-mono mt-1.5 text-xs text-violet-300">{activeEv.zoneTag}</div>
              <p className="mt-4 text-sm leading-relaxed text-slate-200">{activeEv.explanation}</p>

              <div className="landing-mono mt-6 border-t border-dashed border-white/20 pt-4 text-xs text-violet-200">
                PROVENANCE → {activeEv.sourceAgent}
              </div>
            </div>
          </div>
        </div>

        <p className="landing-mono mt-6 text-xs text-slate-400">
          Illustrative demonstration for website walkthrough — simplified validation scenario, not live tenant case output.
        </p>
      </div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* 4. ZONE 05 · ASK SHERLOCK INTERACTIVE CHATBOT DEMO (Scripted Obsidian)     */
/* -------------------------------------------------------------------------- */
export function LandingAskSherlockDemo() {
  const [presetIdx, setPresetIdx] = useState(0)
  const [activeRefIdx, setActiveRefIdx] = useState<number | null>(null)

  const activePreset = ASK_SHERLOCK_PRESETS[presetIdx]
  const inspectedRef = activeRefIdx !== null ? PHISHING_RECON_EVENTS[activeRefIdx] : null

  return (
    <section id="ask-sherlock" className="landing-obsidian relative overflow-hidden py-20 lg:py-24">
      <div className="obsidian-grid-bg pointer-events-none absolute inset-0 opacity-25" />
      <div className="relative mx-auto max-w-[1240px] px-6">
        <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-violet-300">
          Zone 05 · Case-Grounded Conversational Assistant
        </div>
        <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1] text-white">
          Questions answered with clickable evidence citations.
        </h2>

        <div className="mt-10 grid grid-cols-1 items-start gap-8 lg:grid-cols-12">
          <div className="flex flex-col gap-3 lg:col-span-5">
            <TiltCard3D className="mb-1">
              <div className="flex items-center gap-4 rounded-2xl border border-violet-500/35 bg-[#090B16]/90 p-3.5 shadow-[0_20px_50px_-24px_rgba(36,87,230,0.65)]">
                <img
                  src={sherlock3dImg}
                  alt="Agentic Sherlock AI 3D Detective Visual"
                  className="h-20 w-20 shrink-0 rounded-xl border border-violet-400/35 object-cover shadow-lg"
                  style={{ transform: 'translateZ(26px)' }}
                />
                <div className="min-w-0">
                  <div className="landing-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                    Sherlock Cognitive Core
                  </div>
                  <div className="landing-display mt-0.5 text-base font-bold text-white">
                    Agentic Sherlock AI
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    Inspects Zone 03–05 evidence chains and explains every claim with provenance badges.
                  </p>
                </div>
              </div>
            </TiltCard3D>
            {ASK_SHERLOCK_PRESETS.map((q, idx) => (
              <button
                key={q.id}
                type="button"
                onClick={() => {
                  setPresetIdx(idx)
                  setActiveRefIdx(null)
                }}
                className={`rounded-xl border px-5 py-4 text-left text-sm font-medium transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-white ${
                  presetIdx === idx
                    ? 'translate-x-1.5 border-violet-400 bg-violet-600/25 text-white'
                    : 'border-white/15 bg-white/[0.04] text-slate-300 hover:border-violet-400/50'
                }`}
              >
                {q.question}
              </button>
            ))}
          </div>

          <div className="lg:col-span-7">
            <div className="rounded-2xl border border-violet-500/35 bg-[#090B16]/90 p-6 shadow-[0_30px_60px_-30px_rgba(124,58,237,0.65)]">
              <div className="flex items-center justify-between border-b border-white/10 pb-3">
                <div className="flex items-center gap-2.5 font-mono text-xs text-violet-200">
                  <img
                    src={sherlock3dImg}
                    alt="Sherlock AI"
                    className="h-6 w-6 rounded-md border border-violet-400/40 object-cover"
                  />
                  <span>Ask Sherlock AI · Grounded Synthesis</span>
                </div>
                <span className="landing-mono rounded border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[10px] text-amber-200">
                  SCRIPTED DEMO
                </span>
              </div>

              <div className="mt-5 flex justify-end">
                <div className="max-w-[90%] rounded-2xl rounded-br-sm border border-white/15 bg-white/10 px-4 py-2.5 text-sm text-white">
                  {activePreset.question}
                </div>
              </div>

              <div className="mt-4 rounded-2xl rounded-bl-sm border border-violet-500/25 bg-violet-950/35 p-4 text-sm leading-relaxed text-slate-100">
                {activePreset.segments.map((seg, sIdx) =>
                  seg.refIdx !== undefined ? (
                    <button
                      key={`${activePreset.id}-${sIdx}`}
                      type="button"
                      onClick={() => setActiveRefIdx(seg.refIdx!)}
                      className={`landing-mono mx-1 inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold transition ${
                        activeRefIdx === seg.refIdx
                          ? 'border-amber-300 bg-amber-400 text-slate-950'
                          : 'border-amber-400/50 bg-amber-500/20 text-amber-200 hover:bg-amber-500/35'
                      }`}
                    >
                      {seg.text}
                    </button>
                  ) : (
                    <span key={`${activePreset.id}-${sIdx}`}>{seg.text}</span>
                  ),
                )}
              </div>

              <div className="landing-mono mt-4 rounded-r-xl border-l-2 border-amber-400 bg-white/[0.04] px-4 py-3 text-xs text-violet-200">
                {inspectedRef
                  ? `${inspectedRef.refCode} [${inspectedRef.epistemicBadge}] — ${inspectedRef.sourceAgent}: ${inspectedRef.explanation}`
                  : 'Click an inline evidence reference badge (e.g., E-01) above to inspect its underlying artifact source.'}
              </div>
            </div>

            <p className="landing-mono mt-3 text-xs text-slate-400">
              Scripted website demonstration. Authenticated workspace queries synthesize live SQL records, SIS state, timelines, and case-isolated ChromaDB retrieval chunks.
            </p>
          </div>
        </div>
      </div>
    </section>
  )
}


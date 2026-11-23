import React, { useState } from 'react'
import {
  CheckCircle2,
  Cpu,
  DatabaseZap,
  GitBranch,
  HardDrive,
  HelpCircle,
  Layers,
  Link2,
  ScrollText,
  Server,
  ShieldAlert,
  Sparkles,
  Unlink,
} from 'lucide-react'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'
import { TiltCard3D } from '@/components/TiltCard3D'
import { AUDITED_AGENTS } from '@/components/landing/LandingData'

/* -------------------------------------------------------------------------- */
/* 1. THE FORENSIC CHALLENGE (Visual Narrative Progression)                   */
/* -------------------------------------------------------------------------- */
const CHALLENGES = [
  {
    step: '01',
    icon: Layers,
    title: 'Fragmented evidence formats',
    body: 'Critical traces live across siloed captures: PCAP streams, EVTX event logs, Registry hives, $MFT records, memory dumps, and raw emails.',
    zoneRef: 'Addressed in Zone 01',
  },
  {
    step: '02',
    icon: Unlink,
    title: 'Disconnected & skewed timelines',
    body: 'Clocks drift across hosts and DST rules differ. Merging unanchored local timestamps silently into UTC fabricates sequence causality.',
    zoneRef: 'Addressed in Zone 01 & 04',
  },
  {
    step: '03',
    icon: Link2,
    title: 'Fragile manual correlation',
    body: 'Linking a mail header to an HTTP connection or host execution requires verified identity gates — proximity or bare PIDs mislead.',
    zoneRef: 'Addressed in Zone 02 & 04',
  },
  {
    step: '04',
    icon: ShieldAlert,
    title: 'Opaque AI conclusions',
    body: 'An unverified LLM verdict without byte-level source locators or explicit unknowns cannot be audited or trusted during an investigation.',
    zoneRef: 'Addressed in Zone 03 & 05',
  },
]

export function LandingProblemNarrative() {
  const [activeIdx, setActiveIdx] = useState(0)

  return (
    <section className="py-20 lg:py-24">
      <div className="mx-auto max-w-[1240px] px-6">
        <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--land-primary)]">
          The Forensic Challenge
        </div>
        <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1]">
          The evidence is scattered.{' '}
          <span className="bg-gradient-to-r from-[#2457E6] to-[#7546F5] bg-clip-text text-transparent">
            The truth shouldn&apos;t rely on guesswork.
          </span>
        </h2>
        <p className="mt-4 max-w-2xl text-base leading-relaxed text-[var(--land-muted)]">
          Investigators inspect packets, volatile RAM, filesystem metadata, registry hives, and headers separately — then still must defend why two artifacts are connected.
        </p>

        <div className="relative mt-12 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {CHALLENGES.map((item, idx) => {
            const Icon = item.icon
            const isSelected = activeIdx === idx
            return (
              <TiltCard3D key={item.step} className={idx % 2 === 1 ? 'lg:translate-y-4' : ''}>
                <button
                  type="button"
                  onClick={() => setActiveIdx(idx)}
                  onMouseEnter={() => setActiveIdx(idx)}
                  className={`landing-card group flex h-full w-full flex-col justify-between rounded-2xl p-6 text-left transition ${
                    isSelected
                      ? 'border-[var(--land-primary)] ring-2 ring-[#2457E6]/20'
                      : 'hover:border-[var(--land-secondary)]/50'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="landing-mono text-[11px] font-semibold text-[var(--land-secondary)]">
                        GAP {item.step}
                      </span>
                      <div
                        className="flex h-10 w-10 items-center justify-center rounded-xl border border-[var(--land-line)] bg-[var(--land-surface-soft)] text-[var(--land-primary)] shadow-sm transition-transform group-hover:scale-105"
                        style={{ transform: 'translateZ(20px)' }}
                      >
                        <Icon className="h-5 w-5" />
                      </div>
                    </div>
                    <h3 className="landing-display mt-4 text-lg font-bold">{item.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-[var(--land-muted)]">{item.body}</p>
                  </div>

                  <div className="landing-mono mt-5 flex items-center justify-between border-t border-[var(--land-line)] pt-3 text-[11px] text-[var(--land-primary)]">
                    <span>{item.zoneRef}</span>
                    <span>→</span>
                  </div>
                </button>
              </TiltCard3D>
            )
          })}
        </div>
      </div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* 2. FIVE SPECIALISTS + MASTER SUPERVISOR (Zone 02 & Zone 03 3D Tilt Deck)   */
/* -------------------------------------------------------------------------- */
function getAgentIcon(id: string) {
  switch (id) {
    case 'network_agent':
      return Server
    case 'memory_agent':
      return Cpu
    case 'disk_agent':
      return HardDrive
    case 'logs_agent':
      return ScrollText
    case 'registry_agent':
      return DatabaseZap
    default:
      return ShieldAlert
  }
}

export function LandingAgentTiltGrid() {
  return (
    <section id="agents" className="py-20 lg:py-24">
      <div className="mx-auto max-w-[1240px] px-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--land-primary)]">
              Zone 02 · Multi-Agent Domain Analysis &amp; Zone 03 · Master Supervisor
            </div>
            <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1]">
              Five domain specialists.{' '}
              <span className="bg-gradient-to-r from-[#2457E6] to-[#7546F5] bg-clip-text text-transparent">
                One Master Supervisor.
              </span>
            </h2>
            <p className="mt-4 max-w-2xl text-base leading-relaxed text-[var(--land-muted)]">
              Audited directly against <code className="landing-mono text-xs">workers/app/agents.py</code>: each domain agent inspects strictly its authorized artifact scope in bounded JSON batches, while the Master Supervisor enforces Zone 03 <code className="landing-mono text-xs">NOT_IN_SCOPE</code> honesty.
            </p>
          </div>
          <div className="landing-card landing-mono rounded-xl px-4 py-2 text-xs text-[var(--land-muted)]">
            Local RTX 4090 / Colab GPU Bridge · Zero silent failover
          </div>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
          {AUDITED_AGENTS.map((ag) => {
            const Icon = getAgentIcon(ag.id)
            return (
              <TiltCard3D key={ag.id} className="h-full">
                <article
                  className={`relative flex h-full flex-col justify-between overflow-hidden rounded-2xl border p-6 transition ${
                    ag.isSupervisor
                      ? 'landing-obsidian border-violet-500/45 text-white shadow-[0_24px_60px_-24px_rgba(117,70,245,0.55)]'
                      : 'landing-card hover:border-blue-400/60'
                  }`}
                >
                  <div>
                    <div className="flex items-start justify-between gap-3">
                      <div
                        className={`flex h-14 w-14 items-center justify-center rounded-2xl border shadow-md ${
                          ag.isSupervisor ? 'overflow-hidden p-1' : 'p-3'
                        }`}
                        style={{
                          transform: 'translateZ(36px)',
                          backgroundColor: ag.isSupervisor ? '#090B16' : `${ag.accent}18`,
                          borderColor: ag.isSupervisor ? 'rgba(167, 139, 250, 0.5)' : `${ag.accent}45`,
                        }}
                      >
                        {ag.isSupervisor ? (
                          <img
                            src={sherlock3dImg}
                            alt="Agentic Sherlock Master Supervisor 3D"
                            className="h-full w-full rounded-xl object-cover"
                          />
                        ) : (
                          <Icon className="h-6 w-6" style={{ color: ag.accent }} />
                        )}
                      </div>

                      <span
                        className="landing-mono rounded-md border px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider"
                        style={{
                          borderColor: ag.isSupervisor ? 'rgba(167,139,250,0.45)' : `${ag.accent}45`,
                          color: ag.isSupervisor ? '#C4B5FD' : ag.accent,
                          backgroundColor: ag.isSupervisor ? 'rgba(124,58,237,0.18)' : `${ag.accent}12`,
                        }}
                      >
                        {ag.zone.split(' · ')[0]}
                      </span>
                    </div>

                    <h3 className="landing-display mt-5 text-xl font-bold">{ag.name}</h3>
                    <div
                      className="landing-mono mt-1.5 text-[11px] font-medium"
                      style={{ color: ag.isSupervisor ? '#67E8F9' : ag.accent }}
                    >
                      {ag.scope}
                    </div>
                    <p
                      className={`mt-3 text-sm leading-relaxed ${
                        ag.isSupervisor ? 'text-slate-300' : 'text-[var(--land-muted)]'
                      }`}
                    >
                      {ag.description}
                    </p>
                  </div>

                  <div
                    className={`landing-mono mt-6 flex items-center justify-between border-t pt-3 text-[11px] ${
                      ag.isSupervisor
                        ? 'border-white/15 text-violet-200'
                        : 'border-[var(--land-line)] text-[var(--land-muted)]'
                    }`}
                  >
                    <span>Adapter: {ag.adapter}</span>
                    <span>{ag.baseModel}</span>
                  </div>
                </article>
              </TiltCard3D>
            )
          })}
        </div>
      </div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* 3. EXPLAINABLE AI & EPISTEMIC RIGOR (Zone 05 Proof Chain)                  */
/* -------------------------------------------------------------------------- */
const EPISTEMIC_TIERS = [
  {
    badge: 'OBSERVED FACT',
    color: '#16A34A',
    icon: CheckCircle2,
    title: 'Directly in working-copy evidence',
    desc: 'Raw log records, email authentication headers, registry keys, or packet payloads anchored with SHA-256 and source locator offsets.',
    gate: 'Zero speculation · Raw provenance preserved',
  },
  {
    badge: 'CORRELATED EVIDENCE',
    color: '#2457E6',
    icon: GitBranch,
    title: 'Verified cross-source identity',
    desc: 'Independent Zone 04 artifacts linked by exact SHA-256 identity, normalized URL path, or verified ProcessGuid lifetime.',
    gate: 'Multi-Factor Identity Gate · Temporal proximity alone excluded',
  },
  {
    badge: 'AGENT HYPOTHESIS',
    color: '#D97706',
    icon: Sparkles,
    title: 'Inferred & awaiting review',
    desc: 'Coherent interpretation proposed by Zone 02 Qwen LoRA agents and tagged cleanly for investigator confirmation or challenge in Zone 05.',
    gate: 'Never promoted to fact without review',
  },
  {
    badge: 'UNRESOLVED UNKNOWN',
    color: '#DC2626',
    icon: HelpCircle,
    title: 'Honestly left open',
    desc: 'Missing scopes stay NOT_IN_SCOPE and unassessed batches stay UNASSESSED_BY_MODEL — never silently coerced into BENIGN.',
    gate: 'Timezone ambiguity & capture gaps flagged',
  },
]

const PROOF_CHAIN_STEPS = [
  {
    step: '01 · Byte-Bounded Working Copy',
    detail: 'Reads <= 1024 B exclusively from isolated working copies — never raw vault files.',
  },
  {
    step: '02 · Multi-Factor Epistemic Gate',
    detail: 'Distinguishes CAUSAL_DEPENDENCY from CORRELATIONAL_ASSOCIATION or AMBIGUOUS_UNKNOWN.',
  },
  {
    step: '03 · Zone 05 Challenge & Sign-Off',
    detail: 'Investigators inspect proof chains inside the xAI Workstation; OPEN challenges block SIS approval.',
  },
]

export function LandingEpistemicXaiSection() {
  const [selectedChain, setSelectedChain] = useState(0)

  return (
    <section id="xai" className="py-20 lg:py-24">
      <div className="mx-auto max-w-[1240px] px-6">
        <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--land-secondary)]">
          Zone 05 · Structured Investigation State (SIS) &amp; Explainable AI
        </div>
        <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.8vw,3rem)] font-bold leading-[1.1]">
          Don&apos;t just tell investigators what happened.{' '}
          <span className="bg-gradient-to-r from-[#2457E6] to-[#7546F5] bg-clip-text text-transparent">
            Show them why.
          </span>
        </h2>
        <p className="mt-4 max-w-2xl text-base leading-relaxed text-[var(--land-muted)]">
          Every claim inside Agentic Sherlock AI&apos;s dedicated Explainable AI (xAI) Workstation carries an explicit epistemic classification and traces back to working-copy source evidence.
        </p>

        {/* Interactive Proof-Chain Ribbon */}
        <div className="landing-card mt-9 rounded-2xl p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--land-line)] pb-4">
            <span className="landing-mono text-xs font-semibold uppercase tracking-wider text-[var(--land-primary)]">
              Interactive Causal Proof Chain
            </span>
            <span className="landing-mono text-[11px] text-[var(--land-muted)]">
              Select a verification gate to trace provenance
            </span>
          </div>
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
            {PROOF_CHAIN_STEPS.map((st, idx) => (
              <button
                key={st.step}
                type="button"
                onClick={() => setSelectedChain(idx)}
                className={`rounded-xl border p-4 text-left transition ${
                  selectedChain === idx
                    ? 'border-[var(--land-primary)] bg-[var(--land-surface-soft)]'
                    : 'border-[var(--land-line)] hover:border-[var(--land-secondary)]/50'
                }`}
              >
                <div className="landing-mono text-xs font-semibold text-[var(--land-primary)]">{st.step}</div>
                <p className="mt-1.5 text-sm text-[var(--land-muted)]">{st.detail}</p>
              </button>
            ))}
          </div>
        </div>

        {/* 4 Epistemic Classification Cards */}
        <div className="mt-6 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {EPISTEMIC_TIERS.map((tier) => {
            const Icon = tier.icon
            return (
              <article
                key={tier.badge}
                className="landing-card flex flex-col justify-between rounded-2xl p-6"
                style={{ borderTopWidth: '4px', borderTopColor: tier.color }}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="landing-mono rounded-md px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider"
                      style={{
                        backgroundColor: `${tier.color}18`,
                        color: tier.color,
                      }}
                    >
                      {tier.badge}
                    </span>
                    <Icon className="h-4 w-4" style={{ color: tier.color }} />
                  </div>
                  <h3 className="landing-display mt-4 text-lg font-bold">{tier.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--land-muted)]">{tier.desc}</p>
                </div>
                <div className="landing-mono mt-5 border-t border-[var(--land-line)] pt-3 text-[11px] text-[var(--land-muted)]">
                  {tier.gate}
                </div>
              </article>
            )
          })}
        </div>
      </div>
    </section>
  )
}

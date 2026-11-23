import React, { Suspense, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ArrowUpRight,
  BookOpen,
  FileCheck2,
  GraduationCap,
  Layers,
  Menu,
  Moon,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'
import { LandingAgentTiltGrid, LandingEpistemicXaiSection, LandingProblemNarrative } from '@/components/landing/LandingAgentDeck'
import { TICKER_ARTIFACTS } from '@/components/landing/LandingData'
import {
  LandingArchitecturePipeline,
  LandingAskSherlockDemo,
  LandingAttackReconstruction,
  LandingCustodyVaultSection,
} from '@/components/landing/LandingInteractiveSections'
import { useAuthStore } from '@/store/authStore'

const ThreeHeroCanvas = React.lazy(() =>
  import('@/components/three/ThreeForensicCanvases').then((m) => ({ default: m.ThreeHeroCanvas })),
)

const AMBIENT_FORENSIC_ICONS = [
  { glyph: '🔍', left: '6%', duration: '44s', delay: '-8s', size: '22px' },
  { glyph: '🧬', left: '16%', duration: '52s', delay: '-24s', size: '24px' },
  { glyph: '🧠', left: '28%', duration: '46s', delay: '-15s', size: '21px' },
  { glyph: '🔐', left: '41%', duration: '56s', delay: '-32s', size: '23px' },
  { glyph: '🕵️', left: '54%', duration: '48s', delay: '-11s', size: '24px' },
  { glyph: '⛓️', left: '67%', duration: '54s', delay: '-29s', size: '22px' },
  { glyph: '📡', left: '80%', duration: '43s', delay: '-6s', size: '23px' },
  { glyph: '💾', left: '91%', duration: '50s', delay: '-19s', size: '22px' },
]

const TECH_STACK_CHIPS = [
  'PostgreSQL (prod) / SQLite (dev)',
  'NetworkX / Neo4j Cypher',
  'ChromaDB',
  'Volatility 3',
  'PyTSK3 / pyewf',
  'Qwen3-8B LoRA',
  'Qwen2.5-7B QLoRA',
  'RTX 4090 / Colab GPU Bridge',
  'ReportLab Two-Pass PDF',
  'Three.js WebGL',
]

const NAV_ITEMS = [
  { label: 'Architecture', href: '#architecture' },
  { label: 'Five Agents', href: '#agents' },
  { label: 'Custody Vault', href: '#custody' },
  { label: 'Reconstruction', href: '#reconstruction' },
  { label: 'Explainable AI', href: '#xai' },
  { label: 'Research', href: '#research' },
]

export function LandingPage() {
  const { token } = useAuthStore()
  const [theme, setTheme] = useState<'light' | 'dark'>('light')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  useEffect(() => {
    const targets = Array.from(document.querySelectorAll<HTMLElement>('.landing-reveal'))
    if (targets.length === 0) return
    if (
      typeof IntersectionObserver === 'undefined' ||
      window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches
    ) {
      targets.forEach((el) => el.classList.add('is-visible'))
      return
    }
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible')
            observer.unobserve(entry.target)
          }
        })
      },
      { threshold: 0.01, rootMargin: '80px 0px' },
    )
    targets.forEach((el) => observer.observe(el))
    return () => observer.disconnect()
  }, [])

  // Route target honors App.tsx active routes (/app for workspace, /login for auth; future /lab alias routes here)
  const enterHref = token ? '/app' : '/login'

  return (
    <div
      data-theme={theme}
      className="landing-shell relative min-h-screen overflow-x-clip selection:bg-blue-600/20"
    >
      {/* Subtle Ambient Animated Grid + Slowly Drifting Forensic Icons (hidden under prefers-reduced-motion) */}
      <div className="landing-animated-grid pointer-events-none fixed inset-0 z-0" aria-hidden="true" />
      <div className="landing-bg-fx pointer-events-none fixed inset-0 z-0 overflow-hidden" aria-hidden="true">
        {AMBIENT_FORENSIC_ICONS.map((item, idx) => (
          <span
            key={`${item.glyph}-${idx}`}
            style={{
              left: item.left,
              fontSize: item.size,
              animationDuration: item.duration,
              animationDelay: item.delay,
            }}
          >
            {item.glyph}
          </span>
        ))}
      </div>

      {/* Sticky Top Navigation */}
      <header className="sticky top-0 z-40 border-b border-[var(--land-line)] bg-[var(--land-bg)]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1240px] items-center justify-between gap-4 px-6 py-3">
          <a href="#top" className="flex items-center gap-3 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-500">
            <img
              src={sherlock3dImg}
              alt="Agentic Sherlock AI 3D Emblem"
              className="h-9 w-9 rounded-xl border border-violet-500/40 bg-[#090B16] object-cover shadow-sm"
            />
            <div>
              <div className="landing-display text-sm font-bold tracking-tight sm:text-base">
                Agentic Sherlock AI
              </div>
              <div className="landing-mono text-[10px] font-medium uppercase tracking-[0.14em] text-[var(--land-primary)]">
                H-MACFR Research Platform
              </div>
            </div>
          </a>

          <nav className="hidden items-center gap-5 text-[13px] font-medium text-[var(--land-muted)] lg:flex">
            {NAV_ITEMS.map((item) => (
              <a
                key={item.href}
                href={item.href}
                className="transition hover:text-[var(--land-ink)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-500"
              >
                {item.label}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'))}
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
              className="landing-card flex h-9 w-9 items-center justify-center rounded-xl text-[var(--land-muted)] transition hover:border-[var(--land-primary)] hover:text-[var(--land-ink)]"
            >
              {theme === 'light' ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>

            <Link
              to={enterHref}
              className="blue-cta-gradient hidden items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold tracking-wide text-white sm:inline-flex"
            >
              Open Forensic Lab
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((o) => !o)}
              aria-label="Toggle navigation menu"
              className="landing-card flex h-9 w-9 items-center justify-center rounded-xl lg:hidden"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="border-t border-[var(--land-line)] bg-[var(--land-surface)] px-6 py-4 lg:hidden">
            <div className="flex flex-col gap-3 text-sm font-medium text-[var(--land-muted)]">
              {NAV_ITEMS.map((item) => (
                <a
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileMenuOpen(false)}
                  className="hover:text-[var(--land-ink)]"
                >
                  {item.label}
                </a>
              ))}
              <Link
                to={enterHref}
                onClick={() => setMobileMenuOpen(false)}
                className="blue-cta-gradient mt-1 inline-flex items-center justify-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-white"
              >
                Open Forensic Lab
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        )}
      </header>

      <main id="top" className="relative z-10">
        {/* Hero Section: Enterprise Light/Dark Shell + Obsidian Interactive 3D Core */}
        <section className="py-14 lg:py-20">
          <div className="mx-auto grid max-w-[1240px] grid-cols-1 items-center gap-10 px-6 lg:grid-cols-12">
            <div className="space-y-6 lg:col-span-6">
              <div className="landing-card landing-mono inline-flex items-center gap-2.5 rounded-full px-3.5 py-1.5 text-[11px] font-medium uppercase tracking-wider text-[var(--land-primary)]">
                <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
                H-MACFR Research Platform · Team G1266
              </div>

              <h1 className="landing-display text-[clamp(2.45rem,5.2vw,4.2rem)] font-extrabold leading-[1.04]">
                Digital Forensics
                <br />
                That Reconstructs{' '}
                <span className="bg-gradient-to-r from-[#2457E6] via-[#7546F5] to-[#16B8C9] bg-clip-text text-transparent">
                  With Cryptographic Proof.
                </span>
              </h1>

              <p className="landing-mono text-xs font-medium uppercase tracking-wider text-[var(--land-muted)]">
                From fragmented digital evidence to explainable attack reconstruction
              </p>

              <p className="max-w-xl text-base leading-relaxed text-[var(--land-muted)]">
                Agentic Sherlock AI unites cryptographic Zone 01 custody preservation, five specialized Zone 02 Qwen LoRA agents, a Zone 03 Master Supervisor barrier, and interactive Zone 05 xAI proof chains so investigators can audit every trace back to working-copy bytes.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link
                  to={enterHref}
                  className="blue-cta-gradient inline-flex items-center gap-2 rounded-xl px-6 py-3.5 text-sm font-semibold text-white"
                >
                  {token ? 'Enter Forensic Lab' : 'Sign In To Forensic Lab'}
                  <ArrowUpRight className="h-4 w-4" />
                </Link>
                <a
                  href="#architecture"
                  className="landing-card inline-flex items-center gap-2 rounded-xl px-5 py-3.5 text-sm font-semibold transition hover:-translate-y-0.5 hover:border-[var(--land-primary)]"
                >
                  Explore Architecture
                </a>
              </div>

              <div className="flex flex-wrap gap-2.5 pt-2">
                <span className="landing-mono rounded-xl border border-dashed border-[var(--land-line)] bg-[var(--land-surface)]/70 px-3 py-1.5 text-xs text-[var(--land-muted)]">
                  Zone 01 · AES-256-GCM Custody
                </span>
                <span className="landing-mono rounded-xl border border-dashed border-[var(--land-line)] bg-[var(--land-surface)]/70 px-3 py-1.5 text-xs text-[var(--land-muted)]">
                  Zone 02 · 5 Qwen LoRA Agents
                </span>
                <span className="landing-mono rounded-xl border border-dashed border-[var(--land-line)] bg-[var(--land-surface)]/70 px-3 py-1.5 text-xs text-[var(--land-muted)]">
                  Zone 01 · HMAC Audit Chain
                </span>
              </div>
            </div>

            <div className="lg:col-span-6">
              <Suspense
                fallback={
                  <div className="obsidian-3d-frame flex h-[430px] items-center justify-center rounded-2xl font-mono text-xs text-violet-200">
                    Initializing Interactive Three.js H-MACFR Orbital Core...
                  </div>
                }
              >
                <ThreeHeroCanvas />
              </Suspense>
            </div>
          </div>
        </section>

        {/* Continuous Artifact Telemetry Ticker */}
        <div
          className="overflow-hidden border-y border-[var(--land-line)] bg-[var(--land-surface)]/90 py-3.5 backdrop-blur-sm"
          aria-hidden="true"
        >
          <div className="landing-ticker-track landing-mono text-xs text-[var(--land-muted)]">
            {[...TICKER_ARTIFACTS, ...TICKER_ARTIFACTS].map((label, idx) => (
              <span key={`${label}-${idx}`} className="mx-7 inline-flex items-center gap-2">
                <span className="text-[var(--land-primary)]">◆</span>
                {label}
              </span>
            ))}
          </div>
        </div>

        {/* Section 2: The Forensic Challenge */}
        <LandingProblemNarrative />

        {/* Section 3: H-MACFR Architecture & Complete 6-Zone Pipeline */}
        <LandingArchitecturePipeline />

        {/* Section 4: Five Domain Agents + Master Supervisor */}
        <LandingAgentTiltGrid />

        {/* Section 5: Zone 01 Evidence Preservation & 3D Custody Vault */}
        <LandingCustodyVaultSection />

        {/* Section 6: Zone 04 From Evidence to Attack Reconstruction */}
        <LandingAttackReconstruction />

        {/* Section 7: Zone 05 Explainable AI & Epistemic Rigor */}
        <LandingEpistemicXaiSection />

        {/* Section 8: Zone 05 Ask Sherlock AI Scripted Demo */}
        <LandingAskSherlockDemo />

        {/* Section 9 & 10: Zone 06 Deliverables, Research Foundation & Team G1266 */}
        <section id="research" className="border-t border-[var(--land-line)] py-20 lg:py-24">
          <div className="landing-reveal mx-auto max-w-[1240px] px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <div className="landing-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--land-primary)]">
                  Zone 06 · Forensic Reporting &amp; Research Foundation
                </div>
                <h2 className="landing-display mt-3 max-w-3xl text-[clamp(1.85rem,3.6vw,2.85rem)] font-bold leading-[1.1]">
                  Built on open, inspectable forensic engineering.
                </h2>
                <p className="mt-4 max-w-2xl text-base leading-relaxed text-[var(--land-muted)]">
                  Zone 06 seals approved SIS snapshots into two-pass SHA-256 hashed PDF &amp; JSON deliverables with open-challenge locks and clear unreviewed-draft disclosures — backed directly by verifiable extractors and inference adapters.
                </p>
              </div>
              <div className="landing-card inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-[var(--land-primary)]">
                <FileCheck2 className="h-4 w-4" />
                <span>Two-Pass Hash-Verified Reports</span>
              </div>
            </div>

            <div className="mt-8 flex flex-wrap gap-2.5">
              {TECH_STACK_CHIPS.map((chip) => (
                <span
                  key={chip}
                  className="landing-card landing-mono rounded-xl px-3.5 py-2 text-xs font-medium"
                >
                  {chip}
                </span>
              ))}
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-2">
              <article className="landing-card rounded-2xl p-7">
                <div className="flex items-center gap-3">
                  <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--land-line)] bg-[var(--land-surface-soft)] text-[var(--land-primary)]">
                    <Users className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="landing-display text-xl font-bold">Team G1266</h3>
                    <div className="landing-mono text-xs text-[var(--land-primary)]">
                      Research &amp; Engineering Authors
                    </div>
                  </div>
                </div>
                <p className="mt-4 text-sm leading-relaxed text-[var(--land-muted)]">
                  Designed and implemented Agentic Sherlock AI across six unified forensic zones: cryptographic evidence ingestion, multi-agent Qwen LoRA reasoning, Pre-SIS verification, knowledge graphs, xAI inspection, and report generation.
                </p>
                <div className="landing-mono mt-5 flex flex-wrap gap-3 border-t border-[var(--land-line)] pt-4 text-xs">
                  <a href="#architecture" className="inline-flex items-center gap-1.5 text-[var(--land-primary)] hover:underline">
                    <Layers className="h-3.5 w-3.5" /> Architecture (Zones 01–06)
                  </a>
                  <a href="#custody" className="inline-flex items-center gap-1.5 text-[var(--land-secondary)] hover:underline">
                    <ShieldCheck className="h-3.5 w-3.5" /> Vault &amp; Custody Recovery Spec
                  </a>
                </div>
              </article>

              <article className="landing-card rounded-2xl p-7">
                <div className="flex items-center gap-3">
                  <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--land-line)] bg-[var(--land-surface-soft)] text-[var(--land-secondary)]">
                    <GraduationCap className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="landing-display text-xl font-bold">Forensic AI Laboratory</h3>
                    <div className="landing-mono text-xs text-[var(--land-secondary)]">
                      B.Tech Major Project · Mentor-Guided H-MACFR Research
                    </div>
                  </div>
                </div>
                <p className="mt-4 text-sm leading-relaxed text-[var(--land-muted)]">
                  Investigating bounded agent batching honesty, timezone ambiguity preservation, epistemic identity gating, and explainable digital reconstruction workflows under strict provenance safeguards.
                </p>
                <div className="landing-mono mt-5 flex flex-wrap items-center gap-4 border-t border-[var(--land-line)] pt-4 text-xs text-[var(--land-muted)]">
                  <span className="inline-flex items-center gap-1.5">
                    <BookOpen className="h-3.5 w-3.5 text-[var(--land-primary)]" />
                    Docs in repo: README.md · ARCHITECTURE.md · docs/RECOVERY.md
                  </span>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* Section 11: Final CTA */}
        <section id="cta" className="landing-obsidian relative overflow-hidden py-24 text-center">
          <div className="obsidian-grid-bg pointer-events-none absolute inset-0 opacity-30" />
          <div className="relative mx-auto max-w-3xl px-6">
            <div className="landing-mono text-xs font-semibold uppercase tracking-[0.16em] text-violet-300">
              Ready For Investigation
            </div>
            <h2 className="landing-display mt-3 text-[clamp(2rem,4.4vw,3.4rem)] font-extrabold leading-[1.08] text-white">
              The evidence is scattered. The truth shouldn&apos;t be.
            </h2>
            <p className="mx-auto mt-5 max-w-xl text-base leading-relaxed text-slate-300">
              Enter the workspace to verify chain-of-custody hashes, execute domain agents across Zones 01–06, inspect proof chains in Explainable AI, and interrogate evidence safely.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3.5">
              <Link
                to={enterHref}
                className="blue-cta-gradient inline-flex items-center gap-2 rounded-xl px-6 py-3.5 text-sm font-semibold text-white"
              >
                {token ? 'Enter Forensic Lab' : 'Sign In To Forensic Lab'}
                <ArrowUpRight className="h-4 w-4" />
              </Link>
              <a
                href="#architecture"
                className="rounded-xl border border-white/25 bg-white/10 px-5 py-3.5 text-sm font-semibold text-white transition hover:bg-white/20"
              >
                Explore H-MACFR Architecture
              </a>
              <a
                href="#research"
                className="rounded-xl border border-white/25 bg-white/10 px-5 py-3.5 text-sm font-semibold text-white transition hover:bg-white/20"
              >
                View Research
              </a>
            </div>
          </div>
        </section>
      </main>

      {/* Clean Technical Footer */}
      <footer className="relative z-10 border-t border-[var(--land-line)] bg-[var(--land-surface)] py-7">
        <div className="mx-auto flex max-w-[1240px] flex-wrap items-center justify-between gap-4 px-6 text-xs text-[var(--land-muted)]">
          <div className="flex items-center gap-2 font-medium text-[var(--land-ink)]">
            <ShieldCheck className="h-4 w-4 text-[var(--land-primary)]" />
            <span>Agentic Sherlock AI · H-MACFR Digital Forensic Reconstruction Platform</span>
          </div>
          <div className="landing-mono text-[11px]">
            Team G1266 · Forensic AI Laboratory · Technical provenance inspired by ISO/IEC 27037 principles
          </div>
        </div>
      </footer>
    </div>
  )
}

export default LandingPage

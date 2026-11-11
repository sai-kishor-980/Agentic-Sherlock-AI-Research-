import React from 'react'
import { Link } from 'react-router-dom'
import { ArrowDown, ArrowUpRight, ShieldCheck, Cpu, GitBranch, FileCheck2, Search, Layers, Lock } from 'lucide-react'
import { SphereHubVisual } from '@/components/SphereHubVisual'
import { useAuthStore } from '@/store/authStore'

export function LandingPage() {
  const token = useAuthStore((s) => s.token)

  return (
    <div className="min-h-screen bg-[#0B0B10] text-white">
      {/* Segmented hairline top navigation mirroring SPHERE structural framing */}
      <header className="border-b border-[#292936]">
        <div className="mx-auto grid max-w-[1440px] grid-cols-12 items-stretch">
          <div className="col-span-6 flex items-center gap-3 border-r border-[#292936] px-6 py-4 md:col-span-3">
            <svg viewBox="0 0 28 28" className="h-6 w-6">
              <polygon points="14,2 25,14 14,26 3,14" fill="none" stroke="#8B5CF6" strokeWidth="1.8" />
              <polygon points="14,8 20,14 14,20 8,14" fill="#FFFFFF" />
            </svg>
            <div>
              <div className="text-xs font-semibold uppercase tracking-[0.16em] text-white">Agentic Sherlock AI</div>
              <div className="font-mono text-[10px] tracking-wider text-[#A1A1AA]">H-MACFR PLATFORM</div>
            </div>
          </div>

          <div className="hidden items-center justify-center border-r border-[#292936] px-4 md:col-span-2 md:flex">
            <span className="font-mono text-[11px] uppercase tracking-[0.18em] text-[#A1A1AA]">
              5 AGENTS <span className="ml-2 text-[#8B5CF6]">☷</span>
            </span>
          </div>

          <nav className="hidden items-center justify-center gap-6 border-r border-[#292936] px-4 text-[11px] font-medium uppercase tracking-[0.15em] text-[#A1A1AA] lg:col-span-5 lg:flex">
            <a href="#strategy" className="text-white transition hover:text-[#A78BFA]">Overview</a>
            <a href="#agents" className="transition hover:text-white">Agents</a>
            <a href="#pipeline" className="transition hover:text-white">Pipeline</a>
            <a href="#trust" className="transition hover:text-white">XAI Trust</a>
            <a href="#scenarios" className="transition hover:text-white">Scenarios</a>
          </nav>

          <Link
            to={token ? '/app' : '/login'}
            className="sphere-cta-gradient col-span-6 flex items-center justify-between px-6 py-4 text-xs font-semibold uppercase tracking-[0.16em] text-white md:col-span-7 lg:col-span-2"
          >
            <span>{token ? 'Workspace' : 'Open Lab'}</span>
            <ArrowUpRight className="h-4 w-4" />
          </Link>
        </div>
      </header>

      {/* Hero Split Frame */}
      <section className="sphere-grid-bg relative border-b border-[#292936]">
        <div className="mx-auto grid max-w-[1440px] grid-cols-1 items-center gap-8 px-6 py-16 lg:grid-cols-12 lg:px-12 lg:py-24">
          <div className="lg:col-span-6">
            <div className="mb-5 inline-flex items-center gap-2 border border-[#292936] bg-[#12121B] px-3 py-1 font-mono text-[11px] uppercase tracking-[0.18em] text-[#A78BFA]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#8B5CF6]" />
              H-MACFR Digital Crime Reconstruction
            </div>
            <h1 className="font-display text-4xl font-semibold leading-[1.04] tracking-tight text-white sm:text-6xl">
              From Evidence
              <br />
              to Explanation.
              <br />
              <span className="text-[#6B6B7B]">Forensic Precision.</span>
            </h1>
            <p className="mt-6 max-w-xl text-sm leading-relaxed text-[#A1A1AA]">
              Agentic Sherlock AI orchestrates deterministic forensic extraction, five domain-scoped AI
              specialists, causal cross-artifact correlation, and immutable human-verified Shared Investigation
              States. Every claim cites verified chain-of-custody artifacts—never fabricated telemetry.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-4">
              <Link
                to={token ? '/app' : '/login'}
                className="sphere-cta-gradient inline-flex items-center gap-2 border border-[#8B5CF6]/60 px-6 py-3 text-xs font-semibold uppercase tracking-[0.16em] text-white"
              >
                Launch Investigation Console <ArrowUpRight className="h-4 w-4" />
              </Link>
              <a
                href="#scenarios"
                className="inline-flex items-center gap-2 border border-[#292936] bg-[#12121B] px-6 py-3 text-xs font-semibold uppercase tracking-[0.16em] text-[#A1A1AA] transition hover:border-[#8B5CF6]/50 hover:text-white"
              >
                Validated Scenarios
              </a>
            </div>
          </div>

          <div className="lg:col-span-6">
            <SphereHubVisual />
          </div>
        </div>
      </section>

      {/* Scroll To Explore Divider */}
      <a
        href="#strategy"
        className="flex items-center justify-between border-b border-[#292936] bg-[#0B0B10] px-6 py-4 text-[11px] font-medium uppercase tracking-[0.2em] text-[#A1A1AA] transition hover:bg-[#12121B] hover:text-white lg:px-12"
      >
        <span>Scroll To Explore</span>
        <ArrowDown className="h-4 w-4 text-[#8B5CF6]" />
      </a>

      {/* Editorial Strategy Section matching second SPHERE screenshot */}
      <section id="strategy" className="border-b border-[#292936]">
        <div className="mx-auto grid max-w-[1440px] grid-cols-1 gap-8 px-6 py-20 lg:grid-cols-12 lg:px-12">
          <div className="lg:col-span-5">
            <h2 className="font-display text-3xl font-semibold leading-tight tracking-tight sm:text-5xl">
              Hierarchical
              <br />
              <span className="text-[#6B6B7B]">Forensic Strategy</span>
            </h2>
          </div>
          <div className="lg:col-span-7">
            <p className="text-base leading-relaxed text-[#A1A1AA]">
              Built on the <span className="text-white">Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework (H-MACFR)</span>,
              Agentic Sherlock AI strictly separates preserved immutable evidence from working copies, runs
              validated binary & filesystem parsers first, scopes fine-tuned Qwen2.5 & Qwen3 LoRA specialists to
              their individual evidence domains, and requires human investigator challenge resolution before approval.
            </p>
            <div className="mt-8 grid grid-cols-2 gap-4 sm:grid-cols-4">
              {[
                ['5 + 1', 'Scoped Forensic Agents'],
                ['SHA-256', 'Custody Preservation'],
                ['100%', 'Provenance Citations'],
                ['3 Modes', 'Local / Colab / Prod GPU'],
              ].map(([num, label]) => (
                <div key={label} className="border border-[#292936] bg-[#12121B] p-4">
                  <div className="font-display text-xl font-semibold text-[#A78BFA]">{num}</div>
                  <div className="mt-1 text-[11px] uppercase tracking-wider text-[#A1A1AA]">{label}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Five Agents Architecture */}
      <section id="agents" className="border-b border-[#292936] bg-[#0D0D14]">
        <div className="mx-auto max-w-[1440px] px-6 py-20 lg:px-12">
          <div className="mb-10 flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="font-mono text-xs uppercase tracking-[0.18em] text-[#8B5CF6]">H-MACFR Architecture</div>
              <h2 className="mt-2 font-display text-3xl font-semibold tracking-tight">
                Five Independent Agents <span className="text-[#6B6B7B]">&amp; Supervisor</span>
              </h2>
            </div>
            <div className="font-mono text-xs text-[#A1A1AA]">
              Each domain specialist operates strictly within its artifact boundaries.
            </div>
          </div>

          <div className="grid grid-cols-1 gap-px bg-[#292936] md:grid-cols-3">
            {[
              {
                name: 'Network Analysis Agent',
                model: 'unsloth/Qwen2.5-7B-Instruct-bnb-4bit',
                scope: 'PCAP / PCAPNG, DNS, HTTP, TLS SNI, carved payloads & flow stats',
              },
              {
                name: 'Memory Analysis Agent',
                model: 'Qwen/Qwen3-8B + LoRA (memory)',
                scope: 'Volatility 3 process trees, cmdline, DLLs, handles, netscan & injection traces',
              },
              {
                name: 'Disk Forensics Agent',
                model: 'Qwen/Qwen3-8B + LoRA (disk)',
                scope: 'E01/Raw NTFS/FAT, $MFT, Prefetch, LNK, Jump Lists, Recycle Bin, Browser & EML/MSG',
              },
              {
                name: 'Log Analysis Agent',
                model: 'Qwen/Qwen3-8B + LoRA (logs)',
                scope: 'Windows EVTX, Security logons, Process Create (4688/Sysmon), Services (7045), PowerShell & RDP',
              },
              {
                name: 'Registry Analysis Agent',
                model: 'Qwen/Qwen3-8B + LoRA (registry)',
                scope: 'SYSTEM, SAM, SECURITY, SOFTWARE & NTUSER.DAT Run keys, persistence & USB history',
              },
              {
                name: 'H-MACFR Supervisor',
                model: 'Deterministic Orchestration + Qwen/Qwen3-8B (base_cybersecurity)',
                scope: 'Cross-domain scheduling, execution tracking, correlation checks & versioned SIS assembly',
              },
            ].map((card) => (
              <div key={card.name} className="bg-[#0B0B10] p-6">
                <div className="flex items-center justify-between">
                  <Cpu className="h-4 w-4 text-[#8B5CF6]" />
                  <span className="font-mono text-[10px] uppercase tracking-widest text-[#A78BFA]">Scoped Adapter</span>
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">{card.name}</h3>
                <div className="mt-1 font-mono text-[11px] text-[#8B5CF6]">{card.model}</div>
                <p className="mt-3 text-xs leading-relaxed text-[#A1A1AA]">{card.scope}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Pipeline & Anti-Hallucination Trust */}
      <section id="trust" className="border-b border-[#292936]">
        <div id="pipeline" className="mx-auto grid max-w-[1440px] grid-cols-1 gap-8 px-6 py-20 lg:grid-cols-12 lg:px-12">
          <div className="lg:col-span-6">
            <div className="font-mono text-xs uppercase tracking-[0.18em] text-[#8B5CF6]">Epistemic Rigor</div>
            <h2 className="mt-2 font-display text-3xl font-semibold">
              Explainable, Auditable, <span className="text-[#6B6B7B]">Zero Fabrication</span>
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-[#A1A1AA]">
              Temporal proximity never equals causation. Missing inference hardware never degrades silently
              into fabricated narratives. Every finding separates deterministic extracted facts from
              adapter-inferred hypotheses with alternative explanations and explicit unknowns.
            </p>
            <div className="mt-6 space-y-3">
              {[
                [Lock, 'Immutable SHA-256 original preservation & isolated read/write working copies'],
                [Search, 'Tenant & case-isolated RAG vector retrieval (ChromaDB / Qdrant contract)'],
                [GitBranch, 'Dual-layer NetworkX + Neo4j investigation graph distinguishing causal vs temporal links'],
                [FileCheck2, 'Versioned SIS snapshots with Lead Investigator challenge resolution & ReportLab PDF export'],
              ].map(([Icon, text]) => (
                <div key={text as string} className="flex items-start gap-3 border border-[#292936] bg-[#12121B] p-3">
                  <Icon className="mt-0.5 h-4 w-4 shrink-0 text-[#8B5CF6]" />
                  <span className="text-xs text-[#E4E4E7]">{text as string}</span>
                </div>
              ))}
            </div>
          </div>

          <div id="scenarios" className="lg:col-span-6">
            <div className="font-mono text-xs uppercase tracking-[0.18em] text-[#8B5CF6]">Validation Benchmarks</div>
            <h2 className="mt-2 font-display text-3xl font-semibold">
              End-to-End Incident <span className="text-[#6B6B7B]">Scenarios</span>
            </h2>
            <div className="mt-6 space-y-4">
              {[
                {
                  title: 'Phishing & Credential Harvest',
                  chain: 'Spoofed EML headers (SPF/DKIM fail) → URL extraction → PCAP DNS/HTTP correlation → LNK/EVTX execution trail',
                  badge: 'Primary Milestone',
                },
                {
                  title: 'Ransomware Execution Chain',
                  chain: 'Process creation → Prefetch & Registry Run-key persistence → File staging artifacts → Contradiction checks',
                  badge: 'Multi-Domain',
                },
                {
                  title: 'Unauthorized Access & Pivoting',
                  chain: 'EVTX Logon 4624/4625 & RDP sessions → Memory netscan & loaded processes → Lateral timeline reconstruction',
                  badge: 'Access Control',
                },
              ].map((sc) => (
                <div key={sc.title} className="border border-[#292936] bg-[#12121B] p-5">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-white">{sc.title}</span>
                    <span className="border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 px-2 py-0.5 font-mono text-[10px] uppercase text-[#C4B5FD]">
                      {sc.badge}
                    </span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-[#A1A1AA]">{sc.chain}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <footer className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-6 py-6 text-xs text-[#A1A1AA] lg:px-12">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-[#8B5CF6]" />
          <span>Agentic Sherlock AI — H-MACFR Digital Forensic Reconstruction Platform</span>
        </div>
        <div className="font-mono text-[11px]">
          <Layers className="mr-1.5 inline h-3.5 w-3.5 text-[#8B5CF6]" />
          PostgreSQL · Neo4j / NetworkX · ChromaDB · Volatility 3 · PyTSK3 · Qwen LoRA
        </div>
      </footer>
    </div>
  )
}


export interface ForensicZoneStage {
  id: string
  zoneCode: string
  title: string
  summary: string
  detail: string
  tags: string[]
  sectionHref: string
}

export const FORENSIC_ZONES: ForensicZoneStage[] = [
  {
    id: 'zone-01',
    zoneCode: 'ZONE 01',
    title: 'Evidence Ingestion & Preservation',
    summary:
      'Raw files enter an isolated vault with single-pass SHA-256, SHA-512, SHA3-256, and BLAKE2b hashing paired with AES-256-GCM encryption.',
    detail:
      'Original evidence is write-protected and never modified. Downstream extractors and bounded byte inspection strictly target isolated working copies while preserving raw vs. UTC timestamp provenance.',
    tags: ['Single-Pass 4x Hash', 'AES-256-GCM + KEK', 'Working-Copy Isolation', 'HMAC-SHA256 Ledger'],
    sectionHref: '#custody',
  },
  {
    id: 'zone-02',
    zoneCode: 'ZONE 02',
    title: 'Multi-Agent Domain Analysis',
    summary:
      'Five specialized Qwen LoRA domain agents parse isolated artifact scopes independently under deterministic bounded batching.',
    detail:
      'Network, Memory, Disk (including stored Email .eml/.msg), Logs, and Registry agents return structured JSON observations anchored to exact artifact_id and evidence_id references without inventing cross-domain links.',
    tags: ['Network Agent', 'Memory Agent', 'Disk (+Email) Agent', 'Logs Agent', 'Registry Agent'],
    sectionHref: '#agents',
  },
  {
    id: 'zone-03',
    zoneCode: 'ZONE 03',
    title: 'Pre-SIS & Evidence Sufficiency Barrier',
    summary:
      'The Master Supervisor enforces execution consistency, honest NOT_IN_SCOPE handling, and unassessed batch accounting.',
    detail:
      'Validates parent investigation_run_id, execution_id uniqueness, and current evidence fingerprints. Missing domains stay NOT_IN_SCOPE; timed-out or skipped artifacts stay UNASSESSED_BY_MODEL or SKIPPED_BUDGET_CAP — never marked BENIGN.',
    tags: ['Master Supervisor', 'NOT_IN_SCOPE Gate', 'Pre-SIS Barrier', 'Zero Silent BENIGN'],
    sectionHref: '#agents',
  },
  {
    id: 'zone-04',
    zoneCode: 'ZONE 04',
    title: 'Knowledge Graph & Correlation',
    summary:
      'Deterministic multi-factor identity gates construct an auditable investigation graph across NetworkX, Neo4j Cypher, and ChromaDB.',
    detail:
      'Applies strict identity checks before asserting causation: temporal proximity alone produces AMBIGUOUS_UNKNOWN or CORRELATIONAL_ASSOCIATION rather than false CAUSAL_DEPENDENCY.',
    tags: ['NetworkX / Neo4j Cypher', 'ChromaDB Case Isolation', 'Multi-Factor Identity Gates', 'Timeline'],
    sectionHref: '#reconstruction',
  },
  {
    id: 'zone-05',
    zoneCode: 'ZONE 05',
    title: 'Structured Investigation State & xAI',
    summary:
      'Immutable versioned SIS snapshots pair every conclusion with Observed Facts, Correlated Evidence, Agent Hypotheses, or Unresolved Unknowns.',
    detail:
      'Investigators interrogate proof chains through the dedicated xAI Workstation, byte-bounded working-copy inspection (<= 1024 B), Ask Sherlock Q&A, and open-challenge review workflows.',
    tags: ['Versioned SIS', 'Epistemic Proof Chains', 'Ask Sherlock AI', 'Human Challenge Gate'],
    sectionHref: '#xai',
  },
  {
    id: 'zone-06',
    zoneCode: 'ZONE 06',
    title: 'Forensic Reporting & Deliverables',
    summary:
      'Two-pass ReportLab PDF and structured JSON packages embed audit verification state and external SHA-256 report hashes.',
    detail:
      'Draft snapshots include an explicit UNREVIEWED DRAFT disclosure banner; final approved releases require resolving open investigator challenges and preserve complete machine-verifiable provenance.',
    tags: ['Two-Pass SHA-256 PDF', 'Structured JSON', 'Draft Disclosures', 'Challenge Lock'],
    sectionHref: '#research',
  },
]

export interface AuditedAgentProfile {
  id: string
  name: string
  zone: string
  adapter: string
  baseModel: string
  accent: string
  scope: string
  description: string
  isSupervisor?: boolean
}

export const AUDITED_AGENTS: AuditedAgentProfile[] = [
  {
    id: 'network_agent',
    name: 'Network Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    adapter: 'network',
    baseModel: 'Qwen2.5-7B QLoRA',
    accent: '#2563EB',
    scope: 'PCAP / DNS / HTTP / TLS SNI',
    description:
      'Extracts packet conversations, DNS queries, HTTP request paths, and TLS SNI indicators tied strictly to PCAP evidence locators.',
  },
  {
    id: 'memory_agent',
    name: 'Memory Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    adapter: 'memory',
    baseModel: 'Qwen3-8B LoRA',
    accent: '#C026D3',
    scope: 'Volatility 3 · pslist / netscan / cmdline',
    description:
      'Inspects volatile RAM images via Volatility 3 plugins to isolate active processes, sockets, command lines, and injected regions.',
  },
  {
    id: 'disk_agent',
    name: 'Disk Agent (+Email)',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    adapter: 'disk',
    baseModel: 'Qwen3-8B LoRA',
    accent: '#059669',
    scope: 'E01 / $MFT / LNK / Prefetch / EML',
    description:
      'Covers filesystem artifacts via PyTSK3/pyewf, NTFS $SI/$FN timestamps, shortcuts, browser traces, and stored email headers (SPF/DKIM).',
  },
  {
    id: 'logs_agent',
    name: 'Logs Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    adapter: 'logs',
    baseModel: 'Qwen3-8B LoRA',
    accent: '#0891B2',
    scope: 'EVTX / Sysmon / Auth 4624-4688 / RDP',
    description:
      'Parses Windows Event Logs and Sysmon telemetry to establish authenticated sessions, process lifetimes, and service creation events.',
  },
  {
    id: 'registry_agent',
    name: 'Registry Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    adapter: 'registry',
    baseModel: 'Qwen3-8B LoRA',
    accent: '#7C3AED',
    scope: 'SAM / SYSTEM / SOFTWARE / NTUSER / BAM',
    description:
      'Interrogates extracted Windows Registry hives for persistence Run keys, installed services, USB history, and UserAssist execution records.',
  },
  {
    id: 'supervisor',
    name: 'Master Supervisor',
    zone: 'Zone 03 · Pre-SIS Sufficiency Barrier',
    adapter: 'base_cybersecurity',
    baseModel: 'Qwen3-8B LoRA',
    accent: '#8B5CF6',
    scope: 'Pre-SIS Barrier · NOT_IN_SCOPE · SIS Synthesis',
    description:
      'Coordinates bounded batches, verifies run/execution identity, blocks fabrication of unassessed domains, and assembles cross-domain SIS state.',
    isSupervisor: true,
  },
]

export interface ReconStep {
  id: string
  refCode: string
  title: string
  sublabel: string
  zoneTag: string
  epistemicBadge: 'OBSERVED FACT' | 'CORRELATED EVIDENCE' | 'AGENT HYPOTHESIS' | 'UNRESOLVED UNKNOWN'
  badgeTone: 'obs' | 'cor' | 'hyp' | 'unk'
  explanation: string
  sourceAgent: string
}

export const PHISHING_RECON_EVENTS: ReconStep[] = [
  {
    id: 'e-01',
    refCode: 'E-01',
    title: 'Spoofed message received',
    sublabel: 'Zone 01 → Zone 02 · EML headers',
    zoneTag: 'Zone 02 · Disk Agent (Email scope)',
    epistemicBadge: 'OBSERVED FACT',
    badgeTone: 'obs',
    explanation:
      'Authentication-Results on the captured .eml file record SPF=fail and DKIM=fail, directly observed inside working-copy mail headers without inference.',
    sourceAgent: 'Disk Agent (email scope) · eml:headers[0]',
  },
  {
    id: 'e-02',
    refCode: 'E-02',
    title: 'External payload URL extracted',
    sublabel: 'Zone 02 · HTML / text body parse',
    zoneTag: 'Zone 02 · Disk Agent (Email scope)',
    epistemicBadge: 'OBSERVED FACT',
    badgeTone: 'obs',
    explanation:
      'Structured extraction locates an unverified external HTTPS URL embedded inside the message body pointing toward a credential-harvest lure domain.',
    sourceAgent: 'Disk Agent (email scope) · eml:body_urls[0]',
  },
  {
    id: 'e-03',
    refCode: 'E-03',
    title: 'DNS lookup & HTTP request matched',
    sublabel: 'Zone 04 · PCAP cross-domain gate',
    zoneTag: 'Zone 04 · Knowledge Graph & Correlation',
    epistemicBadge: 'CORRELATED EVIDENCE',
    badgeTone: 'cor',
    explanation:
      'Multi-factor URL normalization matches the extracted email URL directly to an HTTP request in the PCAP stream (CAUSAL_DEPENDENCY), while DNS-only queries remain CORRELATIONAL_ASSOCIATION.',
    sourceAgent: 'Network Agent + Correlation Engine · pcap:flow[14]',
  },
  {
    id: 'e-04',
    refCode: 'E-04',
    title: 'Browser launch & shortcut trail',
    sublabel: 'Zone 02 + Zone 04 · LNK / EVTX 4688',
    zoneTag: 'Zone 04 · Host-to-Network Graph',
    epistemicBadge: 'CORRELATED EVIDENCE',
    badgeTone: 'cor',
    explanation:
      'Windows shortcut (.lnk) timestamps and EVTX process creation telemetry line up inside the anchored UTC window; process lineage still requires ProcessGuid verification.',
    sourceAgent: 'Disk Agent + Logs Agent · evtx:4688 + lnk:0',
  },
  {
    id: 'e-05',
    refCode: 'E-05',
    title: 'Were credentials actually submitted?',
    sublabel: 'Zone 03 + Zone 05 · Sufficiency check',
    zoneTag: 'Zone 03 · Master Supervisor Barrier',
    epistemicBadge: 'UNRESOLVED UNKNOWN',
    badgeTone: 'unk',
    explanation:
      'TLS payload body was not captured or decrypted, so Sherlock flags credential exfiltration as UNRESOLVED UNKNOWN rather than filling the gap with speculation.',
    sourceAgent: 'Master Supervisor · Zone 03 Pre-SIS Sufficiency Check',
  },
]

export interface AskPreset {
  id: string
  question: string
  segments: Array<{ text: string; refIdx?: number }>
}

export const ASK_SHERLOCK_PRESETS: AskPreset[] = [
  {
    id: 'q-overview',
    question: 'Explain this case.',
    segments: [
      { text: 'An illustrative phishing investigation starts with a spoofed email failing SPF and DKIM ' },
      { text: 'E-01', refIdx: 0 },
      { text: '. URL parsing extracted a lure link ' },
      { text: 'E-02', refIdx: 1 },
      { text: ', which matches downstream PCAP network flows ' },
      { text: 'E-03', refIdx: 2 },
      { text: ' and host execution telemetry ' },
      { text: 'E-04', refIdx: 3 },
      { text: ', while actual form submission remains unverified ' },
      { text: 'E-05', refIdx: 4 },
      { text: '.' },
    ],
  },
  {
    id: 'q-first',
    question: 'What happened first?',
    segments: [
      { text: 'According to anchored UTC headers (Zone 01 clock provenance), the earliest observed artifact is the incoming spoofed .eml message failing SPF and DKIM checks ' },
      { text: 'E-01', refIdx: 0 },
      { text: ', followed by embedded lure URL extraction ' },
      { text: 'E-02', refIdx: 1 },
      { text: '.' },
    ],
  },
  {
    id: 'q-support',
    question: 'Which evidence supports this link?',
    segments: [
      { text: 'Two independent sources in Zone 04 reinforce the interaction without relying solely on clock proximity: exact URL match between email extraction and PCAP HTTP traffic ' },
      { text: 'E-03', refIdx: 2 },
      { text: ', plus host shortcut and EVTX process launch events ' },
      { text: 'E-04', refIdx: 3 },
      { text: '.' },
    ],
  },
  {
    id: 'q-unresolved',
    question: 'Why is credential submission unresolved?',
    segments: [
      { text: 'Zone 03 Master Supervisor sufficiency checks enforce strict non-fabrication: no TLS plaintext body or HTTP POST capture exists in the sealed vault, so credential compromise remains marked UNRESOLVED UNKNOWN ' },
      { text: 'E-05', refIdx: 4 },
      { text: ' pending investigator review.' },
    ],
  },
]

export const TICKER_ARTIFACTS = [
  'ZONE 01 · AES-256-GCM',
  'PCAP / PCAPNG',
  'EVTX · SYSMON',
  '$MFT · $SI/$FN',
  'LNK · PREFETCH',
  'VOLATILITY 3 · NETSCAN',
  'EML · SPF / DKIM',
  'ZONE 02 · 5 QWEN LORA AGENTS',
  'ZONE 03 · NOT_IN_SCOPE BARRIER',
  'ZONE 04 · NEO4J CYPHER + CHROMADB',
  'ZONE 05 · VERSIONED SIS + XAI',
  'ZONE 06 · SHA-256 TWO-PASS PDF',
]

export const ILLUSTRATIVE_VAULT_ITEMS = [
  {
    id: 'demo-ev-1',
    filename: 'payroll_notice_spoofed.eml',
    detected_type: 'email',
    vault_key_id: 'kek-v1',
    integrity_verified: true,
    is_encrypted_at_rest: true,
    custody_status: 'SEALED',
    sha256: '8f3c7a2d9b6e1f4ac4e9b2d7f8a1c3e9d2b7f6a1c4e9d2b7',
  },
  {
    id: 'demo-ev-2',
    filename: 'edge_capture_vlan12.pcapng',
    detected_type: 'pcap',
    vault_key_id: 'kek-v1',
    integrity_verified: true,
    is_encrypted_at_rest: true,
    custody_status: 'SEALED',
    sha256: '4a91e3c802bf5419d2b7f6a1c4e9d2b7f6a1c4e9d2b78810',
  },
  {
    id: 'demo-ev-3',
    filename: 'workstation04_Security.evtx',
    detected_type: 'eventlog',
    vault_key_id: 'kek-v1',
    integrity_verified: true,
    is_encrypted_at_rest: true,
    custody_status: 'SEALED',
    sha256: 'c701b5d219e84a31f8a1c3e9d2b7f6a1c4e9d2b7f6a1c922',
  },
  {
    id: 'demo-ev-4',
    filename: 'win11_endpoint_NTUSER.DAT',
    detected_type: 'registry',
    vault_key_id: 'kek-v1',
    integrity_verified: true,
    is_encrypted_at_rest: true,
    custody_status: 'SEALED',
    sha256: 'e12d94f7b0a3619c4e9d2b7f6a1c4e9d2b7f6a1c4e9d0144',
  },
  {
    id: 'demo-ev-5',
    filename: 'ram_snapshot_workstation04.vmem',
    detected_type: 'memory',
    vault_key_id: 'kek-v1',
    integrity_verified: true,
    is_encrypted_at_rest: true,
    custody_status: 'SEALED',
    sha256: '9b44f12a88c0732ea1c4e9d2b7f6a1c4e9d2b7f6a1c43b77',
  },
]


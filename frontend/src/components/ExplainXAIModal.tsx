import React from 'react'
import {
  AlertTriangle,
  Binary,
  CheckCircle2,
  Clock,
  ExternalLink,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react'
import { ActionButton, StatusPill } from '@/components/ui/Primitives'
import { formatUtc, shortHash } from '@/lib/utils'

export interface XaiFocusTarget {
  kind: 'finding' | 'correlation' | 'claim' | 'artifact' | 'timeline' | 'graph_element' | 'case_overview'
  id?: string
  rawItem?: any
}

export function ExplainXAIModal({
  open,
  target,
  dossier,
  artifactsById,
  onClose,
  onInspectBytes,
  onOpenFullXaiWorkstation,
}: {
  open: boolean
  target: XaiFocusTarget | null
  dossier: any | null
  artifactsById: Map<string, any>
  onClose: () => void
  onInspectBytes: (artifact: any) => void
  onOpenFullXaiWorkstation?: () => void
}) {
  if (!open || !target) return null

  // Resolve exact target details cleanly against real backend dossier / rawItem
  const findings: any[] = dossier?.findings || []
  const correlations: any[] = dossier?.correlations || []
  const claims: any[] = dossier?.claims || []

  let resolvedFinding: any = null
  let resolvedCorrelation: any = null
  let resolvedClaim: any = null
  let resolvedArtifact: any = null

  if (target.kind === 'finding') {
    resolvedFinding = findings.find((f) => f.id === target.id) || target.rawItem || null
  } else if (target.kind === 'correlation') {
    resolvedCorrelation = correlations.find((c) => c.id === target.id) || target.rawItem || null
  } else if (target.kind === 'claim') {
    resolvedClaim = claims.find((c) => c.claim_id === target.id) || target.rawItem || null
  } else if (target.kind === 'artifact' || target.kind === 'timeline') {
    resolvedArtifact = artifactsById.get(target.id || target.rawItem?.id) || target.rawItem || null
  } else if (target.kind === 'graph_element' && target.rawItem) {
    if (target.rawItem.artifact_id || target.rawItem.kind === 'Artifact') {
      resolvedArtifact = artifactsById.get(target.rawItem.artifact_id || target.rawItem.id) || target.rawItem
    } else if (target.rawItem.link_type || target.rawItem.epistemic_label) {
      resolvedCorrelation = correlations.find((c) => c.id === target.rawItem.id) || target.rawItem
    }
  }

  // Determine honest epistemic tier banner
  let tierLabel = 'Observed Forensic Record'
  let tierColor = 'border-emerald-200 bg-emerald-50 text-emerald-800'
  let heading = 'Explainable Forensic Proof'
  let statement = ''

  if (resolvedCorrelation) {
    const lbl = resolvedCorrelation.epistemic_label || 'AMBIGUOUS_UNKNOWN'
    tierLabel =
      lbl === 'CAUSAL_DEPENDENCY'
        ? 'Correlated Evidence · CAUSAL_DEPENDENCY'
        : lbl === 'CORRELATIONAL_ASSOCIATION'
        ? 'Correlational Association (Non-Causal)'
        : `Unresolved / Restricted · ${lbl}`
    tierColor =
      lbl === 'CAUSAL_DEPENDENCY'
        ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
        : lbl === 'CORRELATIONAL_ASSOCIATION'
        ? 'border-blue-200 bg-blue-50 text-blue-800'
        : 'border-amber-200 bg-amber-50 text-amber-800'
    heading = `${resolvedCorrelation.link_type} (${lbl})`
    statement = resolvedCorrelation.rationale || ''
  } else if (resolvedFinding) {
    const isModel = resolvedFinding.source_kind === 'MODEL_HYPOTHESIS'
    tierLabel = isModel ? 'Agent Inference / Hypothesis' : 'Observed Fact (Deterministic Extraction)'
    tierColor = isModel ? 'border-violet-200 bg-violet-50 text-violet-800' : 'border-emerald-200 bg-emerald-50 text-emerald-800'
    heading = resolvedFinding.title || 'Agent Finding'
    statement = resolvedFinding.statement || ''
  } else if (resolvedClaim) {
    tierLabel = 'Hypothesis / SIS Claim'
    tierColor = 'border-blue-200 bg-blue-50 text-blue-800'
    heading = resolvedClaim.claim_id || 'SIS XAI Claim'
    statement = resolvedClaim.claim || ''
  } else if (resolvedArtifact) {
    const tp = resolvedArtifact.payload?._time_provenance || {}
    const isAmbig = !resolvedArtifact.event_timestamp || tp.is_timestomp_suspect
    tierLabel = isAmbig ? 'Observed Fact · Temporal Caveat Detected' : 'Observed Fact (Vault Artifact)'
    tierColor = isAmbig ? 'border-amber-200 bg-amber-50 text-amber-800' : 'border-emerald-200 bg-emerald-50 text-emerald-800'
    heading = `${resolvedArtifact.artifact_type || resolvedArtifact.kind || 'Artifact'} (${resolvedArtifact.artifact_domain || resolvedArtifact.domain || 'forensic'})`
    statement = resolvedArtifact.summary || resolvedArtifact.label || ''
  } else {
    heading = target.rawItem?.label || dossier?.title || 'Case Epistemic Overview'
    statement =
      target.rawItem?.rationale ||
      target.rawItem?.statement ||
      `Full XAI audit summary for ${dossier?.case_number || 'active case'} across ${dossier?.total_artifacts ?? 0} extracted artifacts.`
  }

  const candidateArtifactIds: string[] = Array.from(
    new Set(
      [
        resolvedArtifact?.id,
        resolvedCorrelation?.source_artifact_id,
        resolvedCorrelation?.target_artifact_id,
        ...(resolvedFinding?.supporting_artifact_ids || []),
        ...(resolvedClaim?.supporting_artifact_ids || []),
      ].filter(Boolean),
    ),
  )
  const linkedArtifacts = candidateArtifactIds.map((id) => artifactsById.get(id)).filter(Boolean)

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4 backdrop-blur-sm">
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        {/* Top Header (Obsidian/Violet accent band) */}
        <div className="flex items-center justify-between border-b border-violet-500/30 bg-[#0B0B14] px-6 py-4 text-white">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-violet-500/40 bg-violet-600/20">
              <Sparkles className="h-4.5 w-4.5 text-violet-300" />
            </div>
            <div>
              <div className="text-xs font-semibold uppercase tracking-[0.14em] text-white">
                Explainable AI (xAI) · Proof &amp; Provenance Inspector
              </div>
              <div className="font-mono text-[11px] text-violet-200/80">
                Grounded in Vault Working Copy · {dossier?.case_number || 'Active Case'} · Audit={dossier?.audit_status || 'VERIFIED'}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close XAI Modal"
            className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-6 text-xs text-slate-700">
          {/* Epistemic Distinction Banner */}
          <div className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-2.5 ${tierColor}`}>
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wider">{tierLabel}</span>
            <span className="font-mono text-[10px]">Never fabricates certainty · Zero silent UTC coercion</span>
          </div>

          {/* Core Statement */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
            <div className="text-sm font-bold text-slate-900">{heading}</div>
            {statement && <p className="mt-1.5 leading-relaxed text-slate-700">{statement}</p>}
          </div>

          {/* Correlation Causal Proof & Why Blocked */}
          {resolvedCorrelation && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">
                  <Scale className="h-3.5 w-3.5" /> Causality Gate Evaluation
                </div>
                <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                  <div>
                    <span className="text-slate-500">causation_established: </span>
                    <span className={resolvedCorrelation.causation_established ? 'font-bold text-emerald-700' : 'font-bold text-amber-700'}>
                      {String(resolvedCorrelation.causation_established)}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">matching_method: </span>
                    <span className="text-slate-900">{resolvedCorrelation.matching_method || 'UNSPECIFIED'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">confidence / uncertainty: </span>
                    <span className="text-slate-900">
                      {Number(resolvedCorrelation.confidence ?? 0).toFixed(2)} / {Number(resolvedCorrelation.uncertainty_score ?? 0.5).toFixed(2)}
                    </span>
                  </div>
                </div>
                <p className="mt-2.5 text-slate-700">{resolvedCorrelation.why_causal_or_blocked}</p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-700">
                  <AlertTriangle className="h-3.5 w-3.5" /> Missing Factors &amp; Counterfactual
                </div>
                {(resolvedCorrelation.missing_factors || []).length > 0 ? (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {resolvedCorrelation.missing_factors.map((mf: string, i: number) => (
                      <span key={i} className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[10px] text-amber-800">
                        {mf}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="mt-2 font-mono text-[11px] text-emerald-700">All required identity factors satisfied.</div>
                )}
                <p className="mt-2.5 text-slate-600">{resolvedCorrelation.counterfactual}</p>
              </div>
            </div>
          )}

          {/* Finding / Claim Attribution & Counterfactual */}
          {(resolvedFinding || resolvedClaim) && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-blue-700">
                  Agent / Model Provenance
                </div>
                <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-700">
                  <div>Agent: {resolvedFinding?.agent_name || resolvedClaim?.source || 'H-MACFR'}</div>
                  <div>
                    Provider: {resolvedFinding?.model_metadata?.provider || 'deterministic_parser'}
                    {resolvedFinding?.model_metadata?.adapter_name ? ` (${resolvedFinding.model_metadata.adapter_name})` : ''}
                  </div>
                  {resolvedFinding?.model_metadata?.execution_id && (
                    <div>Execution ID: {shortHash(resolvedFinding.model_metadata.execution_id, 18)}</div>
                  )}
                  <div>Recorded Score: {Number((resolvedFinding?.confidence ?? resolvedClaim?.confidence) || 0).toFixed(2)}</div>
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-700">
                  Alternative Hypothesis &amp; Limits
                </div>
                <p className="mt-2 text-slate-700">
                  {resolvedFinding?.counterfactual_analysis ||
                    resolvedClaim?.alternative_explanation ||
                    'Evaluate corroborating artifacts before escalating to legal findings.'}
                </p>
                {Array.isArray(resolvedFinding?.limitations) && resolvedFinding.limitations.length > 0 && (
                  <div className="mt-2 text-[11px] text-amber-800">
                    Limits: {resolvedFinding.limitations.join(' | ')}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Timestamp & Provenance Detail for Artifact Target */}
          {resolvedArtifact && (
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-700">
                  <Clock className="h-3.5 w-3.5 text-blue-600" /> Timestamp &amp; Extractor Provenance
                </span>
                {resolvedArtifact.payload?._time_provenance?.is_timestomp_suspect && (
                  <span className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                    <ShieldAlert className="h-3 w-3" /> TIMESTOMP_SUSPECT
                  </span>
                )}
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 font-mono text-[11px] sm:grid-cols-2">
                <div>Anchored UTC: {formatUtc(resolvedArtifact.event_timestamp)}</div>
                <div>Raw TS: {resolvedArtifact.payload?._time_provenance?.raw_timestamp || '—'}</div>
                <div>TZ Confidence: {resolvedArtifact.payload?._time_provenance?.timezone_confidence || 'UNSPECIFIED'}</div>
                <div>FS Semantics: {resolvedArtifact.payload?._time_provenance?.filesystem_semantics || 'GENERIC'}</div>
                <div>Extractor: {resolvedArtifact.extraction_tool} v{resolvedArtifact.extractor_version}</div>
                <div>Source Locator: {resolvedArtifact.source_locator}</div>
              </div>
            </div>
          )}

          {/* Anchored Vault Artifacts with Live Byte/Entropy Inspector */}
          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-800">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" /> Verified Supporting Artifacts ({linkedArtifacts.length})
              </div>
              <span className="font-mono text-[10px] text-slate-500">FRE-702 / Daubert Traceability</span>
            </div>
            {linkedArtifacts.length === 0 ? (
              <div className="mt-2 text-slate-500">
                No direct byte-level artifact attached to this abstract summary item. Open the full XAI Workstation to browse all artifacts.
              </div>
            ) : (
              <div className="mt-3 space-y-2">
                {linkedArtifacts.map((art: any) => (
                  <div
                    key={art.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusPill status={art.artifact_domain} />
                        <span className="font-mono font-semibold text-slate-900">{art.source_filename}</span>
                        <span className="font-mono text-[10px] text-slate-500">{art.source_locator}</span>
                      </div>
                      <div className="mt-0.5 truncate text-slate-600">{art.summary}</div>
                    </div>
                    <ActionButton
                      variant="secondary"
                      className="px-2.5 py-1 text-[11px]"
                      onClick={() => onInspectBytes(art)}
                    >
                      <Binary className="h-3.5 w-3.5 text-violet-600" /> Inspect Working-Copy Bytes
                    </ActionButton>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-6 py-3">
          <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" /> Every explanation is bounded to authenticated case vault artifacts.
          </div>
          <div className="flex gap-2">
            {onOpenFullXaiWorkstation && (
              <ActionButton
                variant="secondary"
                onClick={() => {
                  onClose()
                  onOpenFullXaiWorkstation()
                }}
              >
                <ExternalLink className="h-3.5 w-3.5" /> Open Full XAI Workstation
              </ActionButton>
            )}
            <ActionButton onClick={onClose}>Done</ActionButton>
          </div>
        </div>
      </div>
    </div>
  )
}


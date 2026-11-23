import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatUtc(ts?: string | null): string {
  if (!ts) return '—'
  try {
    return new Date(ts).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
  } catch {
    return ts
  }
}

export function shortHash(hash?: string | null, len = 14): string {
  if (!hash) return '—'
  return hash.length > len ? `${hash.slice(0, len)}…` : hash
}

export function statusColorClasses(status?: string | null): string {
  switch ((status || '').toUpperCase()) {
    case 'COMPLETED':
    case 'APPROVED':
    case 'RESOLVED':
    case 'ACCEPTED':
    case 'INTACT':
    case 'COMPLETE':
    case 'EXACT_UTC':
    case 'CAUSAL_DEPENDENCY':
    case 'OBSERVED_FACT':
    case 'PRESERVED':
    case 'PRESERVED_ENCRYPTED':
    case 'WORKING_COPY_READY':
    case 'SYNCED':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'RUNNING':
    case 'UNDER_REVIEW':
    case 'OFFSET_KNOWN':
    case 'CORRELATIONAL_ASSOCIATION':
    case 'DETERMINISTIC_COMPLETE_MODEL_OFFLINE':
    case 'MODEL_HYPOTHESIS':
      return 'border-blue-200 bg-blue-50 text-blue-700'
    case 'INSUFFICIENT_EVIDENCE':
    case 'NOT_IN_SCOPE':
    case 'DRAFT':
    case 'OPEN':
    case 'PENDING_MIRROR':
    case 'MIRROR_LAGGING_RECOVERABLE':
    case 'RECOVERABLE_TRAILING_CRASH_TAIL':
    case 'DST_AMBIGUOUS':
    case 'AMBIGUOUS_UNKNOWN':
    case 'UNASSESSED_BY_MODEL':
    case 'SKIPPED_BUDGET_CAP':
    case 'BARRIER_INCOMPLETE':
      return 'border-amber-200 bg-amber-50 text-amber-800'
    case 'STALE':
    case 'SUPERSEDED':
    case 'UNSPECIFIED':
    case 'COINCIDENTAL_NOISE':
      return 'border-slate-200 bg-slate-100 text-slate-600'
    case 'FAILED':
    case 'BLOCKED':
    case 'REJECTED':
    case 'TAMPER_DETECTED':
      return 'border-rose-200 bg-rose-50 text-rose-700'
    default:
      return 'border-slate-200 bg-slate-100 text-slate-700'
  }
}

export function darkHudStatusClasses(status?: string | null): string {
  switch ((status || '').toUpperCase()) {
    case 'COMPLETED':
    case 'INTACT':
    case 'CAUSAL_DEPENDENCY':
    case 'EXACT_UTC':
    case 'PRESERVED':
    case 'PRESERVED_ENCRYPTED':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
    case 'CORRELATIONAL_ASSOCIATION':
    case 'RUNNING':
    case 'OFFSET_KNOWN':
      return 'border-violet-400/50 bg-violet-500/20 text-violet-200'
    case 'AMBIGUOUS_UNKNOWN':
    case 'NOT_IN_SCOPE':
    case 'DRAFT':
      return 'border-amber-400/40 bg-amber-500/15 text-amber-200'
    case 'FAILED':
    case 'TAMPER_DETECTED':
      return 'border-rose-500/50 bg-rose-500/20 text-rose-200'
    default:
      return 'border-violet-500/30 bg-[#151525] text-slate-200'
  }
}

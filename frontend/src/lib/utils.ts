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
      return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
    case 'RUNNING':
    case 'UNDER_REVIEW':
      return 'border-[#8B5CF6]/50 bg-[#8B5CF6]/15 text-[#C4B5FD]'
    case 'INSUFFICIENT_EVIDENCE':
    case 'NOT_IN_SCOPE':
    case 'DRAFT':
    case 'OPEN':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-300'
    case 'STALE':
    case 'SUPERSEDED':
      return 'border-zinc-500/40 bg-zinc-500/10 text-zinc-300'
    case 'FAILED':
    case 'BLOCKED':
    case 'REJECTED':
      return 'border-rose-500/50 bg-rose-500/15 text-rose-300'
    default:
      return 'border-[#292936] bg-[#191925] text-[#A1A1AA]'
  }
}


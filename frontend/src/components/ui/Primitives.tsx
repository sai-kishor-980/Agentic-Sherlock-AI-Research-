import React from 'react'
import { cn, statusColorClasses } from '@/lib/utils'

export function Panel({
  children,
  className,
}: {
  children: React.ReactNode
  className?: string
}) {
  return (
    <div className={cn('rounded-xl border border-slate-200 bg-white shadow-sm', className)}>
      {children}
    </div>
  )
}

export function PanelHeader({
  title,
  subtitle,
  right,
}: {
  title: string
  subtitle?: string
  right?: React.ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 bg-slate-50/70 px-5 py-3.5 first:rounded-t-xl">
      <div>
        <h3 className="text-xs font-semibold uppercase tracking-[0.12em] text-slate-900">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-slate-600">{subtitle}</p>}
      </div>
      {right}
    </div>
  )
}

export function StatusPill({ status }: { status?: string | null }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wide',
        statusColorClasses(status),
      )}
    >
      {status || 'UNKNOWN'}
    </span>
  )
}

export function ActionButton({
  children,
  variant = 'primary',
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost'
}) {
  const variants = {
    primary: 'blue-cta-gradient text-white border border-blue-600 shadow-sm',
    secondary: 'bg-white hover:bg-slate-50 text-slate-700 border border-slate-300 shadow-sm',
    danger: 'bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-300',
    ghost: 'bg-transparent hover:bg-slate-100 text-slate-600 hover:text-slate-900 border border-transparent',
  }
  return (
    <button
      {...props}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold tracking-wide transition disabled:cursor-not-allowed disabled:opacity-45',
        variants[variant],
        className,
      )}
    >
      {children}
    </button>
  )
}

export function EmptyNotice({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/80 p-6 text-center">
      <div className="text-xs font-semibold uppercase tracking-widest text-slate-800">{title}</div>
      <div className="mt-1.5 text-xs text-slate-600">{detail}</div>
    </div>
  )
}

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
    <div className={cn('border border-[#292936] bg-[#12121B]', className)}>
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
    <div className="flex items-center justify-between gap-4 border-b border-[#292936] px-4 py-3">
      <div>
        <h3 className="text-xs font-semibold uppercase tracking-[0.12em] text-white">{title}</h3>
        {subtitle && <p className="mt-0.5 text-xs text-[#A1A1AA]">{subtitle}</p>}
      </div>
      {right}
    </div>
  )
}

export function StatusPill({ status }: { status?: string | null }) {
  return (
    <span
      className={cn(
        'inline-flex items-center border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wider',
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
    primary: 'sphere-cta-gradient text-white border border-[#8B5CF6]/60',
    secondary: 'bg-[#191925] hover:bg-[#232334] text-white border border-[#292936]',
    danger: 'bg-rose-950/60 hover:bg-rose-900/70 text-rose-200 border border-rose-500/40',
    ghost: 'bg-transparent hover:bg-[#191925] text-[#A1A1AA] hover:text-white border border-transparent',
  }
  return (
    <button
      {...props}
      className={cn(
        'inline-flex items-center justify-center gap-2 px-3.5 py-2 text-xs font-medium uppercase tracking-wider transition disabled:cursor-not-allowed disabled:opacity-45',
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
    <div className="border border-dashed border-[#292936] bg-[#0B0B10]/70 p-6 text-center">
      <div className="text-xs font-semibold uppercase tracking-widest text-white">{title}</div>
      <div className="mt-1.5 text-xs text-[#A1A1AA]">{detail}</div>
    </div>
  )
}


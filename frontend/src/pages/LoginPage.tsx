import React, { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Lock } from 'lucide-react'
import { api } from '@/lib/api'
import { useAuthStore } from '@/store/authStore'
import { ActionButton } from '@/components/ui/Primitives'

const loginSchema = z.object({
  email: z.string().email('Enter a valid investigator email'),
  password: z.string().min(4, 'Password is required'),
})

type LoginFormValues = z.infer<typeof loginSchema>

export function LoginPage() {
  const navigate = useNavigate()
  const setAuth = useAuthStore((s) => s.setAuth)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
  })

  const onSubmit = async (values: LoginFormValues) => {
    setErrorMsg(null)
    try {
      const res = await api.login(values.email, values.password)
      setAuth(res.access_token, res.user)
      navigate('/app')
    } catch (err: any) {
      setErrorMsg(err?.message || 'Authentication failed')
    }
  }

  return (
    <div className="sphere-grid-bg flex min-h-screen flex-col justify-between bg-[#0B0B10] px-6 py-8">
      <div className="mx-auto flex w-full max-w-5xl items-center justify-between">
        <Link to="/" className="inline-flex items-center gap-2 text-xs uppercase tracking-widest text-[#A1A1AA] hover:text-white">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Overview
        </Link>
        <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#A78BFA]">
          Agentic Sherlock AI · Authenticated Gateway
        </span>
      </div>

      <div className="mx-auto w-full max-w-md border border-[#292936] bg-[#12121B] p-8 violet-underglow">
        <div className="mb-6 flex items-center gap-3 border-b border-[#292936] pb-4">
          <div className="flex h-9 w-9 items-center justify-center border border-[#8B5CF6]/50 bg-[#8B5CF6]/15">
            <Lock className="h-4 w-4 text-[#A78BFA]" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-white">Forensic Workspace Sign In</h1>
            <p className="text-xs text-[#A1A1AA]">Tenant &amp; RBAC enforced investigation console</p>
          </div>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-[11px] font-medium uppercase tracking-wider text-[#A1A1AA]">
              Investigator Email
            </label>
            <input
              type="email"
              placeholder="lead@demo-forensics.local"
              {...register('email')}
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-sm text-white outline-none focus:border-[#8B5CF6]"
            />
            {errors.email && <p className="mt-1 text-xs text-rose-400">{errors.email.message}</p>}
          </div>

          <div>
            <label className="mb-1.5 block text-[11px] font-medium uppercase tracking-wider text-[#A1A1AA]">
              Password
            </label>
            <input
              type="password"
              placeholder="••••••••"
              {...register('password')}
              className="w-full border border-[#292936] bg-[#0B0B10] px-3 py-2 text-sm text-white outline-none focus:border-[#8B5CF6]"
            />
            {errors.password && <p className="mt-1 text-xs text-rose-400">{errors.password.message}</p>}
          </div>

          {errorMsg && (
            <div className="border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-300">
              {errorMsg}
            </div>
          )}

          <ActionButton type="submit" disabled={isSubmitting} className="w-full py-2.5">
            {isSubmitting ? 'Authenticating...' : 'Enter Investigation Workspace'}
          </ActionButton>
        </form>

        <div className="mt-6 border-t border-[#292936] pt-4 text-[11px] text-[#A1A1AA]">
          Authorized tenant investigators &amp; reviewers only. All access attempts are logged to the immutable case audit log.
        </div>
      </div>

      <div className="text-center font-mono text-[11px] text-[#6B6B7B]">
        H-MACFR — From Evidence to Explanation
      </div>
    </div>
  )
}


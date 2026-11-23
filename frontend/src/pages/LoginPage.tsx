import React, { Suspense, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Lock, ShieldCheck } from 'lucide-react'
import { api } from '@/lib/api'
import { useAuthStore } from '@/store/authStore'
import { ActionButton } from '@/components/ui/Primitives'
import sherlock3dImg from '@/assets/sherlock-3d.jpg'

const ThreeHeroCanvas = React.lazy(() =>
  import('@/components/three/ThreeForensicCanvases').then((m) => ({ default: m.ThreeHeroCanvas })),
)

export function LoginPage() {
  const navigate = useNavigate()
  const { setAuth } = useAuthStore()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setIsSubmitting(true)
    try {
      const res = await api.login(email.trim(), password)
      setAuth(res.access_token, res.user)
      navigate('/app')
    } catch (err: any) {
      setErrorMsg(err?.message || 'Authentication rejected by forensic gateway')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="enterprise-grid-bg flex min-h-screen flex-col items-center justify-center bg-[#F8FAFC] px-4 py-10 text-slate-900">
      <div className="w-full max-w-5xl space-y-4">
        <div className="flex items-center justify-between">
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-blue-600"
          >
            <ArrowLeft className="h-3.5 w-3.5 text-blue-600" /> Back to Platform Overview
          </Link>
          <span className="rounded-full border border-slate-200 bg-white px-3 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-600">
            RBAC + JWT token_version Enforced
          </span>
        </div>

        <div className="grid grid-cols-1 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xl lg:grid-cols-12">
          {/* Left Obsidian + Violet 3D Security Core */}
          <div className="bg-[#090912] p-5 text-white lg:col-span-6">
            <Suspense
              fallback={
                <div className="flex h-[360px] items-center justify-center font-mono text-xs text-violet-200">
                  Loading 3D Forensic Enclave...
                </div>
              }
            >
              <ThreeHeroCanvas className="border-none shadow-none" />
            </Suspense>
            <div className="mt-3 flex items-center justify-between border-t border-violet-500/20 pt-3 font-mono text-[10px] text-slate-300">
              <span className="flex items-center gap-1.5">
                <Lock className="h-3 w-3 text-violet-400" /> AES-256-GCM Vault Custody
              </span>
              <span className="text-emerald-300">Audit Chain Active</span>
            </div>
          </div>

          {/* Right Clean Light Enterprise Authentication Form */}
          <div className="flex flex-col justify-center p-8 lg:col-span-6">
            <div className="flex items-center gap-3 border-b border-slate-200 pb-5">
              <img
                src={sherlock3dImg}
                alt="Agentic Sherlock AI 3D Emblem"
                className="h-11 w-11 rounded-xl border border-violet-500/40 bg-[#090B16] object-cover shadow-sm"
              />
              <div>
                <h1 className="font-display text-xl font-bold tracking-tight text-slate-900">
                  Agentic Sherlock AI
                </h1>
                <p className="font-mono text-[11px] text-slate-500">
                  Forensic Investigation Workspace Sign-In
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="mt-6 space-y-4">
              <div>
                <label htmlFor="email" className="mb-1.5 block font-mono text-[11px] font-semibold uppercase text-slate-600">
                  Investigator Email
                </label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="lead@acme-forensics.local"
                  className="w-full rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-blue-500 focus:bg-white"
                />
              </div>

              <div>
                <label htmlFor="password" className="mb-1.5 block font-mono text-[11px] font-semibold uppercase text-slate-600">
                  Passphrase
                </label>
                <input
                  id="password"
                  name="password"
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-blue-500 focus:bg-white"
                />
              </div>

              {errorMsg && (
                <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
                  {errorMsg}
                </div>
              )}

              <ActionButton type="submit" disabled={isSubmitting} className="w-full py-3">
                <ShieldCheck className="h-4 w-4" />
                {isSubmitting ? 'Authenticating...' : 'Enter Investigation Workspace'}
              </ActionButton>
            </form>

            <div className="mt-6 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-[11px] text-slate-600">
              Authorized tenant investigators &amp; reviewers only. Every sign-in and investigation event is
              recorded to the tamper-evident case audit ledger.
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default LoginPage

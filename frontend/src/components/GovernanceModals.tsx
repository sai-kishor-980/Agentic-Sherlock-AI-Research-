import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  KeyRound,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
  X,
} from 'lucide-react'
import { api, CaseRecord, OrganizationRecord, UserProfile } from '@/lib/api'
import { ActionButton, EmptyNotice, Panel, PanelHeader, StatusPill } from '@/components/ui/Primitives'
import { formatUtc, shortHash } from '@/lib/utils'
import { useAuthStore } from '@/store/authStore'

const ROLES = [
  'org_admin',
  'lead_investigator',
  'investigator',
  'reviewer',
  'case_auditor',
  'external_collaborator',
]

export function ManageCaseAccessModal({
  open,
  activeCase,
  currentUser,
  onClose,
}: {
  open: boolean
  activeCase: CaseRecord | null
  currentUser: UserProfile | null
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [targetUserId, setTargetUserId] = useState('')
  const [scope, setScope] = useState('read_only')
  const [canExport, setCanExport] = useState(false)
  const [canChallenge, setCanChallenge] = useState(true)
  const [errMsg, setErrMsg] = useState<string | null>(null)

  const canManage =
    currentUser?.role === 'org_admin' || currentUser?.role === 'lead_investigator'

  const usersQuery = useQuery({
    queryKey: ['gov-users'],
    queryFn: api.listUsers,
    enabled: open,
  })
  const membershipsQuery = useQuery({
    queryKey: ['case-memberships', activeCase?.id],
    queryFn: () => api.listCaseMemberships(activeCase!.id),
    enabled: open && !!activeCase,
  })

  const grantMut = useMutation({
    mutationFn: () =>
      api.grantCaseMembership(activeCase!.id, {
        user_id: targetUserId,
        scope,
        can_export_reports: canExport,
        can_challenge: canChallenge,
      }),
    onSuccess: () => {
      setErrMsg(null)
      setTargetUserId('')
      qc.invalidateQueries({ queryKey: ['case-memberships', activeCase?.id] })
    },
    onError: (e: any) => setErrMsg(e?.message || 'Failed to grant case membership'),
  })

  const revokeMut = useMutation({
    mutationFn: (membershipId: string) => api.revokeCaseMembership(activeCase!.id, membershipId),
    onSuccess: () => {
      setErrMsg(null)
      qc.invalidateQueries({ queryKey: ['case-memberships', activeCase?.id] })
    },
    onError: (e: any) => setErrMsg(e?.message || 'Failed to revoke case membership'),
  })

  if (!open || !activeCase) return null

  const usersMap = new Map<string, UserProfile>((usersQuery.data || []).map((u) => [u.id, u]))
  const eligibleUsers = (usersQuery.data || []).filter((u) => u.role !== 'platform_admin')

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Users className="h-4 w-4 text-blue-600" />
            <div>
              <div className="text-sm font-semibold text-slate-900">Case Access &amp; Collaborator Governance</div>
              <div className="font-mono text-[11px] text-slate-500">
                {activeCase.case_number} · {activeCase.title}
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close access modal"
            className="rounded-lg border border-slate-200 bg-slate-50 p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[75vh] space-y-5 overflow-y-auto p-5">
          {canManage && (
            <form
              className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/80 p-4"
              onSubmit={(e) => {
                e.preventDefault()
                if (targetUserId) grantMut.mutate()
              }}
            >
              <div className="font-mono text-[11px] uppercase tracking-wider text-blue-600">
                Grant Scoped Case Access
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select
                  required
                  value={targetUserId}
                  onChange={(e) => setTargetUserId(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
                >
                  <option value="">Select user...</option>
                  {eligibleUsers.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} ({u.email}) — {u.role}
                    </option>
                  ))}
                </select>
                <select
                  value={scope}
                  onChange={(e) => setScope(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
                >
                  <option value="read_only">Scope: read_only</option>
                  <option value="collaborator">Scope: collaborator</option>
                  <option value="reviewer">Scope: reviewer</option>
                </select>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-slate-700">
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={canChallenge}
                      onChange={(e) => setCanChallenge(e.target.checked)}
                      className="accent-blue-600"
                    />
                    <span>Can Challenge SIS Claims</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={canExport}
                      onChange={(e) => setCanExport(e.target.checked)}
                      className="accent-blue-600"
                    />
                    <span>Can Export Reports</span>
                  </label>
                </div>
                <ActionButton type="submit" disabled={!targetUserId || grantMut.isPending}>
                  <Plus className="h-3.5 w-3.5" /> {grantMut.isPending ? 'Granting...' : 'Grant Access'}
                </ActionButton>
              </div>
            </form>
          )}

          {errMsg && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{errMsg}</div>
          )}

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
            <div className="border-b border-slate-200 bg-slate-50 px-4 py-2.5 font-mono text-[10px] uppercase tracking-wider text-slate-500">
              Explicit Case Memberships ({membershipsQuery.data?.length || 0})
            </div>
            {(membershipsQuery.data || []).length === 0 ? (
              <div className="p-4 text-xs text-slate-500">
                No explicit external/scoped memberships registered on this case yet. Same-organization investigators access via RBAC.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {(membershipsQuery.data || []).map((m: any) => {
                  const u = usersMap.get(m.user_id)
                  const isRevoked = !!m.revoked_at
                  return (
                    <div key={m.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                      <div>
                        <div className="font-medium text-slate-900">
                          {u ? `${u.full_name} (${u.email})` : `User ${shortHash(m.user_id, 12)}`}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-500">
                          <span className="rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-blue-700">
                            scope={m.scope}
                          </span>
                          <span>export={String(m.can_export_reports)}</span>
                          <span>challenge={String(m.can_challenge)}</span>
                          {isRevoked && (
                            <span className="text-rose-600">revoked {formatUtc(m.revoked_at)}</span>
                          )}
                        </div>
                      </div>
                      {!isRevoked && canManage ? (
                        <ActionButton
                          variant="danger"
                          disabled={revokeMut.isPending}
                          onClick={() => revokeMut.mutate(m.id)}
                        >
                          Revoke
                        </ActionButton>
                      ) : (
                        <StatusPill status={isRevoked ? 'FAILED' : 'COMPLETED'} />
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

export function UserProfileModal({
  open,
  user,
  onClose,
}: {
  open: boolean
  user: UserProfile | null
  onClose: () => void
}) {
  const { setAuth, logout } = useAuthStore()
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [errMsg, setErrMsg] = useState<string | null>(null)

  const changePwMut = useMutation({
    mutationFn: () => api.changePassword(currentPw, newPw),
    onSuccess: (res) => {
      setErrMsg(null)
      setAuth(res.access_token, res.user)
      setCurrentPw('')
      setNewPw('')
      setStatusMsg(`Password updated cleanly. Token version bumped to v${res.user.token_version ?? '?'}; prior JWTs invalidated.`)
    },
    onError: (e: any) => {
      setStatusMsg(null)
      setErrMsg(e?.message || 'Password update failed')
    },
  })

  const logoutAllMut = useMutation({
    mutationFn: api.logoutAll,
    onSuccess: () => {
      logout()
      onClose()
    },
    onError: (e: any) => setErrMsg(e?.message || 'Session revocation failed'),
  })

  if (!open || !user) return null

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 backdrop-blur-sm">
      <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <UserCheck className="h-4 w-4 text-blue-600" />
            <div>
              <div className="text-sm font-semibold text-slate-900">Investigator Identity &amp; Session Security</div>
              <div className="font-mono text-[11px] text-slate-500">{user.email}</div>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close profile modal"
            className="rounded-lg border border-slate-200 bg-slate-50 p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-5 p-5 text-xs">
          <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 font-mono">
            <div>
              <div className="text-[10px] uppercase text-slate-500">Role</div>
              <div className="mt-1 font-semibold text-slate-900">{user.role}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">JWT Token Version</div>
              <div className="mt-1 font-semibold text-blue-600">v{user.token_version ?? 1}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">Organization ID</div>
              <div className="mt-1 text-slate-700">{shortHash(user.organization_id, 18)}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-500">MFA / Auth</div>
              <div className="mt-1 text-slate-700">
                {user.auth_provider || 'local'} · mfa={String(!!user.mfa_enabled)}
              </div>
            </div>
          </div>

          <form
            className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4"
            onSubmit={(e) => {
              e.preventDefault()
              changePwMut.mutate()
            }}
          >
            <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-blue-600">
              <KeyRound className="h-3.5 w-3.5" /> Change Password &amp; Rotate JWT Generation
            </div>
            <input
              type="password"
              required
              value={currentPw}
              onChange={(e) => setCurrentPw(e.target.value)}
              placeholder="Current password"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <input
              type="password"
              required
              minLength={8}
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              placeholder="New password (min 8 chars)"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            {statusMsg && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-800">{statusMsg}</div>
            )}
            {errMsg && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">{errMsg}</div>
            )}
            <ActionButton type="submit" disabled={changePwMut.isPending} className="w-full">
              {changePwMut.isPending ? 'Updating...' : 'Update Password'}
            </ActionButton>
          </form>

          <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4">
            <div>
              <div className="font-semibold text-rose-800">Emergency Global Session Revocation</div>
              <div className="mt-0.5 text-[11px] text-rose-700/80">
                Increments server-side `token_version` and immediately invalidates all issued bearer tokens across all devices.
              </div>
            </div>
            <ActionButton variant="danger" disabled={logoutAllMut.isPending} onClick={() => logoutAllMut.mutate()}>
              <LogOut className="h-3.5 w-3.5" /> Revoke All
            </ActionButton>
          </div>
        </div>
      </div>
    </div>
  )
}

export function GovernanceAdminTab({ currentUser }: { currentUser: UserProfile | null }) {
  const qc = useQueryClient()
  const isOrgAdmin = currentUser?.role === 'org_admin' || currentUser?.role === 'platform_admin'
  const isPlatformAdmin = currentUser?.role === 'platform_admin'

  const [newUserEmail, setNewUserEmail] = useState('')
  const [newUserName, setNewUserName] = useState('')
  const [newUserPw, setNewUserPw] = useState('')
  const [newUserRole, setNewUserRole] = useState('investigator')
  const [newOrgName, setNewOrgName] = useState('')
  const [newOrgSlug, setNewOrgSlug] = useState('')
  const [targetKekId, setTargetKekId] = useState('')
  const [govMsg, setGovMsg] = useState<string | null>(null)
  const [govErr, setGovErr] = useState<string | null>(null)

  const orgsQuery = useQuery({
    queryKey: ['gov-orgs'],
    queryFn: api.listOrganizations,
    enabled: !!currentUser,
  })
  const usersQuery = useQuery({
    queryKey: ['gov-users'],
    queryFn: api.listUsers,
    enabled: !!currentUser,
  })
  const vaultQuery = useQuery({
    queryKey: ['vault-status'],
    queryFn: api.getVaultStatus,
    enabled: !!currentUser,
  })
  const auditVerifyQuery = useQuery({
    queryKey: ['audit-verify'],
    queryFn: api.verifyAuditLedger,
    enabled: !!currentUser,
  })
  const orgAuditQuery = useQuery({
    queryKey: ['org-audit'],
    queryFn: api.getOrganizationAudit,
    enabled: !!currentUser,
  })

  const updateOrgMut = useMutation({
    mutationFn: (vars: { orgId: string; payload: { sso_enforced?: boolean; mfa_required?: boolean; is_active?: boolean } }) =>
      api.updateOrganization(vars.orgId, vars.payload),
    onSuccess: () => {
      setGovErr(null)
      setGovMsg('Organization policy updated.')
      qc.invalidateQueries({ queryKey: ['gov-orgs'] })
      qc.invalidateQueries({ queryKey: ['audit-verify'] })
      qc.invalidateQueries({ queryKey: ['org-audit'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Failed to update organization'),
  })

  const createOrgMut = useMutation({
    mutationFn: () =>
      api.createOrganization({ name: newOrgName, slug: newOrgSlug, sso_enforced: false, mfa_required: false }),
    onSuccess: () => {
      setGovErr(null)
      setNewOrgName('')
      setNewOrgSlug('')
      setGovMsg('Organization tenant created.')
      qc.invalidateQueries({ queryKey: ['gov-orgs'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Failed to create organization'),
  })

  const createUserMut = useMutation({
    mutationFn: () =>
      api.createUser({
        organization_id: currentUser!.organization_id,
        email: newUserEmail,
        full_name: newUserName,
        password: newUserPw,
        role: newUserRole,
      }),
    onSuccess: () => {
      setGovErr(null)
      setNewUserEmail('')
      setNewUserName('')
      setNewUserPw('')
      setGovMsg('User provisioned cleanly.')
      qc.invalidateQueries({ queryKey: ['gov-users'] })
      qc.invalidateQueries({ queryKey: ['org-audit'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Failed to provision user'),
  })

  const updateUserMut = useMutation({
    mutationFn: (vars: { userId: string; payload: { role?: string; is_active?: boolean; mfa_enabled?: boolean } }) =>
      api.updateUser(vars.userId, vars.payload),
    onSuccess: (u) => {
      setGovErr(null)
      setGovMsg(`Updated user ${u.email}; JWT token_version is now v${u.token_version ?? '?'}.`)
      qc.invalidateQueries({ queryKey: ['gov-users'] })
      qc.invalidateQueries({ queryKey: ['org-audit'] })
      qc.invalidateQueries({ queryKey: ['audit-verify'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Failed to update user'),
  })

  const rotateKekMut = useMutation({
    mutationFn: () => api.rotateVaultKey(targetKekId || undefined),
    onSuccess: (res: any) => {
      setGovErr(null)
      setGovMsg(`KEK rotation completed: ${JSON.stringify(res)}`)
      qc.invalidateQueries({ queryKey: ['vault-status'] })
      qc.invalidateQueries({ queryKey: ['org-audit'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Vault KEK rotation failed'),
  })

  const reconcileMut = useMutation({
    mutationFn: api.reconcileAuditMirror,
    onSuccess: (res: any) => {
      setGovErr(null)
      setGovMsg(`Audit mirror reconciliation completed: ${res?.status || JSON.stringify(res)}`)
      qc.invalidateQueries({ queryKey: ['audit-verify'] })
      qc.invalidateQueries({ queryKey: ['org-audit'] })
    },
    onError: (e: any) => setGovErr(e?.message || 'Audit mirror reconciliation failed'),
  })

  if (!currentUser) {
    return <EmptyNotice title="Not Signed In" detail="Authenticate to inspect governance and ledger telemetry." />
  }

  const verify = auditVerifyQuery.data
  const vault = vaultQuery.data
  const isTampered = verify?.status === 'TAMPER_DETECTED'

  return (
    <div className="space-y-6">
      {govMsg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800">{govMsg}</div>
      )}
      {govErr && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">{govErr}</div>
      )}

      {/* Row 1: Cryptographic Audit Integrity & Vault Key Management */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel>
          <PanelHeader
            title="Tamper-Evident Audit Ledger Verification"
            subtitle="Per-org SHA-256 hash chain + HMAC-SHA256 + secondary JSONL cross-check"
            right={
              <ActionButton variant="secondary" onClick={() => auditVerifyQuery.refetch()}>
                <RefreshCw className="h-3 w-3" /> Verify Now
              </ActionButton>
            }
          />
          {verify ? (
            <div className="space-y-3 p-4 text-xs">
              <div
                className={`flex items-center justify-between rounded-lg border px-3 py-2.5 ${
                  isTampered
                    ? 'border-rose-200 bg-rose-50 text-rose-800'
                    : verify.status === 'INTACT'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                    : 'border-amber-200 bg-amber-50 text-amber-800'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold">
                  {isTampered ? <ShieldAlert className="h-4 w-4 text-rose-600" /> : <ShieldCheck className="h-4 w-4" />}
                  <span>Ledger Status: {verify.status}</span>
                </div>
                <StatusPill status={verify.status} />
              </div>

              <div className="grid grid-cols-2 gap-2 font-mono text-[11px] sm:grid-cols-4">
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">DB Rows</div>
                  <div className="mt-0.5 text-sm font-semibold text-slate-900">{verify.db_row_count}</div>
                </div>
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">JSONL Rows</div>
                  <div className="mt-0.5 text-sm font-semibold text-slate-900">{verify.jsonl_row_count}</div>
                </div>
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">Pending Mirror</div>
                  <div className="mt-0.5 text-sm font-semibold text-slate-900">{verify.pending_mirror_count}</div>
                </div>
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">Mismatches</div>
                  <div className={`mt-0.5 text-sm font-semibold ${verify.mismatch_count > 0 ? 'text-rose-600' : 'text-emerald-600'}`}>
                    {verify.mismatch_count}
                  </div>
                </div>
              </div>

              {verify.mirror_note && <div className="text-[11px] text-slate-600">{verify.mirror_note}</div>}

              {Array.isArray(verify.recovery_instructions) && verify.recovery_instructions.length > 0 && (
                <div className="space-y-1 rounded-lg border border-amber-200 bg-amber-50 p-3 text-[11px] text-amber-900">
                  {verify.recovery_instructions.map((line: string) => (
                    <div key={line}>{line}</div>
                  ))}
                </div>
              )}

              {isOrgAdmin &&
                (verify.status === 'MIRROR_LAGGING_RECOVERABLE' ||
                  verify.status === 'RECOVERABLE_TRAILING_CRASH_TAIL') && (
                  <ActionButton onClick={() => reconcileMut.mutate()} disabled={reconcileMut.isPending}>
                    Reconcile Trailing Mirror
                  </ActionButton>
                )}
            </div>
          ) : (
            <div className="p-4 text-xs text-slate-500">Verifying audit chain...</div>
          )}
        </Panel>

        <Panel>
          <PanelHeader
            title="AES-256-GCM Vault & Key Rotation Status"
            subtitle="Envelope KEK/DEK status (key material never returned over API)"
            right={
              <ActionButton variant="secondary" onClick={() => vaultQuery.refetch()}>
                <RefreshCw className="h-3 w-3" /> Refresh
              </ActionButton>
            }
          />
          {vault ? (
            <div className="space-y-3 p-4 text-xs">
              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">Environment / Encryption</div>
                  <div className="mt-0.5 font-semibold text-slate-900">
                    {vault.app_env} · enabled={String(vault.encryption_enabled)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
                  <div className="text-[10px] text-slate-500">Active KEK ID</div>
                  <div className="mt-0.5 font-semibold text-blue-600">{vault.active_key_id || 'disabled'}</div>
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-700">
                Loaded Key IDs: {(vault.loaded_key_ids || []).join(', ') || 'None (opt-in plaintext dev/CI mode)'}
              </div>
              {vault.configuration_error && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-rose-800">
                  Config Error: {vault.configuration_error}
                </div>
              )}
              {isOrgAdmin && vault.encryption_enabled && (
                <div className="flex gap-2 pt-1">
                  <input
                    value={targetKekId}
                    onChange={(e) => setTargetKekId(e.target.value)}
                    placeholder="Target key_id (optional; defaults to active key)"
                    className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
                  />
                  <ActionButton onClick={() => rotateKekMut.mutate()} disabled={rotateKekMut.isPending}>
                    <Lock className="h-3.5 w-3.5" /> {rotateKekMut.isPending ? 'Rotating...' : 'Rotate DEKs'}
                  </ActionButton>
                </div>
              )}
            </div>
          ) : (
            <div className="p-4 text-xs text-slate-500">Loading vault status or restricted to Admin/Auditor roles...</div>
          )}
        </Panel>
      </div>

      {/* Row 2: Organizations & Security Policy */}
      <Panel>
        <PanelHeader
          title="Tenant Organizations"
          subtitle="Organization-level SSO enforcement, MFA policy, and active isolation status"
        />
        <div className="divide-y divide-slate-200">
          {(orgsQuery.data || []).map((org: OrganizationRecord) => (
            <div key={org.id} className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 text-xs">
              <div>
                <div className="font-semibold text-slate-900">
                  {org.name} <span className="ml-2 font-mono text-[11px] text-blue-600">({org.slug})</span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-slate-500">id={org.id}</div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-1.5 text-[11px] text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isOrgAdmin || updateOrgMut.isPending}
                    checked={org.mfa_required}
                    onChange={(e) => updateOrgMut.mutate({ orgId: org.id, payload: { mfa_required: e.target.checked } })}
                    className="accent-blue-600"
                  />
                  MFA Required
                </label>
                <label className="flex items-center gap-1.5 text-[11px] text-slate-700">
                  <input
                    type="checkbox"
                    disabled={!isOrgAdmin || updateOrgMut.isPending}
                    checked={org.sso_enforced}
                    onChange={(e) => updateOrgMut.mutate({ orgId: org.id, payload: { sso_enforced: e.target.checked } })}
                    className="accent-blue-600"
                  />
                  SSO Enforced
                </label>
                <StatusPill status={org.is_active ? 'COMPLETED' : 'FAILED'} />
              </div>
            </div>
          ))}
        </div>
        {isPlatformAdmin && (
          <form
            className="flex flex-wrap gap-2 border-t border-slate-200 bg-slate-50 p-4"
            onSubmit={(e) => {
              e.preventDefault()
              createOrgMut.mutate()
            }}
          >
            <input
              required
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder="New Organization Name"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <input
              required
              value={newOrgSlug}
              onChange={(e) => setNewOrgSlug(e.target.value)}
              placeholder="slug (lowercase-dashes)"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <ActionButton type="submit" disabled={createOrgMut.isPending}>
              <Plus className="h-3.5 w-3.5" /> Add Tenant Org
            </ActionButton>
          </form>
        )}
      </Panel>

      {/* Row 3: Users & RBAC Matrix */}
      <Panel>
        <PanelHeader
          title="Tenant Users & RBAC Role Assignment"
          subtitle="Role or active-state updates automatically increment server token_version and revoke old JWTs"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-mono text-[10px] uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Name / Email</th>
                <th className="px-4 py-2.5">Role</th>
                <th className="px-4 py-2.5">Token Ver</th>
                <th className="px-4 py-2.5">MFA</th>
                <th className="px-4 py-2.5">Active</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {(usersQuery.data || []).map((u) => (
                <tr key={u.id} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-900">{u.full_name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{u.email}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    {isOrgAdmin && u.role !== 'platform_admin' && u.id !== currentUser.id ? (
                      <select
                        value={u.role}
                        onChange={(e) => updateUserMut.mutate({ userId: u.id, payload: { role: e.target.value } })}
                        className="rounded-lg border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-blue-700 outline-none focus:border-blue-500"
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <span className="font-mono text-[11px] text-blue-700">{u.role}</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">v{u.token_version ?? 1}</td>
                  <td className="px-4 py-2.5">
                    <input
                      type="checkbox"
                      disabled={!isOrgAdmin || u.role === 'platform_admin'}
                      checked={!!u.mfa_enabled}
                      onChange={(e) => updateUserMut.mutate({ userId: u.id, payload: { mfa_enabled: e.target.checked } })}
                      className="accent-blue-600"
                    />
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      disabled={!isOrgAdmin || u.role === 'platform_admin' || u.id === currentUser.id}
                      onClick={() => updateUserMut.mutate({ userId: u.id, payload: { is_active: !u.is_active } })}
                      className="disabled:opacity-60"
                    >
                      <StatusPill status={u.is_active ? 'COMPLETED' : 'FAILED'} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {isOrgAdmin && (
          <form
            className="grid grid-cols-1 gap-2 border-t border-slate-200 bg-slate-50 p-4 sm:grid-cols-5"
            onSubmit={(e) => {
              e.preventDefault()
              createUserMut.mutate()
            }}
          >
            <input
              required
              value={newUserName}
              onChange={(e) => setNewUserName(e.target.value)}
              placeholder="Full Name"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <input
              required
              type="email"
              value={newUserEmail}
              onChange={(e) => setNewUserEmail(e.target.value)}
              placeholder="Email"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <input
              required
              type="password"
              minLength={8}
              value={newUserPw}
              onChange={(e) => setNewUserPw(e.target.value)}
              placeholder="Password (8+ chars)"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 outline-none focus:border-blue-500"
            />
            <select
              value={newUserRole}
              onChange={(e) => setNewUserRole(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-blue-500"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <ActionButton type="submit" disabled={createUserMut.isPending}>
              <Plus className="h-3.5 w-3.5" /> Provision User
            </ActionButton>
          </form>
        )}
      </Panel>

      {/* Row 4: Organization Audit Feed */}
      <Panel>
        <PanelHeader
          title="Organization Cryptographic Audit Feed"
          subtitle="Chained sequence_number + row_hash across auth, vault, and governance mutations"
        />
        <div className="max-h-72 overflow-y-auto divide-y divide-slate-200">
          {(orgAuditQuery.data || []).length === 0 ? (
            <div className="p-4 text-xs text-slate-500">No organization-level audit entries visible for your role.</div>
          ) : (
            (orgAuditQuery.data || []).map((a: any) => (
              <div key={a.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[10px] text-blue-600">#{a.sequence_number ?? '?'}</span>
                  <span className="font-mono font-medium text-slate-900">{a.action}</span>
                  <span className="text-slate-500">by {a.actor_role}</span>
                  <span className="font-mono text-[10px] text-slate-400">{shortHash(a.row_hash, 12)}</span>
                </div>
                <div className="flex items-center gap-2">
                  <StatusPill status={a.ledger_sync_state || a.outcome} />
                  <StatusPill status={a.outcome} />
                  <span className="font-mono text-[10px] text-slate-400">{formatUtc(a.created_at)}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </Panel>
    </div>
  )
}


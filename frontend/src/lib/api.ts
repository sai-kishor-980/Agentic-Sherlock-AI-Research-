import { useAuthStore } from '@/store/authStore'

export const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1'

export class ApiError extends Error {
  status: number
  detailObj?: any
  constructor(status: number, message: string, detailObj?: any) {
    super(message)
    this.status = status
    this.detailObj = detailObj
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = useAuthStore.getState().token
  const headers = new Headers(init.headers)
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  if (!(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers })
  if (!res.ok) {
    let msg = res.statusText
    let detailObj: any = undefined
    const rawText = await res.text()
    try {
      const data = JSON.parse(rawText)
      detailObj = data.detail ?? data
      msg =
        typeof data.detail === 'string'
          ? data.detail
          : data.detail?.message || JSON.stringify(data.detail || data)
    } catch {
      msg =
        rawText.trim() ||
        (res.status >= 500
          ? 'Backend API server unavailable on 127.0.0.1:8000 (or returned an empty HTTP 500 response). Ensure uvicorn app.main:app --port 8000 is running.'
          : res.statusText)
    }
    if (res.status === 401) {
      useAuthStore.getState().logout()
    }
    throw new ApiError(res.status, msg || `HTTP ${res.status}`, detailObj)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export interface UserProfile {
  id: string
  organization_id: string
  email: string
  full_name: string
  role: string
  is_active: boolean
  auth_provider?: string
  mfa_enabled?: boolean
  token_version?: number
}

export interface OrganizationRecord {
  id: string
  name: string
  slug: string
  is_active: boolean
  sso_enforced: boolean
  mfa_required: boolean
  created_at: string
}

export interface CaseRecord {
  id: string
  organization_id: string
  case_number: string
  title: string
  description: string
  scenario_type: string
  status: string
  vault_locked?: boolean
  vault_locked_at?: string | null
  vault_locked_by_id?: string | null
  vault_unlock_reason?: string | null
  identified_scenario_confidence?: number | null
  scenario_identification_rationale?: string | null
  selected_inference_provider: string
  created_by_id: string
  created_at: string
  updated_at: string
}

export interface PortfolioStatsRecord {
  total_cases: number
  open_cases: number
  vault_locked_cases: number
  identified_scenario_cases: number
  unidentified_scenario_cases: number
  total_evidence_items: number
  total_reports_generated: number
}

export interface NotebookMetadata {
  id: string
  title: string
  filename: string
  tunnel: string
  description: string
  available: boolean
}

export interface EvidenceRecord {
  id: string
  organization_id?: string
  case_id: string
  evidence_uid: string
  filename: string
  source_kind: string
  declared_type: string | null
  detected_type: string
  file_size_bytes: number
  sha256: string
  additional_hashes?: Record<string, string>
  is_encrypted_at_rest?: boolean
  vault_key_id?: string | null
  ciphertext_sha256?: string | null
  custody_status: string
  integrity_verified: boolean
  examination_authorized: boolean
  remote_transfer_authorized: boolean
  registered_at: string
}

export const api = {
  health: () => request<{ status: string; app: string }>('/health'),
  login: (email: string, password: string) =>
    request<{ access_token: string; user: UserProfile }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  me: () => request<UserProfile>('/auth/me'),
  logoutAll: () => request<{ revoked: boolean; user_id: string; token_version: number }>('/auth/logout-all', { method: 'POST' }),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ access_token: string; user: UserProfile }>('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),

  listOrganizations: () => request<OrganizationRecord[]>('/auth/organizations'),
  createOrganization: (payload: { name: string; slug: string; sso_enforced?: boolean; mfa_required?: boolean }) =>
    request<OrganizationRecord>('/auth/organizations', { method: 'POST', body: JSON.stringify(payload) }),
  updateOrganization: (orgId: string, payload: { name?: string; sso_enforced?: boolean; mfa_required?: boolean; is_active?: boolean }) =>
    request<OrganizationRecord>(`/auth/organizations/${orgId}`, { method: 'PATCH', body: JSON.stringify(payload) }),

  listUsers: () => request<UserProfile[]>('/auth/users'),
  createUser: (payload: {
    organization_id: string
    email: string
    full_name: string
    password: string
    role: string
    mfa_enabled?: boolean
  }) => request<UserProfile>('/auth/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUser: (userId: string, payload: { full_name?: string; role?: string; is_active?: boolean; mfa_enabled?: boolean }) =>
    request<UserProfile>(`/auth/users/${userId}`, { method: 'PATCH', body: JSON.stringify(payload) }),

  listCases: () => request<CaseRecord[]>('/cases'),
  getCaseStats: () => request<PortfolioStatsRecord>('/cases/stats'),
  createCase: (payload: {
    case_number: string
    title: string
    description?: string
    scenario_type?: string
    selected_inference_provider?: string
  }) =>
    request<CaseRecord>('/cases', {
      method: 'POST',
      body: JSON.stringify({
        case_number: payload.case_number,
        title: payload.title,
        description: payload.description ?? '',
        scenario_type: payload.scenario_type || 'unidentified',
        selected_inference_provider: payload.selected_inference_provider || 'local_gpu',
      }),
    }),
  lockCaseVault: (
    caseId: string,
    payload: { authorize_examination?: boolean; authorize_remote_transfer?: boolean; notes?: string } = {},
  ) =>
    request<CaseRecord>(`/cases/${caseId}/lock-vault`, {
      method: 'POST',
      body: JSON.stringify({
        authorize_examination: payload.authorize_examination ?? true,
        authorize_remote_transfer: payload.authorize_remote_transfer ?? false,
        notes: payload.notes ?? 'Evidence vault sealed for full H-MACFR investigation.',
      }),
    }),
  unlockCaseVault: (caseId: string, reason: string) =>
    request<CaseRecord>(`/cases/${caseId}/unlock-vault`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  updateCaseProvider: (caseId: string, provider: string) =>
    request<CaseRecord>(`/cases/${caseId}/inference-provider`, {
      method: 'PATCH',
      body: JSON.stringify({ selected_inference_provider: provider }),
    }),
  listCaseMemberships: (caseId: string) => request<any[]>(`/cases/${caseId}/memberships`),
  grantCaseMembership: (
    caseId: string,
    payload: { user_id: string; scope: string; can_export_reports: boolean; can_challenge: boolean; expires_at?: string | null },
  ) =>
    request<any>(`/cases/${caseId}/memberships`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeCaseMembership: (caseId: string, membershipId: string) =>
    request<any>(`/cases/${caseId}/memberships/${membershipId}/revoke`, { method: 'POST' }),

  listEvidence: (caseId: string) => request<EvidenceRecord[]>(`/cases/${caseId}/evidence`),
  uploadEvidence: (caseId: string, file: File, declaredType?: string) => {
    const fd = new FormData()
    fd.append('file', file)
    if (declaredType) fd.append('declared_type', declaredType)
    return request<EvidenceRecord>(`/cases/${caseId}/evidence/upload`, {
      method: 'POST',
      body: fd,
    })
  },
  verifyEvidence: (caseId: string, evidenceId: string) =>
    request<any>(`/cases/${caseId}/evidence/${evidenceId}/verify`, { method: 'POST' }),
  authorizeEvidence: (
    caseId: string,
    evidenceId: string,
    payload: { examination_authorized: boolean; remote_transfer_authorized: boolean; notes: string },
  ) =>
    request<EvidenceRecord>(`/cases/${caseId}/evidence/${evidenceId}/authorize`, {
      method: 'POST',
      body: JSON.stringify({
        examination_authorized: payload.examination_authorized,
        remote_transfer_authorized: payload.remote_transfer_authorized,
        authorization_notes: payload.notes,
      }),
    }),
  listCustodyEvents: (caseId: string, evidenceId: string) =>
    request<any[]>(`/cases/${caseId}/evidence/${evidenceId}/custody`),

  getVaultStatus: () => request<any>('/vault/status'),
  rotateVaultKey: (targetKeyId?: string) =>
    request<any>('/vault/rotate-key', {
      method: 'POST',
      body: JSON.stringify({ target_key_id: targetKeyId || null }),
    }),

  getProviders: () => request<{ providers: any[] }>('/inference/providers'),
  listInferenceNotebooks: () => request<{ notebooks: NotebookMetadata[] }>('/inference/notebooks'),
  downloadInferenceNotebook: async (target: string, filename?: string) => {
    const token = useAuthStore.getState().token
    const res = await fetch(`${API_BASE}/inference/notebooks/${encodeURIComponent(target)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) {
      const txt = await res.text()
      throw new ApiError(res.status, txt || `Failed to download ${target} notebook`)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename || `Agentic_Sherlock_${target}_Bridge.ipynb`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  },
  configureRemoteInference: (payload: { provider: string; base_url: string; api_key: string }) =>
    request<any>('/inference/remote-config', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runExtraction: (caseId: string) => request<any>(`/cases/${caseId}/extract`, { method: 'POST' }),
  runPipeline: (
    caseId: string,
    payload: {
      provider?: string
      run_agents?: boolean
      run_correlation?: boolean
      run_graph?: boolean
      run_rag?: boolean
      update_sis?: boolean
      exhaustive_batches?: boolean
      require_vault_lock?: boolean
    },
  ) =>
    request<any>(`/cases/${caseId}/pipeline/run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listJobs: (caseId: string) => request<any[]>(`/cases/${caseId}/jobs`),
  listArtifacts: (caseId: string, domain?: string) =>
    request<any[]>(`/cases/${caseId}/artifacts${domain ? `?domain=${encodeURIComponent(domain)}` : ''}`),
  inspectArtifactBytes: (caseId: string, artifactId: string, offset?: number, length = 256) => {
    const q = new URLSearchParams({ length: String(length) })
    if (offset !== undefined) q.set('offset', String(offset))
    return request<any>(`/cases/${caseId}/artifacts/${artifactId}/inspect-bytes?${q.toString()}`)
  },
  listAgents: (caseId: string) => request<any[]>(`/cases/${caseId}/agents`),
  listCorrelations: (caseId: string) => request<any[]>(`/cases/${caseId}/correlations`),
  getXaiDossier: (caseId: string) => request<any>(`/cases/${caseId}/xai/dossier`),
  getGraph: (caseId: string) => request<any>(`/cases/${caseId}/graph`),
  exportGraphCypher: (caseId: string) => request<any>(`/cases/${caseId}/graph/cypher`),
  queryAssistant: (
    caseId: string,
    question: string,
    conversationHistory?: { role: string; content: string }[],
    allowLlm = true,
  ) =>
    request<any>(`/cases/${caseId}/assistant/query`, {
      method: 'POST',
      body: JSON.stringify({
        question,
        conversation_history: conversationHistory || [],
        allow_llm: allowLlm,
      }),
    }),
  listSis: (caseId: string) => request<any[]>(`/cases/${caseId}/sis`),
  buildSis: (caseId: string, summary = 'Investigator rebuild') =>
    request<any>(`/cases/${caseId}/sis/build?change_summary=${encodeURIComponent(summary)}`, { method: 'POST' }),
  diffSis: (caseId: string, vA: number, vB: number) =>
    request<any>(`/cases/${caseId}/sis/diff?from_version=${vA}&to_version=${vB}`),
  submitSisReview: (caseId: string, sisId: string) =>
    request<any>(`/cases/${caseId}/sis/${sisId}/submit-review`, { method: 'POST' }),
  approveSis: (caseId: string, sisVersionId: string, forcePartial = false) =>
    request<any>(`/cases/${caseId}/sis/approve`, {
      method: 'POST',
      body: JSON.stringify({
        sis_version_id: sisVersionId,
        approval_notes: 'Approved via console',
        force_partial: forcePartial,
      }),
    }),
  listChallenges: (caseId: string) => request<any[]>(`/cases/${caseId}/challenges`),
  createChallenge: (
    caseId: string,
    payload: { sis_version_id: string; target_claim_id: string; challenge_reason: string; alternative_hypothesis?: string },
  ) =>
    request<any>(`/cases/${caseId}/challenges`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  resolveChallenge: (
    caseId: string,
    challengeId: string,
    payload: { status: string; resolution_notes: string },
  ) =>
    request<any>(`/cases/${caseId}/challenges/${challengeId}/resolve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listReports: (caseId: string) => request<any[]>(`/cases/${caseId}/reports`),
  generateReport: (caseId: string, sisVersionId?: string) =>
    request<any>(`/cases/${caseId}/reports/generate`, {
      method: 'POST',
      body: JSON.stringify({ sis_version_id: sisVersionId || null, include_pdf: true }),
    }),
  verifyReport: (caseId: string, reportId: string) => request<any>(`/cases/${caseId}/reports/${reportId}/verify`),
  downloadReportBlob: async (caseId: string, reportId: string, fmt: 'json' | 'pdf') => {
    const token = useAuthStore.getState().token
    const res = await fetch(`${API_BASE}/cases/${caseId}/reports/${reportId}/download?fmt=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, 'Report download failed')
    return await res.blob()
  },
  getCaseAudit: (caseId: string) => request<any[]>(`/audit/cases/${caseId}`),
  getOrganizationAudit: () => request<any[]>('/audit/organization'),
  verifyAuditLedger: () => request<any>('/audit/verify'),
  reconcileAuditMirror: () => request<any>('/audit/reconcile', { method: 'POST' }),
}

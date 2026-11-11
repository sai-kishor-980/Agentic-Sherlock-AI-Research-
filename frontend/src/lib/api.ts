import { useAuthStore } from '@/store/authStore'

export const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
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
    try {
      const data = await res.json()
      msg = data.detail || JSON.stringify(data)
    } catch {
      msg = await res.text()
    }
    if (res.status === 401) {
      useAuthStore.getState().logout()
    }
    throw new ApiError(res.status, msg || `HTTP ${res.status}`)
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
}

export interface CaseRecord {
  id: string
  organization_id: string
  case_number: string
  title: string
  description: string
  scenario_type: string
  status: string
  selected_inference_provider: string
  created_by_id: string
  created_at: string
  updated_at: string
}

export interface EvidenceRecord {
  id: string
  case_id: string
  evidence_uid: string
  filename: string
  source_kind: string
  declared_type: string | null
  detected_type: string
  file_size_bytes: number
  sha256: string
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
  listCases: () => request<CaseRecord[]>('/cases'),
  createCase: (payload: {
    case_number: string
    title: string
    description: string
    scenario_type: string
    selected_inference_provider: string
  }) => request<CaseRecord>('/cases', { method: 'POST', body: JSON.stringify(payload) }),
  updateCaseProvider: (caseId: string, provider: string) =>
    request<CaseRecord>(`/cases/${caseId}/provider`, {
      method: 'PATCH',
      body: JSON.stringify({ selected_inference_provider: provider }),
    }),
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
      body: JSON.stringify(payload),
    }),
  listCustodyEvents: (caseId: string, evidenceId: string) =>
    request<any[]>(`/cases/${caseId}/evidence/${evidenceId}/custody`),

  getProviders: () => request<{ providers: any[] }>('/inference/providers'),
  runPipeline: (
    caseId: string,
    payload: {
      provider?: string
      run_agents?: boolean
      run_correlation?: boolean
      run_graph?: boolean
      run_rag?: boolean
      update_sis?: boolean
    },
  ) =>
    request<any>(`/cases/${caseId}/pipeline/run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listJobs: (caseId: string) => request<any[]>(`/cases/${caseId}/jobs`),
  listArtifacts: (caseId: string, domain?: string) =>
    request<any[]>(`/cases/${caseId}/artifacts${domain ? `?domain=${encodeURIComponent(domain)}` : ''}`),
  listAgents: (caseId: string) => request<any[]>(`/cases/${caseId}/agents`),
  listCorrelations: (caseId: string) => request<any[]>(`/cases/${caseId}/correlations`),
  getGraph: (caseId: string) => request<any>(`/cases/${caseId}/graph`),
  queryAssistant: (caseId: string, question: string) =>
    request<any>(`/cases/${caseId}/assistant/query`, {
      method: 'POST',
      body: JSON.stringify({ question }),
    }),
  listSis: (caseId: string) => request<any[]>(`/cases/${caseId}/sis`),
  buildSis: (caseId: string, summary = 'Investigator rebuild') =>
    request<any>(`/cases/${caseId}/sis/build?change_summary=${encodeURIComponent(summary)}`, { method: 'POST' }),
  diffSis: (caseId: string, vA: number, vB: number) =>
    request<any>(`/cases/${caseId}/sis/diff?from_version=${vA}&to_version=${vB}`),
  submitSisReview: (caseId: string, sisId: string) =>
    request<any>(`/cases/${caseId}/sis/${sisId}/submit-review`, { method: 'POST' }),
  approveSis: (caseId: string, sisVersionId: string) =>
    request<any>(`/cases/${caseId}/sis/approve`, {
      method: 'POST',
      body: JSON.stringify({ sis_version_id: sisVersionId, approval_notes: 'Approved via console' }),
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
  downloadReportBlob: async (caseId: string, reportId: string, fmt: 'json' | 'pdf') => {
    const token = useAuthStore.getState().token
    const res = await fetch(`${API_BASE}/cases/${caseId}/reports/${reportId}/download?fmt=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, 'Report download failed')
    return await res.blob()
  },
  getCaseAudit: (caseId: string) => request<any[]>(`/audit/cases/${caseId}`),
}


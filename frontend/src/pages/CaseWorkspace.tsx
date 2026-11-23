import React, { useEffect, useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, CaseRecord, API_BASE } from '@/lib/api'
import { useAuthStore } from '@/store/authStore'
import { WorkspaceLayout, WorkspaceSection } from '@/components/WorkspaceLayout'
import { PortfolioDashboard } from '@/pages/views/PortfolioDashboard'
import { EvidenceTab } from '@/pages/views/OverviewAndEvidenceTabs'
import { ArtifactsTab } from '@/pages/views/ArtifactsTab'
import { AgentsTab, TimelineTab, GraphTab } from '@/pages/views/AgentsTimelineGraphTabs'
import { XaiWorkstationTab } from '@/pages/views/XaiWorkstationTab'
import { SisXaiTab, AssistantTab, ReportsAuditTab } from '@/pages/views/SisAssistantReportsTabs'
import { GovernanceAdminTab } from '@/components/GovernanceModals'
import { ExplainXAIModal, XaiFocusTarget } from '@/components/ExplainXAIModal'
import { ChatTurn, ForensicChatbotModal } from '@/components/ForensicChatbotModal'
import { ByteInspectDrawer } from '@/components/ByteInspectDrawer'
import { GPUSettingsModal } from '@/components/GPUSettingsModal'

const toInferenceProvider = (p?: string | null): 'local_gpu' | 'colab_gpu' | 'prod_gpu' =>
  p === 'colab_gpu' || p === 'prod_gpu' ? p : 'local_gpu'

export function CaseWorkspace() {
  const qc = useQueryClient()
  const { user, token, activeCaseId, provider, setActiveCaseId, setProvider } = useAuthStore()

  const [tier, setTier] = useState<'portfolio' | 'lab'>('portfolio')
  const [activeTab, setActiveTab] = useState<WorkspaceSection>('overview')
  const [sseConnected, setSseConnected] = useState(false)
  const [gpuModalOpen, setGpuModalOpen] = useState(false)
  const [xaiTarget, setXaiTarget] = useState<XaiFocusTarget | null>(null)
  const [inspectArtifact, setInspectArtifact] = useState<any | null>(null)
  const [chatMessagesByCase, setChatMessagesByCase] = useState<Record<string, ChatTurn[]>>({})

  const casesQuery = useQuery({
    queryKey: ['cases'],
    queryFn: api.listCases,
  })

  const providersQuery = useQuery({
    queryKey: ['providers'],
    queryFn: api.getProviders,
  })

  const auditVerifyQuery = useQuery({
    queryKey: ['audit-verify'],
    queryFn: api.verifyAuditLedger,
    refetchInterval: 20000,
  })

  const cases = casesQuery.data || []
  const activeCase = useMemo(
    () => cases.find((c) => c.id === activeCaseId) || null,
    [cases, activeCaseId],
  )

  // If URL/storage had an activeCaseId that vanished (e.g. deleted or org changed), cleanly reset to portfolio
  useEffect(() => {
    if (tier === 'lab' && casesQuery.isFetched && !activeCase) {
      setTier('portfolio')
      setActiveTab('overview')
      setActiveCaseId(null)
    }
  }, [tier, casesQuery.isFetched, activeCase, setActiveCaseId])

  useEffect(() => {
    if (activeCase?.selected_inference_provider && tier === 'lab') {
      setProvider(toInferenceProvider(activeCase.selected_inference_provider))
    }
  }, [activeCase?.id, activeCase?.selected_inference_provider, tier, setProvider])

  const xaiDossierQuery = useQuery({
    queryKey: ['xai-dossier', activeCase?.id],
    queryFn: () => api.getXaiDossier(activeCase!.id),
    enabled: !!activeCase && tier === 'lab',
  })

  const artifactsLookupQuery = useQuery({
    queryKey: ['artifacts', activeCase?.id],
    queryFn: () => api.listArtifacts(activeCase!.id),
    enabled: !!activeCase && tier === 'lab',
  })

  const artifactsById = useMemo(() => {
    const map = new Map<string, any>()
    for (const a of artifactsLookupQuery.data || []) {
      map.set(a.id, a)
    }
    return map
  }, [artifactsLookupQuery.data])

  const currentChatMessages = activeCase ? chatMessagesByCase[activeCase.id] || [] : []
  const setCurrentChatMessages: React.Dispatch<React.SetStateAction<ChatTurn[]>> = (updater) => {
    if (!activeCase) return
    setChatMessagesByCase((prev) => {
      const existing = prev[activeCase.id] || []
      const next = typeof updater === 'function' ? updater(existing) : updater
      return { ...prev, [activeCase.id]: next }
    })
  }

  // Subscribe to case live Server-Sent Events when in Lab tier
  useEffect(() => {
    if (tier !== 'lab' || !activeCase?.id || !token) {
      setSseConnected(false)
      return
    }
    const url = `${API_BASE}/cases/${activeCase.id}/events?token=${encodeURIComponent(token)}`
    const es = new EventSource(url)
    es.onopen = () => setSseConnected(true)
    es.onerror = () => setSseConnected(false)
    const refresh = () => {
      qc.invalidateQueries({ queryKey: ['cases'] })
      qc.invalidateQueries({ queryKey: ['case-stats'] })
      qc.invalidateQueries({ queryKey: ['jobs', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['evidence', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['agents', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['artifacts', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['sis', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['xai-dossier', activeCase.id] })
      qc.invalidateQueries({ queryKey: ['audit-verify'] })
    }
    es.addEventListener('investigation', refresh)
    es.onmessage = refresh
    return () => {
      es.close()
      setSseConnected(false)
    }
  }, [tier, activeCase?.id, token, qc])

  const enterCaseLab = (c: CaseRecord, tab: WorkspaceSection = 'evidence') => {
    setActiveCaseId(c.id)
    setProvider(toInferenceProvider(c.selected_inference_provider || provider))
    setTier('lab')
    setActiveTab(tab)
  }

  const returnToPortfolio = (section: 'overview' | 'governance' = 'overview') => {
    setTier('portfolio')
    setActiveTab(section)
  }

  const handleSelectSection = (section: WorkspaceSection) => {
    if (section === 'overview') {
      returnToPortfolio('overview')
      return
    }
    setActiveTab(section)
  }

  return (
    <WorkspaceLayout
      user={user}
      tier={tier}
      activeSection={activeTab}
      onSelectSection={handleSelectSection}
      onBackToPortfolio={() => returnToPortfolio('overview')}
      activeCase={activeCase}
      auditVerify={auditVerifyQuery.data}
      providers={providersQuery.data?.providers || []}
      activeProvider={provider}
      sseConnected={sseConnected}
    >
      {tier === 'portfolio' && activeTab === 'governance' ? (
        <GovernanceAdminTab currentUser={user} />
      ) : tier === 'portfolio' || activeTab === 'overview' ? (
        <PortfolioDashboard
          currentUser={user}
          cases={cases}
          auditVerify={auditVerifyQuery.data}
          activeProvider={provider}
          onOpenCaseLab={(c) => enterCaseLab(c, 'evidence')}
          onOpenGpuModal={() => setGpuModalOpen(true)}
          onOpenGovernance={() => setActiveTab('governance')}
        />
      ) : (
        <>
          {activeTab === 'evidence' && (
            <EvidenceTab
              activeCase={activeCase}
              activeProvider={provider}
              onNavigateTab={handleSelectSection}
            />
          )}
          {activeTab === 'artifacts' && <ArtifactsTab activeCase={activeCase} />}
          {activeTab === 'agents' && (
            <AgentsTab activeCase={activeCase} onOpenExplainXai={(t) => setXaiTarget(t)} />
          )}
          {activeTab === 'timeline' && (
            <TimelineTab activeCase={activeCase} onOpenExplainXai={(t) => setXaiTarget(t)} />
          )}
          {activeTab === 'graph' && (
            <GraphTab activeCase={activeCase} onOpenExplainXai={(t) => setXaiTarget(t)} />
          )}
          {activeTab === 'xai' && (
            <XaiWorkstationTab activeCase={activeCase} onOpenExplainXai={(t) => setXaiTarget(t)} />
          )}
          {activeTab === 'sis' && (
            <SisXaiTab activeCase={activeCase} onOpenExplainXai={(t) => setXaiTarget(t)} />
          )}
          {activeTab === 'assistant' && (
            <AssistantTab
              activeCase={activeCase}
              messages={currentChatMessages}
              onMessagesChange={setCurrentChatMessages}
              onNavigateTab={handleSelectSection}
              onOpenExplainXai={(t) => setXaiTarget(t)}
            />
          )}
          {activeTab === 'reports' && <ReportsAuditTab activeCase={activeCase} />}
          {activeTab === 'governance' && <GovernanceAdminTab currentUser={user} />}
        </>
      )}

      {tier === 'lab' && activeCase && (
        <ForensicChatbotModal
          activeCase={activeCase}
          messages={currentChatMessages}
          onMessagesChange={setCurrentChatMessages}
          onNavigateTab={handleSelectSection}
          onOpenExplainXai={(t) => setXaiTarget(t)}
        />
      )}

      <ExplainXAIModal
        open={!!xaiTarget}
        target={xaiTarget}
        dossier={xaiDossierQuery.data || null}
        artifactsById={artifactsById}
        onClose={() => setXaiTarget(null)}
        onInspectBytes={(art) => {
          setXaiTarget(null)
          setInspectArtifact(art)
        }}
        onOpenFullXaiWorkstation={() => {
          setXaiTarget(null)
          handleSelectSection('xai')
        }}
      />

      {activeCase && (
        <ByteInspectDrawer
          caseId={activeCase.id}
          artifact={inspectArtifact}
          onClose={() => setInspectArtifact(null)}
        />
      )}

      <GPUSettingsModal
        open={gpuModalOpen}
        activeCase={tier === 'lab' ? activeCase : null}
        providers={providersQuery.data?.providers || []}
        onClose={() => setGpuModalOpen(false)}
      />
    </WorkspaceLayout>
  )
}

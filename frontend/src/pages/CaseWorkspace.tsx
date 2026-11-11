import React, { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { WorkspaceLayout, WorkspaceSection } from '@/components/WorkspaceLayout'
import { useAuthStore } from '@/store/authStore'
import { EvidenceTab, OverviewTab } from '@/pages/views/OverviewAndEvidenceTabs'
import { AgentsTab, GraphTab, TimelineTab } from '@/pages/views/AgentsTimelineGraphTabs'
import { AssistantTab, ReportsAuditTab, SisXaiTab } from '@/pages/views/SisAssistantReportsTabs'

export function CaseWorkspace({ defaultTab = 'overview' }: { defaultTab?: WorkspaceSection }) {
  const [activeTab, setActiveTab] = useState<WorkspaceSection>(defaultTab)
  const { activeCaseId, setActiveCaseId } = useAuthStore()

  const casesQuery = useQuery({
    queryKey: ['cases'],
    queryFn: api.listCases,
  })

  const cases = casesQuery.data || []
  const activeCase = cases.find((c) => c.id === activeCaseId) || cases[0] || null

  useEffect(() => {
    if (!activeCaseId && cases.length > 0) {
      setActiveCaseId(cases[0].id)
    }
  }, [activeCaseId, cases, setActiveCaseId])

  return (
    <WorkspaceLayout
      activeTab={activeTab}
      setActiveTab={setActiveTab}
      cases={cases}
      activeCase={activeCase}
    >
      {activeTab === 'overview' && (
        <OverviewTab cases={cases} activeCase={activeCase} onSelectCase={(id) => setActiveCaseId(id)} />
      )}
      {activeTab === 'evidence' && <EvidenceTab activeCase={activeCase} />}
      {activeTab === 'agents' && <AgentsTab activeCase={activeCase} />}
      {activeTab === 'timeline' && <TimelineTab activeCase={activeCase} />}
      {activeTab === 'graph' && <GraphTab activeCase={activeCase} />}
      {activeTab === 'sis' && <SisXaiTab activeCase={activeCase} />}
      {activeTab === 'assistant' && <AssistantTab activeCase={activeCase} />}
      {(activeTab === 'reports' || activeTab === 'audit') && <ReportsAuditTab activeCase={activeCase} />}
    </WorkspaceLayout>
  )
}


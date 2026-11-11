import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import type { UserProfile } from '@/lib/api'

interface AuthState {
  token: string | null
  user: UserProfile | null
  activeCaseId: string | null
  provider: 'local_gpu' | 'colab_gpu' | 'prod_gpu'
  setAuth: (token: string, user: UserProfile) => void
  setActiveCaseId: (caseId: string | null) => void
  setProvider: (p: 'local_gpu' | 'colab_gpu' | 'prod_gpu') => void
  logout: () => void
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      user: null,
      activeCaseId: null,
      provider: 'local_gpu',
      setAuth: (token, user) => set({ token, user }),
      setActiveCaseId: (activeCaseId) => set({ activeCaseId }),
      setProvider: (provider) => set({ provider }),
      logout: () => set({ token: null, user: null, activeCaseId: null }),
    }),
    { name: 'agentic-sherlock-session' },
  ),
)


// Authentication state contains only account presence; credentials remain in the native vault.
import { create } from 'zustand'
import { hasMillidaAccount } from '../lib/api'
import { hasXominaSession, SECRETS_CHANGED_EVENT } from '../lib/secure'

interface AuthState {
  xomina: boolean
  legacy: boolean
  sync: () => void
}

export const useAuth = create<AuthState>((set) => ({
  xomina: hasXominaSession(),
  legacy: hasMillidaAccount(),
  sync: () => {
    const xomina = hasXominaSession()
    const legacy = hasMillidaAccount()
    set((state) => state.xomina === xomina && state.legacy === legacy
      ? state
      : { ...state, xomina, legacy })
  },
}))

export const syncAuth = () => useAuth.getState().sync()
export const useHasXomina = () => useAuth((state) => state.xomina)

if (typeof window !== 'undefined') window.addEventListener(SECRETS_CHANGED_EVENT, syncAuth)

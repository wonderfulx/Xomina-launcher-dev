// Authentication state contains presence only; credentials remain in the native OS vault.
import { create } from 'zustand'
import { hasMillidaAccount } from '../lib/api'
import { hasXominaSession, SECRETS_CHANGED_EVENT } from '../lib/secure'

interface AuthState {
  xomina: boolean
  millida: boolean
  sync: () => void
}

export const useAuth = create<AuthState>((set) => ({
  xomina: hasXominaSession(),
  millida: hasMillidaAccount(),
  sync: () => {
    const xomina = hasXominaSession()
    const millida = hasMillidaAccount()
    set((state) => state.xomina === xomina && state.millida === millida
      ? state
      : { ...state, xomina, millida })
  },
}))

export const syncAuth = () => useAuth.getState().sync()
export const useHasXomina = () => useAuth((state) => state.xomina)
export const useHasMillida = () => useAuth((state) => state.millida)

if (typeof window !== 'undefined') window.addEventListener(SECRETS_CHANGED_EVENT, syncAuth)

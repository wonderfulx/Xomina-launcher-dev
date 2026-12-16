import { beforeEach, describe, expect, mock, test } from 'bun:test'

const store = new Map<string, string>()
Object.defineProperty(globalThis, 'localStorage', {
  value: {
    getItem: (key: string) => (store.has(key) ? store.get(key)! : null),
    setItem: (key: string, value: string) => void store.set(key, String(value)),
    removeItem: (key: string) => void store.delete(key),
  },
  configurable: true,
})

let presenceFails = false
let sessionPresent = true
let logouts = 0
let logoutFails = false
const realTauri = await import('../ipc/tauri')
const realCommands = await import('../ipc/commands')
mock.module('../ipc/tauri', () => ({ ...realTauri, hasTauri: () => true }))
mock.module('../ipc/commands', () => ({
  ...realCommands,
  xominaSessionPresent: async () => {
    if (presenceFails) throw new Error('ipc timeout')
    return sessionPresent
  },
  sessionStatus: async () => ({ millida: false, accounts: {} }),
  xominaLogout: async () => {
    logouts++
    if (logoutFails) throw new Error('vault busy')
    sessionPresent = false
  },
  msSessionForget: async () => {},
}))

const { refreshSessionState, hasXominaSession } = await import('./secure')
const { signOut, showLogin } = await import('./session')
const { useAccounts } = await import('../state/accounts')
const { useUi } = await import('../state/ui')
const { setXominaIdentity, useXominaIdentity } = await import('../state/xominaIdentity')

describe('Xomina session lifecycle', () => {
  beforeEach(() => {
    presenceFails = false
    sessionPresent = true
    logouts = 0
    logoutFails = false
    store.clear()
    setXominaIdentity({ id: 'user-1', username: 'xomina' })
    useAccounts.setState({
      list: [
        { id: 'game-1', nick: 'Steve', kind: 'microsoft' },
        { id: 'legacy-1', nick: 'Old account', kind: 'millida' },
      ] as never,
      active: 'game-1',
    })
  })

  test('a core that does not answer is unknown, not signed out', async () => {
    expect(await refreshSessionState()).toBe('ok')
    expect(hasXominaSession()).toBe(true)
    presenceFails = true
    expect(await refreshSessionState(1)).toBe('failed')
    expect(hasXominaSession()).toBe(true)
  })

  test('opening the sign-in screen does not revoke or erase a valid session', () => {
    showLogin('button')
    expect(useUi.getState().logged).toBe(false)
    expect(logouts).toBe(0)
    expect(hasXominaSession()).toBe(true)
    expect(useXominaIdentity.getState().user).toEqual({ id: 'user-1', username: 'xomina' })
    expect(useAccounts.getState().list.map((account) => account.id)).toEqual(['game-1', 'legacy-1'])
  })

  test('signing out revokes Xomina and removes only the obsolete identity row', async () => {
    signOut()
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(logouts).toBe(1)
    expect(await refreshSessionState()).toBe('ok')
    expect(hasXominaSession()).toBe(false)
    expect(useXominaIdentity.getState().user).toBeNull()
    expect(useAccounts.getState().list.map((account) => account.id)).toEqual(['game-1'])
  })

  test('a vault failure is surfaced and does not pretend the session was revoked', async () => {
    logoutFails = true
    signOut()
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(logouts).toBe(1)
    expect(hasXominaSession()).toBe(true)
    expect(useXominaIdentity.getState().user).toBeNull()
    expect(useAccounts.getState().list.map((account) => account.id)).toEqual(['game-1'])
  })
})

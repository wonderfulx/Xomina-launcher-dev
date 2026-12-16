// Session state exposed to the UI. Access and refresh credentials remain in the native OS vault.
import { hasTauri } from '../ipc/tauri'
import { sessionStatus, xominaSessionPresent } from '../ipc/commands'
import { DEMO_USER } from './demo'

export const SECRETS_CHANGED_EVENT = 'xomina-secrets-changed'

let xomina = false
let microsoftAccounts = new Map<string, boolean>()
let legacySession = false
let readyPromise: Promise<SessionCheck> | null = null

export type SessionCheck = 'ok' | 'failed'
const CHECK_RETRY_MS = [300, 800, 1500]

function announce() {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(SECRETS_CHANGED_EVENT))
}

export function hasXominaSession(): boolean {
  if (import.meta.env.DEV && DEMO_USER) return true
  return xomina
}

/** Compatibility while the remaining account-backed API routes are migrated. */
export function hasMillidaSession(): boolean {
  return legacySession
}

export function hasAccountSession(id: string): boolean {
  return !!microsoftAccounts.get(id)
}

function knownAccountIds(): string[] {
  try {
    const list = JSON.parse(localStorage.getItem('m-accounts') || '[]')
    return Array.isArray(list) ? list.map((a: { id?: string }) => String(a && a.id ? a.id : '')).filter(Boolean) : []
  } catch {
    return []
  }
}

function dropLegacyTokens() {
  localStorage.removeItem('m-token')
  localStorage.removeItem('m-mc-token')
  try {
    const list = JSON.parse(localStorage.getItem('m-accounts') || '[]')
    if (!Array.isArray(list)) return
    const stripped = list.filter((a: { token?: string }) => a && a.token)
    if (!stripped.length) return
    stripped.forEach((a: { token?: string }) => delete a.token)
    localStorage.setItem('m-accounts', JSON.stringify(list))
  } catch {}
}

export async function refreshSessionState(retries = 0): Promise<SessionCheck> {
  if (!hasTauri()) {
    xomina = false
    legacySession = false
    microsoftAccounts.clear()
    announce()
    return 'ok'
  }

  for (let attempt = 0; ; attempt++) {
    try {
      // Presence is read from the native vault, not by calling the network. A temporary outage
      // must not turn a valid stored session into a false sign-out.
      xomina = await xominaSessionPresent()
      try {
        const oldStatus = await sessionStatus(knownAccountIds())
        legacySession = !!oldStatus.millida
        microsoftAccounts = new Map(
          Object.entries(oldStatus.accounts || {}).map(([id, present]) => [id, !!present]),
        )
      } catch (e) {
        console.warn('[secure] secondary account status is unknown', e)
      }
      announce()
      return 'ok'
    } catch (e) {
      if (attempt >= retries) {
        console.warn('[secure] native session presence is unknown', e)
        return 'failed'
      }
      await new Promise((resolve) =>
        setTimeout(resolve, CHECK_RETRY_MS[Math.min(attempt, CHECK_RETRY_MS.length - 1)]),
      )
    }
  }
}
export function initSecrets(): Promise<SessionCheck> {
  if (readyPromise) return readyPromise
  dropLegacyTokens()
  readyPromise = refreshSessionState(CHECK_RETRY_MS.length)
  return readyPromise
}

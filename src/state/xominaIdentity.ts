import { create } from 'zustand'

export interface XominaIdentity {
  id: string
  username: string
}

interface XominaIdentityState {
  user: XominaIdentity | null
}

export const useXominaIdentity = create<XominaIdentityState>(() => ({ user: null }))

/** Keep only the public identity in memory. Access and refresh tokens stay in the native vault. */
export function setXominaIdentity(user: XominaIdentity | null): void {
  if (
    !user ||
    typeof user.id !== 'string' ||
    !user.id.trim() ||
    typeof user.username !== 'string' ||
    !/^[a-z0-9_]{3,24}$/i.test(user.username)
  ) {
    useXominaIdentity.setState({ user: null })
    return
  }
  useXominaIdentity.setState({ user: { id: user.id, username: user.username } })
}

export const currentXominaIdentity = (): XominaIdentity | null => useXominaIdentity.getState().user

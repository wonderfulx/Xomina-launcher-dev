export interface XominaPreset {
  format: 'xomina'
  version: 1
  name: string
  accent: string
}

export function parseXominaPreset(raw: string): XominaPreset {
  if (raw.length > 4096) throw new Error('Preset is too large')
  const value: unknown = JSON.parse(raw)
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid preset')
  const p = value as Record<string, unknown>
  if (Object.keys(p).some(k => !['format', 'version', 'name', 'accent'].includes(k))) throw new Error('Unknown preset field')
  if (p.format !== 'xomina' || p.version !== 1) throw new Error('Unsupported preset version')
  if (typeof p.name !== 'string' || !p.name.trim() || p.name.length > 80 || /[\u0000-\u001f\u007f]/.test(p.name)) throw new Error('Invalid preset name')
  if (typeof p.accent !== 'string' || !/^#[0-9a-f]{6}$/i.test(p.accent)) throw new Error('Invalid accent')
  return { format: 'xomina', version: 1, name: p.name.trim(), accent: p.accent.toLowerCase() }
}

export function serializeXominaPreset(name: string, accent: string): string {
  return JSON.stringify(parseXominaPreset(JSON.stringify({ format: 'xomina', version: 1, name, accent })), null, 2)
}

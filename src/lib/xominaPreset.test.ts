import { expect, test } from 'bun:test'
import { parseXominaPreset, serializeXominaPreset } from './xominaPreset'

test('color preset round trip', () => {
  expect(parseXominaPreset(serializeXominaPreset(' Amber ', '#E89A52'))).toEqual({
    format: 'xomina', version: 1, name: 'Amber', accent: '#e89a52',
  })
})

const valid = { format: 'xomina', version: 1, name: 'Amber', accent: '#e89a52' }
test('rejects invalid and executable preset fields', () => {
  for (const patch of [
    { version: 2 }, { name: '' }, { accent: 'url(https://example.com)' },
    { script: 'alert(1)' }, { accent: '#fff' }, { name: 'a'.repeat(81) },
  ]) {
    expect(() => parseXominaPreset(JSON.stringify({ ...valid, ...patch }))).toThrow()
  }
  for (const raw of ['null', '[]', '{', ' '.repeat(4097)]) {
    expect(() => parseXominaPreset(raw)).toThrow()
  }
})

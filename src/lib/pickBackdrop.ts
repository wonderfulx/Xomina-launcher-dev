import { pickWallpaper } from '../ipc/commands'
import { hasTauri } from '../ipc/tauri'
import type { CustomWp } from '../state/wallpaper'
import { t } from '../i18n'

const PREVIEW_SIDE = 1920

async function shrunk(file: File): Promise<string> {
  const bitmap = await createImageBitmap(file)
  const scale = Math.min(1, PREVIEW_SIDE / Math.max(bitmap.width, bitmap.height))
  const canvas = document.createElement('canvas')
  canvas.width = Math.round(bitmap.width * scale)
  canvas.height = Math.round(bitmap.height * scale)
  const g = canvas.getContext('2d')
  if (!g) throw new Error(t('canvas недоступен'))
  g.drawImage(bitmap, 0, 0, canvas.width, canvas.height)
  bitmap.close()
  return canvas.toDataURL('image/jpeg', 0.85)
}

// The browser preview has no core to copy the file: the picture is kept as a
// data URL, small enough for web storage. The app never takes this path.
function pickInBrowser(): Promise<CustomWp | null> {
  return new Promise((resolve, reject) => {
    const input = document.createElement('input')
    input.type = 'file'
    input.accept = 'image/png,image/jpeg,image/webp'
    input.oncancel = () => resolve(null)
    input.onchange = () => {
      const file = input.files?.[0]
      if (!file) {
        resolve(null)
        return
      }
      shrunk(file).then((path) => resolve({ kind: 'image', path, name: file.name.replace(/\.[^.]+$/, '') }), reject)
    }
    input.click()
  })
}

export const canPickBackdrop = () => hasTauri() || import.meta.env.DEV

export function pickBackdrop(): Promise<CustomWp | null> {
  return hasTauri() ? pickWallpaper() : pickInBrowser()
}


/** Accept only public HTTPS image URLs. Loading the image before saving catches broken links;
 * the URL is rendered directly so the launcher does not proxy or silently download remote media. */
export async function pickBackdropUrl(raw: string): Promise<CustomWp> {
  const value = raw.trim()
  if (!value || value.length > 2048) throw new Error('Invalid image URL')
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Use a public HTTPS image URL')
  const host = url.hostname.toLowerCase()
  if (
    host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') ||
    host === '127.0.0.1' || host === '::1' || /^10\./.test(host) ||
    /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) throw new Error('Private network URLs are not allowed')
  await new Promise<void>((resolve, reject) => {
    const image = new Image()
    image.onload = () => image.naturalWidth > 0 ? resolve() : reject(new Error('URL is not an image'))
    image.onerror = () => reject(new Error('Image URL could not be loaded'))
    image.src = url.href
  })
  return { kind: 'url', path: url.href, name: decodeURIComponent(url.pathname.split('/').pop() || url.hostname).slice(0, 80) }
}

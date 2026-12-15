import { downloadWallpaperUrl, pickWallpaper } from '../ipc/commands'
import { hasTauri } from '../ipc/tauri'
import type { CustomWp } from '../state/wallpaper'
import { t } from '../i18n'

const PREVIEW_SIDE = 1920

const isFullHd = (width: number, height: number) =>
  (width >= 1920 && height >= 1080) || (width >= 1080 && height >= 1920)

async function shrunk(file: File): Promise<string> {
  const bitmap = await createImageBitmap(file)
  if (!isFullHd(bitmap.width, bitmap.height)) {
    bitmap.close()
    throw new Error(t('Обои должны быть не меньше 1920×1080'))
  }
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


/** Accept HTTPS image or video URLs and enforce Full HD before adding them to the gallery. */
export async function pickBackdropUrl(raw: string): Promise<CustomWp> {
  const value = raw.trim()
  if (!value || value.length > 2048) throw new Error('Invalid media URL')
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Use a public HTTPS media URL')
  const host = url.hostname.toLowerCase()
  const allowedHosts = new Set([
    'images.unsplash.com', 'images.pexels.com', 'upload.wikimedia.org',
    'cdn.pixabay.com', 'videos.pexels.com', 'cdn.coverr.co',
    'assets.mixkit.co', 'media.githubusercontent.com',
  ])
  const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)
  if (
    host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') ||
    host.startsWith('[') || isIpv4 || !allowedHosts.has(host)
  ) throw new Error('Источник не поддерживается. Используй публичный HTTPS-файл с Unsplash, Pexels, Pixabay или Wikimedia')

  const image = await new Promise<{ width: number; height: number } | null>((resolve) => {
    const probe = new Image()
    probe.onload = () => resolve({ width: probe.naturalWidth, height: probe.naturalHeight })
    probe.onerror = () => resolve(null)
    probe.src = url.href
  })
  if (image) {
    if (!isFullHd(image.width, image.height)) throw new Error(t('Обои должны быть не меньше 1920×1080'))
    return downloadWallpaperUrl(url.href, 'image')
  }

  const video = await new Promise<{ width: number; height: number } | null>((resolve) => {
    const probe = document.createElement('video')
    const finish = (result: { width: number; height: number } | null) => {
      probe.removeAttribute('src')
      probe.load()
      resolve(result)
    }
    probe.preload = 'metadata'
    probe.muted = true
    probe.onloadedmetadata = () => finish({ width: probe.videoWidth, height: probe.videoHeight })
    probe.onerror = () => finish(null)
    probe.src = url.href
  })
  if (!video) throw new Error(t('Ссылка не ведёт на изображение или видео'))
  if (!isFullHd(video.width, video.height)) throw new Error(t('Видео должно быть не меньше 1920×1080'))
  return downloadWallpaperUrl(url.href, 'video')
}

import { useEffect, useState } from 'react'
import { Icon } from '../Icon'
import { submitModerationReport } from '../../ipc/commands'
import { showToast } from '../../state/ui'
import type { ReportAsk } from '../../state/party'
import { t, useT } from '../../i18n'

type ReportCategory =
  | 'harassment'
  | 'threats'
  | 'minor_safety'
  | 'sexual_exploitation'
  | 'drugs'
  | 'terrorism'
  | 'spam'
  | 'other'

const REASONS: { id: ReportCategory; label: string }[] = [
  { id: 'harassment', get label() { return t('Оскорбления и травля') } },
  { id: 'threats', get label() { return t('Угрозы') } },
  { id: 'minor_safety', get label() { return t('Безопасность несовершеннолетних') } },
  { id: 'sexual_exploitation', get label() { return t('Сексуальная эксплуатация') } },
  { id: 'drugs', get label() { return t('Наркотики') } },
  { id: 'terrorism', get label() { return t('Терроризм') } },
  { id: 'spam', get label() { return t('Спам') } },
  { id: 'other', get label() { return t('Другое') } },
]

/** Sends reports to the moderation queue; the Millida session never enters the webview. */
export function ReportModal({ ask, close }: { ask: ReportAsk; close: () => void }) {
  const t = useT()
  const [reason, setReason] = useState<ReportCategory | ''>('')
  const [details, setDetails] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && close()
    document.addEventListener('keydown', esc)
    return () => document.removeEventListener('keydown', esc)
  }, [close])

  const send = async () => {
    if (!reason || busy) return
    setBusy(true)
    const context = [
      `Игрок: ${ask.nick}`,
      `Контекст: ${ask.context}`,
      ask.refId ? `Идентификатор события: ${ask.refId}` : '',
      details.trim(),
    ].filter(Boolean).join('\n')
    try {
      await submitModerationReport(ask.userId, reason, context)
      showToast(t('Жалоба отправлена'), 'ok')
      close()
    } catch (error) {
      showToast(error instanceof Error ? error.message : t('Жалоба не отправилась'), 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="room-modal-back" onClick={close}>
      <div className="room-modal party-modal" data-section="party-report" role="dialog" aria-modal="true" aria-label={t('Жалоба на {nick}', { nick: ask.nick })} onClick={(e) => e.stopPropagation()}>
        <div className="room-modal-head">
          <span className="room-ava">
            <Icon id="i-flag" />
          </span>
          <b>{t('Жалоба на {nick}', { nick: ask.nick })}</b>
          <button className="tb-btn" aria-label={t('Закрыть')} onClick={close}>
            <Icon id="i-x" />
          </button>
        </div>
        <div className="party-chips">
          {REASONS.map((r) => (
            <button
              key={r.id}
              type="button"
              className={'party-tag pick' + (reason === r.id ? ' on' : '')}
              aria-pressed={reason === r.id}
              onClick={() => setReason(r.id)}
            >
              {r.label}
            </button>
          ))}
        </div>
        <textarea
          className="party-report-details"
          aria-label={t('Подробности жалобы')}
          placeholder={t('Опишите, что произошло (необязательно)')}
          maxLength={1500}
          value={details}
          onChange={(e) => setDetails(e.target.value)}
        />
        <div className="room-modal-acts">
          <button className="btn sm ghost" onClick={close}>
            {t('Отмена')}
          </button>
          <button className="btn sm primary" disabled={!reason || busy} onClick={() => void send()}>
            <Icon id="i-send" />
            {busy ? t('Отправляем…') : t('Отправить')}
          </button>
        </div>
      </div>
    </div>
  )
}

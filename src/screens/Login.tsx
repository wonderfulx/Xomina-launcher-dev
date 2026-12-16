import { useEffect, useState, type FormEvent } from 'react'
import { Icon } from '../components/Icon'
import { PxIcon } from '../components/PxIcon'
import { LicenceBuyLink, type GameAccountKind } from '../components/AccountChoice'
import { KindPanel } from '../modals/AccountAdd'
import { LangPicker } from '../components/LangPicker'
import { useT } from '../i18n'
import { xominaLogin, xominaRecover, xominaRegister } from '../ipc/commands'
import { copyText } from '../lib/clipboard'
import { enterXominaApp } from '../lib/session'
import { refreshSessionState } from '../lib/secure'
import { finishFirstRun, useFirstRun } from '../state/firstRun'
import { setXominaIdentity } from '../state/xominaIdentity'
import { isGameAccountKind, useAccounts } from '../state/accounts'
import { refreshGameNick } from '../state/gameNick'
import { openExt } from '../lib/api'
import { PixelField } from '../components/lobby/PixelField'
import { useOfflineEntry, type OfflinePick } from '../lib/offlineEntry'
import { showToast, useUi } from '../state/ui'
import '../styles/pixel/login.css'
import { useLoginWhy } from '../state/loginWhy'

const SAFETY_URL = 'https://github.com/wonderfulx/Xomina-launcher-dev/blob/xomina-development/SAFETY.ru.md'

function GameAccountStep() {
  const t = useT()
  const [kind, setKind] = useState<GameAccountKind | null>(null)
  const added = useAccounts((s) => s.list.some((a) => isGameAccountKind(a.kind)))

  useEffect(() => {
    void refreshGameNick()
  }, [])

  useEffect(() => {
    if (added) finishFirstRun()
  }, [added])

  return (
    <div className="login-form lg2-card">
      <LangPicker className="lg2-lang" />
      <div className="login-logo">
        <span aria-hidden="true">X</span>
      </div>
      <h1>{t('Игровой аккаунт')}</h1>
      <p className="sub">{t('Как будешь играть?')}</p>
      {kind ? (
        <KindPanel kind={kind} onBack={() => setKind(null)} onDone={() => undefined} onSafety={() => openExt(SAFETY_URL)} />
      ) : (
        <>
          <button className="btn lg primary lg2-main" data-track="first_run_licence" onClick={() => setKind('microsoft')}>
            <PxIcon name="mc-grass" size={24} />
            {t('Лицензия')}
          </button>
          <button className="btn md secondary lg2-guest lg2-offline" data-track="first_run_offline" onClick={() => setKind('offline')}>
            <b>{t('Офлайн')}</b>
            <span>{t('нет Realms и нет лицензионных серверов')}</span>
          </button>
          <LicenceBuyLink className="lg2-buy" track="first_run" />
        </>
      )}
    </div>
  )
}

function OfflineEntryBlock() {
  const t = useT()
  const entry = useOfflineEntry()
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  if (!entry.allowed) return null
  const nick = typed ?? entry.lastNick

  const play = async (pick: OfflinePick) => {
    if (busy) return
    setBusy(true)
    const refused = await entry.enter(pick)
    setBusy(false)
    if (refused) showToast(refused, 'error')
  }

  return (
    <div className="lg2-down">
      {open ? (
        <>
          {entry.licences.map((a) => (
            <button key={a.id} className="btn md secondary" disabled={busy} data-track="offline_entry_licence" onClick={() => void play({ accountId: a.id })}>
              <PxIcon name="mc-grass" size={18} />
              {a.nick}
            </button>
          ))}
          <div className="input">
            <input
              placeholder={t('Ник в игре (латиница, 3–16)')}
              maxLength={16}
              autoFocus={!entry.licences.length}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={nick}
              onChange={(e) => setTyped(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void play({ nick })
              }}
            />
          </div>
          <button className="btn md primary" disabled={busy} data-track="offline_entry_nick" onClick={() => void play({ nick })}>
            {busy ? t('Проверяем…') : t('Играть')}
          </button>
        </>
      ) : (
        <button className="btn md secondary" data-track="offline_entry_open" onClick={() => setOpen(true)}>
          {t('Играть без входа')}
        </button>
      )}
    </div>
  )
}

export function Login({ on }: { on: boolean }) {
  const t = useT()
  const step = useFirstRun((s) => s.open)
  const why = useLoginWhy((s) => s.why)
  const [mode, setMode] = useState<'login' | 'register' | 'recover'>('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [recoveryInput, setRecoveryInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')
  const [recoveryCopied, setRecoveryCopied] = useState(false)

  const continueIntoLauncher = async () => {
    const status = await refreshSessionState(3)
    if (status !== 'ok') {
      setError(t('Не удалось проверить сессию. Проверьте соединение и повторите попытку.'))
      return
    }
    enterXominaApp()
  }

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy || recoveryCode) return
    setError('')
    const normalized = username.trim().toLowerCase()
    const passwordBytes = new TextEncoder().encode(password).byteLength
    if (passwordBytes < 12 || passwordBytes > 72) {
      setError(t('Пароль должен содержать от 12 до 72 байт UTF-8.'))
      return
    }
    if ((mode === 'register' || mode === 'recover') && password !== confirmPassword) {
      setError(t('Пароли не совпадают'))
      return
    }
    setBusy(true)
    try {
      if (mode === 'register') {
        const result = await xominaRegister(normalized, password)
        setXominaIdentity(result.user)
        if (!result.recovery_code) throw new Error(t('Сервер не выдал код восстановления'))
        setRecoveryCode(result.recovery_code)
        setRecoveryCopied(false)
      } else if (mode === 'recover') {
        const result = await xominaRecover(normalized, recoveryInput.trim(), password)
        setXominaIdentity(result.user)
        if (!result.recovery_code) throw new Error(t('Сервер не выдал новый код восстановления'))
        setRecoveryCode(result.recovery_code)
        setRecoveryCopied(false)
      } else {
        const result = await xominaLogin(normalized, password)
        setXominaIdentity(result.user)
        await continueIntoLauncher()
      }
    } catch (reason) {
      const message = String(reason)
      if (message.includes('username_taken')) setError(t('Это имя пользователя уже занято'))
      else if (message.includes('invalid_credentials')) setError(t('Неверное имя пользователя или пароль'))
      else if (message.includes('invalid_recovery')) setError(t('Неверный код восстановления'))
      else if (message.includes('rate_limited')) setError(t(mode === 'register' ? 'Слишком много регистраций. Попробуйте через час.' : 'Слишком много попыток. Подождите 15 минут.'))
      else if (message.includes('service_unavailable') || message.includes('registration_failed') || message.includes('login_failed') || message.includes('не удалось связаться')) setError(t('Сервис временно недоступен. Попробуйте позже.'))
      else setError(message.replace(/^Error:\s*/, ''))
    } finally {
      setBusy(false)
    }
  }

  const copyRecoveryCode = async () => {
    if (!recoveryCode) return
    const copied = await copyText(recoveryCode)
    setRecoveryCopied(copied)
    if (!copied) setError(t('Не удалось скопировать код. Выделите и сохраните его вручную.'))
  }

  return (
    <div id="scr-login" className={'lg2' + (on ? ' on' : '')}>
      <PixelField on={on} />
      <div className="login-wrap lg2-wrap">
        {step ? (
          <GameAccountStep />
        ) : (
          <div className="login-form lg2-card">
            <LangPicker className="lg2-lang" />
            <div className="login-logo"><span aria-hidden="true">X</span></div>
            {recoveryCode ? (
              <>
                <h1>{t('Сохраните код восстановления')}</h1>
                <p className="sub">{t('Этот код показывается только один раз. Он понадобится, если вы забудете пароль.')}</p>
                <div className="login-code-box">
                  <button type="button" className="login-code" onClick={() => void copyRecoveryCode()}>
                    <span>{recoveryCode}</span>
                    <Icon id="i-copy" />
                  </button>
                  <div className="login-code-actions">
                    <button className="btn sm secondary" type="button" onClick={() => void copyRecoveryCode()}>
                      {recoveryCopied ? t('Скопировано') : t('Скопировать код')}
                    </button>
                    <button className="btn sm ghost" type="button" onClick={() => setRecoveryCopied(true)}>
                      {t('Я сохранил код вручную')}
                    </button>
                  </div>
                </div>
                <p className="sub">{t('Храните код отдельно от пароля. После потери кода восстановить доступ будет невозможно.')}</p>
                <button
                  className="btn lg primary lg2-main"
                  type="button"
                  disabled={!recoveryCopied || busy}
                  onClick={() => void continueIntoLauncher()}
                >
                  {t('Я сохранил код — продолжить')}
                </button>
              </>
            ) : (
              <>
                <h1>{mode === 'login' ? t('Вход в Xomina') : mode === 'register' ? t('Создать аккаунт Xomina') : t('Восстановление аккаунта Xomina')}</h1>
                <p className="sub">
                  {why === 'hosting'
                    ? t('Свой сервер')
                    : why === 'party'
                      ? t('Играть с людьми — после входа')
                      : mode === 'login'
                        ? t('Войдите в свой аккаунт Xomina')
                        : mode === 'register'
                          ? t('Имя пользователя и пароль для аккаунта Xomina')
                          : t('Введите код восстановления и новый пароль')}
                </p>
                <form onSubmit={submit}>
                  <div className="input">
                    <input
                      aria-label={t('Имя пользователя')}
                      autoComplete="username"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      minLength={3}
                      maxLength={24}
                      pattern="[A-Za-z0-9_]{3,24}"
                      placeholder={t('Имя пользователя')}
                      value={username}
                      onChange={(event) => setUsername(event.target.value)}
                      required
                    />
                  </div>
                  <div className="input">
                    <input
                      aria-label={t('Пароль')}
                      type="password"
                      autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                      minLength={12}
                      maxLength={72}
                      placeholder={t(mode === 'recover' ? 'Новый пароль (не менее 12 символов)' : 'Пароль (не менее 12 символов)')}
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      required
                    />
                  </div>
                  {mode === 'recover' ? (
                    <div className="input">
                      <input
                        aria-label={t('Код восстановления')}
                        autoComplete="off"
                        maxLength={48}
                        pattern="[0-9a-fA-F]{48}"
                        placeholder={t('Код восстановления')}
                        value={recoveryInput}
                        onChange={(event) => setRecoveryInput(event.target.value)}
                        required
                      />
                    </div>
                  ) : null}
                  {mode === 'register' || mode === 'recover' ? (
                    <>
                      <div className="input">
                        <input
                          aria-label={t('Повторите пароль')}
                          type="password"
                          autoComplete="new-password"
                          minLength={12}
                          maxLength={72}
                          placeholder={t('Повторите пароль')}
                          value={confirmPassword}
                          onChange={(event) => setConfirmPassword(event.target.value)}
                          required
                        />
                      </div>
                      <p className="sub">{t(mode === 'recover' ? 'Введите одноразовый код и новый пароль.' : 'Имя: 3–24 символа, латиница, цифры и _. Пароль: 12–72 байта.')}</p>
                    </>
                  ) : null}
                  {error ? <p className="login-reg" role="alert">{error}</p> : null}
                  <button className="btn lg primary lg2-main" type="submit" disabled={busy}>
                    <Icon id="i-shield" />
                    {busy
                      ? t('Подождите…')
                      : mode === 'login'
                        ? t('Войти')
                        : mode === 'register' ? t('Создать аккаунт') : t('Сменить пароль')}
                  </button>
                </form>
                {why ? (
                  <button
                    className="btn md secondary"
                    type="button"
                    data-track="login_hosting_back"
                    onClick={() => {
                      useLoginWhy.setState({ why: null })
                      useUi.getState().setLogged(true)
                    }}
                  >
                    {t('Назад')}
                  </button>
                ) : null}
                {mode === 'login' ? (
                  <button className="btn md ghost" type="button" disabled={busy} onClick={() => {
                    setMode('register')
                    setError('')
                    setPassword('')
                  }}>
                    {t('Нет аккаунта? Создать')}
                  </button>
                ) : (
                  <button className="btn md ghost" type="button" disabled={busy} onClick={() => {
                    setMode('login')
                    setError('')
                    setPassword('')
                    setConfirmPassword('')
                    setRecoveryInput('')
                  }}>
                    {t('Назад ко входу')}
                  </button>
                )}
                {mode === 'login' ? (
                  <button className="btn md ghost" type="button" disabled={busy} onClick={() => {
                    setMode('recover')
                    setError('')
                    setPassword('')
                    setConfirmPassword('')
                  }}>
                    {t('Забыли пароль?')}
                  </button>
                ) : null}
                <OfflineEntryBlock />
                <div className="trust">
                  <Icon id="i-shield" />
                  <span>{t('Пароль хранится только в виде стойкого хеша. Сессия защищена системным хранилищем устройства.')}</span>
                </div>
              </>
            )}
          </div>
        )}
        <div className="login-art lg2-art">
          <div className="xomina-mark" aria-hidden="true">X</div>
          <span className="lg2-shadow" aria-hidden="true" />
        </div>
      </div>
    </div>
  )
}

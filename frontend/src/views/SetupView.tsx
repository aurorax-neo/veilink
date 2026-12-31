import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { Check, Copy, Eye, EyeOff, Globe, Moon, Sun } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { copyText, evaluatePasswordStrength, isImeComposingEnter, triggerHaptic, validateEmailAddress } from '../format'
import { LOCALES } from '../i18n'
import { Dropdown } from '../components/ui/Controls'

export function SetupView() {
  const { authBusy, secretFileHint, completeSetup, toast, theme, toggleTheme, setLocale, dict } = useConsole()

  const [installSecret, setInstallSecret] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [copied, setCopied] = useState(false)

  const secretRef = useRef<HTMLInputElement>(null)
  const emailRef = useRef<HTMLInputElement>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const confirmRef = useRef<HTMLInputElement>(null)
  const composingRef = useRef(false)
  const compEndRef = useRef(0)

  useEffect(() => {
    if (typeof window !== 'undefined' && window.innerWidth > 768) {
      secretRef.current?.focus()
    }
  }, [])

  const strength = evaluatePasswordStrength(password)
  const catCmd = `cat ${secretFileHint || '/data/.install_secret'}`

  const handleCopyCmd = async () => {
    try {
      await copyText(catCmd)
      triggerHaptic(10)
      setCopied(true)
      toast('已复制令牌读取命令。', false, 'setup-copy')
      window.setTimeout(() => setCopied(false), 2000)
    } catch { /* ignore */ }
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (composingRef.current || isImeComposingEnter(e.nativeEvent, compEndRef.current)) {
      e.preventDefault()
    }
  }

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (composingRef.current || (compEndRef.current > 0 && Date.now() - compEndRef.current < 500)) return

    if (!installSecret.trim()) {
      toast('请输入安装令牌。', true, 'auth-notice')
      secretRef.current?.focus()
      return
    }
    const emailErr = validateEmailAddress(email)
    if (emailErr) {
      toast(emailErr, true, 'auth-notice')
      emailRef.current?.focus()
      return
    }
    if (!strength.valid) {
      toast('密码至少 8 位。', true, 'auth-notice')
      passwordRef.current?.focus()
      return
    }
    if (password !== confirmPassword) {
      toast('两次输入的密码不一致。', true, 'auth-notice')
      confirmRef.current?.focus()
      return
    }

    triggerHaptic(14)
    void completeSetup(installSecret.trim(), email.trim(), password)
  }

  return (
    <main id="login-main" className="auth-screen">
      <form className="login-card setup-card" noValidate onSubmit={handleSubmit}>
        <header className="auth-head">
          <div className="auth-brand">
            <div className="auth-brand-mark" aria-hidden="true">
              <svg viewBox="0 0 32 32" width={18} height={18} fill="currentColor">
                <path d="M7.5 8.5h4.4L16 20.2 20.1 8.5H24.5L17.4 24.5h-2.8L7.5 8.5z" />
              </svg>
            </div>
            <div className="auth-brand-copy">
              <h1 className="auth-brand-title">{dict.appName}</h1>
              <p className="auth-brand-sub">{dict.setup.title}</p>
            </div>
          </div>

          <div className="auth-head-tools">
            <Dropdown
              menuLabel="语言"
              trigger={(_open, toggle) => (
                <button type="button" className="icon-btn icon-btn-compact" aria-label="切换语言" onClick={toggle}>
                  <Globe size={15} />
                </button>
              )}
              items={LOCALES.map((item) => ({
                id: item.code,
                label: `${item.native}${item.dir === 'rtl' ? ' · RTL' : ''}`,
                onSelect: () => setLocale(item.code),
              }))}
            />
            <button
              type="button"
              className="icon-btn icon-btn-compact"
              aria-label={theme === 'dark' ? dict.common.themeLight : dict.common.themeDark}
              onClick={toggleTheme}
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          </div>
        </header>

        <div className="auth-divider" aria-hidden="true" />

        <div className="auth-fields">
          <div className="field">
            <label className="field-label" htmlFor="setup-secret">
              {dict.setup.secretLabel}
            </label>
            <input
              ref={secretRef}
              id="setup-secret"
              name="install_secret"
              className="mono ltr-force"
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              value={installSecret}
              placeholder={dict.setup.secretPlaceholder}
              autoComplete="off"
              spellCheck={false}
              disabled={authBusy}
              onChange={(e) => setInstallSecret(e.target.value)}
              onCompositionStart={() => { composingRef.current = true }}
              onCompositionEnd={() => {
                composingRef.current = false
                compEndRef.current = Date.now()
              }}
              onKeyDown={handleKeyDown}
            />
            <div className="setup-cmd-row">
              <code className="mono ltr-force" style={{ fontSize: 'var(--fs-caption)' }}>{catCmd}</code>
              <button
                type="button"
                className={`btn btn-sm btn-ghost ${copied ? 'copy-bounce' : ''}`}
                style={{ minWidth: 34, minHeight: 34, padding: '0 8px' }}
                aria-label={dict.common.copy}
                onClick={() => void handleCopyCmd()}
              >
                {copied ? <Check size={12} style={{ color: 'var(--good)' }} /> : <Copy size={12} />}
              </button>
            </div>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="setup-email">
              {dict.setup.emailLabel}
            </label>
            <input
              ref={emailRef}
              id="setup-email"
              name="email"
              className="ltr-force"
              type="email"
              inputMode="email"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              value={email}
              placeholder="admin@example.com"
              autoComplete="username"
              spellCheck={false}
              disabled={authBusy}
              onChange={(e) => setEmail(e.target.value)}
              onCompositionStart={() => { composingRef.current = true }}
              onCompositionEnd={() => {
                composingRef.current = false
                compEndRef.current = Date.now()
              }}
              onKeyDown={handleKeyDown}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor="setup-password">
              {dict.setup.passwordLabel}
            </label>
            <div className="auth-input-wrap">
              <input
                ref={passwordRef}
                id="setup-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoCapitalize="none"
                enterKeyHint="next"
                value={password}
                placeholder="至少 8 位"
                autoComplete="new-password"
                disabled={authBusy}
                onChange={(e) => setPassword(e.target.value)}
                onCompositionStart={() => { composingRef.current = true }}
                onCompositionEnd={() => {
                  composingRef.current = false
                  compEndRef.current = Date.now()
                }}
                onKeyDown={handleKeyDown}
              />
              <button
                type="button"
                className="auth-eye-btn"
                aria-label={showPassword ? '隐藏密码' : '显示密码'}
                aria-pressed={showPassword}
                onClick={() => setShowPassword((v) => !v)}
              >
                {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
            {password.length > 0 && (
              <div className="strength-bars ltr-force" aria-label={`密码强度：${strength.label}`}>
                {[1, 2, 3, 4].map((lvl) => (
                  <span key={lvl} className="strength-seg" data-active={strength.score >= lvl ? strength.tone : 'off'} />
                ))}
              </div>
            )}
          </div>

          <div className="field">
            <label className="field-label" htmlFor="setup-confirm">
              {dict.setup.confirmPasswordLabel}
            </label>
            <input
              ref={confirmRef}
              id="setup-confirm"
              name="confirm_password"
              type={showPassword ? 'text' : 'password'}
              autoCapitalize="none"
              enterKeyHint="go"
              value={confirmPassword}
              placeholder="再次输入密码"
              autoComplete="new-password"
              disabled={authBusy}
              onChange={(e) => setConfirmPassword(e.target.value)}
              onCompositionStart={() => { composingRef.current = true }}
              onCompositionEnd={() => {
                composingRef.current = false
                compEndRef.current = Date.now()
              }}
              onKeyDown={handleKeyDown}
            />
          </div>
        </div>

        <button
          type="submit"
          className={`btn btn-primary auth-submit-btn ${authBusy ? 'is-loading' : ''}`.trim()}
          disabled={authBusy}
        >
          <span>{authBusy ? dict.setup.submitting : dict.setup.submit}</span>
        </button>
      </form>
    </main>
  )
}

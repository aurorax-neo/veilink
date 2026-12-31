import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { Eye, EyeOff, Globe, Moon, Sun } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { isImeComposingEnter, triggerHaptic, validateEmailAddress } from '../format'
import { LOCALES } from '../i18n'
import { Dropdown } from '../components/ui/Controls'

export function LoginView() {
  const { authBusy, submitLogin, toast, theme, toggleTheme, setLocale, dict } = useConsole()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [revealed, setRevealed] = useState(false)
  const emailRef = useRef<HTMLInputElement>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const composingRef = useRef(false)
  const compEndRef = useRef(0)

  useEffect(() => {
    if (typeof window !== 'undefined' && window.innerWidth > 768) {
      emailRef.current?.focus()
    }
  }, [])

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (composingRef.current || isImeComposingEnter(e.nativeEvent, compEndRef.current)) {
      e.preventDefault()
    }
  }

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (composingRef.current || (compEndRef.current > 0 && Date.now() - compEndRef.current < 500)) return
    const emailErr = validateEmailAddress(email)
    if (emailErr) {
      toast(emailErr, true, 'auth-notice')
      emailRef.current?.focus()
      return
    }
    if (!password) {
      toast('请输入密码。', true, 'auth-notice')
      passwordRef.current?.focus()
      return
    }
    triggerHaptic(12)
    void submitLogin(email.trim(), password)
  }

  return (
    <main id="login-main" className="auth-screen">
      <form className="login-card" noValidate onSubmit={handleSubmit}>
        <header className="auth-head">
          <div className="auth-brand">
            <div className="auth-brand-mark" aria-hidden="true">
              <svg viewBox="0 0 32 32" width={18} height={18} fill="currentColor">
                <path d="M7.5 8.5h4.4L16 20.2 20.1 8.5H24.5L17.4 24.5h-2.8L7.5 8.5z" />
              </svg>
            </div>
            <div className="auth-brand-copy">
              <h1 className="auth-brand-title">{dict.appName}</h1>
              <p className="auth-brand-sub">{dict.controlPlane}</p>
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
            <label className="field-label" htmlFor="login-email">
              {dict.login.emailLabel}
            </label>
            <input
              ref={emailRef}
              id="login-email"
              name="email"
              className="ltr-force"
              type="email"
              inputMode="email"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              value={email}
              placeholder={dict.login.emailPlaceholder}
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
            <label className="field-label" htmlFor="login-password">
              {dict.login.passwordLabel}
            </label>
            <div className="auth-input-wrap">
              <input
                ref={passwordRef}
                id="login-password"
                name="password"
                type={revealed ? 'text' : 'password'}
                autoCapitalize="none"
                enterKeyHint="go"
                value={password}
                placeholder={dict.login.passwordPlaceholder}
                autoComplete="current-password"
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
                aria-label={revealed ? '隐藏密码' : '显示密码'}
                aria-pressed={revealed}
                onClick={() => setRevealed((v) => !v)}
              >
                {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>
        </div>

        <button
          type="submit"
          className={`btn btn-primary auth-submit-btn ${authBusy ? 'is-loading' : ''}`.trim()}
          disabled={authBusy}
        >
          <span>{authBusy ? dict.login.submitting : dict.login.submit}</span>
        </button>
      </form>
    </main>
  )
}

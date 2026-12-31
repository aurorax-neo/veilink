import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Eye, EyeOff, Lock, LogOut, Mail, Save, ShieldCheck } from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import { evaluatePasswordStrength, formatTime, validateEmailAddress } from '../format'
import { registerPageRefresh } from '../pageRefresh'
import { Badge } from '../components/ui/Badge'
import { Checkbox } from '../components/ui/Controls'
import { ConfirmModal } from '../components/ui/Overlays'

export function AccountView() {
  const { currentUser, refreshAccount, requestLogout, toast, dict } = useConsole()

  const [emailCurrentPw, setEmailCurrentPw] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [showEmailPw, setShowEmailPw] = useState(false)
  const [savingEmail, setSavingEmail] = useState(false)

  const [pwCurrent, setPwCurrent] = useState('')
  const [pwNext, setPwNext] = useState('')
  const [pwConfirm, setPwConfirm] = useState('')
  const [showPwCurrent, setShowPwCurrent] = useState(false)
  const [showPwNext, setShowPwNext] = useState(false)
  const [showPwConfirm, setShowPwConfirm] = useState(false)
  const [revokeOthersOnPw, setRevokeOthersOnPw] = useState(true)
  const [savingPw, setSavingPw] = useState(false)
  const [revokeConfirmOpen, setRevokeConfirmOpen] = useState(false)

  const newEmailRef = useRef<HTMLInputElement>(null)
  const emailPwRef = useRef<HTMLInputElement>(null)
  const pwCurRef = useRef<HTMLInputElement>(null)
  const pwNextRef = useRef<HTMLInputElement>(null)
  const pwConfirmRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    void refreshAccount()
    return registerPageRefresh(() => refreshAccount())
  }, [refreshAccount])

  const handleChangeEmail = async (e: FormEvent) => {
    e.preventDefault()
    const problem = validateEmailAddress(newEmail)
    if (problem) {
      toast(problem, true, 'account-notice')
      newEmailRef.current?.focus()
      return
    }
    if (!emailCurrentPw) {
      toast('请输入当前管理员密码以验证身份。', true, 'account-notice')
      emailPwRef.current?.focus()
      return
    }
    setSavingEmail(true)
    try {
      await api('/auth/email', 'POST', { current_password: emailCurrentPw, new_email: newEmail.trim() })
      setEmailCurrentPw('')
      setNewEmail('')
      await refreshAccount()
      toast('管理员邮箱已更新。', false, 'account-notice')
    } catch (err) {
      toast(err instanceof Error ? err.message : '修改邮箱失败', true, 'account-notice')
    } finally {
      setSavingEmail(false)
    }
  }

  const pwStrength = evaluatePasswordStrength(pwNext)

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault()
    if (!pwCurrent) {
      toast('请输入当前密码。', true, 'account-notice')
      pwCurRef.current?.focus()
      return
    }
    if (!pwStrength.valid) {
      toast('新密码长度至少需要 8 位。', true, 'account-notice')
      pwNextRef.current?.focus()
      return
    }
    if (pwNext !== pwConfirm) {
      toast('两次输入的新密码不一致。', true, 'account-notice')
      pwConfirmRef.current?.focus()
      return
    }
    setSavingPw(true)
    try {
      const res = await api<{ ok: boolean; revoked_sessions?: number }>('/auth/password', 'POST', {
        current_password: pwCurrent,
        new_password: pwNext,
        revoke_other_sessions: revokeOthersOnPw,
      })
      setPwCurrent('')
      setPwNext('')
      setPwConfirm('')
      await refreshAccount()
      toast(
        res.revoked_sessions
          ? `密码已更新，并已注销 ${res.revoked_sessions} 个其它会话。`
          : '管理员登录密码已更新。',
        false,
        'account-notice',
      )
    } catch (err) {
      toast(err instanceof Error ? err.message : '修改密码失败', true, 'account-notice')
    } finally {
      setSavingPw(false)
    }
  }

  const handleRevokeOthers = async (): Promise<void> => {
    const res = await api<{ ok: boolean; revoked_sessions: number }>('/auth/sessions/revoke-others', 'POST', {})
    await refreshAccount()
    setRevokeConfirmOpen(false)
    toast(`已注销 ${res.revoked_sessions || 0} 个其它设备的会话。`, false, 'account-notice')
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <section className="panel">
        <header className="panel-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldCheck size={16} style={{ color: 'var(--accent-strong)' }} />
            <h2>{dict.settings.accountTitle}</h2>
          </div>
          <div className="action-group-end">
            <button type="button" className="btn btn-sm" onClick={() => setRevokeConfirmOpen(true)}>
              注销其它会话
            </button>
            <button type="button" className="btn btn-sm btn-danger-ghost" onClick={requestLogout}>
              <LogOut size={14} />
              <span>{dict.common.signOut}</span>
            </button>
          </div>
        </header>

        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))' }}>
            <div style={{ padding: 12, borderRadius: 'var(--radius-md)', background: 'var(--surface-1)' }}>
              <div className="cell-sub">管理员邮箱</div>
              <div style={{ marginBlockStart: 6, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <strong className="ltr-force">{currentUser?.email || '—'}</strong>
                <Badge text="唯一管理员" tone="accent" />
              </div>
            </div>
            <div style={{ padding: 12, borderRadius: 'var(--radius-md)', background: 'var(--surface-1)' }}>
              <div className="cell-sub">活跃会话</div>
              <div className="tabular" style={{ marginBlockStart: 6, fontWeight: 'var(--fw-semibold)' }}>
                {currentUser?.active_sessions ?? 1}
              </div>
            </div>
            <div style={{ padding: 12, borderRadius: 'var(--radius-md)', background: 'var(--surface-1)' }}>
              <div className="cell-sub">最近登录</div>
              <div className="tabular ltr-force" style={{ marginBlockStart: 6, fontWeight: 'var(--fw-medium)' }}>
                {currentUser?.last_login ? formatTime(currentUser.last_login) : '—'}
              </div>
            </div>
          </div>

          <div className="bento-2">
            {/* Change Email Form */}
            <form
              noValidate
              onSubmit={handleChangeEmail}
              style={{ padding: 16, borderRadius: 'var(--radius-md)', background: 'var(--surface-1)', display: 'flex', flexDirection: 'column', gap: 12 }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 'var(--fw-semibold)' }}>
                <Mail size={15} style={{ color: 'var(--accent-strong)' }} />
                <span>修改管理员邮箱</span>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="chg-email-new">新邮箱地址</label>
                <input
                  ref={newEmailRef}
                  id="chg-email-new"
                  className="ltr-force"
                  type="email"
                  inputMode="email"
                  autoCapitalize="none"
                  autoCorrect="off"
                  enterKeyHint="next"
                  placeholder="new-admin@example.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="chg-email-pw">当前登录密码</label>
                <div className="auth-input-wrap">
                  <input
                    ref={emailPwRef}
                    id="chg-email-pw"
                    type={showEmailPw ? 'text' : 'password'}
                    autoCapitalize="none"
                    enterKeyHint="done"
                    autoComplete="current-password"
                    value={emailCurrentPw}
                    onChange={(e) => setEmailCurrentPw(e.target.value)}
                  />
                  <button
                    type="button"
                    className="auth-eye-btn"
                    aria-label={showEmailPw ? '隐藏密码' : '显示密码'}
                    aria-pressed={showEmailPw}
                    onClick={() => setShowEmailPw((v) => !v)}
                  >
                    {showEmailPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <div className="form-actions" style={{ marginBlockStart: 'auto', paddingBlockStart: 4 }}>
                <button type="submit" className={`btn btn-sm btn-primary ${savingEmail ? 'is-loading' : ''}`.trim()} disabled={savingEmail}>
                  <Save size={14} />
                  <span>{savingEmail ? '正在更新…' : '保存新邮箱'}</span>
                </button>
              </div>
            </form>

            {/* Change Password Form */}
            <form
              noValidate
              onSubmit={handleChangePassword}
              style={{ padding: 16, borderRadius: 'var(--radius-md)', background: 'var(--surface-1)', display: 'flex', flexDirection: 'column', gap: 12 }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 'var(--fw-semibold)' }}>
                <Lock size={15} style={{ color: 'var(--accent-strong)' }} />
                <span>修改登录密码</span>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="chg-pw-cur">当前密码</label>
                <div className="auth-input-wrap">
                  <input
                    ref={pwCurRef}
                    id="chg-pw-cur"
                    type={showPwCurrent ? 'text' : 'password'}
                    autoCapitalize="none"
                    enterKeyHint="next"
                    autoComplete="current-password"
                    value={pwCurrent}
                    onChange={(e) => setPwCurrent(e.target.value)}
                  />
                  <button
                    type="button"
                    className="auth-eye-btn"
                    aria-label={showPwCurrent ? '隐藏当前密码' : '显示当前密码'}
                    aria-pressed={showPwCurrent}
                    onClick={() => setShowPwCurrent((v) => !v)}
                  >
                    {showPwCurrent ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <div className="field">
                <div className="field-label">
                  <label htmlFor="chg-pw-new">新密码（至少 8 位）</label>
                  {pwNext.length > 0 && <span className="cell-sub">{pwStrength.label}</span>}
                </div>
                <div className="auth-input-wrap">
                  <input
                    ref={pwNextRef}
                    id="chg-pw-new"
                    type={showPwNext ? 'text' : 'password'}
                    autoCapitalize="none"
                    enterKeyHint="next"
                    autoComplete="new-password"
                    value={pwNext}
                    onChange={(e) => setPwNext(e.target.value)}
                  />
                  <button
                    type="button"
                    className="auth-eye-btn"
                    aria-label={showPwNext ? '隐藏新密码' : '显示新密码'}
                    aria-pressed={showPwNext}
                    onClick={() => setShowPwNext((v) => !v)}
                  >
                    {showPwNext ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
                <div className="strength-bars ltr-force" style={{ opacity: pwNext.length > 0 ? 1 : 0.35 }}>
                  {[1, 2, 3, 4].map((lvl) => (
                    <span
                      key={lvl}
                      className="strength-seg"
                      data-active={pwNext.length > 0 && pwStrength.score >= lvl ? pwStrength.tone : 'off'}
                    />
                  ))}
                </div>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="chg-pw-confirm">确认新密码</label>
                <div className="auth-input-wrap">
                  <input
                    ref={pwConfirmRef}
                    id="chg-pw-confirm"
                    type={showPwConfirm ? 'text' : 'password'}
                    autoCapitalize="none"
                    enterKeyHint="done"
                    autoComplete="new-password"
                    value={pwConfirm}
                    onChange={(e) => setPwConfirm(e.target.value)}
                  />
                  <button
                    type="button"
                    className="auth-eye-btn"
                    aria-label={showPwConfirm ? '隐藏确认密码' : '显示确认密码'}
                    aria-pressed={showPwConfirm}
                    onClick={() => setShowPwConfirm((v) => !v)}
                  >
                    {showPwConfirm ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <Checkbox
                checked={revokeOthersOnPw}
                label="修改密码后同时注销其它设备会话"
                onChange={setRevokeOthersOnPw}
              />
              <div className="form-actions">
                <button type="submit" className={`btn btn-sm btn-primary ${savingPw ? 'is-loading' : ''}`.trim()} disabled={savingPw}>
                  <Save size={14} />
                  <span>{savingPw ? '正在更新…' : '更新登录密码'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      </section>

      <ConfirmModal
        open={revokeConfirmOpen}
        onClose={() => setRevokeConfirmOpen(false)}
        danger
        title="注销其它设备会话"
        description="除当前浏览器外，所有其它已登录设备将立即下线并需要重新验证密码。"
        confirmLabel="确认注销其它会话"
        cancelLabel={dict.common.cancel}
        onConfirm={handleRevokeOthers}
      />
    </div>
  )
}

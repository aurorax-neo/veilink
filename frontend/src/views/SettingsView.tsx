import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Compass, RotateCcw, Save, Server } from 'lucide-react'
import { api, ApiError } from '../api'
import { useConsole } from '../context/ConsoleContext'
import { LOCALES } from '../i18n'
import { registerPageRefresh } from '../pageRefresh'
import type { LocaleCode, MasterServiceConfig, WebStatus } from '../types'
import { Alert, Badge, EmptyState } from '../components/ui/Badge'
import { PageTabBar, Segmented, Select } from '../components/ui/Controls'
import { ConfirmModal } from '../components/ui/Overlays'
import { SkeletonCards } from '../components/ui/Skeleton'

type SettingsTab = 'service' | 'appearance'

export function SettingsView() {
  const { theme, toggleTheme, locale, setLocale, setTourOpen, routeTab, setRouteTab, toast, dict } = useConsole()

  const activeTab: SettingsTab = routeTab === 'appearance' ? 'appearance' : 'service'

  const [status, setStatus] = useState<WebStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [service, setService] = useState<MasterServiceConfig>({ listen_addr: '', scheme: 'http', cert_file: '', key_file: '' })
  const [savedService, setSavedService] = useState<MasterServiceConfig | null>(null)
  const [serviceLoaded, setServiceLoaded] = useState(false)
  const [confirmSaveOpen, setConfirmSaveOpen] = useState(false)
  const [serviceNotice, setServiceNotice] = useState<{ text: string; bad: boolean } | null>(null)
  const listenInputRef = useRef<HTMLInputElement | null>(null)

  const isDirty = useMemo(
    () => Boolean(serviceLoaded && savedService && JSON.stringify(service) !== JSON.stringify(savedService)),
    [serviceLoaded, service, savedService],
  )
  const isDirtyRef = useRef(false)
  isDirtyRef.current = isDirty

  const loadAll = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true)
      setLoadError('')
    }
    try {
      const res = await api<WebStatus>('/web/config')
      setStatus(res)
    } catch (e) {
      if (!silent) setLoadError(e instanceof ApiError ? e.message : '加载失败')
    } finally {
      if (!silent) setLoading(false)
    }

    try {
      const cfg = await api<MasterServiceConfig>('/master/config')
      setSavedService(cfg)
      if (!silent || !isDirtyRef.current) {
        setService(cfg)
      }
      setServiceLoaded(true)
      setServiceNotice(null)
    } catch (e) {
      setServiceNotice({ text: e instanceof ApiError ? e.message : '服务配置加载失败', bad: true })
    }
  }, [])

  useEffect(() => {
    void loadAll(false)
    return registerPageRefresh(() => loadAll(true))
  }, [loadAll])

  const resetService = () => {
    if (savedService) setService(savedService)
  }

  const handleRequestSaveService = () => {
    if (!service.listen_addr.trim()) {
      toast('请填写监听地址（例如 127.0.0.1:2545）。', true, 'settings-err')
      listenInputRef.current?.focus()
      return
    }
    if (service.scheme === 'https' && (!service.cert_file.trim() || !service.key_file.trim())) {
      toast('启用 HTTPS 管理面时，请填写 TLS 证书与私钥文件路径。', true, 'settings-err')
      return
    }
    setConfirmSaveOpen(true)
  }

  const commitSaveService = async (): Promise<void> => {
    setServiceNotice(null)
    const payload: MasterServiceConfig = {
      listen_addr: service.listen_addr.trim(),
      scheme: service.scheme,
      cert_file: service.cert_file.trim(),
      key_file: service.key_file.trim(),
    }
    const res = await api<{ ok: boolean; need_restart?: string[] }>('/master/config', 'POST', payload)
    const text = res.need_restart?.length ? '监听配置已保存，重启 Master 后生效。' : '监听配置已保存。'
    setService(payload)
    setSavedService(payload)
    setConfirmSaveOpen(false)
    toast(text, false, 'settings-ok')
  }

  if (loading) return <SkeletonCards count={2} />
  if (loadError) return <div className="panel"><EmptyState title="加载失败" description={loadError} /></div>

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <PageTabBar<SettingsTab>
        ariaLabel="系统设置分区"
        value={activeTab}
        onChange={(next) => setRouteTab(next)}
        options={[
          { value: 'service', label: dict.settings.serviceTitle },
          { value: 'appearance', label: dict.settings.appearanceTitle },
        ]}
      />

      {activeTab === 'service' ? (
        <section className="panel">
          <header className="panel-head">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <Server size={15} style={{ color: 'var(--accent-strong)' }} />
              <h2>{dict.settings.serviceTitle}</h2>
              {status && (
                <Badge
                  text={status.serving ? '控制面运行正常' : '不可用'}
                  tone={status.serving ? 'good' : 'bad'}
                  dot
                  pulse={status.serving}
                />
              )}
            </div>
          </header>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="form-grid-2">
              <div className="field">
                <label className="field-label" htmlFor="svc-listen">监听地址（IP:Port）</label>
                <input
                  ref={listenInputRef}
                  id="svc-listen"
                  className="mono ltr-force"
                  type="text"
                  disabled={!serviceLoaded}
                  placeholder="127.0.0.1:2545"
                  value={service.listen_addr}
                  onChange={(e) => setService((p) => ({ ...p, listen_addr: e.target.value }))}
                />
              </div>
              <div className="field">
                <span className="field-label">管理面协议</span>
                <Segmented<'http' | 'https'>
                  ariaLabel="管理协议"
                  value={service.scheme}
                  disabled={!serviceLoaded}
                  onChange={(scheme) => setService((p) => ({ ...p, scheme }))}
                  options={[
                    { value: 'http', label: 'HTTP' },
                    { value: 'https', label: 'HTTPS' },
                  ]}
                />
              </div>
              {service.scheme === 'https' && (
                <>
                  <div className="field">
                    <label className="field-label" htmlFor="svc-cert">TLS 证书文件路径</label>
                    <input
                      id="svc-cert"
                      className="mono ltr-force"
                      type="text"
                      placeholder="/data/cert.pem"
                      value={service.cert_file}
                      onChange={(e) => setService((p) => ({ ...p, cert_file: e.target.value }))}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="svc-key">TLS 私钥文件路径</label>
                    <input
                      id="svc-key"
                      className="mono ltr-force"
                      type="text"
                      placeholder="/data/key.pem"
                      value={service.key_file}
                      onChange={(e) => setService((p) => ({ ...p, key_file: e.target.value }))}
                    />
                  </div>
                </>
              )}
            </div>
            {serviceNotice && (
              <Alert tone={serviceNotice.bad ? 'bad' : 'info'}>{serviceNotice.text}</Alert>
            )}
            <div className="form-actions">
              {isDirty && <button type="button" className="btn btn-sm btn-ghost" onClick={resetService}><RotateCcw size={13} /><span>{dict.common.reset}</span></button>}
              <button type="button" className="btn btn-sm btn-primary" disabled={!isDirty} onClick={handleRequestSaveService}><Save size={14} /><span>{dict.settings.saveConfig}</span></button>
            </div>
          </div>
        </section>
      ) : (
        <section className="panel">
          <header className="panel-head">
            <h2>{dict.settings.appearanceTitle}</h2>
            <button type="button" className="btn btn-sm" onClick={() => setTourOpen(true)}>
              <Compass size={14} />
              <span>{dict.settings.restartTour}</span>
            </button>
          </header>
          <div className="panel-body">
            <div className="form-grid-2">
              <div className="field">
                <span className="field-label">外观</span>
                <Segmented<'dark' | 'light'>
                  ariaLabel="主题切换"
                  value={theme}
                  onChange={(next) => { if (next !== theme) toggleTheme() }}
                  options={[
                    { value: 'dark', label: '深色' },
                    { value: 'light', label: '浅色' },
                  ]}
                />
              </div>
              <div className="field">
                <span className="field-label">语言</span>
                <Select<LocaleCode>
                  ariaLabel="控制台语言"
                  value={locale}
                  onChange={setLocale}
                  options={LOCALES.map((item) => ({
                    value: item.code,
                    label: `${item.native}${item.dir === 'rtl' ? ' · RTL' : ''}`,
                  }))}
                />
              </div>
            </div>
          </div>
        </section>
      )}

      <ConfirmModal
        open={confirmSaveOpen}
        onClose={() => setConfirmSaveOpen(false)}
        title="保存 Master 监听配置"
        description={
          <>
            即将写入新监听地址 <code className="ltr-force">{`${service.scheme}://${service.listen_addr || '—'}`}</code>。变更后需重启 Master 进程方可生效，请确认监听地址与证书路径正确。
          </>
        }
        confirmLabel="确认保存"
        cancelLabel={dict.common.cancel}
        onConfirm={commitSaveService}
      />
    </div>
  )
}

import { useCallback, useEffect, useState } from 'react'
import { Compass, Info, Keyboard, RefreshCw, Scale } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { registerPageRefresh } from '../pageRefresh'
import { Badge } from '../components/ui/Badge'

export function AboutView() {
  const { software, versionError, versionWarning, reloadVersion, setTourOpen, toast, dict } = useConsole()
  const [checking, setChecking] = useState(false)

  useEffect(() => {
    return registerPageRefresh(async () => {
      await reloadVersion()
    })
  }, [reloadVersion])

  const handleManualCheck = useCallback(async () => {
    if (checking) return
    setChecking(true)
    try {
      await reloadVersion()
      toast('版本信息已校验更新。', false, 'version-check')
    } finally {
      setChecking(false)
    }
  }, [checking, reloadVersion, toast])

  const backendVer = software?.backend_version || (versionError ? '—' : '…')
  const apiVer = software?.api_version || 'v1'
  const webVer =
    software?.web_version && software.web_version !== 'prebundled'
      ? software.web_version
      : software?.backend_version || 'embedded'

  return (
    <div className="about-grid">
      <section className="panel">
        <div className="panel-head">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <Info size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>{dict.about.runtimeTitle}</h2>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={checking}
            onClick={() => void handleManualCheck()}
          >
            <RefreshCw size={13} className={checking ? 'spin' : ''} />
            <span>{dict.about.checkVersion}</span>
          </button>
        </div>
        <div className="panel-body">
          <div className="kv-list">
            <div className="kv-row">
              <span className="cell-sub">{dict.about.backendVersion}</span>
              <span className="mono tabular ltr-force" style={{ fontWeight: 'var(--fw-medium)' }}>
                {backendVer}
              </span>
            </div>
            <div className="kv-row">
              <span className="cell-sub">{dict.about.apiVersion}</span>
              <span className="mono tabular ltr-force">{apiVer}</span>
            </div>
            <div className="kv-row">
              <span className="cell-sub">{dict.about.webVersion}</span>
              <span className="mono tabular ltr-force">{webVer}</span>
            </div>
            <div className="kv-row">
              <span className="cell-sub">{dict.about.deliveryMode}</span>
              <Badge text={dict.about.prebundledLabel} tone="neutral" />
            </div>
          </div>
          {versionWarning && (
            <p className="inline-alert tone-warn" style={{ marginBlockStart: 12 }}>
              {versionWarning}
            </p>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <Scale size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>{dict.about.licenseTitle}</h2>
          </div>
          <Badge text={dict.about.licenseName} tone="neutral" />
        </div>
        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <p style={{ color: 'var(--text-secondary)', fontSize: 'var(--fs-body)' }}>{dict.about.licenseDesc}</p>
          <div
            style={{
              paddingBlockStart: 12,
              borderBlockStart: 'var(--hairline-width) solid var(--line-hairline)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <strong style={{ fontSize: 'var(--fs-body)', fontWeight: 'var(--fw-medium)' }}>
              {dict.about.requiredNoticesTitle}
            </strong>
            <div className="mono ltr-force" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-secondary)' }}>
              Required Notice: Copyright 2026 Veilink Authors (https://github.com/aurorax-neo/veilink)
            </div>
            <div className="mono ltr-force" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-secondary)' }}>
              Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
            </div>
          </div>
          <div
            style={{
              paddingBlockStart: 12,
              borderBlockStart: 'var(--hairline-width) solid var(--line-hairline)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <strong style={{ fontSize: 'var(--fs-body)', fontWeight: 'var(--fw-medium)' }}>{dict.about.tourTitle}</strong>
              <span className="cell-sub">{dict.about.tourDesc}</span>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => setTourOpen(true)}>
              <Compass size={14} />
              <span>{dict.settings.restartTour}</span>
            </button>
          </div>
        </div>
      </section>

      <section className="panel" style={{ gridColumn: '1 / -1' }}>
        <div className="panel-head">
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <Keyboard size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>{dict.about.shortcutsTitle}</h2>
          </div>
        </div>
        <div className="panel-body">
          <div className="kv-list">
            <div className="kv-row">
              <span>{dict.about.shortcutCmdk}</span>
              <span className="cmdk-kbd ltr-force">⌘K / Ctrl+K</span>
            </div>
            <div className="kv-row">
              <span>{dict.about.shortcutStep}</span>
              <span className="cmdk-kbd ltr-force">↑ / ↓</span>
            </div>
            <div className="kv-row">
              <span>{dict.about.shortcutEsc}</span>
              <span className="cmdk-kbd ltr-force">Esc</span>
            </div>
          </div>
        </div>
      </section>
    </div>
  )
}

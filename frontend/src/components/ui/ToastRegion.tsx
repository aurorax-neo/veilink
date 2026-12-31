import { useEffect } from 'react'
import { Check, AlertCircle, Undo2, X } from 'lucide-react'
import { triggerHaptic } from '../../format'

export interface ToastItem {
  id: number
  key?: string
  text: string
  bad?: boolean
}

export interface SnackbarItem {
  id: number
  text: string
  undoLabel?: string
  onUndo: () => void | Promise<void>
}

export function ToastRegion({
  toasts,
  snackbar,
  onDismissToast,
  onDismissSnackbar,
  onPauseChange,
}: {
  toasts: ToastItem[]
  snackbar: SnackbarItem | null
  onDismissToast: (id: number) => void
  onDismissSnackbar: () => void
  onPauseChange?: (paused: boolean) => void
}) {
  useEffect(() => {
    if (toasts.length === 0) onPauseChange?.(false)
  }, [toasts.length, onPauseChange])

  return (
    <>
      <div
        className="toast-stack"
        aria-live="polite"
        aria-atomic="true"
        onMouseEnter={() => onPauseChange?.(true)}
        onMouseLeave={() => onPauseChange?.(false)}
        onFocus={() => onPauseChange?.(true)}
        onBlur={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
            onPauseChange?.(false)
          }
        }}
      >
        {toasts.map((item) => (
          <div
            key={item.id}
            className={`toast-pill ${item.bad ? 'is-bad' : ''}`.trim()}
            role={item.bad ? 'alert' : 'status'}
          >
            <span className="toast-icon-badge" aria-hidden="true">
              {item.bad ? <AlertCircle size={15} /> : <Check size={15} />}
            </span>
            <span className="toast-pill-text" title={item.text}>
              {item.text}
            </span>
            <button
              type="button"
              className="icon-btn icon-btn-compact toast-close-btn"
              aria-label="关闭提示"
              onClick={() => onDismissToast(item.id)}
            >
              <X size={14} />
            </button>
          </div>
        ))}
      </div>

      {snackbar && (
        <div className="snackbar-host" role="status" aria-live="polite">
          <div key={snackbar.id} className="snackbar-bar">
            <span className="toast-pill-text" title={snackbar.text}>
              {snackbar.text}
            </span>
            <button
              type="button"
              className="btn btn-sm btn-soft"
              onClick={() => {
                triggerHaptic(14)
                const run = snackbar.onUndo
                onDismissSnackbar()
                void Promise.resolve(run()).catch(() => {})
              }}
            >
              <Undo2 size={14} />
              <span>{snackbar.undoLabel || '撤销'}</span>
            </button>
            <button
              type="button"
              className="icon-btn icon-btn-compact"
              aria-label="关闭"
              onClick={onDismissSnackbar}
            >
              <X size={14} />
            </button>
          </div>
        </div>
      )}
    </>
  )
}

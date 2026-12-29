import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  ACCENT_OPTIONS,
  type AccentId,
  type ResolvedTheme,
  type ThemeMode,
  type ThemeTransitionOrigin,
} from '../hooks/useAppearance'
import { validateBaseUrl } from '../api'

interface SettingsPopoverBaseProps {
  themeMode: ThemeMode
  resolvedTheme: ResolvedTheme
  accent: AccentId
  onThemeModeChange: (mode: ThemeMode, origin?: ThemeTransitionOrigin) => void
  onAccentChange: (accent: AccentId) => void
  align?: 'up-right' | 'up-left'
}

interface WorkspaceSettingsProps extends SettingsPopoverBaseProps {
  variant: 'workspace'
  loggingOut: boolean
  onOpenSecurity: () => void
  onOpenParity: () => void
  onLogout: () => Promise<void>
}

interface AuthSettingsProps extends SettingsPopoverBaseProps {
  variant: 'auth'
  serverUrl: string
  disabled?: boolean
  onServerUrlChange: (url: string) => void
}

export type SettingsPopoverProps = WorkspaceSettingsProps | AuthSettingsProps

const THEME_CHOICES: { id: ThemeMode; label: string }[] = [
  { id: 'system', label: 'System' },
  { id: 'light', label: 'Light' },
  { id: 'dark', label: 'Dark' },
]

export function SettingsPopover(props: SettingsPopoverProps) {
  const {
    themeMode,
    resolvedTheme,
    accent,
    onThemeModeChange,
    onAccentChange,
    align = 'up-right',
  } = props

  const [open, setOpen] = useState(false)
  const [devOpen, setDevOpen] = useState(false)
  const [serverDraft, setServerDraft] = useState(props.variant === 'auth' ? props.serverUrl : '')
  const [serverError, setServerError] = useState<string | null>(null)
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const triggerRef = useRef<HTMLButtonElement | null>(null)

  useEffect(() => {
    if (!open) return

    function onPointerDown(e: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        e.preventDefault()
        setOpen(false)
        triggerRef.current?.focus()
      }
    }

    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  function handleToggle() {
    setOpen((prev) => {
      const next = !prev
      if (next && props.variant === 'auth') {
        setServerDraft(props.serverUrl)
        setServerError(null)
      }
      return next
    })
  }

  function handleApplyServer(e: FormEvent) {
    e.preventDefault()
    if (props.variant !== 'auth' || props.disabled) return
    const result = validateBaseUrl(serverDraft)
    if (!result.ok) {
      setServerError(result.error)
      return
    }
    setServerError(null)
    props.onServerUrlChange(result.url)
    setOpen(false)
  }

  return (
    <div ref={wrapRef} className="settings-wrap">
      <button
        ref={triggerRef}
        id={props.variant === 'auth' ? 'auth-settings-btn' : 'settings-toggle-btn'}
        type="button"
        className={`icon-btn ${open ? 'active' : ''}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls="settings-popover"
        aria-label="Settings"
        title="Settings"
        onClick={handleToggle}
      >
        <svg
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </svg>
      </button>

      {open && (
        <div
          id="settings-popover"
          className={`settings-popover ${align}`}
          role="dialog"
          aria-label="Settings"
        >
          <div className="settings-section">
            <div className="settings-label">Theme</div>
            <div className="segmented compact" role="group" aria-label="Color theme">
              {THEME_CHOICES.map((choice) => (
                <button
                  key={choice.id}
                  type="button"
                  aria-pressed={themeMode === choice.id}
                  className={themeMode === choice.id ? 'active' : ''}
                  onClick={(e) => {
                    const rect = e.currentTarget.getBoundingClientRect()
                    onThemeModeChange(choice.id, {
                      x: rect.left + rect.width / 2,
                      y: rect.top + rect.height / 2,
                    })
                  }}
                >
                  {choice.label}
                </button>
              ))}
            </div>
          </div>

          <div className="settings-section">
            <div className="settings-label">Accent</div>
            <div className="accent-swatch-row" role="group" aria-label="Accent color">
              {ACCENT_OPTIONS.map((opt) => {
                const selected = accent === opt.id
                const swatch = resolvedTheme === 'dark' ? opt.swatchDark : opt.swatchLight
                return (
                  <button
                    key={opt.id}
                    type="button"
                    className={`accent-swatch ${selected ? 'active' : ''}`}
                    style={{ background: swatch }}
                    aria-label={`${opt.label} accent`}
                    aria-pressed={selected}
                    title={opt.label}
                    onClick={() => onAccentChange(opt.id)}
                  >
                    {selected && (
                      <svg
                        width="11"
                        height="11"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke={
                          opt.id === 'graphite' && resolvedTheme === 'dark' ? '#111216' : '#FFFFFF'
                        }
                        strokeWidth="3.2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        aria-hidden="true"
                      >
                        <polyline points="20 6 9 17 4 12" />
                      </svg>
                    )}
                  </button>
                )
              })}
            </div>
          </div>

          <div className="settings-divider" />

          {props.variant === 'workspace' && (
            <div className="settings-section">
              <button
                id="open-security-modal-btn"
                type="button"
                className="settings-row-btn"
                onClick={() => {
                  setOpen(false)
                  props.onOpenSecurity()
                }}
              >
                <span className="settings-row-left">
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  </svg>
                  <span>Security</span>
                </span>
              </button>
            </div>
          )}

          <div className="settings-section">
            <button
              id="developer-settings-toggle-btn"
              type="button"
              className="settings-row-btn"
              aria-expanded={devOpen}
              onClick={() => setDevOpen((v) => !v)}
            >
              <span className="settings-row-left">
                <svg
                  width="14"
                  height="14"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <polyline points="16 18 22 12 16 6" />
                  <polyline points="8 6 2 12 8 18" />
                </svg>
                <span>Developer</span>
              </span>
              <svg
                className={`settings-chev ${devOpen ? 'open' : ''}`}
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M9 18l6-6-6-6" />
              </svg>
            </button>

            {devOpen && props.variant === 'workspace' && (
              <div className="settings-subpanel">
                <button
                  id="open-parity-drawer-btn"
                  type="button"
                  className="settings-row-btn"
                  onClick={() => {
                    setOpen(false)
                    props.onOpenParity()
                  }}
                >
                  <span className="settings-row-left">
                    <svg
                      width="14"
                      height="14"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <ellipse cx="12" cy="5" rx="9" ry="3" />
                      <path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3" />
                      <path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5" />
                    </svg>
                    <span>DB Parity Inspector</span>
                  </span>
                </button>
              </div>
            )}

            {devOpen && props.variant === 'auth' && (
              <form
                id="server-config-form"
                className="settings-server-form"
                onSubmit={handleApplyServer}
                noValidate
              >
                <label htmlFor="server-url-input" className="settings-label">
                  Server URL
                </label>
                <div className="settings-server-row">
                  <input
                    id="server-url-input"
                    className="input mono compact-input"
                    type="text"
                    inputMode="url"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    aria-invalid={serverError ? true : undefined}
                    aria-describedby={serverError ? 'server-url-error' : undefined}
                    placeholder="Same origin or http://..."
                    value={serverDraft}
                    disabled={props.disabled}
                    onChange={(e) => {
                      setServerDraft(e.target.value)
                      if (serverError) setServerError(null)
                    }}
                  />
                  <button
                    id="server-url-apply-btn"
                    type="submit"
                    className="btn btn-secondary compact-btn"
                    disabled={props.disabled}
                  >
                    Apply
                  </button>
                </div>
                {serverError && (
                  <div id="server-url-error" className="field-error" role="alert">
                    {serverError}
                  </div>
                )}
              </form>
            )}
          </div>

          {props.variant === 'workspace' && (
            <>
              <div className="settings-divider" />
              <button
                id="logout-btn"
                type="button"
                className="settings-row-btn danger"
                disabled={props.loggingOut}
                onClick={() => {
                  setOpen(false)
                  void props.onLogout()
                }}
              >
                <span className="settings-row-left">
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                    <polyline points="16 17 21 12 16 7" />
                    <line x1="21" y1="12" x2="9" y2="12" />
                  </svg>
                  <span>{props.loggingOut ? 'Signing out…' : 'Sign out'}</span>
                </span>
              </button>
            </>
          )}
        </div>
      )}
    </div>
  )
}

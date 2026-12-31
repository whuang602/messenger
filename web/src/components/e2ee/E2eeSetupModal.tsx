import { useRef, useState, type FormEvent } from 'react'
import type { E2eeSetupResult } from '../../e2ee/engine'
import type { E2eeBootstrapStatus } from '../../e2ee/types'
import { useDialogFocusTrap } from '../../hooks/useDialogFocusTrap'
import { formatUserError } from '../../utils'
import { CloseIcon, KeyIcon, ShieldAlertIcon, ShieldCheckIcon } from '../Icons'

export interface E2eeSetupModalProps {
  username: string
  status: E2eeBootstrapStatus
  hasServerBackup: boolean
  initialMode?: 'auto' | 'reset'
  onSetupNew: (deviceLabel?: string) => Promise<E2eeSetupResult>
  onRestore: (
    recoveryKey: string,
    deviceLabel?: string,
  ) => Promise<{ deviceId: string; restoredEpochsCount: number }>
  onResetIdentity: (currentPassword: string, deviceLabel?: string) => Promise<E2eeSetupResult>
  onClose: () => void
}

export function E2eeSetupModal({
  username,
  status,
  hasServerBackup,
  initialMode = 'auto',
  onSetupNew,
  onRestore,
  onResetIdentity,
  onClose,
}: E2eeSetupModalProps) {
  const defaultMode: 'setup' | 'restore' | 'reset' =
    initialMode === 'reset'
      ? 'reset'
      : status === 'needs_recovery' || status === 'device_revoked'
        ? hasServerBackup
          ? 'restore'
          : 'reset'
        : 'setup'

  const [mode, setMode] = useState<'setup' | 'restore' | 'reset'>(defaultMode)
  const [deviceLabel, setDeviceLabel] = useState('')
  const [recoveryInput, setRecoveryInput] = useState('')
  const [currentPassword, setCurrentPassword] = useState('')
  const [confirmReset, setConfirmReset] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [createdResult, setCreatedResult] = useState<E2eeSetupResult | null>(null)
  const [copied, setCopied] = useState(false)
  const [savedConfirmed, setSavedConfirmed] = useState(false)

  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)

  const canClose = !busy && (createdResult === null || savedConfirmed)

  useDialogFocusTrap({
    open: true,
    containerRef: dialogRef,
    initialFocusRef: closeBtnRef,
    onClose,
    canClose: () => canClose,
  })

  async function handleSetupSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const res = await onSetupNew(deviceLabel.trim() || undefined)
      setCreatedResult(res)
    } catch (err) {
      setError(formatUserError(err, 'Could not enable end-to-end encryption.'))
    } finally {
      setBusy(false)
    }
  }

  async function handleRestoreSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy || !recoveryInput.trim()) return
    setBusy(true)
    setError(null)
    try {
      await onRestore(recoveryInput.trim(), deviceLabel.trim() || undefined)
      onClose()
    } catch (err) {
      setError(formatUserError(err, 'Could not restore with that Recovery Key.'))
    } finally {
      setBusy(false)
    }
  }

  async function handleResetSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy || !confirmReset || !currentPassword) return
    setBusy(true)
    setError(null)
    try {
      const res = await onResetIdentity(currentPassword, deviceLabel.trim() || undefined)
      setCurrentPassword('')
      setCreatedResult(res)
    } catch (err) {
      setError(formatUserError(err, 'Could not reset E2EE identity.'))
    } finally {
      setBusy(false)
    }
  }

  async function handleCopyRecoveryKey() {
    if (!createdResult) return
    try {
      await navigator.clipboard.writeText(createdResult.recoveryKey)
      setCopied(true)
      setTimeout(() => setCopied(false), 2500)
    } catch {
      setError('Could not access clipboard. Select and copy the Recovery Key manually.')
    }
  }

  function handleDownloadRecoveryKey() {
    if (!createdResult) return
    const text = [
      `Messenger End-to-End Encryption Recovery Key (@${username})`,
      `Created: ${new Date().toISOString()}`,
      '',
      `Recovery Key: ${createdResult.recoveryKey}`,
      '',
      'Keep this key in your password manager. The server never sees it.',
      'You will need it to decrypt chat history on new devices or after clearing browser data.',
      '',
    ].join('\n')
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `messenger-recovery-key-${username}.txt`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && canClose) onClose()
      }}
    >
      <div
        ref={dialogRef}
        id="e2ee-setup-modal"
        className="modal modal-e2ee"
        role="dialog"
        aria-modal="true"
        aria-labelledby="e2ee-setup-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="e2ee-setup-title">
              {createdResult
                ? 'Save your Recovery Key'
                : mode === 'restore'
                  ? 'Unlock encrypted history'
                  : mode === 'reset'
                    ? 'Reset E2EE identity'
                    : 'Enable end-to-end encryption'}
            </h2>
            <p className="modal-subtitle">
              {createdResult
                ? 'Shown once. Store it safely to unlock messages on other devices.'
                : mode === 'restore'
                  ? 'Enter your Recovery Key to restore keys and link this browser.'
                  : mode === 'reset'
                    ? 'Generates a brand-new Root Identity key and revokes older devices.'
                    : 'Messages and images encrypt on your device before reaching the server.'}
            </p>
          </div>
          {canClose && (
            <button
              ref={closeBtnRef}
              id="close-e2ee-setup-btn"
              type="button"
              className="icon-btn"
              aria-label="Close encryption dialog"
              onClick={onClose}
            >
              <CloseIcon />
            </button>
          )}
        </div>

        <div className="modal-body e2ee-modal-body">
          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          {createdResult ? (
            <div className="e2ee-recovery-stage">
              <div className="e2ee-callout success">
                <ShieldCheckIcon size={16} />
                <span>
                  End-to-end encryption is now active on this device. Your Recovery Key is never
                  stored in plain text on the server or browser.
                </span>
              </div>

              <div className="e2ee-recovery-box">
                <code id="e2ee-recovery-key-output" className="e2ee-recovery-code">
                  {createdResult.recoveryKey}
                </code>
                <div className="e2ee-recovery-actions">
                  <button
                    id="copy-recovery-key-btn"
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void handleCopyRecoveryKey()}
                  >
                    {copied ? 'Copied' : 'Copy key'}
                  </button>
                  <button
                    id="download-recovery-key-btn"
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleDownloadRecoveryKey}
                  >
                    Download .txt
                  </button>
                </div>
              </div>

              <label className="e2ee-checkbox-row">
                <input
                  id="confirm-saved-recovery-key"
                  type="checkbox"
                  checked={savedConfirmed}
                  onChange={(e) => setSavedConfirmed(e.target.checked)}
                />
                <span>I saved this Recovery Key in my password manager</span>
              </label>

              <div className="modal-footer-actions">
                <button
                  id="finish-e2ee-setup-btn"
                  type="button"
                  className="btn btn-primary"
                  disabled={!savedConfirmed}
                  onClick={onClose}
                >
                  Done
                </button>
              </div>
            </div>
          ) : mode === 'restore' ? (
            <form onSubmit={(e) => void handleRestoreSubmit(e)} className="e2ee-form">
              {status === 'device_revoked' && (
                <div className="e2ee-callout warn">
                  <ShieldAlertIcon size={16} />
                  <span>
                    This browser’s previous E2EE device key was revoked. Enter your Recovery Key to
                    register a new device and unlock history.
                  </span>
                </div>
              )}

              <label className="field">
                <span>Recovery Key</span>
                <textarea
                  id="e2ee-recovery-key-input"
                  className="e2ee-mono-input"
                  rows={3}
                  placeholder="XXXX-XXXX-XXXX-XXXX-..."
                  autoComplete="off"
                  spellCheck={false}
                  value={recoveryInput}
                  disabled={busy}
                  onChange={(e) => setRecoveryInput(e.target.value)}
                  required
                />
              </label>

              <label className="field">
                <span>Device name (optional)</span>
                <input
                  id="e2ee-device-label-input"
                  type="text"
                  maxLength={64}
                  placeholder="e.g. Safari on iPhone, Work Laptop"
                  value={deviceLabel}
                  disabled={busy}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                />
              </label>

              <div className="modal-footer-actions split">
                <button
                  type="button"
                  className="link-btn danger"
                  disabled={busy}
                  onClick={() => {
                    setError(null)
                    setMode('reset')
                  }}
                >
                  Lost Recovery Key? Reset identity
                </button>
                <button
                  id="submit-e2ee-restore-btn"
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy || !recoveryInput.trim()}
                >
                  <KeyIcon size={14} />
                  <span>{busy ? 'Unlocking…' : 'Unlock & restore'}</span>
                </button>
              </div>
            </form>
          ) : mode === 'reset' ? (
            <form onSubmit={(e) => void handleResetSubmit(e)} className="e2ee-form">
              <div className="e2ee-callout danger">
                <ShieldAlertIcon size={16} />
                <span>
                  Resetting generates a new Root Identity key, revokes all older devices, and clears
                  your previous encrypted key backup. Contacts will see a security key-change
                  warning and must re-verify you.
                </span>
              </div>

              <label className="field">
                <span>Current account password</span>
                <input
                  id="e2ee-reset-current-password"
                  type="password"
                  autoComplete="current-password"
                  placeholder="Enter your password to confirm reset"
                  value={currentPassword}
                  disabled={busy}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  required
                />
              </label>

              <label className="field">
                <span>New device name (optional)</span>
                <input
                  id="e2ee-reset-device-label"
                  type="text"
                  maxLength={64}
                  placeholder="e.g. Chrome on Desktop"
                  value={deviceLabel}
                  disabled={busy}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                />
              </label>

              <label className="e2ee-checkbox-row">
                <input
                  id="confirm-e2ee-reset"
                  type="checkbox"
                  checked={confirmReset}
                  disabled={busy}
                  onChange={(e) => setConfirmReset(e.target.checked)}
                />
                <span>I understand older encrypted history cannot be recovered after reset</span>
              </label>

              <div className="modal-footer-actions split">
                {hasServerBackup ? (
                  <button
                    type="button"
                    className="link-btn"
                    disabled={busy}
                    onClick={() => {
                      setError(null)
                      setCurrentPassword('')
                      setMode('restore')
                    }}
                  >
                    Back to Recovery Key
                  </button>
                ) : (
                  <span />
                )}
                <button
                  id="submit-e2ee-reset-btn"
                  type="submit"
                  className="btn btn-danger"
                  disabled={busy || !confirmReset || !currentPassword}
                >
                  {busy ? 'Resetting…' : 'Reset E2EE identity'}
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={(e) => void handleSetupSubmit(e)} className="e2ee-form">
              <div className="e2ee-callout">
                <ShieldCheckIcon size={16} />
                <span>
                  Once enabled, all 1-to-1 and group chats automatically encrypt with native
                  WebCrypto keys. You’ll receive a one-time Recovery Key for syncing other devices.
                </span>
              </div>

              <label className="field">
                <span>Device name (optional)</span>
                <input
                  id="e2ee-setup-device-label"
                  type="text"
                  maxLength={64}
                  placeholder="e.g. Chrome on Linux"
                  value={deviceLabel}
                  disabled={busy}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                />
              </label>

              <div className="modal-footer-actions">
                <button
                  id="submit-e2ee-setup-btn"
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy}
                >
                  <ShieldCheckIcon size={14} />
                  <span>{busy ? 'Generating keys…' : 'Enable end-to-end encryption'}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  )
}

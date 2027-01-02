import { useEffect, useState, type FormEvent } from 'react'
import type { E2eeController } from '../../hooks/useE2ee'
import type { User } from '../../types'
import { formatSessionTimestamp, formatUserError, usernameFor } from '../../utils'
import { KeyIcon, QrCodeIcon, RefreshIcon, ShieldAlertIcon, ShieldCheckIcon } from '../Icons'
import { QrCodeSvg } from '../e2ee/QrCodeSvg'

export interface E2eeSecuritySectionProps {
  me: User
  usersById: Record<string, User>
  e2ee: E2eeController
  busy: boolean
  onOpenSetup: (mode?: 'auto' | 'reset') => void
}

export function E2eeSecuritySection({
  me,
  usersById,
  e2ee,
  busy,
  onOpenSetup,
}: E2eeSecuritySectionProps) {
  const [showMyQr, setShowMyQr] = useState(false)
  const [day0Input, setDay0Input] = useState('')
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [working, setWorking] = useState(false)
  const [revokingDeviceId, setRevokingDeviceId] = useState<string | null>(null)

  const { status: e2eeStatus, refreshMyDevices } = e2ee
  useEffect(() => {
    if (e2eeStatus === 'ready') {
      void refreshMyDevices().catch(() => {})
    }
  }, [e2eeStatus, refreshMyDevices])

  const activeDevices = e2ee.myDevices.filter((d) => !d.revoked_at)

  async function handleRevokeDevice(deviceId: string) {
    if (working || busy) return
    setRevokingDeviceId(deviceId)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const res = await e2ee.revokeDevice(deviceId)
      setStatusMsg(
        res.revokedSelf
          ? 'Revoked this device and cleared its local E2EE keys.'
          : 'Device revoked. Future conversation epochs will exclude it.',
      )
    } catch (err) {
      setErrorMsg(formatUserError(err, 'Could not revoke E2EE device.'))
    } finally {
      setRevokingDeviceId(null)
    }
  }

  async function handleDay0Pin(e: FormEvent) {
    e.preventDefault()
    if (!day0Input.trim() || working) return
    setWorking(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const res = await e2ee.verifyContactByQr(day0Input.trim())
      const uname = usernameFor(res.userId, usersById)
      if (res.outcome === 'mismatch_alarm') {
        setErrorMsg(
          `Key mismatch for @${uname}! The scanned QR does not match the previously pinned key.`,
        )
      } else {
        setStatusMsg(
          res.outcome === 'pinned_day0'
            ? `Pinned @${uname} directly as Verified ✓ (Day-0 zero-TOFU).`
            : `Verified @${uname}’s identity key ✓.`,
        )
        setDay0Input('')
      }
    } catch (err) {
      setErrorMsg(formatUserError(err, 'Could not verify QR ID string.'))
    } finally {
      setWorking(false)
    }
  }

  async function handleGlobalStrictToggle(enabled: boolean) {
    setWorking(true)
    setErrorMsg(null)
    try {
      await e2ee.setStrictVerifiedOnly(enabled)
      setStatusMsg(
        enabled
          ? 'Strict Verified-Only mode enabled globally.'
          : 'Strict Verified-Only mode disabled.',
      )
    } catch (err) {
      setErrorMsg(formatUserError(err, 'Could not update Strict Verified-Only setting.'))
    } finally {
      setWorking(false)
    }
  }

  return (
    <section className="security-section" aria-labelledby="security-e2ee-heading">
      <div className="security-section-head">
        <div>
          <h3 id="security-e2ee-heading">End-to-End Encryption</h3>
          <p className="security-section-sub">
            {e2ee.status === 'ready'
              ? `Active on ${e2ee.deviceLabel ?? 'this browser'} (${activeDevices.length} active ${activeDevices.length === 1 ? 'device' : 'devices'}).`
              : e2ee.status === 'needs_recovery' || e2ee.status === 'device_revoked'
                ? 'Unlock your Recovery Key to restore keys and decrypt history.'
                : e2ee.status === 'error'
                  ? (e2ee.bootstrapError ?? 'Could not verify E2EE status with the server.')
                  : e2ee.status === 'unsupported'
                    ? 'Requires HTTPS or localhost (Web Crypto API unavailable).'
                    : 'Encrypt messages and images client-side so the server never sees plaintext.'}
          </p>
        </div>

        {e2ee.status === 'ready' && (
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={working || busy}
            onClick={() => {
              setErrorMsg(null)
              void e2ee.refreshMyDevices().catch((err: unknown) => {
                setErrorMsg(formatUserError(err, 'Could not refresh E2EE devices.'))
              })
            }}
          >
            <RefreshIcon size={13} />
            <span>Refresh</span>
          </button>
        )}
      </div>

      {errorMsg && (
        <div className="alert alert-error" role="alert">
          {errorMsg}
        </div>
      )}
      {statusMsg && (
        <div className="alert alert-success" role="status">
          {statusMsg}
        </div>
      )}

      {e2ee.status === 'unsupported' ? (
        <div className="e2ee-callout warn">
          <ShieldAlertIcon size={16} />
          <span>
            Open Messenger over HTTPS (or localhost) to enable native WebCrypto end-to-end
            encryption.
          </span>
        </div>
      ) : e2ee.status === 'error' ? (
        <div className="e2ee-callout danger">
          <ShieldAlertIcon size={16} />
          <span>
            {e2ee.bootstrapError ?? 'Failed to load end-to-end encryption keys from the server.'}{' '}
            Reload the page to retry; sending is paused to avoid accidental plaintext leaks.
          </span>
        </div>
      ) : e2ee.status !== 'ready' ? (
        <div className="e2ee-inline-btns">
          <button
            id="security-e2ee-setup-btn"
            type="button"
            className="btn btn-primary btn-sm"
            disabled={busy || e2ee.status === 'loading'}
            onClick={() => onOpenSetup('auto')}
          >
            {e2ee.status === 'needs_recovery' || e2ee.status === 'device_revoked' ? (
              <>
                <KeyIcon size={14} />
                <span>Unlock with Recovery Key</span>
              </>
            ) : (
              <>
                <ShieldCheckIcon size={14} />
                <span>Enable E2EE</span>
              </>
            )}
          </button>
        </div>
      ) : (
        <div className="e2ee-security-stack">
          <div className="e2ee-inline-btns">
            <button
              id="toggle-my-qr-btn"
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setShowMyQr((v) => !v)}
            >
              <QrCodeIcon size={14} />
              <span>{showMyQr ? 'Hide my QR code' : 'Show my QR code'}</span>
            </button>
            <button
              id="security-reset-e2ee-btn"
              type="button"
              className="btn btn-secondary btn-sm danger-text"
              disabled={busy || working}
              onClick={() => onOpenSetup('reset')}
            >
              Reset E2EE identity
            </button>
          </div>

          {showMyQr && e2ee.myQrPayload && (
            <div className="e2ee-my-qr-row">
              <QrCodeSvg value={e2ee.myQrPayload} size={144} label={`QR code for @${me.username}`} />
              <div className="e2ee-my-qr-info">
                <p>Share in person for Day-0 zero-TOFU verification.</p>
                <code className="e2ee-qr-code-snippet">{e2ee.myQrPayload}</code>
              </div>
            </div>
          )}

          <label className="e2ee-toggle-row">
            <div>
              <strong>Strict Verified-Only mode</strong>
              <span>Require Verified ✓ contact identity before sending in any chat.</span>
            </div>
            <input
              id="global-strict-verified-toggle"
              type="checkbox"
              checked={e2ee.strictVerifiedOnly}
              disabled={working || busy}
              onChange={(e) => void handleGlobalStrictToggle(e.target.checked)}
            />
          </label>

          <form onSubmit={(e) => void handleDay0Pin(e)} className="e2ee-day0-form">
            <label className="field">
              <span>Day-0 Direct QR Pin (verify contact before chatting)</span>
              <div className="e2ee-day0-row">
                <input
                  id="day0-qr-pin-input"
                  type="text"
                  className="e2ee-mono-input"
                  placeholder="messenger:id:v1:..."
                  value={day0Input}
                  disabled={working || busy}
                  onChange={(e) => setDay0Input(e.target.value)}
                />
                <button
                  id="day0-qr-pin-btn"
                  type="submit"
                  className="btn btn-secondary btn-sm"
                  disabled={working || busy || !day0Input.trim()}
                >
                  Pin
                </button>
              </div>
            </label>
          </form>

          {e2ee.myDevices.length > 0 && (
            <div className="e2ee-device-list">
              <span className="e2ee-subhead">Registered E2EE devices</span>
              {e2ee.myDevices.map((dev) => {
                const isCurrent = dev.device_id === e2ee.deviceId
                const revoked = Boolean(dev.revoked_at)
                return (
                  <div key={dev.device_id} className="e2ee-device-item">
                    <div className="e2ee-device-meta">
                      <div className="e2ee-device-title">
                        <strong>{dev.label}</strong>
                        {isCurrent && <span className="session-pill current">This device</span>}
                        {revoked && <span className="e2ee-badge key_changed">Revoked</span>}
                      </div>
                      <span className="e2ee-device-sub">
                        {dev.device_id.slice(0, 8)} · Added {formatSessionTimestamp(dev.created_at)}
                      </span>
                    </div>
                    {!revoked && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={revokingDeviceId !== null || busy}
                        onClick={() => void handleRevokeDevice(dev.device_id)}
                      >
                        {revokingDeviceId === dev.device_id ? 'Revoking…' : 'Revoke'}
                      </button>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}
    </section>
  )
}

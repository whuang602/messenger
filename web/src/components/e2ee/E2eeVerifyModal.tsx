import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import type { QrVerifyResult } from '../../e2ee/engine'
import type { ConversationSecurityState } from '../../e2ee/types'
import { useDialogFocusTrap } from '../../hooks/useDialogFocusTrap'
import type { Conversation, User } from '../../types'
import { formatUserError, groupNameFor, isGroupConversation, peerNameFor, usernameFor } from '../../utils'
import { CloseIcon, LockIcon, LockOpenIcon, QrCodeIcon, ShieldAlertIcon, ShieldCheckIcon } from '../Icons'
import { QrCodeSvg } from './QrCodeSvg'

interface BarcodeDetectorLike {
  detect(source: HTMLVideoElement): Promise<Array<{ rawValue?: string }>>
}

interface BarcodeDetectorCtor {
  new (opts?: { formats?: string[] }): BarcodeDetectorLike
}

function getBarcodeDetectorCtor(): BarcodeDetectorCtor | null {
  if (typeof window === 'undefined') return null
  const maybe = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector
  return typeof maybe === 'function' ? maybe : null
}

export interface E2eeVerifyModalProps {
  me: User
  conversation: Conversation
  usersById: Record<string, User>
  security: ConversationSecurityState
  myQrPayload: string | null
  onRefreshBundles: () => Promise<void>
  onVerifyByQr: (qrPayload: string, expectedUserId?: string) => Promise<QrVerifyResult>
  onMarkVerified: (userId: string) => Promise<void>
  onAcceptKeyChange: (userId: string, newIdentityPub: string, markVerified?: boolean) => Promise<void>
  onToggleStrictForConversation: (enabled: boolean) => Promise<void>
  onOpenSetup: () => void
  onClose: () => void
}

export function E2eeVerifyModal({
  me,
  conversation,
  usersById,
  security,
  myQrPayload,
  onRefreshBundles,
  onVerifyByQr,
  onMarkVerified,
  onAcceptKeyChange,
  onToggleStrictForConversation,
  onOpenSetup,
  onClose,
}: E2eeVerifyModalProps) {
  const peerIds = useMemo(
    () => conversation.members.filter((id) => id !== me.id),
    [conversation.members, me.id],
  )
  const [selectedPeerId, setSelectedPeerId] = useState<string | null>(peerIds[0] ?? null)
  const [qrInput, setQrInput] = useState('')
  const [qrFeedback, setQrFeedback] = useState<{ kind: 'ok' | 'danger'; text: string } | null>(null)
  const [copiedQr, setCopiedQr] = useState(false)
  const [scanningCamera, setScanningCamera] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const videoRef = useRef<HTMLVideoElement | null>(null)
  const streamRef = useRef<MediaStream | null>(null)
  const mountedRef = useRef(true)
  const refreshRef = useRef(onRefreshBundles)

  useEffect(() => {
    refreshRef.current = onRefreshBundles
  }, [onRefreshBundles])

  const effectivePeerId =
    selectedPeerId && peerIds.includes(selectedPeerId) ? selectedPeerId : (peerIds[0] ?? null)
  const peerState = effectivePeerId ? (security.contacts[effectivePeerId] ?? null) : null
  const peerName = effectivePeerId ? usernameFor(effectivePeerId, usersById) : null
  const title = isGroupConversation(conversation)
    ? groupNameFor(conversation)
    : peerNameFor(conversation, me.id, usersById)

  const canCameraScan = Boolean(
    getBarcodeDetectorCtor() && typeof navigator !== 'undefined' && navigator.mediaDevices?.getUserMedia,
  )

  useDialogFocusTrap({
    open: true,
    containerRef: dialogRef,
    initialFocusRef: closeBtnRef,
    onClose,
    canClose: () => !busy,
  })

  useEffect(() => {
    void refreshRef.current().catch(() => {})
  }, [conversation.id])

  function stopCamera() {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) track.stop()
      streamRef.current = null
    }
    if (mountedRef.current) {
      setScanningCamera(false)
    }
  }

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (streamRef.current) {
        for (const track of streamRef.current.getTracks()) track.stop()
        streamRef.current = null
      }
    }
  }, [])

  async function runQrVerification(payload: string) {
    setBusy(true)
    setError(null)
    setQrFeedback(null)
    try {
      const res = await onVerifyByQr(payload, effectivePeerId ?? undefined)
      if (!mountedRef.current) return
      if (res.outcome === 'mismatch_alarm') {
        setQrFeedback({
          kind: 'danger',
          text: 'Key mismatch! The scanned QR code does NOT match the server-supplied identity key. Possible MitM attack — do not send sensitive messages until resolved.',
        })
      } else if (res.outcome === 'pinned_day0') {
        setQrFeedback({
          kind: 'ok',
          text: `Pinned @${usernameFor(res.userId, usersById)} directly as Verified ✓ (zero-TOFU).`,
        })
        setQrInput('')
        await refreshRef.current()
      } else {
        setQrFeedback({
          kind: 'ok',
          text: `Verified ✓ — @${usernameFor(res.userId, usersById)}’s identity matches byte-for-byte.`,
        })
        setQrInput('')
      }
    } catch (err) {
      if (mountedRef.current) {
        setError(formatUserError(err, 'Could not verify QR payload.'))
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false)
      }
    }
  }

  async function handleStartCameraScan() {
    const Ctor = getBarcodeDetectorCtor()
    if (!Ctor || !navigator.mediaDevices?.getUserMedia) return
    setError(null)
    setQrFeedback(null)
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      })
      if (!mountedRef.current) {
        for (const track of stream.getTracks()) track.stop()
        return
      }
      streamRef.current = stream
      setScanningCamera(true)
      const detector = new Ctor({ formats: ['qr_code'] })
      requestAnimationFrame(() => {
        if (!mountedRef.current || streamRef.current !== stream) return
        const video = videoRef.current
        if (!video) return
        video.srcObject = stream
        void video.play()
        const tick = async () => {
          if (!mountedRef.current || !streamRef.current || !videoRef.current) return
          if (videoRef.current.readyState >= 2) {
            try {
              const codes = await detector.detect(videoRef.current)
              const hit = codes.find((c) => c.rawValue?.startsWith('messenger:id:v1:'))
              if (hit?.rawValue) {
                stopCamera()
                await runQrVerification(hit.rawValue)
                return
              }
            } catch {
              // ignore transient frame error
            }
          }
          if (mountedRef.current && streamRef.current) {
            setTimeout(() => void tick(), 250)
          }
        }
        void tick()
      })
    } catch (err) {
      stopCamera()
      if (mountedRef.current) {
        setError(formatUserError(err, 'Could not access camera for QR scanning.'))
      }
    }
  }

  async function handleQrSubmit(e: FormEvent) {
    e.preventDefault()
    if (!qrInput.trim() || busy) return
    await runQrVerification(qrInput.trim())
  }

  async function handleCopyMyQr() {
    if (!myQrPayload) return
    try {
      await navigator.clipboard.writeText(myQrPayload)
      setCopiedQr(true)
      setTimeout(() => setCopiedQr(false), 2000)
    } catch {
      setError('Could not copy identity string to clipboard.')
    }
  }

  async function handleMarkVerifiedClick() {
    if (!effectivePeerId || busy) return
    setBusy(true)
    setError(null)
    try {
      await onMarkVerified(effectivePeerId)
      setQrFeedback({ kind: 'ok', text: `Marked @${peerName} as Verified ✓.` })
    } catch (err) {
      setError(formatUserError(err, 'Could not mark contact as verified.'))
    } finally {
      setBusy(false)
    }
  }

  async function handleAcceptKeyChangeClick(targetPub: string, markVerified: boolean) {
    if (!effectivePeerId || !targetPub || busy) return
    setBusy(true)
    setError(null)
    try {
      await onAcceptKeyChange(effectivePeerId, targetPub, markVerified)
      setQrFeedback({
        kind: 'ok',
        text: markVerified
          ? `Switched pin to @${peerName}’s scanned QR identity key (Verified ✓).`
          : `Accepted @${peerName}’s new identity key (unverified). Compare Safety Numbers or scan their QR code to mark Verified ✓.`,
      })
    } catch (err) {
      setError(formatUserError(err, 'Could not update identity key.'))
    } finally {
      setBusy(false)
    }
  }

  const statusMeta = (() => {
    switch (security.kind) {
      case 'verified':
        return {
          tone: 'verified',
          icon: <ShieldCheckIcon size={16} />,
          label: 'Verified End-to-End Encrypted',
          detail:
            security.currentEpoch > 0
              ? `Active on epoch ${security.currentEpoch}. All participants are verified.`
              : 'All participants have verified keys. Next message encrypts automatically.',
        }
      case 'encrypted':
        return {
          tone: 'encrypted',
          icon: <LockIcon size={16} />,
          label: 'End-to-End Encrypted (Unverified)',
          detail:
            security.currentEpoch > 0
              ? `Active on epoch ${security.currentEpoch}. Compare Safety Numbers or scan QR to verify.`
              : 'All participants have E2EE enabled. Compare Safety Numbers or scan QR to verify.',
        }
      case 'key_changed':
        return {
          tone: 'danger',
          icon: <ShieldAlertIcon size={16} />,
          label: 'Security Key Changed — Sending Blocked',
          detail:
            'A contact’s Root Identity key differs from your pinned key. Confirm out-of-band before accepting.',
        }
      case 'downgrade_blocked':
        return {
          tone: 'danger',
          icon: <ShieldAlertIcon size={16} />,
          label: 'Possible Downgrade Attack — Sending Blocked',
          detail:
            'A previously pinned contact no longer advertises an E2EE identity on the server.',
        }
      case 'unverified_strict_blocked':
        return {
          tone: 'warn',
          icon: <ShieldAlertIcon size={16} />,
          label: 'Strict Verified-Only Mode Active',
          detail: 'Verify every unverified participant below before sending new messages.',
        }
      case 'unencrypted_peers':
        return {
          tone: 'muted',
          icon: <LockOpenIcon size={16} />,
          label: 'Not End-to-End Encrypted Yet',
          detail:
            'One or more participants have not enabled E2EE yet. You will be asked before sending plaintext.',
        }
      default:
        return {
          tone: 'muted',
          icon: <LockOpenIcon size={16} />,
          label: 'End-to-End Encryption Not Enabled',
          detail: 'Enable or unlock your E2EE keys to encrypt this conversation automatically.',
        }
    }
  })()

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          stopCamera()
          onClose()
        }
      }}
    >
      <div
        ref={dialogRef}
        id="e2ee-verify-modal"
        className="modal modal-e2ee"
        role="dialog"
        aria-modal="true"
        aria-labelledby="e2ee-verify-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="e2ee-verify-title">Encryption & Verification</h2>
            <p className="modal-subtitle">{title}</p>
          </div>
          <button
            ref={closeBtnRef}
            id="close-e2ee-verify-btn"
            type="button"
            className="icon-btn"
            aria-label="Close encryption dialog"
            disabled={busy}
            onClick={() => {
              stopCamera()
              onClose()
            }}
          >
            <CloseIcon />
          </button>
        </div>

        <div className="modal-body e2ee-modal-body">
          <div className={`e2ee-status-card ${statusMeta.tone}`}>
            <div className="e2ee-status-head">
              {statusMeta.icon}
              <strong>{statusMeta.label}</strong>
            </div>
            <p>{statusMeta.detail}</p>
          </div>

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          {qrFeedback && (
            <div
              className={`e2ee-callout ${qrFeedback.kind === 'danger' ? 'danger' : 'success'}`}
              role="status"
            >
              {qrFeedback.kind === 'danger' ? (
                <ShieldAlertIcon size={16} />
              ) : (
                <ShieldCheckIcon size={16} />
              )}
              <span>{qrFeedback.text}</span>
            </div>
          )}

          {security.kind === 'e2ee_not_ready' ? (
            <div className="e2ee-not-ready-cta">
              <button
                id="verify-modal-enable-e2ee-btn"
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  onClose()
                  onOpenSetup()
                }}
              >
                <ShieldCheckIcon size={14} />
                <span>Set up or unlock E2EE</span>
              </button>
            </div>
          ) : (
            <>
              {peerIds.length > 1 && (
                <div className="e2ee-peer-tabs" role="tablist" aria-label="Group participants">
                  {peerIds.map((uid) => {
                    const st = security.contacts[uid]?.status
                    const active = uid === effectivePeerId
                    return (
                      <button
                        key={uid}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className={`e2ee-peer-pill ${active ? 'active' : ''} ${st === 'key_changed' || st === 'downgrade_blocked' ? 'danger' : st === 'verified' ? 'verified' : ''}`}
                        onClick={() => {
                          setSelectedPeerId(uid)
                          setQrFeedback(null)
                          setError(null)
                        }}
                      >
                        @{usernameFor(uid, usersById)}
                        {st === 'verified' ? ' ✓' : st === 'key_changed' || st === 'downgrade_blocked' ? ' !' : ''}
                      </button>
                    )
                  })}
                </div>
              )}

              {effectivePeerId && peerState && (
                <section className="e2ee-section">
                  <div className="e2ee-section-head">
                    <h3>@{peerName}</h3>
                    <span className={`e2ee-badge ${peerState.status}`}>
                      {peerState.status === 'verified'
                        ? 'Verified ✓'
                        : peerState.status === 'tofu'
                          ? 'Unverified (TOFU)'
                          : peerState.status === 'key_changed'
                            ? 'Key Changed'
                            : peerState.status === 'downgrade_blocked'
                              ? 'Downgrade Alarm'
                              : 'No E2EE Key'}
                    </span>
                  </div>

                  {peerState.status === 'key_changed' && peerState.qrMismatchIdentityPub ? (
                    <div className="e2ee-callout danger">
                      <ShieldAlertIcon size={16} />
                      <div className="e2ee-alarm-actions">
                        <span>
                          QR key mismatch! The in-person QR code you scanned for @{peerName} does
                          NOT match the identity key returned by the server. Switch your pin to the
                          scanned QR key to protect against server substitution.
                        </span>
                        {peerState.qrMismatchSafetyNumber && (
                          <div className="e2ee-safety-card">
                            <span className="e2ee-safety-label">Scanned QR Safety Number</span>
                            <div className="e2ee-safety-grid">
                              {peerState.qrMismatchSafetyNumber.split(' ').map((chunk, i) => (
                                <span key={i} className="e2ee-safety-chunk">
                                  {chunk}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                        <div className="e2ee-inline-btns">
                          <button
                            id="accept-qr-key-btn"
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={busy}
                            onClick={() =>
                              void handleAcceptKeyChangeClick(peerState.qrMismatchIdentityPub!, true)
                            }
                          >
                            Switch Pin to Scanned QR Key (Verified ✓)
                          </button>
                          {peerState.serverIdentityPub && (
                            <button
                              id="accept-key-change-btn"
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={busy}
                              onClick={() =>
                                void handleAcceptKeyChangeClick(peerState.serverIdentityPub!, false)
                              }
                            >
                              Keep Server Key (Unverified)
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ) : (
                    peerState.status === 'key_changed' &&
                    peerState.serverIdentityPub && (
                      <div className="e2ee-callout danger">
                        <ShieldAlertIcon size={16} />
                        <div className="e2ee-alarm-actions">
                          <span>
                            @{peerName}’s server identity key changed (for example after an identity
                            reset). Compare the new Safety Number below or scan their new QR code
                            out-of-band before trusting it.
                          </span>
                          <div className="e2ee-inline-btns">
                            <button
                              id="accept-key-change-btn"
                              type="button"
                              className="btn btn-secondary btn-sm"
                              disabled={busy}
                              onClick={() =>
                                void handleAcceptKeyChangeClick(peerState.serverIdentityPub!, false)
                              }
                            >
                              Accept New Key (Unverified)
                            </button>
                          </div>
                        </div>
                      </div>
                    )
                  )}

                  {peerState.safetyNumber && (
                    <div className="e2ee-safety-card">
                      <span className="e2ee-safety-label">
                        {peerState.status === 'key_changed'
                          ? 'New Server Key Safety Number (compare out-of-band)'
                          : 'Safety Number (compare out-of-band)'}
                      </span>
                      <div id="e2ee-safety-number" className="e2ee-safety-grid">
                        {peerState.safetyNumber.split(' ').map((chunk, i) => (
                          <span key={i} className="e2ee-safety-chunk">
                            {chunk}
                          </span>
                        ))}
                      </div>
                      {peerState.status === 'tofu' && (
                        <button
                          id="mark-contact-verified-btn"
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={busy}
                          onClick={() => void handleMarkVerifiedClick()}
                        >
                          <ShieldCheckIcon size={14} />
                          <span>Mark @{peerName} as Verified</span>
                        </button>
                      )}
                    </div>
                  )}

                  {peerState.rejectedDeviceCount > 0 && (
                    <div className="e2ee-callout warn">
                      <ShieldAlertIcon size={15} />
                      <span>
                        Rejected {peerState.rejectedDeviceCount} unsigned or invalid device{' '}
                        {peerState.rejectedDeviceCount === 1 ? 'entry' : 'entries'} from server.
                      </span>
                    </div>
                  )}
                </section>
              )}

              <section className="e2ee-section">
                <div className="e2ee-section-head">
                  <h3>Verify via QR Code</h3>
                </div>

                {myQrPayload && (
                  <div className="e2ee-my-qr-row">
                    <QrCodeSvg value={myQrPayload} size={152} label={`QR code for @${me.username}`} />
                    <div className="e2ee-my-qr-info">
                      <p>
                        Let contacts scan your QR code in person to pin your Root Identity directly
                        without trusting the server.
                      </p>
                      <button
                        id="copy-my-qr-payload-btn"
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleCopyMyQr()}
                      >
                        <QrCodeIcon size={14} />
                        <span>{copiedQr ? 'Copied ID payload' : 'Copy ID string'}</span>
                      </button>
                    </div>
                  </div>
                )}

                {scanningCamera ? (
                  <div className="e2ee-camera-box">
                    <video ref={videoRef} className="e2ee-camera-video" playsInline muted />
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={stopCamera}
                    >
                      Stop camera
                    </button>
                  </div>
                ) : (
                  <form onSubmit={(e) => void handleQrSubmit(e)} className="e2ee-qr-verify-form">
                    <label className="field">
                      <span>Paste or scan @{peerName ?? 'contact'}’s QR ID string</span>
                      <input
                        id="e2ee-qr-verify-input"
                        type="text"
                        className="e2ee-mono-input"
                        placeholder="messenger:id:v1:..."
                        value={qrInput}
                        disabled={busy}
                        onChange={(e) => setQrInput(e.target.value)}
                      />
                    </label>
                    <div className="e2ee-inline-btns">
                      <button
                        id="submit-qr-verify-btn"
                        type="submit"
                        className="btn btn-primary btn-sm"
                        disabled={busy || !qrInput.trim()}
                      >
                        Verify & Pin
                      </button>
                      {canCameraScan && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={busy}
                          onClick={() => void handleStartCameraScan()}
                        >
                          <QrCodeIcon size={14} />
                          <span>Scan with camera</span>
                        </button>
                      )}
                    </div>
                  </form>
                )}
              </section>

              <section className="e2ee-section">
                <label className="e2ee-toggle-row">
                  <div>
                    <strong>Require verified identity</strong>
                    <span>
                      Block sending in this conversation unless every participant is Verified ✓.
                    </span>
                  </div>
                  <input
                    id="conv-strict-verified-toggle"
                    type="checkbox"
                    checked={security.strictMode}
                    disabled={busy}
                    onChange={(e) => void onToggleStrictForConversation(e.target.checked)}
                  />
                </label>
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

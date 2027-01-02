import { Component, useRef, type ErrorInfo, type ReactNode } from 'react'
import { useDialogFocusTrap } from '../hooks/useDialogFocusTrap'

interface OverlayErrorDialogProps {
  onRetry: () => void
  onClose: () => void
}

function OverlayErrorDialog({ onRetry, onClose }: OverlayErrorDialogProps) {
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const retryBtnRef = useRef<HTMLButtonElement | null>(null)

  useDialogFocusTrap({
    open: true,
    containerRef: dialogRef,
    initialFocusRef: retryBtnRef,
    onClose,
  })

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="overlay-error-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className="modal-card" ref={dialogRef} tabIndex={-1}>
        <div className="modal-head">
          <h2 id="overlay-error-title">Could not load dialog</h2>
          <button
            type="button"
            className="icon-btn"
            aria-label="Close dialog"
            onClick={onClose}
          >
            ×
          </button>
        </div>
        <div className="modal-body">
          <p className="inline-error" role="alert">
            A network or version error prevented this panel from loading. Try again or reload the
            page.
          </p>
        </div>
        <div className="modal-foot">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
          <button ref={retryBtnRef} type="button" className="btn btn-primary" onClick={onRetry}>
            Retry
          </button>
        </div>
      </div>
    </div>
  )
}

interface OverlayLoadingFallbackProps {
  onClose: () => void
}

export function OverlayLoadingFallback({ onClose }: OverlayLoadingFallbackProps) {
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)

  useDialogFocusTrap({
    open: true,
    containerRef: dialogRef,
    initialFocusRef: closeBtnRef,
    onClose,
  })

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-busy="true"
      aria-label="Loading dialog"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className="modal-card" ref={dialogRef} tabIndex={-1}>
        <div className="modal-head">
          <h2>Loading…</h2>
          <button
            ref={closeBtnRef}
            type="button"
            className="icon-btn"
            aria-label="Cancel loading dialog"
            onClick={onClose}
          >
            ×
          </button>
        </div>
      </div>
    </div>
  )
}

interface OverlayErrorBoundaryProps {
  resetKey: string
  onRetry: () => void
  onClose: () => void
  children: ReactNode
}

interface OverlayErrorBoundaryState {
  hasError: boolean
  caughtResetKey: string
}

export class OverlayErrorBoundary extends Component<
  OverlayErrorBoundaryProps,
  OverlayErrorBoundaryState
> {
  state: OverlayErrorBoundaryState = { hasError: false, caughtResetKey: '' }

  static getDerivedStateFromError(): Partial<OverlayErrorBoundaryState> {
    return { hasError: true }
  }

  static getDerivedStateFromProps(
    props: OverlayErrorBoundaryProps,
    state: OverlayErrorBoundaryState,
  ): OverlayErrorBoundaryState | null {
    if (state.hasError && state.caughtResetKey && props.resetKey !== state.caughtResetKey) {
      return { hasError: false, caughtResetKey: '' }
    }
    if (state.hasError && !state.caughtResetKey) {
      return { hasError: true, caughtResetKey: props.resetKey }
    }
    return null
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error UI is rendered inline inside OverlayErrorDialog without crashing the workspace.
  }

  private handleRetry = () => {
    this.setState({ hasError: false, caughtResetKey: '' })
    this.props.onRetry()
  }

  private handleClose = () => {
    this.setState({ hasError: false, caughtResetKey: '' })
    this.props.onClose()
  }

  render() {
    if (this.state.hasError) {
      return <OverlayErrorDialog onRetry={this.handleRetry} onClose={this.handleClose} />
    }
    return this.props.children
  }
}

import { useEffect, useRef } from 'react'
import type { RefObject } from 'react'

const FOCUSABLE_SELECTOR =
  'a[href]:not([hidden]):not([tabindex="-1"]), button:not([disabled]):not([hidden]):not([tabindex="-1"]), input:not([disabled]):not([hidden]):not([tabindex="-1"]), textarea:not([disabled]):not([hidden]):not([tabindex="-1"]), select:not([disabled]):not([hidden]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"]):not([hidden])'

function getFocusableElements(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.closest('[hidden]'),
  )
}

export interface UseDialogFocusTrapOptions {
  /** Whether the dialog/drawer is currently open. */
  open: boolean
  /** Container ref within which Tab focus cycles. */
  containerRef: RefObject<HTMLElement | null>
  /** Optional element to focus on open (falls back to first focusable element inside container). */
  initialFocusRef?: RefObject<HTMLElement | null>
  /** Invoked when Escape is pressed (unless `canClose` returns false). */
  onClose: () => void
  /** Optional guard preventing Escape from closing while a critical mutation is in flight. */
  canClose?: () => boolean
}

/**
 * Shared accessible modal/drawer focus trap: focuses `initialFocusRef` on open,
 * traps `Tab`/`Shift+Tab` inside `containerRef`, handles `Escape`, and restores
 * focus to the previously focused element on close/unmount.
 */
export function useDialogFocusTrap({
  open,
  containerRef,
  initialFocusRef,
  onClose,
  canClose,
}: UseDialogFocusTrapOptions): void {
  const onCloseRef = useRef(onClose)
  const canCloseRef = useRef(canClose)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    canCloseRef.current = canClose
  }, [canClose])

  useEffect(() => {
    if (!open) return
    const active = document.activeElement
    const opener =
      active instanceof HTMLElement &&
      active !== document.body &&
      active !== document.documentElement
        ? active
        : null
    const focusTarget = initialFocusRef?.current
    if (focusTarget) {
      focusTarget.focus()
    } else {
      const root = containerRef.current
      if (root) getFocusableElements(root)[0]?.focus()
    }

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        if (canCloseRef.current && !canCloseRef.current()) return
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key !== 'Tab') return
      const root = containerRef.current
      if (!root) return
      const items = getFocusableElements(root)
      if (items.length === 0) {
        e.preventDefault()
        initialFocusRef?.current?.focus()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      if (!first || !last) return
      const currentActive = document.activeElement
      const onNonTabbableInitial =
        Boolean(initialFocusRef?.current) &&
        currentActive === initialFocusRef?.current &&
        !items.includes(currentActive as HTMLElement)
      if (e.shiftKey && (currentActive === first || onNonTabbableInitial)) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && currentActive === last) {
        e.preventDefault()
        first.focus()
      } else if (!root.contains(currentActive)) {
        e.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      if (opener && opener.isConnected) {
        opener.focus()
      }
    }
  }, [open, containerRef, initialFocusRef])
}

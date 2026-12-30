import { useEffect, useRef } from 'react'
import type { RefObject } from 'react'

/**
 * Dismisses a popover or floating menu when clicking outside `containerRef`
 * or pressing `Escape`.
 */
export function useDismissOnOutsideClick(
  open: boolean,
  containerRef: RefObject<HTMLElement | null>,
  onDismiss: () => void,
  triggerRef?: RefObject<HTMLElement | null>,
): void {
  const onDismissRef = useRef(onDismiss)

  useEffect(() => {
    onDismissRef.current = onDismiss
  }, [onDismiss])

  useEffect(() => {
    if (!open) return

    function onPointerDown(e: MouseEvent) {
      const target = e.target as Node | null
      if (!target) return
      if (!containerRef.current || containerRef.current.contains(target)) return
      onDismissRef.current()
    }

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        e.preventDefault()
        onDismissRef.current()
        triggerRef?.current?.focus()
      }
    }

    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open, containerRef, triggerRef])
}

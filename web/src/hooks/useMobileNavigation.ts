import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { isMobileLayout, storeGet, storeSet } from './helpers'

const SIDEBAR_COLLAPSED_STORAGE_KEY = 'messenger.sidebar_collapsed'

type OverlayKey = 'security' | 'parity' | 'group-modal' | 'group-info'

const OVERLAY_POP_ORDER: readonly OverlayKey[] = [
  'security',
  'parity',
  'group-modal',
  'group-info',
]

function emptyOverlayFlags(): Record<OverlayKey, boolean> {
  return {
    security: false,
    parity: false,
    'group-modal': false,
    'group-info': false,
  }
}

function readStoredSidebarCollapsed(): boolean {
  if (typeof window === 'undefined') return false
  return storeGet('localStorage', SIDEBAR_COLLAPSED_STORAGE_KEY) === '1'
}

export interface MobileNavigationCallbacks {
  getSelectedConvId: () => string | null
  canOpenGroupInfo: () => boolean
  onOverlayClosed: () => void
  onClearLiveAnnouncement: () => void
}

export interface UseMobileNavigationOptions {
  isAuthenticated: boolean
  callbacksRef: RefObject<MobileNavigationCallbacks>
}

export interface MobileNavigationController {
  mobileChatOpen: boolean
  sidebarCollapsed: boolean
  parityOpen: boolean
  securityModalOpen: boolean
  groupModalOpen: boolean
  groupInfoOpen: boolean
  anyOverlayOpen: boolean
  sidebarSearchRef: RefObject<HTMLInputElement | null>
  isChatPaneVisible: () => boolean
  toggleSidebarCollapsed: () => void
  openMobileChatForSelection: (changed: boolean) => void
  closeGroupModalForCreatedGroup: () => void
  closeActiveConversationNavigation: () => void
  handleBackMobile: () => void
  handleOpenGroupModal: () => void
  handleCloseGroupModal: () => void
  handleOpenGroupInfo: () => void
  handleCloseGroupInfo: () => void
  handleOpenParity: () => void
  handleCloseParity: () => void
  handleOpenSecurity: () => void
  handleCloseSecurity: () => void
  handleCloseActiveOverlay: () => void
  resetNavigation: () => void
}

export function useMobileNavigation({
  isAuthenticated,
  callbacksRef,
}: UseMobileNavigationOptions): MobileNavigationController {
  const [mobileChatOpen, setMobileChatOpen] = useState(false)
  const [sidebarCollapsed, setSidebarCollapsedState] = useState<boolean>(readStoredSidebarCollapsed)
  const [overlays, setOverlays] = useState<Record<OverlayKey, boolean>>(emptyOverlayFlags)

  const sidebarSearchRef = useRef<HTMLInputElement | null>(null)
  const mobileChatOpenRef = useRef(false)
  const sidebarCollapsedRef = useRef(sidebarCollapsed)
  const overlaysRef = useRef<Record<OverlayKey, boolean>>(emptyOverlayFlags())
  const pushedChatHistoryRef = useRef(false)
  const pushedOverlayHistoryRef = useRef<Record<OverlayKey, boolean>>(emptyOverlayFlags())
  const ignoringProgrammaticPopRef = useRef(0)
  const overlayOpenerRef = useRef<HTMLElement | null>(null)
  const prevAnyOverlayOpenRef = useRef(false)

  useEffect(() => {
    sidebarCollapsedRef.current = sidebarCollapsed
  }, [sidebarCollapsed])

  const setSidebarCollapsed = useCallback((next: boolean) => {
    sidebarCollapsedRef.current = next
    setSidebarCollapsedState(next)
    if (typeof window !== 'undefined') {
      storeSet('localStorage', SIDEBAR_COLLAPSED_STORAGE_KEY, next ? '1' : '0')
    }
  }, [])

  const toggleSidebarCollapsed = useCallback(() => {
    setSidebarCollapsed(!sidebarCollapsedRef.current)
  }, [setSidebarCollapsed])

  useEffect(() => {
    mobileChatOpenRef.current = mobileChatOpen
  }, [mobileChatOpen])

  useEffect(() => {
    overlaysRef.current = overlays
  }, [overlays])

  const hasAnyOpenOverlayRef = useCallback((): boolean => {
    const cur = overlaysRef.current
    return cur.security || cur.parity || cur['group-modal'] || cur['group-info']
  }, [])

  const setOverlayOpenState = useCallback((key: OverlayKey, open: boolean) => {
    overlaysRef.current = { ...overlaysRef.current, [key]: open }
    setOverlays((prev) => (prev[key] === open ? prev : { ...prev, [key]: open }))
  }, [])

  const popHistoryEntries = useCallback((count: number) => {
    if (count <= 0) return
    ignoringProgrammaticPopRef.current += 1
    try {
      if (count === 1) {
        window.history.back()
      } else {
        window.history.go(-count)
      }
    } catch {
      ignoringProgrammaticPopRef.current = Math.max(0, ignoringProgrammaticPopRef.current - 1)
    }
  }, [])

  const openOverlay = useCallback(
    (key: OverlayKey) => {
      if (!hasAnyOpenOverlayRef()) {
        const active = document.activeElement
        overlayOpenerRef.current =
          active instanceof HTMLElement &&
          active !== document.body &&
          active !== document.documentElement
            ? active
            : null
      }
      if (!overlaysRef.current[key] && !pushedOverlayHistoryRef.current[key]) {
        try {
          window.history.pushState({ messengerView: key }, '')
          pushedOverlayHistoryRef.current[key] = true
        } catch {
          // Ignore restricted history API
        }
      }
      setOverlayOpenState(key, true)
    },
    [hasAnyOpenOverlayRef, setOverlayOpenState],
  )

  const closeOverlay = useCallback(
    (key: OverlayKey) => {
      setOverlayOpenState(key, false)
      if (pushedOverlayHistoryRef.current[key]) {
        pushedOverlayHistoryRef.current[key] = false
        popHistoryEntries(1)
      }
      callbacksRef.current.onOverlayClosed()
    },
    [callbacksRef, popHistoryEntries, setOverlayOpenState],
  )

  const handleCloseActiveOverlay = useCallback(() => {
    for (const key of OVERLAY_POP_ORDER) {
      if (overlaysRef.current[key]) {
        closeOverlay(key)
        return
      }
    }
  }, [closeOverlay])

  const focusConversationInSidebar = useCallback((convId: string | null) => {
    requestAnimationFrame(() => {
      if (convId && typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
        const btn = document.querySelector<HTMLButtonElement>(
          `.conv-item[data-conv-id="${CSS.escape(convId)}"]`,
        )
        if (btn) {
          btn.focus()
          return
        }
      }
      sidebarSearchRef.current?.focus()
    })
  }, [])

  const isChatPaneVisible = useCallback((): boolean => {
    return (
      (!isMobileLayout() || mobileChatOpenRef.current) &&
      document.visibilityState === 'visible' &&
      !hasAnyOpenOverlayRef()
    )
  }, [hasAnyOpenOverlayRef])

  const openMobileChatForSelection = useCallback(
    (changed: boolean) => {
      const openingMobileChat = isMobileLayout() && !mobileChatOpenRef.current
      if (openingMobileChat && !pushedChatHistoryRef.current) {
        try {
          window.history.pushState({ messengerView: 'chat' }, '')
          pushedChatHistoryRef.current = true
        } catch {
          // Sandboxed contexts may disallow pushState
        }
      }
      mobileChatOpenRef.current = true
      if (changed) {
        setOverlayOpenState('group-info', false)
        if (pushedOverlayHistoryRef.current['group-info']) {
          pushedOverlayHistoryRef.current['group-info'] = false
          popHistoryEntries(1)
        }
      }
      setMobileChatOpen(true)
    },
    [popHistoryEntries, setOverlayOpenState],
  )

  const closeGroupModalForCreatedGroup = useCallback(() => {
    setOverlayOpenState('group-modal', false)
    if (pushedOverlayHistoryRef.current['group-modal']) {
      pushedOverlayHistoryRef.current['group-modal'] = false
      if (isMobileLayout() && !mobileChatOpenRef.current && !pushedChatHistoryRef.current) {
        try {
          window.history.replaceState({ messengerView: 'chat' }, '')
          pushedChatHistoryRef.current = true
        } catch {
          // Ignore restricted history API
        }
      } else {
        popHistoryEntries(1)
      }
    }
  }, [popHistoryEntries, setOverlayOpenState])

  const closeActiveConversationNavigation = useCallback(() => {
    setOverlayOpenState('group-info', false)
    mobileChatOpenRef.current = false
    setMobileChatOpen(false)
    let pops = 0
    if (pushedOverlayHistoryRef.current['group-info']) {
      pushedOverlayHistoryRef.current['group-info'] = false
      pops += 1
    }
    if (pushedChatHistoryRef.current) {
      pushedChatHistoryRef.current = false
      pops += 1
    }
    popHistoryEntries(pops)
  }, [popHistoryEntries, setOverlayOpenState])

  const handleBackMobile = useCallback(() => {
    callbacksRef.current.onClearLiveAnnouncement()
    closeActiveConversationNavigation()
    focusConversationInSidebar(callbacksRef.current.getSelectedConvId())
  }, [callbacksRef, closeActiveConversationNavigation, focusConversationInSidebar])

  const handleOpenGroupModal = useCallback(() => openOverlay('group-modal'), [openOverlay])
  const handleCloseGroupModal = useCallback(() => closeOverlay('group-modal'), [closeOverlay])

  const handleOpenGroupInfo = useCallback(() => {
    if (!callbacksRef.current.canOpenGroupInfo()) return
    openOverlay('group-info')
  }, [callbacksRef, openOverlay])
  const handleCloseGroupInfo = useCallback(() => closeOverlay('group-info'), [closeOverlay])

  const handleOpenParity = useCallback(() => openOverlay('parity'), [openOverlay])
  const handleCloseParity = useCallback(() => closeOverlay('parity'), [closeOverlay])

  const handleOpenSecurity = useCallback(() => openOverlay('security'), [openOverlay])
  const handleCloseSecurity = useCallback(() => closeOverlay('security'), [closeOverlay])

  const resetNavigation = useCallback(() => {
    mobileChatOpenRef.current = false
    overlaysRef.current = emptyOverlayFlags()
    pushedChatHistoryRef.current = false
    pushedOverlayHistoryRef.current = emptyOverlayFlags()
    ignoringProgrammaticPopRef.current = 0
    overlayOpenerRef.current = null
    try {
      window.history.replaceState(null, '')
    } catch {
      // Ignore restricted history API
    }
    setMobileChatOpen(false)
    setOverlays(emptyOverlayFlags())
  }, [])

  // Track visualViewport height so mobile software keyboards (especially iOS Safari)
  // keep the composer pinned cleanly above the keyboard without bottom-inset bloat.
  useEffect(() => {
    const vv = window.visualViewport
    if (!vv) return
    const root = document.documentElement
    const syncViewport = () => {
      root.style.setProperty('--vvh', `${Math.round(vv.height)}px`)
      const keyboardOpen = window.innerHeight - vv.height > 120
      root.classList.toggle('keyboard-open', keyboardOpen)
      if (keyboardOpen && window.scrollY > 0) {
        window.scrollTo(0, 0)
      }
    }
    syncViewport()
    vv.addEventListener('resize', syncViewport)
    vv.addEventListener('scroll', syncViewport)
    return () => {
      vv.removeEventListener('resize', syncViewport)
      vv.removeEventListener('scroll', syncViewport)
      root.style.removeProperty('--vvh')
      root.classList.remove('keyboard-open')
    }
  }, [])

  // Browser / Android hardware Back button closes overlays first, then returns from mobile chat.
  useEffect(() => {
    const onPopState = () => {
      if (ignoringProgrammaticPopRef.current > 0) {
        ignoringProgrammaticPopRef.current -= 1
        return
      }
      for (const key of OVERLAY_POP_ORDER) {
        if (overlaysRef.current[key]) {
          pushedOverlayHistoryRef.current[key] = false
          setOverlayOpenState(key, false)
          callbacksRef.current.onOverlayClosed()
          return
        }
      }
      if (mobileChatOpenRef.current) {
        pushedChatHistoryRef.current = false
        mobileChatOpenRef.current = false
        setMobileChatOpen(false)
        callbacksRef.current.onClearLiveAnnouncement()
        focusConversationInSidebar(callbacksRef.current.getSelectedConvId())
      }
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [callbacksRef, focusConversationInSidebar, setOverlayOpenState])

  // Global shortcuts: Cmd/Ctrl+K focuses conversation search (expanding sidebar or returning
  // on mobile), and Cmd/Ctrl+\ toggles desktop sidebar collapse.
  useEffect(() => {
    if (!isAuthenticated) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return
      if (hasAnyOpenOverlayRef()) return
      const key = e.key.toLowerCase()
      if (key === '\\') {
        if (isMobileLayout()) return
        e.preventDefault()
        toggleSidebarCollapsed()
        return
      }
      if (key !== 'k') return
      e.preventDefault()
      const focusSearch = () => {
        sidebarSearchRef.current?.focus()
        sidebarSearchRef.current?.select()
      }
      if (isMobileLayout() && mobileChatOpenRef.current) {
        mobileChatOpenRef.current = false
        setMobileChatOpen(false)
        callbacksRef.current.onClearLiveAnnouncement()
        if (pushedChatHistoryRef.current) {
          pushedChatHistoryRef.current = false
          popHistoryEntries(1)
        }
        requestAnimationFrame(focusSearch)
      } else if (!isMobileLayout() && sidebarCollapsedRef.current) {
        setSidebarCollapsed(false)
        requestAnimationFrame(focusSearch)
      } else {
        focusSearch()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    callbacksRef,
    hasAnyOpenOverlayRef,
    isAuthenticated,
    popHistoryEntries,
    setSidebarCollapsed,
    toggleSidebarCollapsed,
  ])

  const parityOpen = overlays.parity
  const securityModalOpen = overlays.security
  const groupModalOpen = overlays['group-modal']
  const groupInfoOpen = overlays['group-info']
  const anyOverlayOpen = parityOpen || securityModalOpen || groupModalOpen || groupInfoOpen

  // Restore focus to the element that triggered the overlay once `inert` is removed.
  useEffect(() => {
    const wasOpen = prevAnyOverlayOpenRef.current
    prevAnyOverlayOpenRef.current = anyOverlayOpen
    if (wasOpen && !anyOverlayOpen) {
      const opener = overlayOpenerRef.current
      overlayOpenerRef.current = null
      const active = document.activeElement
      if (
        opener &&
        opener.isConnected &&
        (active === null || active === document.body || active === document.documentElement)
      ) {
        opener.focus()
      }
    }
  }, [anyOverlayOpen])

  return {
    mobileChatOpen,
    sidebarCollapsed,
    parityOpen,
    securityModalOpen,
    groupModalOpen,
    groupInfoOpen,
    anyOverlayOpen,
    sidebarSearchRef,
    isChatPaneVisible,
    toggleSidebarCollapsed,
    openMobileChatForSelection,
    closeGroupModalForCreatedGroup,
    closeActiveConversationNavigation,
    handleBackMobile,
    handleOpenGroupModal,
    handleCloseGroupModal,
    handleOpenGroupInfo,
    handleCloseGroupInfo,
    handleOpenParity,
    handleCloseParity,
    handleOpenSecurity,
    handleCloseSecurity,
    handleCloseActiveOverlay,
    resetNavigation,
  }
}

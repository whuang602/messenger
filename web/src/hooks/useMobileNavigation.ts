import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { safeStorageGet, safeStorageSet } from '../utils'
import { isMobileLayout } from './helpers'

const SIDEBAR_COLLAPSED_STORAGE_KEY = 'messenger.sidebar_collapsed'

function readStoredSidebarCollapsed(): boolean {
  if (typeof window === 'undefined') return false
  return safeStorageGet(window.localStorage, SIDEBAR_COLLAPSED_STORAGE_KEY) === '1'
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
  resetNavigation: () => void
}

export function useMobileNavigation({
  isAuthenticated,
  callbacksRef,
}: UseMobileNavigationOptions): MobileNavigationController {
  const [mobileChatOpen, setMobileChatOpen] = useState(false)
  const [sidebarCollapsed, setSidebarCollapsedState] = useState<boolean>(readStoredSidebarCollapsed)
  const [parityOpen, setParityOpen] = useState(false)
  const [securityModalOpen, setSecurityModalOpen] = useState(false)
  const [groupModalOpen, setGroupModalOpen] = useState(false)
  const [groupInfoOpen, setGroupInfoOpen] = useState(false)

  const sidebarSearchRef = useRef<HTMLInputElement | null>(null)
  const mobileChatOpenRef = useRef(false)
  const sidebarCollapsedRef = useRef(sidebarCollapsed)
  const parityOpenRef = useRef(false)
  const securityModalOpenRef = useRef(false)
  const groupModalOpenRef = useRef(false)
  const groupInfoOpenRef = useRef(false)
  const pushedChatHistoryRef = useRef(false)
  const pushedParityHistoryRef = useRef(false)
  const pushedSecurityHistoryRef = useRef(false)
  const pushedGroupModalHistoryRef = useRef(false)
  const pushedGroupInfoHistoryRef = useRef(false)
  const ignoringProgrammaticPopRef = useRef(0)

  useEffect(() => {
    sidebarCollapsedRef.current = sidebarCollapsed
  }, [sidebarCollapsed])

  const setSidebarCollapsed = useCallback((next: boolean) => {
    sidebarCollapsedRef.current = next
    setSidebarCollapsedState(next)
    if (typeof window !== 'undefined') {
      safeStorageSet(window.localStorage, SIDEBAR_COLLAPSED_STORAGE_KEY, next ? '1' : '0')
    }
  }, [])

  const toggleSidebarCollapsed = useCallback(() => {
    setSidebarCollapsed(!sidebarCollapsedRef.current)
  }, [setSidebarCollapsed])

  useEffect(() => {
    mobileChatOpenRef.current = mobileChatOpen
  }, [mobileChatOpen])
  useEffect(() => {
    parityOpenRef.current = parityOpen
  }, [parityOpen])
  useEffect(() => {
    securityModalOpenRef.current = securityModalOpen
  }, [securityModalOpen])
  useEffect(() => {
    groupModalOpenRef.current = groupModalOpen
  }, [groupModalOpen])
  useEffect(() => {
    groupInfoOpenRef.current = groupInfoOpen
  }, [groupInfoOpen])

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
      !parityOpenRef.current &&
      !securityModalOpenRef.current &&
      !groupModalOpenRef.current &&
      !groupInfoOpenRef.current
    )
  }, [])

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
        groupInfoOpenRef.current = false
        setGroupInfoOpen(false)
        if (pushedGroupInfoHistoryRef.current) {
          pushedGroupInfoHistoryRef.current = false
          popHistoryEntries(1)
        }
      }
      setMobileChatOpen(true)
    },
    [popHistoryEntries],
  )

  const closeGroupModalForCreatedGroup = useCallback(() => {
    groupModalOpenRef.current = false
    setGroupModalOpen(false)
    if (pushedGroupModalHistoryRef.current) {
      pushedGroupModalHistoryRef.current = false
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
  }, [popHistoryEntries])

  const closeActiveConversationNavigation = useCallback(() => {
    groupInfoOpenRef.current = false
    setGroupInfoOpen(false)
    mobileChatOpenRef.current = false
    setMobileChatOpen(false)
    let pops = 0
    if (pushedGroupInfoHistoryRef.current) {
      pushedGroupInfoHistoryRef.current = false
      pops += 1
    }
    if (pushedChatHistoryRef.current) {
      pushedChatHistoryRef.current = false
      pops += 1
    }
    popHistoryEntries(pops)
  }, [popHistoryEntries])

  const handleBackMobile = useCallback(() => {
    groupInfoOpenRef.current = false
    setGroupInfoOpen(false)
    mobileChatOpenRef.current = false
    setMobileChatOpen(false)
    callbacksRef.current.onClearLiveAnnouncement()
    let pops = 0
    if (pushedGroupInfoHistoryRef.current) {
      pushedGroupInfoHistoryRef.current = false
      pops += 1
    }
    if (pushedChatHistoryRef.current) {
      pushedChatHistoryRef.current = false
      pops += 1
    }
    popHistoryEntries(pops)
    focusConversationInSidebar(callbacksRef.current.getSelectedConvId())
  }, [callbacksRef, focusConversationInSidebar, popHistoryEntries])

  const handleOpenGroupModal = useCallback(() => {
    if (!groupModalOpenRef.current && !pushedGroupModalHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'group-modal' }, '')
        pushedGroupModalHistoryRef.current = true
      } catch {
        // Ignore restricted history API
      }
    }
    groupModalOpenRef.current = true
    setGroupModalOpen(true)
  }, [])

  const handleCloseGroupModal = useCallback(() => {
    groupModalOpenRef.current = false
    setGroupModalOpen(false)
    if (pushedGroupModalHistoryRef.current) {
      pushedGroupModalHistoryRef.current = false
      popHistoryEntries(1)
    }
    callbacksRef.current.onOverlayClosed()
  }, [callbacksRef, popHistoryEntries])

  const handleOpenGroupInfo = useCallback(() => {
    if (!callbacksRef.current.canOpenGroupInfo()) return
    if (!groupInfoOpenRef.current && !pushedGroupInfoHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'group-info' }, '')
        pushedGroupInfoHistoryRef.current = true
      } catch {
        // Ignore restricted history API
      }
    }
    groupInfoOpenRef.current = true
    setGroupInfoOpen(true)
  }, [callbacksRef])

  const handleCloseGroupInfo = useCallback(() => {
    groupInfoOpenRef.current = false
    setGroupInfoOpen(false)
    if (pushedGroupInfoHistoryRef.current) {
      pushedGroupInfoHistoryRef.current = false
      popHistoryEntries(1)
    }
    callbacksRef.current.onOverlayClosed()
  }, [callbacksRef, popHistoryEntries])

  const handleOpenParity = useCallback(() => {
    if (!parityOpenRef.current && !pushedParityHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'parity' }, '')
        pushedParityHistoryRef.current = true
      } catch {
        // Ignore restricted history API
      }
    }
    parityOpenRef.current = true
    setParityOpen(true)
  }, [])

  const handleCloseParity = useCallback(() => {
    parityOpenRef.current = false
    setParityOpen(false)
    if (pushedParityHistoryRef.current) {
      pushedParityHistoryRef.current = false
      popHistoryEntries(1)
    }
    callbacksRef.current.onOverlayClosed()
  }, [callbacksRef, popHistoryEntries])

  const handleOpenSecurity = useCallback(() => {
    if (!securityModalOpenRef.current && !pushedSecurityHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'security' }, '')
        pushedSecurityHistoryRef.current = true
      } catch {
        // Ignore restricted history API
      }
    }
    securityModalOpenRef.current = true
    setSecurityModalOpen(true)
  }, [])

  const handleCloseSecurity = useCallback(() => {
    securityModalOpenRef.current = false
    setSecurityModalOpen(false)
    if (pushedSecurityHistoryRef.current) {
      pushedSecurityHistoryRef.current = false
      popHistoryEntries(1)
    }
    callbacksRef.current.onOverlayClosed()
  }, [callbacksRef, popHistoryEntries])

  const resetNavigation = useCallback(() => {
    mobileChatOpenRef.current = false
    parityOpenRef.current = false
    securityModalOpenRef.current = false
    groupModalOpenRef.current = false
    groupInfoOpenRef.current = false
    pushedChatHistoryRef.current = false
    pushedParityHistoryRef.current = false
    pushedSecurityHistoryRef.current = false
    pushedGroupModalHistoryRef.current = false
    pushedGroupInfoHistoryRef.current = false
    ignoringProgrammaticPopRef.current = 0
    try {
      window.history.replaceState(null, '')
    } catch {
      // Ignore restricted history API
    }
    setMobileChatOpen(false)
    setParityOpen(false)
    setSecurityModalOpen(false)
    setGroupModalOpen(false)
    setGroupInfoOpen(false)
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
      if (securityModalOpenRef.current) {
        pushedSecurityHistoryRef.current = false
        securityModalOpenRef.current = false
        setSecurityModalOpen(false)
        callbacksRef.current.onOverlayClosed()
        return
      }
      if (parityOpenRef.current) {
        pushedParityHistoryRef.current = false
        parityOpenRef.current = false
        setParityOpen(false)
        callbacksRef.current.onOverlayClosed()
        return
      }
      if (groupModalOpenRef.current) {
        pushedGroupModalHistoryRef.current = false
        groupModalOpenRef.current = false
        setGroupModalOpen(false)
        callbacksRef.current.onOverlayClosed()
        return
      }
      if (groupInfoOpenRef.current) {
        pushedGroupInfoHistoryRef.current = false
        groupInfoOpenRef.current = false
        setGroupInfoOpen(false)
        callbacksRef.current.onOverlayClosed()
        return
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
  }, [callbacksRef, focusConversationInSidebar])

  // Global shortcuts: Cmd/Ctrl+K focuses conversation search (expanding sidebar or returning
  // on mobile), and Cmd/Ctrl+\ toggles desktop sidebar collapse.
  useEffect(() => {
    if (!isAuthenticated) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return
      if (
        parityOpenRef.current ||
        securityModalOpenRef.current ||
        groupModalOpenRef.current ||
        groupInfoOpenRef.current
      ) {
        return
      }
      const key = e.key.toLowerCase()
      if (key === '\\') {
        if (isMobileLayout()) return
        e.preventDefault()
        toggleSidebarCollapsed()
        return
      }
      if (key !== 'k') return
      e.preventDefault()
      if (isMobileLayout() && mobileChatOpenRef.current) {
        mobileChatOpenRef.current = false
        setMobileChatOpen(false)
        callbacksRef.current.onClearLiveAnnouncement()
        if (pushedChatHistoryRef.current) {
          pushedChatHistoryRef.current = false
          popHistoryEntries(1)
        }
        requestAnimationFrame(() => {
          sidebarSearchRef.current?.focus()
          sidebarSearchRef.current?.select()
        })
      } else {
        if (!isMobileLayout() && sidebarCollapsedRef.current) {
          setSidebarCollapsed(false)
          requestAnimationFrame(() => {
            sidebarSearchRef.current?.focus()
            sidebarSearchRef.current?.select()
          })
        } else {
          sidebarSearchRef.current?.focus()
          sidebarSearchRef.current?.select()
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [callbacksRef, isAuthenticated, popHistoryEntries, setSidebarCollapsed, toggleSidebarCollapsed])

  return {
    mobileChatOpen,
    sidebarCollapsed,
    parityOpen,
    securityModalOpen,
    groupModalOpen,
    groupInfoOpen,
    anyOverlayOpen: parityOpen || securityModalOpen || groupModalOpen || groupInfoOpen,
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
    resetNavigation,
  }
}

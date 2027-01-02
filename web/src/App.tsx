import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AuthView } from './components/AuthView'
import { ChatPane } from './components/ChatPane'
import { BrandGlyph } from './components/Icons'
import { OverlayErrorBoundary, OverlayLoadingFallback } from './components/OverlayBoundary'
import { Sidebar } from './components/Sidebar'
import { useAppearance } from './hooks/useAppearance'
import { useConversations } from './hooks/useConversations'
import type { ConversationsMessagesBridge } from './hooks/useConversations'
import { useMessages } from './hooks/useMessages'
import { useMobileNavigation } from './hooks/useMobileNavigation'
import type { MobileNavigationCallbacks } from './hooks/useMobileNavigation'
import { useSession } from './hooks/useSession'
import { useWebSocketSync } from './hooks/useWebSocketSync'
import type { UiMessage } from './types'
import { hasOlderMessages, isGroupConversation } from './utils'
import type { MessengerSocket } from './ws'

const loadGroupInfoDrawer = () =>
  import('./components/GroupInfoDrawer').then((m) => ({ default: m.GroupInfoDrawer }))
const loadGroupModal = () =>
  import('./components/GroupModal').then((m) => ({ default: m.GroupModal }))
const loadParityDrawer = () =>
  import('./components/ParityDrawer').then((m) => ({ default: m.ParityDrawer }))
const loadSecurityModal = () =>
  import('./components/SecurityModal').then((m) => ({ default: m.SecurityModal }))

const EMPTY_MESSAGES: UiMessage[] = []

export function App() {
  const appearance = useAppearance()
  const [overlayRetryNonce, setOverlayRetryNonce] = useState(0)
  const socketRef = useRef<MessengerSocket | null>(null)
  const sessionTeardownRef = useRef<() => void>(() => {})
  const navCallbacksRef = useRef<MobileNavigationCallbacks>({
    getSelectedConvId: () => null,
    canOpenGroupInfo: () => false,
    onOverlayClosed: () => {},
    onClearLiveAnnouncement: () => {},
  })
  const messagesBridgeRef = useRef<ConversationsMessagesBridge>({
    getMessages: () => EMPTY_MESSAGES,
    isConversationUpToDate: () => false,
    setLoadingHistory: () => {},
    trimConversationMemory: () => {},
    clearConversationMessages: () => {},
  })

  const lazyOverlays = useMemo(() => {
    // Recreate lazy wrappers when the user explicitly clicks Retry after a transient chunk fetch failure.
    void overlayRetryNonce
    return {
      GroupInfoDrawer: lazy(loadGroupInfoDrawer),
      GroupModal: lazy(loadGroupModal),
      ParityDrawer: lazy(loadParityDrawer),
      SecurityModal: lazy(loadSecurityModal),
    }
  }, [overlayRetryNonce])

  const handleRetryOverlayLoad = useCallback(() => {
    setOverlayRetryNonce((n) => n + 1)
  }, [])

  const session = useSession({
    socketRef,
    onResetSessionStateRef: sessionTeardownRef,
  })
  const nav = useMobileNavigation({
    isAuthenticated: session.session !== null,
    callbacksRef: navCallbacksRef,
  })
  const convs = useConversations({
    session,
    nav,
    socketRef,
    messagesBridgeRef,
  })
  const msgs = useMessages({
    session,
    convs,
    socketRef,
  })

  const {
    conversationsRef,
    selectedConvRef,
    markVisibleConversationRead,
    clearLiveAnnouncement,
    resetConversations,
  } = convs
  const {
    messagesByConvRef,
    isConversationUpToDate,
    setLoadingHistory,
    trimConversationMemory,
    clearConversationMessages,
    syncConversation,
    resetMessages,
  } = msgs
  const { sessionRef } = session
  const { resetNavigation } = nav

  useEffect(() => {
    navCallbacksRef.current = {
      getSelectedConvId: () => selectedConvRef.current,
      canOpenGroupInfo: () => {
        const conv = conversationsRef.current.find((c) => c.id === selectedConvRef.current)
        return Boolean(conv && isGroupConversation(conv))
      },
      onOverlayClosed: markVisibleConversationRead,
      onClearLiveAnnouncement: clearLiveAnnouncement,
    }
    messagesBridgeRef.current = {
      getMessages: (convId: string) => messagesByConvRef.current[convId] ?? EMPTY_MESSAGES,
      isConversationUpToDate,
      setLoadingHistory,
      trimConversationMemory,
      clearConversationMessages,
    }
  }, [
    clearConversationMessages,
    clearLiveAnnouncement,
    conversationsRef,
    isConversationUpToDate,
    markVisibleConversationRead,
    messagesByConvRef,
    selectedConvRef,
    setLoadingHistory,
    trimConversationMemory,
  ])

  const ws = useWebSocketSync({
    session,
    convs,
    msgs,
    socketRef,
  })

  const { resetWebSocket } = ws

  useEffect(() => {
    sessionTeardownRef.current = () => {
      resetMessages()
      resetWebSocket()
      resetConversations()
      resetNavigation()
    }
  }, [resetConversations, resetMessages, resetNavigation, resetWebSocket])

  const handleRefreshSelected = useCallback(async () => {
    const convId = selectedConvRef.current
    const current = sessionRef.current
    if (convId && current) {
      await syncConversation(convId, current.token)
    }
  }, [selectedConvRef, sessionRef, syncConversation])

  if (!session.session && session.hydrating) {
    return (
      <main className="auth-page" aria-busy="true">
        <div className="session-loading" role="status" aria-live="polite">
          <div className="auth-logo" aria-hidden="true">
            <BrandGlyph size={22} />
          </div>
          <span className="session-loading-text">Loading Messenger…</span>
        </div>
      </main>
    )
  }

  if (!session.session) {
    return (
      <AuthView
        serverUrl={session.serverUrl}
        themeMode={appearance.themeMode}
        resolvedTheme={appearance.resolvedTheme}
        accent={appearance.accent}
        onThemeModeChange={appearance.setThemeMode}
        onAccentChange={appearance.setAccent}
        onServerUrlChange={session.handleServerUrlChange}
        onAuthenticated={session.handleAuthenticated}
      />
    )
  }

  const activeSession = session.session
  const selectedConv = convs.selectedConv
  const selectedMessages = selectedConv
    ? (msgs.messagesByConv[selectedConv.id] ?? EMPTY_MESSAGES)
    : EMPTY_MESSAGES
  const overlayResetKey = `${nav.groupModalOpen}:${nav.groupInfoOpen}:${nav.securityModalOpen}:${nav.parityOpen}:${overlayRetryNonce}`
  const { GroupInfoDrawer, GroupModal, ParityDrawer, SecurityModal } = lazyOverlays

  return (
    <div
      className={[
        'workspace',
        nav.mobileChatOpen ? 'mobile-chat-open' : '',
        nav.sidebarCollapsed ? 'sidebar-collapsed' : '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <div className="workspace-content" inert={nav.anyOverlayOpen || undefined}>
        <Sidebar
          key={activeSession.user.id}
          me={activeSession.user}
          socketStatus={ws.socketStatus}
          users={convs.users}
          usersById={convs.usersById}
          conversations={convs.conversations}
          selectedConvId={convs.selectedConvId}
          latestMessageByConv={msgs.latestMessageByConv}
          draftsByConv={convs.draftsByConv}
          unreadByConv={convs.unreadByConv}
          themeMode={appearance.themeMode}
          resolvedTheme={appearance.resolvedTheme}
          accent={appearance.accent}
          searchInputRef={nav.sidebarSearchRef}
          onThemeModeChange={appearance.setThemeMode}
          onAccentChange={appearance.setAccent}
          onToggleCollapse={nav.toggleSidebarCollapsed}
          onSelectConversation={convs.handleSelectConversation}
          onStartDirectChat={convs.handleStartDirectChat}
          onOpenCreateGroup={nav.handleOpenGroupModal}
          onRefreshDirectory={convs.handleRefreshDirectory}
          onOpenSecurity={nav.handleOpenSecurity}
          onOpenParity={nav.handleOpenParity}
          onLogout={session.handleLogout}
        />

        <ChatPane
          me={activeSession.user}
          conversation={selectedConv}
          convVisitKey={convs.convVisitKey}
          usersById={convs.usersById}
          messages={selectedMessages}
          draft={selectedConv ? (convs.draftsByConv[selectedConv.id] ?? '') : ''}
          liveAnnouncement={convs.liveAnnouncement}
          hasMore={
            selectedConv
              ? hasOlderMessages(selectedMessages, msgs.historyFloorByConv[selectedConv.id])
              : false
          }
          loadingHistory={selectedConv ? Boolean(msgs.loadingHistoryByConv[selectedConv.id]) : false}
          loadingOlder={selectedConv ? Boolean(msgs.loadingOlderByConv[selectedConv.id]) : false}
          historyError={selectedConv ? (msgs.historyErrorByConv[selectedConv.id] ?? null) : null}
          groupInfoOpen={nav.groupInfoOpen}
          sidebarCollapsed={nav.sidebarCollapsed}
          onToggleSidebar={nav.toggleSidebarCollapsed}
          onDraftChange={convs.handleDraftChange}
          onBackMobile={nav.handleBackMobile}
          onOpenGroupInfo={nav.handleOpenGroupInfo}
          onLoadOlder={msgs.handleLoadOlder}
          onRefresh={handleRefreshSelected}
          onSendMessage={msgs.handleSendMessage}
          onSendImage={msgs.handleSendImage}
          fetchAttachment={msgs.handleFetchAttachment}
          getCachedAttachmentUrl={msgs.getCachedAttachmentUrl}
          retainAttachment={msgs.retainAttachment}
          onRetryMessage={msgs.handleRetryMessage}
          onDiscardMessage={msgs.handleDiscardMessage}
        />
      </div>

      {session.notice && (
        <div className="workspace-notice" role="status" aria-live="polite">
          <span>{session.notice}</span>
          <button
            type="button"
            className="workspace-notice-close"
            aria-label="Dismiss notice"
            onClick={session.dismissNotice}
          >
            ×
          </button>
        </div>
      )}

      {nav.anyOverlayOpen && (
        <OverlayErrorBoundary
          resetKey={overlayResetKey}
          onRetry={handleRetryOverlayLoad}
          onClose={nav.handleCloseActiveOverlay}
        >
          <Suspense fallback={<OverlayLoadingFallback onClose={nav.handleCloseActiveOverlay} />}>
            {nav.groupModalOpen && (
              <GroupModal
                me={activeSession.user}
                users={convs.users}
                onRefreshDirectory={convs.handleRefreshDirectoryOnly}
                onCreateGroup={convs.handleCreateGroup}
                onClose={nav.handleCloseGroupModal}
              />
            )}

            {nav.groupInfoOpen && selectedConv && isGroupConversation(selectedConv) && (
              <GroupInfoDrawer
                key={selectedConv.id}
                me={activeSession.user}
                conversation={selectedConv}
                users={convs.users}
                usersById={convs.usersById}
                onRefreshDirectory={convs.handleRefreshDirectoryOnly}
                onRenameGroup={convs.handleRenameGroup}
                onToggleShareHistory={convs.handleToggleShareHistory}
                onAddMember={convs.handleAddGroupMember}
                onRemoveMember={convs.handleRemoveGroupMember}
                onClose={nav.handleCloseGroupInfo}
              />
            )}

            {nav.securityModalOpen && (
              <SecurityModal
                me={activeSession.user}
                api={session.api}
                sessionToken={activeSession.token}
                onChangePassword={session.handleChangePassword}
                onSessionRevoked={session.handleSessionRevoked}
                onClose={nav.handleCloseSecurity}
              />
            )}

            {nav.parityOpen && (
              <ParityDrawer
                key={`${activeSession.serverUrl}:${activeSession.user.id}`}
                open={nav.parityOpen}
                api={session.api}
                serverUrl={session.serverUrl}
                onClose={nav.handleCloseParity}
              />
            )}
          </Suspense>
        </OverlayErrorBoundary>
      )}
    </div>
  )
}

export default App

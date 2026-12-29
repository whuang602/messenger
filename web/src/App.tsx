import { useEffect, useRef } from 'react'
import { AuthView } from './components/AuthView'
import { ChatPane } from './components/ChatPane'
import { GroupInfoDrawer } from './components/GroupInfoDrawer'
import { GroupModal } from './components/GroupModal'
import { ParityDrawer } from './components/ParityDrawer'
import { SecurityModal } from './components/SecurityModal'
import { Sidebar } from './components/Sidebar'
import { useAppearance } from './hooks/useAppearance'
import { useConversations } from './hooks/useConversations'
import type { ConversationsMessagesBridge } from './hooks/useConversations'
import { useMessages } from './hooks/useMessages'
import { useMobileNavigation } from './hooks/useMobileNavigation'
import type { MobileNavigationCallbacks } from './hooks/useMobileNavigation'
import { useSession } from './hooks/useSession'
import { useWebSocketSync } from './hooks/useWebSocketSync'
import { hasOlderMessages, isGroupConversation } from './utils'
import type { MessengerSocket } from './ws'

export function App() {
  const appearance = useAppearance()
  const socketRef = useRef<MessengerSocket | null>(null)
  const sessionTeardownRef = useRef<() => void>(() => {})
  const navCallbacksRef = useRef<MobileNavigationCallbacks>({
    getSelectedConvId: () => null,
    canOpenGroupInfo: () => false,
    onOverlayClosed: () => {},
    onClearLiveAnnouncement: () => {},
  })
  const messagesBridgeRef = useRef<ConversationsMessagesBridge>({
    getMessages: () => [],
    setLoadingHistory: () => {},
    clearConversationMessages: () => {},
  })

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
    setLoadingHistory,
    clearConversationMessages,
    resetMessages,
  } = msgs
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
      getMessages: (convId: string) => messagesByConvRef.current[convId] ?? [],
      setLoadingHistory,
      clearConversationMessages,
    }
  }, [
    clearConversationMessages,
    clearLiveAnnouncement,
    conversationsRef,
    markVisibleConversationRead,
    messagesByConvRef,
    selectedConvRef,
    setLoadingHistory,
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

  if (!session.session && session.hydrating) {
    return (
      <main className="auth-page" aria-busy="true">
        <div className="session-loading" role="status" aria-live="polite">
          <div className="auth-logo" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 3C6.48 3 2 6.86 2 11.6c0 2.55 1.29 4.84 3.35 6.42-.16 1.15-.63 2.15-1.26 2.95a.45.45 0 0 0 .37.73c1.82-.05 3.45-.72 4.62-1.45.93.24 1.91.37 2.92.37 5.52 0 10-3.86 10-8.62C22 6.86 17.52 3 12 3Z" />
            </svg>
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
  const selectedMessages = selectedConv ? (msgs.messagesByConv[selectedConv.id] ?? []) : []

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
          messagesByConv={msgs.messagesByConv}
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
          key={selectedConv?.id ?? 'none'}
          me={activeSession.user}
          conversation={selectedConv}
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
          onDraftChange={(val) => {
            if (selectedConv) convs.handleDraftChange(selectedConv.id, val)
          }}
          onBackMobile={nav.handleBackMobile}
          onOpenGroupInfo={nav.handleOpenGroupInfo}
          onLoadOlder={msgs.handleLoadOlder}
          onRefresh={async () => {
            if (selectedConv) {
              await msgs.syncConversation(selectedConv.id, activeSession.token)
            }
          }}
          onSendMessage={msgs.handleSendMessage}
          onSendImage={msgs.handleSendImage}
          fetchAttachment={msgs.handleFetchAttachment}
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
          username={activeSession.user.username}
          api={session.api}
          sessionToken={activeSession.token}
          onChangePassword={session.handleChangePassword}
          onSessionRevoked={session.handleSessionRevoked}
          onClose={nav.handleCloseSecurity}
        />
      )}

      <ParityDrawer
        key={`${activeSession.serverUrl}:${activeSession.user.id}`}
        open={nav.parityOpen}
        serverUrl={session.serverUrl}
        onClose={nav.handleCloseParity}
      />
    </div>
  )
}

export default App

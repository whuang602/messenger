import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AuthView } from './components/AuthView'
import { ChatPane } from './components/ChatPane'
import { E2eeSetupModal } from './components/e2ee/E2eeSetupModal'
import { E2eeVerifyModal } from './components/e2ee/E2eeVerifyModal'
import { GroupInfoDrawer } from './components/GroupInfoDrawer'
import { GroupModal } from './components/GroupModal'
import { BrandGlyph } from './components/Icons'
import { ParityDrawer } from './components/ParityDrawer'
import { SecurityModal } from './components/SecurityModal'
import { Sidebar } from './components/Sidebar'
import { useAppearance } from './hooks/useAppearance'
import { useConversations } from './hooks/useConversations'
import type { ConversationsMessagesBridge } from './hooks/useConversations'
import { useE2ee } from './hooks/useE2ee'
import { useMessages } from './hooks/useMessages'
import { useMobileNavigation } from './hooks/useMobileNavigation'
import type { MobileNavigationCallbacks } from './hooks/useMobileNavigation'
import { useSession } from './hooks/useSession'
import { useWebSocketSync } from './hooks/useWebSocketSync'
import type { Conversation } from './types'
import { hasOlderMessages, isGroupConversation } from './utils'
import type { MessengerSocket } from './ws'

export function App() {
  const appearance = useAppearance()
  const [e2eeSetupMode, setE2eeSetupMode] = useState<'auto' | 'reset'>('auto')
  const socketRef = useRef<MessengerSocket | null>(null)
  const sessionTeardownRef = useRef<() => void>(() => {})
  const membershipChangeRef = useRef<
    ((updated: Conversation, action: 'added' | 'removed', targetUserId?: string) => void) | null
  >(null)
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
  const e2ee = useE2ee({ session })
  const nav = useMobileNavigation({
    isAuthenticated: session.session !== null,
    callbacksRef: navCallbacksRef,
  })
  const convs = useConversations({
    session,
    nav,
    socketRef,
    messagesBridgeRef,
    onAfterMembershipChangeRef: membershipChangeRef,
  })
  const msgs = useMessages({
    session,
    convs,
    socketRef,
    e2ee,
  })

  const { showNotice } = session
  const {
    conversationsRef,
    selectedConvRef,
    markVisibleConversationRead,
    clearLiveAnnouncement,
    applyEpochRotated,
    resetConversations,
  } = convs
  const {
    messagesByConvRef,
    setLoadingHistory,
    clearConversationMessages,
    resetMessages,
  } = msgs
  const { resetNavigation } = nav
  const {
    applyDecryptedView,
    inspectConversationSecurity,
    rotateAfterMembershipChange,
    resetE2ee,
  } = e2ee

  useEffect(() => {
    membershipChangeRef.current = (
      updated: Conversation,
      action: 'added' | 'removed',
      targetUserId?: string,
    ) => {
      void rotateAfterMembershipChange(updated, {
        backfillUserIds: action === 'added' && targetUserId ? [targetUserId] : undefined,
      }).then((res) => {
        if (res.epoch) {
          applyEpochRotated(updated.id, res.epoch)
        } else if (res.error) {
          showNotice(res.error)
        }
      })
    }
  }, [applyEpochRotated, rotateAfterMembershipChange, showNotice])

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
    onEpochRotated: e2ee.onEpochRotated,
    onPeerE2eeChanged: e2ee.onPeerE2eeChanged,
  })

  const { resetWebSocket } = ws

  useEffect(() => {
    sessionTeardownRef.current = () => {
      resetMessages()
      resetWebSocket()
      resetConversations()
      resetNavigation()
      resetE2ee()
    }
  }, [resetConversations, resetE2ee, resetMessages, resetNavigation, resetWebSocket])

  const selectedConv = convs.selectedConv
  const { fetchAndVerifyBundles, resetConversationSyncCache } = e2ee
  const handleRefreshSelectedBundles = useCallback(async () => {
    if (!selectedConv) return
    await fetchAndVerifyBundles(selectedConv.members)
    resetConversationSyncCache(selectedConv.id)
  }, [fetchAndVerifyBundles, resetConversationSyncCache, selectedConv])
  const rawSelectedMessages = useMemo(
    () => (selectedConv ? (msgs.messagesByConv[selectedConv.id] ?? []) : []),
    [msgs.messagesByConv, selectedConv],
  )
  const selectedMessages = useMemo(
    () => rawSelectedMessages.map(applyDecryptedView),
    [applyDecryptedView, rawSelectedMessages],
  )
  const selectedSecurity = useMemo(
    () => (selectedConv ? inspectConversationSecurity(selectedConv) : null),
    [inspectConversationSecurity, selectedConv],
  )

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
  const anyOverlayOpen = nav.anyOverlayOpen || e2ee.setupModalOpen || e2ee.verifyModalOpen

  function openE2eeSetup(mode: 'auto' | 'reset' = 'auto') {
    setE2eeSetupMode(mode)
    e2ee.openSetupModal()
  }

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
      <div className="workspace-content" inert={anyOverlayOpen || undefined}>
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
          applyDecryptedView={e2ee.applyDecryptedView}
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
          e2eeStatus={e2ee.status}
          conversationSecurity={selectedSecurity}
          pendingPlaintext={e2ee.pendingPlaintext}
          onToggleSidebar={nav.toggleSidebarCollapsed}
          onDraftChange={(val) => {
            if (selectedConv) convs.handleDraftChange(selectedConv.id, val)
          }}
          onBackMobile={nav.handleBackMobile}
          onOpenGroupInfo={nav.handleOpenGroupInfo}
          onOpenVerify={e2ee.openVerifyModal}
          onOpenE2eeSetup={() => openE2eeSetup('auto')}
          onConfirmPlaintextSend={msgs.confirmPendingPlaintextSend}
          onCancelPlaintextSend={() => {
            const pending = e2ee.pendingPlaintext
            e2ee.dismissPendingPlaintext()
            if (pending && pending.body) {
              convs.handleDraftChange(pending.convId, pending.body)
            }
          }}
          onLoadOlder={msgs.handleLoadOlder}
          onRefresh={async () => {
            if (selectedConv) {
              resetConversationSyncCache(selectedConv.id)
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
          usersById={convs.usersById}
          api={session.api}
          sessionToken={activeSession.token}
          e2ee={e2ee}
          onOpenE2eeSetup={openE2eeSetup}
          onChangePassword={session.handleChangePassword}
          onSessionRevoked={session.handleSessionRevoked}
          onClose={nav.handleCloseSecurity}
        />
      )}

      {e2ee.setupModalOpen && (
        <E2eeSetupModal
          username={activeSession.user.username}
          status={e2ee.status}
          hasServerBackup={e2ee.hasServerBackup}
          initialMode={e2eeSetupMode}
          onSetupNew={e2ee.setupNewIdentity}
          onRestore={e2ee.restoreFromRecoveryKey}
          onResetIdentity={e2ee.resetIdentity}
          onClose={e2ee.closeSetupModal}
        />
      )}

      {e2ee.verifyModalOpen && selectedConv && selectedSecurity && (
        <E2eeVerifyModal
          me={activeSession.user}
          conversation={selectedConv}
          usersById={convs.usersById}
          security={selectedSecurity}
          myQrPayload={e2ee.myQrPayload}
          onRefreshBundles={handleRefreshSelectedBundles}
          onVerifyByQr={e2ee.verifyContactByQr}
          onMarkVerified={e2ee.markContactVerified}
          onAcceptKeyChange={e2ee.acceptKeyChange}
          onToggleStrictForConversation={(enabled) =>
            e2ee.setStrictVerifiedOnly(enabled, selectedConv.id)
          }
          onOpenSetup={() => openE2eeSetup('auto')}
          onClose={e2ee.closeVerifyModal}
        />
      )}

      <ParityDrawer
        key={`${activeSession.serverUrl}:${activeSession.user.id}`}
        open={nav.parityOpen}
        api={session.api}
        serverUrl={session.serverUrl}
        onClose={nav.handleCloseParity}
      />
    </div>
  )
}

export default App

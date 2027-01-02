import { useCallback } from 'react'
import type { Dispatch, RefObject, SetStateAction } from 'react'
import type { Conversation, User } from '../types'
import { groupNameFor, upsertConversation } from '../utils'
import type { SessionController } from './useSession'

export interface UseConversationActionsOptions {
  session: SessionController
  conversationsRef: RefObject<Conversation[]>
  selfLeftConvIdsRef: RefObject<Set<string>>
  setConversations: Dispatch<SetStateAction<Conversation[]>>
  markConversationMutated: (convId: string) => void
  refreshUsersIfMissing: (memberIds: readonly string[]) => void
  removeConversationLocally: (convId: string, noticeMessage?: string | null) => void
  closeGroupModalForCreatedGroup: () => void
  selectConversation: (convId: string) => void
  onAfterMembershipChangeRef?: RefObject<
    ((updated: Conversation, action: 'added' | 'removed', targetUserId?: string) => void) | null
  >
}

export interface ConversationActions {
  handleStartDirectChat: (peer: User) => Promise<void>
  handleCreateGroup: (
    name: string,
    memberIds: string[],
    shareHistoryWithNewMembers: boolean,
  ) => Promise<void>
  handleRenameGroup: (convId: string, name: string) => Promise<void>
  handleToggleShareHistory: (
    convId: string,
    shareHistoryWithNewMembers: boolean,
  ) => Promise<void>
  handleAddGroupMember: (convId: string, userId: string) => Promise<void>
  handleRemoveGroupMember: (convId: string, userId: string) => Promise<void>
}

export function useConversationActions({
  session,
  conversationsRef,
  selfLeftConvIdsRef,
  setConversations,
  markConversationMutated,
  refreshUsersIfMissing,
  removeConversationLocally,
  closeGroupModalForCreatedGroup,
  selectConversation,
  onAfterMembershipChangeRef,
}: UseConversationActionsOptions): ConversationActions {
  const { api, sessionRef, sessionEpochRef, sessionAbortRef, handleAuthError } = session

  const handleStartDirectChat = useCallback(
    async (peer: User) => {
      const current = sessionRef.current
      if (!current) return
      const epoch = sessionEpochRef.current
      try {
        const conv = await api.createDirectConversation(
          current.token,
          { peer_user_id: peer.id },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        markConversationMutated(conv.id)
        if (!conversationsRef.current.some((c) => c.id === conv.id)) {
          conversationsRef.current = [conv, ...conversationsRef.current]
        }
        setConversations((prev) => (prev.some((c) => c.id === conv.id) ? prev : [conv, ...prev]))
        selectConversation(conv.id)
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        throw err
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      markConversationMutated,
      selectConversation,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setConversations,
    ],
  )

  const handleCreateGroup = useCallback(
    async (name: string, memberIds: string[], shareHistoryWithNewMembers: boolean) => {
      const current = sessionRef.current
      if (!current) return
      const epoch = sessionEpochRef.current
      try {
        const conv = await api.createGroupConversation(
          current.token,
          {
            name,
            member_ids: memberIds,
            share_history_with_new_members: shareHistoryWithNewMembers,
          },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        markConversationMutated(conv.id)
        conversationsRef.current = upsertConversation(conversationsRef.current, conv)
        setConversations((prev) => upsertConversation(prev, conv))
        closeGroupModalForCreatedGroup()
        selectConversation(conv.id)
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        throw err
      }
    },
    [
      api,
      closeGroupModalForCreatedGroup,
      conversationsRef,
      handleAuthError,
      markConversationMutated,
      selectConversation,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setConversations,
    ],
  )

  const handleUpdateGroup = useCallback(
    async (
      convId: string,
      patch: { name?: string; share_history_with_new_members?: boolean },
    ) => {
      const current = sessionRef.current
      if (!current) return
      const epoch = sessionEpochRef.current
      try {
        const updated = await api.updateGroup(
          current.token,
          convId,
          patch,
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        markConversationMutated(updated.id)
        conversationsRef.current = upsertConversation(conversationsRef.current, updated)
        setConversations((prev) => upsertConversation(prev, updated))
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        throw err
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      markConversationMutated,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setConversations,
    ],
  )

  const handleRenameGroup = useCallback(
    async (convId: string, name: string) => {
      await handleUpdateGroup(convId, { name })
    },
    [handleUpdateGroup],
  )

  const handleToggleShareHistory = useCallback(
    async (convId: string, shareHistoryWithNewMembers: boolean) => {
      await handleUpdateGroup(convId, {
        share_history_with_new_members: shareHistoryWithNewMembers,
      })
    },
    [handleUpdateGroup],
  )

  const handleAddGroupMember = useCallback(
    async (convId: string, userId: string) => {
      const current = sessionRef.current
      if (!current) return
      const epoch = sessionEpochRef.current
      try {
        const updated = await api.addGroupMember(
          current.token,
          convId,
          { user_id: userId },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        markConversationMutated(updated.id)
        conversationsRef.current = upsertConversation(conversationsRef.current, updated)
        setConversations((prev) => upsertConversation(prev, updated))
        refreshUsersIfMissing(updated.members)
        onAfterMembershipChangeRef?.current?.(updated, 'added', userId)
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        throw err
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      markConversationMutated,
      onAfterMembershipChangeRef,
      refreshUsersIfMissing,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setConversations,
    ],
  )

  const handleRemoveGroupMember = useCallback(
    async (convId: string, userId: string) => {
      const current = sessionRef.current
      if (!current) return
      const epoch = sessionEpochRef.current
      const isLeaving = userId === current.user.id
      const existing = conversationsRef.current.find((c) => c.id === convId)
      if (isLeaving) {
        selfLeftConvIdsRef.current.add(convId)
      }
      try {
        const updated = await api.removeGroupMember(
          current.token,
          convId,
          userId,
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        if (isLeaving) {
          const label = existing ? `"${groupNameFor(existing)}"` : 'the group'
          removeConversationLocally(convId, `Left ${label}.`)
        } else {
          markConversationMutated(updated.id)
          conversationsRef.current = upsertConversation(conversationsRef.current, updated)
          setConversations((prev) => upsertConversation(prev, updated))
          onAfterMembershipChangeRef?.current?.(updated, 'removed', userId)
        }
      } catch (err) {
        if (isLeaving) {
          selfLeftConvIdsRef.current.delete(convId)
        }
        if (handleAuthError(err, epoch)) return
        throw err
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      markConversationMutated,
      onAfterMembershipChangeRef,
      removeConversationLocally,
      selfLeftConvIdsRef,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setConversations,
    ],
  )

  return {
    handleStartDirectChat,
    handleCreateGroup,
    handleRenameGroup,
    handleToggleShareHistory,
    handleAddGroupMember,
    handleRemoveGroupMember,
  }
}

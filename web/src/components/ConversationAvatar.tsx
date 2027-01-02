import { memo } from 'react'
import type { Conversation, User } from '../types'
import { avatarTone, groupNameFor, initialsFor, isGroupConversation, peerNameFor, usernameFor } from '../utils'

interface UserAvatarProps {
  username: string
  size?: 'xs' | 'sm' | 'md' | 'lg'
  className?: string
}

export const UserAvatar = memo(function UserAvatar({
  username,
  size = 'sm',
  className,
}: UserAvatarProps) {
  const tone = avatarTone(username)
  const classes = className ? `avatar avatar-${size} ${className}` : `avatar avatar-${size}`
  return (
    <span className={classes} style={{ background: tone.bg, color: tone.fg }} aria-hidden="true">
      {initialsFor(username)}
    </span>
  )
})

interface ConversationAvatarProps {
  conversation: Conversation
  meId: string
  usersById: Record<string, User>
  size?: 'md' | 'lg'
}

export const ConversationAvatar = memo(function ConversationAvatar({
  conversation,
  meId,
  usersById,
  size = 'md',
}: ConversationAvatarProps) {
  const isGroup = isGroupConversation(conversation)

  if (!isGroup) {
    const peer = peerNameFor(conversation, meId, usersById)
    return <UserAvatar username={peer} size={size} />
  }

  // Prefer two other members for an overlapping group avatar stack;
  // if fewer than 2 others exist, include self or fall back to a crisp group glyph.
  let firstId: string | undefined
  let secondId: string | undefined
  let hasSelf = false
  for (const id of conversation.members) {
    if (id === meId) {
      hasSelf = true
      continue
    }
    if (firstId === undefined) firstId = id
    else if (secondId === undefined) {
      secondId = id
      break
    }
  }
  if (firstId === undefined && hasSelf) firstId = meId
  else if (secondId === undefined && hasSelf) secondId = meId

  if (firstId !== undefined && secondId !== undefined) {
    const first = usernameFor(firstId, usersById)
    const second = usernameFor(secondId, usersById)
    const tone1 = avatarTone(first)
    const tone2 = avatarTone(second)
    return (
      <span className={`avatar-stack avatar-stack-${size}`} aria-hidden="true">
        <span
          className="avatar avatar-stack-back"
          style={{ background: tone2.bg, color: tone2.fg }}
        >
          {initialsFor(second)}
        </span>
        <span
          className="avatar avatar-stack-front"
          style={{ background: tone1.bg, color: tone1.fg }}
        >
          {initialsFor(first)}
        </span>
      </span>
    )
  }

  const title = groupNameFor(conversation)
  const tone = avatarTone(`group:${conversation.id}:${title}`)
  return (
    <span
      className={`avatar avatar-${size} avatar-group`}
      style={{ background: tone.bg, color: tone.fg }}
      aria-hidden="true"
    >
      {initialsFor(title)}
    </span>
  )
}, (prev, next) =>
  prev.meId === next.meId &&
  prev.usersById === next.usersById &&
  prev.size === next.size &&
  prev.conversation.id === next.conversation.id &&
  prev.conversation.kind === next.conversation.kind &&
  prev.conversation.name === next.conversation.name &&
  prev.conversation.members === next.conversation.members)

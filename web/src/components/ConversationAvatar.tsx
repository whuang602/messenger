import type { Conversation, User } from '../types'
import { avatarTone, groupNameFor, initialsFor, isGroupConversation, peerNameFor, usernameFor } from '../utils'

interface ConversationAvatarProps {
  conversation: Conversation
  meId: string
  usersById: Record<string, User>
  size?: 'sm' | 'md' | 'lg'
}

export function ConversationAvatar({
  conversation,
  meId,
  usersById,
  size = 'md',
}: ConversationAvatarProps) {
  const isGroup = isGroupConversation(conversation)

  if (!isGroup) {
    const peer = peerNameFor(conversation, meId, usersById)
    const tone = avatarTone(peer)
    return (
      <span
        className={`avatar avatar-${size}`}
        style={{ background: tone.bg, color: tone.fg }}
        aria-hidden="true"
      >
        {initialsFor(peer)}
      </span>
    )
  }

  // Prefer two other members for an overlapping iMessage-style group avatar stack;
  // if fewer than 2 others exist, include self or fall back to a crisp group glyph.
  const orderedMembers = [
    ...conversation.members.filter((id) => id !== meId),
    ...conversation.members.filter((id) => id === meId),
  ]

  if (orderedMembers.length >= 2) {
    const first = usernameFor(orderedMembers[0], usersById)
    const second = usernameFor(orderedMembers[1], usersById)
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
}

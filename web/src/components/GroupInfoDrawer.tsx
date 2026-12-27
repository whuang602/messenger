import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import type { Conversation, User } from '../types'
import {
  MAX_GROUP_MEMBERS,
  MAX_GROUP_NAME_BYTES,
  MAX_GROUP_NAME_CHARS,
  avatarTone,
  formatUserError,
  groupNameFor,
  initialsFor,
  usernameFor,
  validateGroupName,
} from '../utils'

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'

interface GroupInfoDrawerProps {
  me: User
  conversation: Conversation
  users: User[]
  usersById: Record<string, User>
  onRefreshDirectory: () => Promise<void>
  onRenameGroup: (convId: string, name: string) => Promise<void>
  onToggleShareHistory: (convId: string, shareHistoryWithNewMembers: boolean) => Promise<void>
  onAddMember: (convId: string, userId: string) => Promise<void>
  onRemoveMember: (convId: string, userId: string) => Promise<void>
  onClose: () => void
}

export function GroupInfoDrawer({
  me,
  conversation,
  users,
  usersById,
  onRefreshDirectory,
  onRenameGroup,
  onToggleShareHistory,
  onAddMember,
  onRemoveMember,
  onClose,
}: GroupInfoDrawerProps) {
  const [nameDraft, setNameDraft] = useState(conversation.name ?? '')
  const [nameDirty, setNameDirty] = useState(false)
  const [savingName, setSavingName] = useState(false)
  const [nameSaved, setNameSaved] = useState(false)
  const [savingHistory, setSavingHistory] = useState(false)
  const [historySaved, setHistorySaved] = useState(false)

  const [addSearch, setAddSearch] = useState('')
  const [addingUserId, setAddingUserId] = useState<string | null>(null)
  const [removingUserId, setRemovingUserId] = useState<string | null>(null)
  const [leaving, setLeaving] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const drawerRef = useRef<HTMLDivElement | null>(null)
  const titleRef = useRef<HTMLHeadingElement | null>(null)
  const onCloseRef = useRef(onClose)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  const isOwner = Boolean(conversation.creator_id && conversation.creator_id === me.id)
  const shareHistory = Boolean(conversation.share_history_with_new_members)
  const currentName = conversation.name ?? ''
  const displayedName = nameDirty ? nameDraft : currentName
  const nameCheck = validateGroupName(displayedName)
  const nameTooLong = nameCheck.tooManyChars || nameCheck.tooManyBytes
  const nameChanged = nameCheck.trimmed !== currentName.trim()
  const atMemberLimit = conversation.members.length >= MAX_GROUP_MEMBERS
  const groupTitle = groupNameFor(conversation)
  const groupTone = avatarTone(`group:${conversation.id}:${groupTitle}`)

  // Refresh users when owner opens the drawer so add-member candidates are current.
  useEffect(() => {
    if (isOwner) {
      void onRefreshDirectory()
    }
  }, [isOwner, onRefreshDirectory])

  // Focus title on open, trap Tab, close on Escape, restore opener focus on close.
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    titleRef.current?.focus()

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key !== 'Tab') return
      const root = drawerRef.current
      if (!root) return
      const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE))
      if (items.length === 0) {
        e.preventDefault()
        titleRef.current?.focus()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      if (!first || !last) return
      const active = document.activeElement
      if (e.shiftKey && (active === first || active === titleRef.current)) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && active === last) {
        e.preventDefault()
        first.focus()
      } else if (!root.contains(active)) {
        e.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      if (opener && opener.isConnected) opener.focus()
    }
  }, [])

  const memberSet = useMemo(() => new Set(conversation.members), [conversation.members])

  const sortedMembers = useMemo(() => {
    return [...conversation.members].sort((a, b) => {
      if (a === conversation.creator_id) return -1
      if (b === conversation.creator_id) return 1
      if (a === me.id) return -1
      if (b === me.id) return 1
      return usernameFor(a, usersById).localeCompare(usernameFor(b, usersById))
    })
  }, [conversation.members, conversation.creator_id, me.id, usersById])

  const addableUsers = useMemo(() => {
    const q = addSearch.trim().toLowerCase()
    return users
      .filter((u) => !memberSet.has(u.id))
      .filter((u) => !q || u.username.toLowerCase().includes(q))
      .sort((a, b) => a.username.localeCompare(b.username))
  }, [users, memberSet, addSearch])

  async function handleRenameSubmit(e: FormEvent) {
    e.preventDefault()
    if (!isOwner || savingName) return
    if (!nameCheck.valid) {
      setError(
        nameCheck.tooShort
          ? 'Group name cannot be empty.'
          : (nameCheck.error ?? `Group name must be at most ${MAX_GROUP_NAME_CHARS} characters.`),
      )
      return
    }
    if (!nameChanged) return

    setSavingName(true)
    setError(null)
    setNameSaved(false)
    try {
      await onRenameGroup(conversation.id, nameCheck.trimmed)
      setNameDraft(nameCheck.trimmed)
      setNameDirty(false)
      setNameSaved(true)
    } catch (err) {
      setError(formatUserError(err, 'Could not rename group.'))
    } finally {
      setSavingName(false)
    }
  }

  async function handleToggleShareHistory() {
    if (!isOwner || savingHistory) return
    const nextValue = !shareHistory
    setSavingHistory(true)
    setError(null)
    setHistorySaved(false)
    try {
      await onToggleShareHistory(conversation.id, nextValue)
      setHistorySaved(true)
    } catch (err) {
      setError(formatUserError(err, 'Could not update new member history setting.'))
    } finally {
      setSavingHistory(false)
    }
  }

  async function handleAdd(user: User) {
    if (!isOwner || addingUserId || atMemberLimit) return
    setAddingUserId(user.id)
    setError(null)
    try {
      await onAddMember(conversation.id, user.id)
    } catch (err) {
      setError(formatUserError(err, `Could not add @${user.username} to the group.`))
    } finally {
      setAddingUserId(null)
    }
  }

  async function handleRemove(memberId: string) {
    if (!isOwner || removingUserId || leaving) return
    setRemovingUserId(memberId)
    setError(null)
    try {
      await onRemoveMember(conversation.id, memberId)
    } catch (err) {
      const uname = usernameFor(memberId, usersById)
      setError(formatUserError(err, `Could not remove @${uname}.`))
    } finally {
      setRemovingUserId(null)
    }
  }

  async function handleLeave() {
    if (leaving || removingUserId) return
    setLeaving(true)
    setError(null)
    try {
      await onRemoveMember(conversation.id, me.id)
    } catch (err) {
      setError(formatUserError(err, 'Could not leave group.'))
      setLeaving(false)
    }
  }

  async function handleRefreshUsers() {
    setRefreshing(true)
    try {
      await onRefreshDirectory()
    } finally {
      setRefreshing(false)
    }
  }

  return (
    <div
      className="drawer-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <aside
        ref={drawerRef}
        id="group-info-drawer"
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="group-info-title"
      >
        <div className="drawer-header">
          <h2 id="group-info-title" ref={titleRef} tabIndex={-1}>
            Group Info
          </h2>
          <button
            id="close-group-info-btn"
            type="button"
            className="icon-btn"
            aria-label="Close group info"
            onClick={onClose}
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M18 6L6 18M6 6l12 12" />
            </svg>
          </button>
        </div>

        <div className="drawer-body">
          <div className="group-info-hero">
            <div
              className="avatar avatar-lg avatar-group"
              style={{ background: groupTone.bg, color: groupTone.fg }}
              aria-hidden="true"
            >
              {initialsFor(groupTitle)}
            </div>
            <div className="group-info-hero-text">
              <div className="group-info-name">{groupTitle}</div>
              <div className="group-info-sub">
                {conversation.members.length}{' '}
                {conversation.members.length === 1 ? 'member' : 'members'}
              </div>
            </div>
          </div>

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          {isOwner && (
            <section className="group-info-section" aria-label="Rename group">
              <form className="group-rename-form" onSubmit={(e) => void handleRenameSubmit(e)}>
                <div className="field-label-row">
                  <label htmlFor="rename-group-input" className="group-section-title">
                    Group Name
                  </label>
                  <span className={`field-counter ${nameTooLong ? 'over-limit' : ''}`}>
                    {nameCheck.tooManyBytes
                      ? `${nameCheck.charCount}/${MAX_GROUP_NAME_CHARS} · ${nameCheck.byteLength}/${MAX_GROUP_NAME_BYTES} B`
                      : `${nameCheck.charCount}/${MAX_GROUP_NAME_CHARS}`}
                  </span>
                </div>
                <div className="group-rename-row">
                  <input
                    id="rename-group-input"
                    className="input"
                    type="text"
                    value={displayedName}
                    aria-invalid={nameTooLong ? true : undefined}
                    disabled={savingName}
                    onChange={(e) => {
                      setNameDraft(e.target.value)
                      setNameDirty(true)
                      setNameSaved(false)
                      if (error) setError(null)
                    }}
                  />
                  <button
                    id="rename-group-submit-btn"
                    type="submit"
                    className="btn btn-primary"
                    disabled={savingName || !nameCheck.valid || !nameChanged}
                  >
                    {savingName ? 'Saving…' : 'Save'}
                  </button>
                </div>
                {nameTooLong && nameCheck.error && (
                  <div className="field-error" role="alert">
                    {nameCheck.error}
                  </div>
                )}
                {nameSaved && (
                  <div className="group-inline-status" role="status">
                    Group name updated.
                  </div>
                )}
              </form>
            </section>
          )}

          <section className="group-info-section" aria-labelledby="group-history-setting-label">
            <div className="group-section-head">
              <h3 id="group-history-setting-label" className="group-section-title">
                New member history
              </h3>
            </div>
            <div className="group-setting-card">
              <div className="group-setting-row">
                <div className="group-setting-copy">
                  <div className="group-setting-value">
                    {shareHistory
                      ? 'New members can see older messages'
                      : 'New members only see messages after joining'}
                  </div>
                  {isOwner && (
                    <div id="group-history-setting-desc" className="field-hint">
                      {shareHistory
                        ? 'On: newly added members receive prior conversation history.'
                        : 'Off: newly added members only see messages sent after they join.'}
                    </div>
                  )}
                </div>
                {isOwner ? (
                  <button
                    id="group-share-history-toggle"
                    type="button"
                    role="switch"
                    aria-checked={shareHistory}
                    aria-labelledby="group-history-setting-label"
                    aria-describedby="group-history-setting-desc"
                    aria-busy={savingHistory || undefined}
                    className={`switch-btn ${shareHistory ? 'on' : 'off'}`}
                    disabled={savingHistory}
                    onClick={() => void handleToggleShareHistory()}
                  >
                    <span className="switch-track" aria-hidden="true">
                      <span className="switch-thumb" />
                    </span>
                    <span className="switch-label">
                      {savingHistory ? 'Saving…' : shareHistory ? 'On' : 'Off'}
                    </span>
                  </button>
                ) : (
                  <span className={`group-setting-pill ${shareHistory ? 'on' : 'off'}`}>
                    {shareHistory ? 'On' : 'Off'}
                  </span>
                )}
              </div>
              {isOwner && historySaved && (
                <div className="group-inline-status" role="status">
                  New member history updated.
                </div>
              )}
            </div>
          </section>

          <section className="group-info-section" aria-label="Group members">
            <div className="group-section-head">
              <h3 className="group-section-title">
                Members ({conversation.members.length}/{MAX_GROUP_MEMBERS})
              </h3>
            </div>
            <ul className="group-member-list">
              {sortedMembers.map((memberId) => {
                const uname = usernameFor(memberId, usersById)
                const tone = avatarTone(uname)
                const memberIsOwner = conversation.creator_id === memberId
                const memberIsMe = memberId === me.id
                const canRemove = isOwner && !memberIsOwner && !memberIsMe
                return (
                  <li key={memberId} className="group-member-row">
                    <div className="directory-item-left">
                      <span
                        className="avatar avatar-sm"
                        style={{ background: tone.bg, color: tone.fg }}
                        aria-hidden="true"
                      >
                        {initialsFor(uname)}
                      </span>
                      <span className="group-member-identity">
                        <span className="group-member-name">@{uname}</span>
                        {memberIsMe && <span className="group-member-you">(you)</span>}
                        {memberIsOwner && <span className="owner-badge">Owner</span>}
                      </span>
                    </div>
                    {canRemove && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-danger-text"
                        style={{ padding: '5px 8px', fontSize: '12.5px' }}
                        disabled={removingUserId === memberId || leaving}
                        aria-label={`Remove @${uname}`}
                        onClick={() => void handleRemove(memberId)}
                      >
                        {removingUserId === memberId ? 'Removing…' : 'Remove'}
                      </button>
                    )}
                  </li>
                )
              })}
            </ul>
          </section>

          {isOwner && (
            <section className="group-info-section" aria-label="Add member">
              <div className="group-section-head">
                <label htmlFor="add-member-search-input" className="group-section-title">
                  Add Member
                </label>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '3px 7px', fontSize: '12px' }}
                  disabled={refreshing}
                  onClick={() => void handleRefreshUsers()}
                >
                  {refreshing ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>
              {atMemberLimit && (
                <div className="field-counter over-limit" role="status">
                  This group has reached the {MAX_GROUP_MEMBERS}-member limit.
                </div>
              )}
              <input
                id="add-member-search-input"
                className="input"
                type="search"
                placeholder="Search users to add…"
                aria-label="Search users to add"
                value={addSearch}
                onChange={(e) => setAddSearch(e.target.value)}
              />
              <div className="member-picker-list compact">
                {addableUsers.length === 0 ? (
                  <div className="member-picker-empty">
                    {addSearch.trim()
                      ? `No non-members match "${addSearch.trim()}".`
                      : 'All registered users are already in this group.'}
                  </div>
                ) : (
                  addableUsers.map((user) => {
                    const tone = avatarTone(user.username)
                    const busy = addingUserId === user.id
                    return (
                      <div key={user.id} className="group-add-row">
                        <span className="directory-item-left">
                          <span
                            className="avatar avatar-sm"
                            style={{ background: tone.bg, color: tone.fg }}
                            aria-hidden="true"
                          >
                            {initialsFor(user.username)}
                          </span>
                          <span className="directory-item-name">@{user.username}</span>
                        </span>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          style={{ padding: '5px 10px', fontSize: '12.5px' }}
                          disabled={addingUserId !== null || atMemberLimit}
                          onClick={() => void handleAdd(user)}
                        >
                          {busy ? 'Adding…' : 'Add'}
                        </button>
                      </div>
                    )
                  })
                )}
              </div>
            </section>
          )}

          <div className="group-info-danger">
            <button
              id="leave-group-btn"
              type="button"
              className="btn btn-danger-outline"
              disabled={leaving || removingUserId !== null}
              onClick={() => void handleLeave()}
            >
              {leaving ? 'Leaving…' : 'Leave Group'}
            </button>
          </div>
        </div>
      </aside>
    </div>
  )
}

import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import type { User } from '../types'
import {
  MAX_GROUP_MEMBERS,
  MAX_GROUP_NAME_BYTES,
  MAX_GROUP_NAME_CHARS,
  MAX_GROUP_SELECTABLE_PEERS,
  avatarTone,
  formatUserError,
  initialsFor,
  validateGroupName,
} from '../utils'

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'

interface GroupModalProps {
  me: User
  users: User[]
  onRefreshDirectory: () => Promise<void>
  onCreateGroup: (
    name: string,
    memberIds: string[],
    shareHistoryWithNewMembers: boolean,
  ) => Promise<void>
  onClose: () => void
}

export function GroupModal({
  me,
  users,
  onRefreshDirectory,
  onCreateGroup,
  onClose,
}: GroupModalProps) {
  const [name, setName] = useState('')
  const [search, setSearch] = useState('')
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [shareHistoryWithNewMembers, setShareHistoryWithNewMembers] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const dialogRef = useRef<HTMLDivElement | null>(null)
  const nameInputRef = useRef<HTMLInputElement | null>(null)
  const onCloseRef = useRef(onClose)
  const submittingRef = useRef(submitting)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    submittingRef.current = submitting
  }, [submitting])

  // Refresh the directory on open so newly registered users are selectable.
  useEffect(() => {
    void onRefreshDirectory()
  }, [onRefreshDirectory])

  // Focus the group name field on mount, trap Tab, close on Escape, restore opener focus on unmount.
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    nameInputRef.current?.focus()

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        if (submittingRef.current) return
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key !== 'Tab') return
      const root = dialogRef.current
      if (!root) return
      const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE))
      if (items.length === 0) {
        e.preventDefault()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      if (!first || !last) return
      const active = document.activeElement
      if (e.shiftKey && active === first) {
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

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds])

  const usersById = useMemo(() => {
    const map: Record<string, User> = {}
    for (const u of users) map[u.id] = u
    return map
  }, [users])

  const filteredCandidates = useMemo(() => {
    const q = search.trim().toLowerCase()
    return users
      .filter((u) => u.id !== me.id)
      .filter((u) => !q || u.username.toLowerCase().includes(q))
      .sort((a, b) => a.username.localeCompare(b.username))
  }, [users, me.id, search])

  const nameCheck = validateGroupName(name)
  const nameTooLong = nameCheck.tooManyChars || nameCheck.tooManyBytes
  const atMemberLimit = selectedIds.length >= MAX_GROUP_SELECTABLE_PEERS
  const tooManyMembers = selectedIds.length > MAX_GROUP_SELECTABLE_PEERS
  const canSubmit = !submitting && nameCheck.valid && selectedIds.length >= 1 && !tooManyMembers

  function toggleMember(userId: string) {
    setError(null)
    setSelectedIds((prev) => {
      if (prev.includes(userId)) {
        return prev.filter((id) => id !== userId)
      }
      if (prev.length >= MAX_GROUP_SELECTABLE_PEERS) {
        return prev
      }
      return [...prev, userId]
    })
  }

  async function handleRefreshUsers() {
    setRefreshing(true)
    try {
      await onRefreshDirectory()
    } finally {
      setRefreshing(false)
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (submitting) return
    if (!nameCheck.valid) {
      setError(nameCheck.error ?? `Enter a group name (1–${MAX_GROUP_NAME_CHARS} characters).`)
      nameInputRef.current?.focus()
      return
    }
    if (selectedIds.length < 1) {
      setError('Select at least one other member to create a group.')
      return
    }
    if (tooManyMembers) {
      setError(
        `Select at most ${MAX_GROUP_SELECTABLE_PEERS} other members (${MAX_GROUP_MEMBERS} total including you).`,
      )
      return
    }

    setSubmitting(true)
    setError(null)
    try {
      await onCreateGroup(nameCheck.trimmed, selectedIds, shareHistoryWithNewMembers)
    } catch (err) {
      setError(formatUserError(err, 'Could not create group chat.'))
      setSubmitting(false)
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) onClose()
      }}
    >
      <div
        ref={dialogRef}
        id="create-group-modal"
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="create-group-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="create-group-title">New Group Chat</h2>
            <p className="modal-subtitle">
              Name your group and pick 1–{MAX_GROUP_SELECTABLE_PEERS} other members (
              {MAX_GROUP_MEMBERS} total including you).
            </p>
          </div>
          <button
            id="close-group-modal-btn"
            type="button"
            className="icon-btn"
            aria-label="Close new group dialog"
            disabled={submitting}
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

        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="modal-body">
            {error && (
              <div className="alert alert-error" role="alert">
                {error}
              </div>
            )}

            <div className="field">
              <div className="field-label-row">
                <label htmlFor="group-name-input">Group name</label>
                <span className={`field-counter ${nameTooLong ? 'over-limit' : ''}`}>
                  {nameCheck.tooManyBytes
                    ? `${nameCheck.charCount}/${MAX_GROUP_NAME_CHARS} · ${nameCheck.byteLength}/${MAX_GROUP_NAME_BYTES} B`
                    : `${nameCheck.charCount}/${MAX_GROUP_NAME_CHARS}`}
                </span>
              </div>
              <input
                ref={nameInputRef}
                id="group-name-input"
                className="input"
                type="text"
                placeholder="e.g. Core Engineering"
                value={name}
                aria-invalid={nameTooLong ? true : undefined}
                disabled={submitting}
                onChange={(e) => {
                  setName(e.target.value)
                  if (error) setError(null)
                }}
              />
              {nameTooLong && nameCheck.error && (
                <div className="field-error" role="alert">
                  {nameCheck.error}
                </div>
              )}
            </div>

            <div className="field">
              <div className="field-label-row">
                <label htmlFor="group-member-search-input">
                  Members ({selectedIds.length}/{MAX_GROUP_SELECTABLE_PEERS} selected)
                </label>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '3px 7px', fontSize: '12px' }}
                  disabled={refreshing || submitting}
                  onClick={() => void handleRefreshUsers()}
                >
                  {refreshing ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>
              {atMemberLimit && (
                <div className="field-counter over-limit" role="status">
                  Maximum {MAX_GROUP_SELECTABLE_PEERS} other members ({MAX_GROUP_MEMBERS} total
                  including you) selected.
                </div>
              )}

              {selectedIds.length > 0 && (
                <div className="member-chips" aria-label="Selected group members">
                  {selectedIds.map((id) => {
                    const user = usersById[id]
                    const label = user?.username ?? id.slice(0, 8)
                    return (
                      <span key={id} className="member-chip">
                        <span>@{label}</span>
                        <button
                          type="button"
                          className="member-chip-remove"
                          aria-label={`Remove @${label}`}
                          disabled={submitting}
                          onClick={() => toggleMember(id)}
                        >
                          ×
                        </button>
                      </span>
                    )
                  })}
                </div>
              )}

              <input
                id="group-member-search-input"
                className="input"
                type="search"
                placeholder="Filter registered users…"
                aria-label="Filter registered users"
                value={search}
                disabled={submitting}
                onChange={(e) => setSearch(e.target.value)}
              />

              <div className="member-picker-list" role="group" aria-label="Available users">
                {filteredCandidates.length === 0 ? (
                  <div className="member-picker-empty">
                    {search.trim()
                      ? `No users match "${search.trim()}".`
                      : 'No other registered users found yet.'}
                  </div>
                ) : (
                  filteredCandidates.map((user) => {
                    const selected = selectedSet.has(user.id)
                    const disabledByLimit = !selected && atMemberLimit
                    const tone = avatarTone(user.username)
                    return (
                      <button
                        key={user.id}
                        type="button"
                        role="checkbox"
                        aria-checked={selected}
                        className={`member-picker-item ${selected ? 'selected' : ''}`}
                        disabled={submitting || disabledByLimit}
                        title={
                          disabledByLimit
                            ? `Maximum ${MAX_GROUP_SELECTABLE_PEERS} other members reached`
                            : undefined
                        }
                        onClick={() => toggleMember(user.id)}
                      >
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
                        <span className={`picker-check ${selected ? 'checked' : ''}`} aria-hidden="true">
                          {selected ? '✓' : ''}
                        </span>
                      </button>
                    )
                  })
                )}
              </div>
            </div>

            <div className="field">
              <label className="checkbox-card" htmlFor="group-share-history-checkbox">
                <input
                  id="group-share-history-checkbox"
                  className="checkbox-input"
                  type="checkbox"
                  checked={shareHistoryWithNewMembers}
                  disabled={submitting}
                  aria-describedby="group-share-history-hint"
                  onChange={(e) => {
                    setShareHistoryWithNewMembers(e.target.checked)
                    if (error) setError(null)
                  }}
                />
                <span className="checkbox-copy">
                  <span className="checkbox-title">Share prior history with new members</span>
                  <span id="group-share-history-hint" className="field-hint">
                    Off: newly added members only see messages sent after they join.
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div className="modal-footer">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={submitting}
              onClick={onClose}
            >
              Cancel
            </button>
            <button
              id="create-group-submit-btn"
              type="submit"
              className="btn btn-primary"
              disabled={!canSubmit}
            >
              {submitting ? 'Creating…' : 'Create Group'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

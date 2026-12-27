import { useCallback, useEffect, useState } from 'react'
import { safeStorageGet, safeStorageSet } from '../utils.ts'

export type ThemeMode = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'
export type AccentId = 'blue' | 'indigo' | 'teal' | 'emerald' | 'amber' | 'rose' | 'graphite'

export interface AccentOption {
  id: AccentId
  label: string
  swatchLight: string
  swatchDark: string
}

export const THEME_STORAGE_KEY = 'messenger.theme'
export const ACCENT_STORAGE_KEY = 'messenger.accent'
export const DEFAULT_THEME_MODE: ThemeMode = 'system'
export const DEFAULT_ACCENT: AccentId = 'blue'

export const ACCENT_OPTIONS: readonly AccentOption[] = [
  { id: 'blue', label: 'Blue', swatchLight: '#007AFF', swatchDark: '#0A84FF' },
  { id: 'indigo', label: 'Indigo', swatchLight: '#5E6AD2', swatchDark: '#717CE6' },
  { id: 'teal', label: 'Teal', swatchLight: '#0D9488', swatchDark: '#14B8A6' },
  { id: 'emerald', label: 'Emerald', swatchLight: '#16A34A', swatchDark: '#22C55E' },
  { id: 'amber', label: 'Tangerine', swatchLight: '#D9531E', swatchDark: '#F97316' },
  { id: 'rose', label: 'Rose', swatchLight: '#E11D48', swatchDark: '#F43F5E' },
  { id: 'graphite', label: 'Graphite', swatchLight: '#18181B', swatchDark: '#D4D4D8' },
]

const VALID_THEMES = new Set<ThemeMode>(['system', 'light', 'dark'])
const VALID_ACCENTS = new Set<AccentId>(ACCENT_OPTIONS.map((a) => a.id))

export function normalizeThemeMode(raw: string | null | undefined): ThemeMode {
  if (raw && VALID_THEMES.has(raw as ThemeMode)) {
    return raw as ThemeMode
  }
  return DEFAULT_THEME_MODE
}

export function normalizeAccentId(raw: string | null | undefined): AccentId {
  if (raw && VALID_ACCENTS.has(raw as AccentId)) {
    return raw as AccentId
  }
  return DEFAULT_ACCENT
}

export function resolveTheme(mode: ThemeMode, systemPrefersDark: boolean): ResolvedTheme {
  if (mode === 'light' || mode === 'dark') return mode
  return systemPrefersDark ? 'dark' : 'light'
}

function getSystemPrefersDark(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches
}

export function readStoredThemeMode(): ThemeMode {
  if (typeof window === 'undefined') return DEFAULT_THEME_MODE
  return normalizeThemeMode(safeStorageGet(window.localStorage, THEME_STORAGE_KEY))
}

export function readStoredAccentId(): AccentId {
  if (typeof window === 'undefined') return DEFAULT_ACCENT
  return normalizeAccentId(safeStorageGet(window.localStorage, ACCENT_STORAGE_KEY))
}

export function applyAppearanceToDocument(resolvedTheme: ResolvedTheme, accent: AccentId): void {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.dataset.theme = resolvedTheme
  root.dataset.accent = accent
  root.style.colorScheme = resolvedTheme

  const themeMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')
  if (themeMeta) {
    themeMeta.content = resolvedTheme === 'dark' ? '#090A0D' : '#F2F3F6'
  }
}

/** Applies stored theme & accent synchronously before the first React paint. */
export function applyStoredAppearance(): void {
  const mode = readStoredThemeMode()
  const accent = readStoredAccentId()
  applyAppearanceToDocument(resolveTheme(mode, getSystemPrefersDark()), accent)
}

export interface AppearanceController {
  themeMode: ThemeMode
  resolvedTheme: ResolvedTheme
  accent: AccentId
  setThemeMode: (mode: ThemeMode) => void
  setAccent: (accent: AccentId) => void
  cycleThemeMode: () => void
}

export function useAppearance(): AppearanceController {
  const [themeMode, setThemeModeState] = useState<ThemeMode>(readStoredThemeMode)
  const [accent, setAccentState] = useState<AccentId>(readStoredAccentId)
  const [systemDark, setSystemDark] = useState<boolean>(getSystemPrefersDark)

  const resolvedTheme = resolveTheme(themeMode, systemDark)

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  useEffect(() => {
    applyAppearanceToDocument(resolvedTheme, accent)
  }, [resolvedTheme, accent])

  const setThemeMode = useCallback((mode: ThemeMode) => {
    const next = normalizeThemeMode(mode)
    setThemeModeState(next)
    if (typeof window !== 'undefined') {
      safeStorageSet(window.localStorage, THEME_STORAGE_KEY, next)
    }
  }, [])

  const setAccent = useCallback((nextAccent: AccentId) => {
    const next = normalizeAccentId(nextAccent)
    setAccentState(next)
    if (typeof window !== 'undefined') {
      safeStorageSet(window.localStorage, ACCENT_STORAGE_KEY, next)
    }
  }, [])

  const cycleThemeMode = useCallback(() => {
    setThemeModeState((prev) => {
      const next: ThemeMode = prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'
      if (typeof window !== 'undefined') {
        safeStorageSet(window.localStorage, THEME_STORAGE_KEY, next)
      }
      return next
    })
  }, [])

  return {
    themeMode,
    resolvedTheme,
    accent,
    setThemeMode,
    setAccent,
    cycleThemeMode,
  }
}

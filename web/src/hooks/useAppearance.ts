import { useCallback, useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { safeStorageGet, safeStorageSet } from '../utils.ts'

export type ThemeMode = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'
export type AccentId = 'blue' | 'indigo' | 'teal' | 'emerald' | 'amber' | 'rose' | 'graphite'

export interface ThemeTransitionOrigin {
  x: number
  y: number
}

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
const RIPPLE_DURATION_MS = 600
const RIPPLE_EASING = 'cubic-bezier(0.22, 1, 0.36, 1)'

interface ViewTransitionHandle {
  ready: Promise<void>
  finished: Promise<void>
}

type DocumentWithViewTransition = Document & {
  startViewTransition?: (updateCallback: () => void) => ViewTransitionHandle
}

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

/** Computes the minimum radius from `origin` needed to cover all four viewport corners. */
export function computeRippleRadius(
  origin: ThemeTransitionOrigin,
  viewportWidth: number,
  viewportHeight: number,
): number {
  const safeW = Math.max(0, viewportWidth)
  const safeH = Math.max(0, viewportHeight)
  const clampedX = Math.min(Math.max(origin.x, 0), safeW)
  const clampedY = Math.min(Math.max(origin.y, 0), safeH)
  const dx = Math.max(clampedX, safeW - clampedX)
  const dy = Math.max(clampedY, safeH - clampedY)
  return Math.ceil(Math.hypot(dx, dy))
}

function getSystemPrefersDark(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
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
  setThemeMode: (mode: ThemeMode, origin?: ThemeTransitionOrigin) => void
  setAccent: (accent: AccentId) => void
  cycleThemeMode: (origin?: ThemeTransitionOrigin) => void
}

export function useAppearance(): AppearanceController {
  const [themeMode, setThemeModeState] = useState<ThemeMode>(readStoredThemeMode)
  const [accent, setAccentState] = useState<AccentId>(readStoredAccentId)
  const [systemDark, setSystemDark] = useState<boolean>(getSystemPrefersDark)

  const themeModeRef = useRef(themeMode)
  const accentRef = useRef(accent)
  const systemDarkRef = useRef(systemDark)
  const transitionEpochRef = useRef(0)
  const fallbackTimerRef = useRef<number | null>(null)

  const resolvedTheme = resolveTheme(themeMode, systemDark)

  useEffect(() => {
    themeModeRef.current = themeMode
  }, [themeMode])
  useEffect(() => {
    accentRef.current = accent
  }, [accent])
  useEffect(() => {
    systemDarkRef.current = systemDark
  }, [systemDark])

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

  useEffect(() => {
    return () => {
      if (fallbackTimerRef.current !== null && typeof window !== 'undefined') {
        window.clearTimeout(fallbackTimerRef.current)
      }
    }
  }, [])

  const applyThemeWithRipple = useCallback(
    (nextMode: ThemeMode, origin?: ThemeTransitionOrigin) => {
      const next = normalizeThemeMode(nextMode)
      if (typeof window !== 'undefined') {
        safeStorageSet(window.localStorage, THEME_STORAGE_KEY, next)
      }

      const prevResolved = resolveTheme(themeModeRef.current, systemDarkRef.current)
      const nextResolved = resolveTheme(next, systemDarkRef.current)

      // No visual theme change (e.g. System -> Dark when OS is already dark) or reduced motion.
      if (
        prevResolved === nextResolved ||
        typeof document === 'undefined' ||
        typeof window === 'undefined' ||
        prefersReducedMotion()
      ) {
        themeModeRef.current = next
        setThemeModeState(next)
        return
      }

      const root = document.documentElement
      const doc = document as DocumentWithViewTransition
      const epoch = ++transitionEpochRef.current

      if (typeof doc.startViewTransition === 'function') {
        const pt: ThemeTransitionOrigin = origin ?? {
          x: window.innerWidth / 2,
          y: window.innerHeight / 2,
        }
        const endRadius = computeRippleRadius(pt, window.innerWidth, window.innerHeight)

        root.classList.add('theme-ripple-active')

        const transition = doc.startViewTransition(() => {
          themeModeRef.current = next
          applyAppearanceToDocument(nextResolved, accentRef.current)
          flushSync(() => {
            setThemeModeState(next)
          })
        })

        void transition.ready
          .then(() => {
            if (epoch !== transitionEpochRef.current) return
            root.animate(
              {
                clipPath: [
                  `circle(0px at ${pt.x}px ${pt.y}px)`,
                  `circle(${endRadius}px at ${pt.x}px ${pt.y}px)`,
                ],
              },
              {
                duration: RIPPLE_DURATION_MS,
                easing: RIPPLE_EASING,
                pseudoElement: '::view-transition-new(root)',
              },
            )
          })
          .catch(() => {
            // Gracefully ignore aborted view transitions when toggled rapidly.
          })

        void transition.finished
          .catch(() => {
            // Ignore aborted transition rejections.
          })
          .finally(() => {
            if (epoch === transitionEpochRef.current) {
              root.classList.remove('theme-ripple-active')
            }
          })
        return
      }

      // Smooth fallback for browsers without View Transitions API.
      if (fallbackTimerRef.current !== null) {
        window.clearTimeout(fallbackTimerRef.current)
      }
      root.classList.add('theme-fade-fallback')
      themeModeRef.current = next
      applyAppearanceToDocument(nextResolved, accentRef.current)
      setThemeModeState(next)
      fallbackTimerRef.current = window.setTimeout(() => {
        fallbackTimerRef.current = null
        if (epoch === transitionEpochRef.current) {
          root.classList.remove('theme-fade-fallback')
        }
      }, 360)
    },
    [],
  )

  const setThemeMode = useCallback(
    (mode: ThemeMode, origin?: ThemeTransitionOrigin) => {
      applyThemeWithRipple(mode, origin)
    },
    [applyThemeWithRipple],
  )

  const setAccent = useCallback((nextAccent: AccentId) => {
    const next = normalizeAccentId(nextAccent)
    accentRef.current = next
    setAccentState(next)
    if (typeof window !== 'undefined') {
      safeStorageSet(window.localStorage, ACCENT_STORAGE_KEY, next)
    }
  }, [])

  const cycleThemeMode = useCallback(
    (origin?: ThemeTransitionOrigin) => {
      const prev = themeModeRef.current
      const next: ThemeMode = prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'
      applyThemeWithRipple(next, origin)
    },
    [applyThemeWithRipple],
  )

  return {
    themeMode,
    resolvedTheme,
    accent,
    setThemeMode,
    setAccent,
    cycleThemeMode,
  }
}

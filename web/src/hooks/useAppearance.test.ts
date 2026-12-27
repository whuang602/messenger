import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ACCENT_OPTIONS,
  DEFAULT_ACCENT,
  DEFAULT_THEME_MODE,
  computeRippleRadius,
  normalizeAccentId,
  normalizeThemeMode,
  resolveTheme,
} from './useAppearance.ts'

describe('appearance normalization and resolution', () => {
  it('normalizes valid theme modes and falls back to system', () => {
    assert.equal(normalizeThemeMode('light'), 'light')
    assert.equal(normalizeThemeMode('dark'), 'dark')
    assert.equal(normalizeThemeMode('system'), 'system')
    assert.equal(normalizeThemeMode('sepia'), DEFAULT_THEME_MODE)
    assert.equal(normalizeThemeMode(null), DEFAULT_THEME_MODE)
  })

  it('normalizes valid accent IDs and falls back to default', () => {
    for (const opt of ACCENT_OPTIONS) {
      assert.equal(normalizeAccentId(opt.id), opt.id)
    }
    assert.equal(normalizeAccentId('neon-pink'), DEFAULT_ACCENT)
    assert.equal(normalizeAccentId(undefined), DEFAULT_ACCENT)
  })

  it('resolves explicit themes and follows system preference when set to system', () => {
    assert.equal(resolveTheme('light', true), 'light')
    assert.equal(resolveTheme('dark', false), 'dark')
    assert.equal(resolveTheme('system', true), 'dark')
    assert.equal(resolveTheme('system', false), 'light')
  })

  it('computes the full-viewport radial ripple radius from any click origin', () => {
    // From corner (0, 0) on a 300x400 viewport -> diagonal = 500
    assert.equal(computeRippleRadius({ x: 0, y: 0 }, 300, 400), 500)
    // From center (150, 200) -> half-diagonal = 250
    assert.equal(computeRippleRadius({ x: 150, y: 200 }, 300, 400), 250)
    // Out-of-bounds coordinates clamp cleanly to viewport bounds
    assert.equal(computeRippleRadius({ x: -20, y: 500 }, 300, 400), 500)
  })
})

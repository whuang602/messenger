import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ACCENT_OPTIONS,
  DEFAULT_ACCENT,
  DEFAULT_THEME_MODE,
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
})

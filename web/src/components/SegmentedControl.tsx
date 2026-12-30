import { useState, type CSSProperties, type MouseEvent } from 'react'

export interface SegmentedOption<T extends string> {
  value: T
  label: string
  id?: string
  disabled?: boolean
}

export type SegmentedVariant = 'equilibrium' | 'ripple'

interface SegmentedControlProps<T extends string> {
  options: readonly SegmentedOption<T>[]
  value: T
  ariaLabel: string
  compact?: boolean
  variant?: SegmentedVariant
  className?: string
  onChange: (value: T, event: MouseEvent<HTMLButtonElement>) => void
}

interface FlowState {
  prevIndex: number
  dir: 'none' | 'left' | 'right'
  tick: number
}

interface RippleOrigin {
  x: string
  y: string
}

export function SegmentedControl<T extends string>({
  options,
  value,
  ariaLabel,
  compact = false,
  variant = 'equilibrium',
  className,
  onChange,
}: SegmentedControlProps<T>) {
  const activeIndex = Math.max(
    0,
    options.findIndex((opt) => opt.value === value),
  )

  const [flow, setFlow] = useState<FlowState>({
    prevIndex: activeIndex,
    dir: 'none',
    tick: 0,
  })
  const [rippleOrigin, setRippleOrigin] = useState<RippleOrigin>({
    x: '50%',
    y: '50%',
  })

  if (flow.prevIndex !== activeIndex) {
    setFlow({
      prevIndex: activeIndex,
      dir: activeIndex > flow.prevIndex ? 'right' : 'left',
      tick: flow.tick + 1,
    })
  }

  const rootClassName = [
    'segmented',
    compact ? 'compact' : '',
    variant === 'ripple' ? 'segmented-ripple' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ')

  const flowClass =
    flow.dir !== 'none' ? (flow.tick % 2 === 1 ? 'flow-a' : 'flow-b') : ''

  const trackStyle = {
    '--seg-count': options.length,
    '--seg-index': activeIndex,
  } as CSSProperties

  function handleOptionClick(opt: SegmentedOption<T>, isActive: boolean, e: MouseEvent<HTMLButtonElement>) {
    if (isActive) return
    if (variant === 'ripple') {
      const rect = e.currentTarget.getBoundingClientRect()
      if (e.detail > 0 && rect.width > 0 && rect.height > 0) {
        const px = Math.min(100, Math.max(0, Math.round(((e.clientX - rect.left) / rect.width) * 100)))
        const py = Math.min(100, Math.max(0, Math.round(((e.clientY - rect.top) / rect.height) * 100)))
        setRippleOrigin({ x: `${px}%`, y: `${py}%` })
      } else {
        setRippleOrigin({ x: '50%', y: '50%' })
      }
    }
    onChange(opt.value, e)
  }

  return (
    <div
      className={rootClassName}
      role="group"
      aria-label={ariaLabel}
      data-dir={flow.dir}
      style={trackStyle}
    >
      {variant === 'ripple' ? (
        options.map((opt, idx) => {
          const isActive = idx === activeIndex
          const slotStyle = {
            '--slot-index': idx,
            '--wx': rippleOrigin.x,
            '--wy': rippleOrigin.y,
          } as CSSProperties
          return (
            <span
              key={`wave-${opt.value}`}
              className={`segmented-wave-slot ${isActive ? `is-on ${flowClass}` : ''}`.trim()}
              style={slotStyle}
              aria-hidden="true"
            />
          )
        })
      ) : (
        <div className="segmented-field" aria-hidden="true">
          <div className="segmented-strip">
            <div className="segmented-zone segmented-zone-dark" />
            <div className={`segmented-zone segmented-zone-bright ${flowClass}`.trim()} />
            <div className="segmented-zone segmented-zone-dark" />
          </div>
        </div>
      )}
      {options.map((opt) => {
        const isActive = opt.value === value
        return (
          <button
            key={opt.value}
            id={opt.id}
            type="button"
            disabled={opt.disabled}
            aria-pressed={isActive}
            className={isActive ? 'active' : ''}
            onClick={(e) => handleOptionClick(opt, isActive, e)}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}

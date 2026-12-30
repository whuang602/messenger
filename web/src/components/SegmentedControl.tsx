import { useState, type CSSProperties, type MouseEvent } from 'react'

export interface SegmentedOption<T extends string> {
  value: T
  label: string
  id?: string
  disabled?: boolean
}

interface SegmentedControlProps<T extends string> {
  options: readonly SegmentedOption<T>[]
  value: T
  ariaLabel: string
  compact?: boolean
  className?: string
  onChange: (value: T, event: MouseEvent<HTMLButtonElement>) => void
}

interface FlowState {
  prevIndex: number
  dir: 'none' | 'left' | 'right'
  tick: number
}

export function SegmentedControl<T extends string>({
  options,
  value,
  ariaLabel,
  compact = false,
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

  return (
    <div
      className={rootClassName}
      role="group"
      aria-label={ariaLabel}
      data-dir={flow.dir}
      style={trackStyle}
    >
      <div className="segmented-field" aria-hidden="true">
        <div className="segmented-strip">
          <div className="segmented-zone segmented-zone-dark" />
          <div className={`segmented-zone segmented-zone-bright ${flowClass}`.trim()} />
          <div className="segmented-zone segmented-zone-dark" />
        </div>
      </div>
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
            onClick={(e) => {
              if (!isActive) {
                onChange(opt.value, e)
              }
            }}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}

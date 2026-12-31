import { useMemo } from 'react'
import { generateQrMatrix, qrMatrixToSvgPath } from '../../e2ee/qr'

interface QrCodeSvgProps {
  value: string
  size?: number
  label?: string
}

export function QrCodeSvg({ value, size = 184, label = 'Identity QR code' }: QrCodeSvgProps) {
  const rendered = useMemo(() => {
    try {
      const matrix = generateQrMatrix(value)
      return qrMatrixToSvgPath(matrix, 4)
    } catch {
      return null
    }
  }, [value])

  if (!rendered) {
    return <div className="e2ee-qr-fallback">Could not render QR code.</div>
  }

  return (
    <div className="e2ee-qr-frame" style={{ width: size, height: size }}>
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${rendered.viewBoxSize} ${rendered.viewBoxSize}`}
        shapeRendering="crispEdges"
        role="img"
        aria-label={label}
      >
        <rect width={rendered.viewBoxSize} height={rendered.viewBoxSize} fill="#ffffff" />
        <path d={rendered.pathD} fill="#0b0d12" />
      </svg>
    </div>
  )
}

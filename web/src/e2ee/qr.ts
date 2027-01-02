/**
 * Zero-dependency ISO/IEC 18004 QR Code matrix generator (Byte mode, Error Correction Level M,
 * Versions 1..10, up to 213 UTF-8 bytes) for rendering crisp inline SVG verification QR codes.
 */

interface VersionSpec {
  version: number
  size: number
  dataCodewords: number
  ecPerBlock: number
  group1Blocks: number
  group1Data: number
  group2Blocks: number
  group2Data: number
  alignments: readonly number[]
}

// ISO/IEC 18004 Table 9 — Error Correction Level M (Versions 1..10)
const VERSION_SPECS_M: readonly VersionSpec[] = [
  { version: 1, size: 21, dataCodewords: 16, ecPerBlock: 10, group1Blocks: 1, group1Data: 16, group2Blocks: 0, group2Data: 0, alignments: [] },
  { version: 2, size: 25, dataCodewords: 28, ecPerBlock: 16, group1Blocks: 1, group1Data: 28, group2Blocks: 0, group2Data: 0, alignments: [6, 18] },
  { version: 3, size: 29, dataCodewords: 44, ecPerBlock: 26, group1Blocks: 1, group1Data: 44, group2Blocks: 0, group2Data: 0, alignments: [6, 22] },
  { version: 4, size: 33, dataCodewords: 64, ecPerBlock: 18, group1Blocks: 2, group1Data: 32, group2Blocks: 0, group2Data: 0, alignments: [6, 26] },
  { version: 5, size: 37, dataCodewords: 86, ecPerBlock: 24, group1Blocks: 2, group1Data: 43, group2Blocks: 0, group2Data: 0, alignments: [6, 30] },
  { version: 6, size: 41, dataCodewords: 108, ecPerBlock: 16, group1Blocks: 4, group1Data: 27, group2Blocks: 0, group2Data: 0, alignments: [6, 34] },
  { version: 7, size: 45, dataCodewords: 124, ecPerBlock: 18, group1Blocks: 4, group1Data: 31, group2Blocks: 0, group2Data: 0, alignments: [6, 22, 38] },
  { version: 8, size: 49, dataCodewords: 154, ecPerBlock: 22, group1Blocks: 2, group1Data: 38, group2Blocks: 2, group2Data: 39, alignments: [6, 24, 42] },
  { version: 9, size: 53, dataCodewords: 182, ecPerBlock: 22, group1Blocks: 3, group1Data: 36, group2Blocks: 2, group2Data: 37, alignments: [6, 26, 46] },
  { version: 10, size: 57, dataCodewords: 216, ecPerBlock: 26, group1Blocks: 4, group1Data: 43, group2Blocks: 1, group2Data: 44, alignments: [6, 28, 50] },
]

// Version information bitstrings for versions 7..10 (18 bits, Golay (18, 6))
const VERSION_INFO_BITS: Record<number, number> = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
}

// Precomputed format strings for EC Level M (00) + mask 0..7 (BCH(15,5) XOR 0x5412)
const FORMAT_INFO_M: readonly number[] = [
  0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0,
]

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const GF_EXP = new Uint8Array(512)
const GF_LOG = new Uint8Array(256)
{
  let x = 1
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x
    GF_LOG[x] = i
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0
  return GF_EXP[GF_LOG[a] + GF_LOG[b]]
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1])
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1)
    const root = GF_EXP[i]
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j]
      next[j + 1] ^= gfMul(poly[j], root)
    }
    poly = next
  }
  return poly
}

function rsComputeEc(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen)
  const rem = new Uint8Array(ecLen)
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0]
    rem.copyWithin(0, 1)
    rem[ecLen - 1] = 0
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j += 1) {
        rem[j] ^= gfMul(gen[j + 1], factor)
      }
    }
  }
  return rem
}

function pickVersionSpec(byteLen: number): VersionSpec {
  for (const spec of VERSION_SPECS_M) {
    const countBits = spec.version <= 9 ? 8 : 16
    const overheadBytes = Math.ceil((4 + countBits) / 8)
    if (byteLen + overheadBytes <= spec.dataCodewords) {
      return spec
    }
  }
  throw new Error(`QR payload (${byteLen} bytes) exceeds maximum supported length (213 bytes)`)
}

function encodeDataCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const bits: number[] = []
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1)
    }
  }

  // Byte mode indicator (0100) + character count
  pushBits(0b0100, 4)
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16)
  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8)
  }

  const totalDataBits = spec.dataCodewords * 8
  const terminatorLen = Math.min(4, totalDataBits - bits.length)
  for (let i = 0; i < terminatorLen; i += 1) bits.push(0)
  while (bits.length % 8 !== 0) bits.push(0)

  const out = new Uint8Array(spec.dataCodewords)
  const byteCount = bits.length / 8
  for (let i = 0; i < byteCount; i += 1) {
    let b = 0
    for (let j = 0; j < 8; j += 1) {
      b = (b << 1) | bits[i * 8 + j]
    }
    out[i] = b
  }
  const padBytes = [0xec, 0x11]
  for (let i = byteCount; i < spec.dataCodewords; i += 1) {
    out[i] = padBytes[(i - byteCount) % 2]
  }
  return out
}

function interleaveBlocks(data: Uint8Array, spec: VersionSpec): Uint8Array {
  const dataBlocks: Uint8Array[] = []
  const ecBlocks: Uint8Array[] = []
  let offset = 0

  for (let i = 0; i < spec.group1Blocks; i += 1) {
    const blk = data.subarray(offset, offset + spec.group1Data)
    offset += spec.group1Data
    dataBlocks.push(blk)
    ecBlocks.push(rsComputeEc(blk, spec.ecPerBlock))
  }
  for (let i = 0; i < spec.group2Blocks; i += 1) {
    const blk = data.subarray(offset, offset + spec.group2Data)
    offset += spec.group2Data
    dataBlocks.push(blk)
    ecBlocks.push(rsComputeEc(blk, spec.ecPerBlock))
  }

  const maxDataLen = Math.max(spec.group1Data, spec.group2Data)
  const totalBlocks = spec.group1Blocks + spec.group2Blocks
  const out = new Uint8Array(spec.dataCodewords + totalBlocks * spec.ecPerBlock)
  let pos = 0
  for (let col = 0; col < maxDataLen; col += 1) {
    for (const blk of dataBlocks) {
      if (col < blk.length) out[pos++] = blk[col]
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col += 1) {
    for (const ec of ecBlocks) {
      out[pos++] = ec[col]
    }
  }
  return out
}

function maskCondition(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0
    case 1:
      return r % 2 === 0
    case 2:
      return c % 3 === 0
    case 3:
      return (r + c) % 3 === 0
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
    default:
      return false
  }
}

function evaluatePenalty(modules: Uint8Array, size: number): number {
  const get = (r: number, c: number) => modules[r * size + c]
  let penalty = 0

  // Rule 1: runs of 5+ same-colored modules in rows and columns
  for (let r = 0; r < size; r += 1) {
    let runColor = get(r, 0)
    let runLen = 1
    for (let c = 1; c < size; c += 1) {
      const col = get(r, c)
      if (col === runColor) {
        runLen += 1
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5)
        runColor = col
        runLen = 1
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5)
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = get(0, c)
    let runLen = 1
    for (let r = 1; r < size; r += 1) {
      const col = get(r, c)
      if (col === runColor) {
        runLen += 1
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5)
        runColor = col
        runLen = 1
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5)
  }

  // Rule 2: 2x2 same-colored blocks
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = get(r, c)
      if (v === get(r, c + 1) && v === get(r + 1, c) && v === get(r + 1, c + 1)) {
        penalty += 3
      }
    }
  }

  // Rule 4: dark/light balance
  let dark = 0
  for (let i = 0; i < modules.length; i += 1) dark += modules[i]
  const total = size * size
  const pct = (dark * 100) / total
  penalty += Math.floor(Math.abs(pct - 50) / 5) * 10

  return penalty
}

export interface QrMatrix {
  version: number
  size: number
  /** Row-major 0/1 array of length `size * size`. */
  modules: Uint8Array
}

export function generateQrMatrix(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text)
  const spec = pickVersionSpec(bytes.length)
  const size = spec.size
  const data = encodeDataCodewords(bytes, spec)
  const codewords = interleaveBlocks(data, spec)

  const base = new Uint8Array(size * size)
  const isFunc = new Uint8Array(size * size)

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return
    base[r * size + c] = dark ? 1 : 0
    isFunc[r * size + c] = 1
  }

  // Finder patterns + separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr
        const c = left + dc
        if (r < 0 || r >= size || c < 0 || c >= size) continue
        const inBorder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
        const dark =
          inBorder &&
          (dr === 0 ||
            dr === 6 ||
            dc === 0 ||
            dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
        setFunc(r, c, dark)
      }
    }
  }
  drawFinder(0, 0)
  drawFinder(0, size - 7)
  drawFinder(size - 7, 0)

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0)
    setFunc(i, 6, i % 2 === 0)
  }

  // Alignment patterns
  for (const rCenter of spec.alignments) {
    for (const cCenter of spec.alignments) {
      // Skip corners overlapping finder patterns
      const inTopLeft = rCenter <= 8 && cCenter <= 8
      const inTopRight = rCenter <= 8 && cCenter >= size - 9
      const inBotLeft = rCenter >= size - 9 && cCenter <= 8
      if (inTopLeft || inTopRight || inBotLeft) continue
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc))
          setFunc(rCenter + dr, cCenter + dc, dist !== 1)
        }
      }
    }
  }

  // Reserve format info strips + dark module
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false)
      setFunc(i, 8, false)
    }
  }
  for (let i = size - 8; i < size; i += 1) {
    setFunc(8, i, false)
    setFunc(i, 8, false)
  }
  setFunc(size - 8, 8, true)

  // Version info (versions >= 7)
  const vBits = VERSION_INFO_BITS[spec.version]
  if (vBits !== undefined) {
    for (let i = 0; i < 18; i += 1) {
      const bit = ((vBits >>> i) & 1) === 1
      const r = Math.floor(i / 3)
      const c = size - 11 + (i % 3)
      setFunc(r, c, bit)
      setFunc(c, r, bit)
    }
  }

  // Place interleaved data + EC bits in zigzag columns
  let bitIdx = 0
  const totalBits = codewords.length * 8
  let upward = true
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5
    for (let vert = 0; vert < size; vert += 1) {
      const r = upward ? size - 1 - vert : vert
      for (let dx = 0; dx < 2; dx += 1) {
        const c = right - dx
        if (isFunc[r * size + c]) continue
        let bit = 0
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1
          bitIdx += 1
        }
        base[r * size + c] = bit
      }
    }
    upward = !upward
  }

  const writeFormatInfo = (mods: Uint8Array, mask: number) => {
    const fmt = FORMAT_INFO_M[mask]
    const bitAt = (i: number) => (fmt >>> i) & 1
    // Around top-left finder
    for (let i = 0; i <= 5; i += 1) mods[8 * size + i] = bitAt(14 - i)
    mods[8 * size + 7] = bitAt(8)
    mods[8 * size + 8] = bitAt(7)
    mods[7 * size + 8] = bitAt(6)
    for (let i = 9; i < 15; i += 1) mods[(14 - i) * size + 8] = bitAt(14 - i)
    // Bottom-left and top-right
    for (let i = 0; i < 7; i += 1) mods[(size - 1 - i) * size + 8] = bitAt(14 - i)
    for (let i = 0; i < 8; i += 1) mods[8 * size + (size - 8 + i)] = bitAt(7 - i)
    mods[(size - 8) * size + 8] = 1
  }

  let bestMask = 0
  let bestPenalty = Number.POSITIVE_INFINITY
  let bestModules = base

  for (let mask = 0; mask < 8; mask += 1) {
    const cand = new Uint8Array(base)
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        const idx = r * size + c
        if (!isFunc[idx] && maskCondition(mask, r, c)) {
          cand[idx] ^= 1
        }
      }
    }
    writeFormatInfo(cand, mask)
    const p = evaluatePenalty(cand, size)
    if (p < bestPenalty) {
      bestPenalty = p
      bestMask = mask
      bestModules = cand
    }
  }
  void bestMask

  return { version: spec.version, size, modules: bestModules }
}

/** Converts a QR matrix into a compact SVG path string (quiet zone = 4 modules). */
export function qrMatrixToSvgPath(matrix: QrMatrix, quietZone = 4): {
  viewBoxSize: number
  pathD: string
} {
  const { size, modules } = matrix
  const parts: string[] = []
  for (let r = 0; r < size; r += 1) {
    let c = 0
    while (c < size) {
      if (!modules[r * size + c]) {
        c += 1
        continue
      }
      const start = c
      while (c < size && modules[r * size + c]) c += 1
      const run = c - start
      parts.push(`M${start + quietZone},${r + quietZone}h${run}v1h-${run}z`)
    }
  }
  return {
    viewBoxSize: size + quietZone * 2,
    pathD: parts.join(''),
  }
}

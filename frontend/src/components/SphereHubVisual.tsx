import React from 'react'

export function SphereHubVisual() {
  const satellites = [
    { label: 'NETWORK', sub: 'Qwen2.5-7B', x: 88, y: 78, cx: 145, cy: 105 },
    { label: 'MEMORY', sub: 'Qwen3-8B', x: 430, y: 66, cx: 470, cy: 96 },
    { label: 'DISK', sub: 'Qwen3-8B', x: 54, y: 245, cx: 112, cy: 270 },
    { label: 'LOGS', sub: 'Qwen3-8B', x: 425, y: 252, cx: 468, cy: 278 },
    { label: 'REGISTRY', sub: 'Qwen3-8B', x: 250, y: 312, cx: 295, cy: 332 },
  ]

  return (
    <div className="relative flex h-[380px] w-full items-center justify-center overflow-hidden">
      {/* Radial violet atmospheric glow behind core matching SPHERE hero aesthetic */}
      <div className="pointer-events-none absolute right-6 top-6 h-72 w-72 rounded-full bg-[#8B5CF6]/25 blur-[90px]" />
      <div className="pointer-events-none absolute left-1/3 top-1/3 h-48 w-48 rounded-full bg-[#6D28D9]/30 blur-[70px]" />

      <svg viewBox="0 0 580 390" className="h-full w-full max-w-[600px]">
        <defs>
          <linearGradient id="coreTopGrad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#2B2B3B" />
            <stop offset="100%" stopColor="#14141F" />
          </linearGradient>
          <linearGradient id="violetEdge" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#A78BFA" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#6D28D9" stopOpacity="0.2" />
          </linearGradient>
          <filter id="violetBlur">
            <feGaussianBlur stdDeviation="8" />
          </filter>
        </defs>

        {/* Isometric trace grid */}
        <path
          d="M 145 105 L 220 140 L 290 175 M 470 96 L 385 138 L 315 170 M 112 270 L 210 225 L 260 205 M 468 278 L 385 232 L 325 205 M 295 332 L 295 238"
          fill="none"
          stroke="#292936"
          strokeWidth="1.5"
        />
        <path
          d="M 145 105 L 220 140 L 290 175 M 470 96 L 385 138 L 315 170 M 112 270 L 210 225 L 260 205 M 468 278 L 385 232 L 325 205 M 295 332 L 295 238"
          fill="none"
          stroke="#8B5CF6"
          strokeWidth="1.6"
          className="animate-trace"
        />

        {/* Satellite domain hardware blocks */}
        {satellites.map((s) => (
          <g key={s.label}>
            <polygon
              points={`${s.x},${s.y + 18} ${s.x + 48},${s.y} ${s.x + 96},${s.y + 18} ${s.x + 48},${s.y + 36}`}
              fill="#171724"
              stroke="#2D2D3D"
              strokeWidth="1"
            />
            <polygon
              points={`${s.x},${s.y + 18} ${s.x + 48},${s.y + 36} ${s.x + 48},${s.y + 52} ${s.x},${s.y + 34}`}
              fill="#10101A"
              stroke="#292936"
              strokeWidth="1"
            />
            <polygon
              points={`${s.x + 48},${s.y + 36} ${s.x + 96},${s.y + 18} ${s.x + 96},${s.y + 34} ${s.x + 48},${s.y + 52}`}
              fill="#0D0D15"
              stroke="#292936"
              strokeWidth="1"
            />
            <text
              x={s.x + 48}
              y={s.y + 20}
              textAnchor="middle"
              fill="#E4E4E7"
              fontSize="8.5"
              fontWeight="600"
              letterSpacing="1.2"
            >
              {s.label}
            </text>
            <text
              x={s.x + 48}
              y={s.y + 31}
              textAnchor="middle"
              fill="#A78BFA"
              fontSize="7"
              fontFamily="JetBrains Mono, monospace"
            >
              {s.sub}
            </text>
          </g>
        ))}

        {/* Central Supervisor Obsidian Hub + Violet Glowing Cooling Layer */}
        <polygon
          points="190,192 290,144 390,192 290,240"
          fill="#8B5CF6"
          opacity="0.45"
          filter="url(#violetBlur)"
        />
        {/* Lower obsidian pedestal */}
        <polygon points="190,196 290,150 390,196 290,242" fill="#181825" stroke="#3F3F52" />
        <polygon points="190,196 290,242 290,262 190,216" fill="#0F0F18" stroke="#292936" />
        <polygon points="290,242 390,196 390,216 290,262" fill="#0B0B12" stroke="#292936" />

        {/* Glowing violet vertical light fins */}
        {Array.from({ length: 14 }).map((_, i) => {
          const px = 212 + i * 12
          const py = i < 7 ? 215 + i * 5 : 248 - (i - 7) * 5
          return (
            <line
              key={i}
              x1={px}
              y1={py - 20}
              x2={px}
              y2={py}
              stroke="url(#violetEdge)"
              strokeWidth="2.5"
            />
          )
        })}

        {/* Upper obsidian matte core */}
        <polygon points="195,168 290,122 385,168 290,214" fill="url(#coreTopGrad)" stroke="#4C4C63" strokeWidth="1.2" />
        <polygon points="195,168 290,214 290,228 195,182" fill="#13131E" stroke="#292936" />
        <polygon points="290,214 385,168 385,182 290,228" fill="#0E0E17" stroke="#292936" />

        {/* Central diamond insignia */}
        <polygon points="290,156 302,168 290,180 278,168" fill="none" stroke="#A78BFA" strokeWidth="1.6" />
        <text
          x="290"
          y="198"
          textAnchor="middle"
          fill="#FFFFFF"
          fontSize="9"
          fontWeight="600"
          letterSpacing="1.6"
        >
          H-MACFR SUPERVISOR
        </text>
      </svg>
    </div>
  )
}


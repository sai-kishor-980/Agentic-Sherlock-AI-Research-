import React, { useState } from 'react'

/** Subtle 3D tilt container for Landing/Login showcase decks; automatically static under reduced-motion. */
export function TiltCard3D({
  children,
  className = '',
}: {
  children: React.ReactNode
  className?: string
}) {
  const [transform, setTransform] = useState('perspective(920px) rotateX(0deg) rotateY(0deg)')

  const handleMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const rect = e.currentTarget.getBoundingClientRect()
    const px = (e.clientX - rect.left) / Math.max(rect.width, 1) - 0.5
    const py = (e.clientY - rect.top) / Math.max(rect.height, 1) - 0.5
    const rx = (-py * 6).toFixed(2)
    const ry = (px * 6).toFixed(2)
    setTransform(`perspective(920px) rotateX(${rx}deg) rotateY(${ry}deg) translateZ(4px)`)
  }

  return (
    <div
      onMouseMove={handleMove}
      onMouseLeave={() => setTransform('perspective(920px) rotateX(0deg) rotateY(0deg)')}
      style={{ transform, transition: 'transform 180ms ease-out' }}
      className={className}
    >
      {children}
    </div>
  )
}


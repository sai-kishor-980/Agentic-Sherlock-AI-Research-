import React, { useEffect, useRef } from 'react'

/**
 * Lightweight 3D-projected interactive neural forensic lattice background for Landing & Login only.
 * Safeguards (Technical Correction #7):
 * - Automatically disables animation under prefers-reduced-motion: reduce
 * - Pauses rendering cleanly when document tab is hidden (visibilitychange)
 * - Caps frame rate around ~32fps on a clean Canvas2D fallback (no heavy Three.js bundle bloat)
 */
export function NeuralMesh3DBackground({
  nodeCount = 46,
  className = '',
}: {
  nodeCount?: number
  className?: string
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches

    let width = (canvas.width = canvas.offsetWidth || window.innerWidth)
    let height = (canvas.height = canvas.offsetHeight || window.innerHeight)

    const nodes = Array.from({ length: nodeCount }, (_, i) => ({
      x: (Math.sin(i * 1.618 * 4.2) * 0.45 + 0.02) * 2,
      y: (Math.cos(i * 2.31 * 3.1) * 0.45 - 0.01) * 2,
      z: ((i % 9) / 9 - 0.5) * 1.4,
      vx: ((i % 3) - 1) * 0.00055,
      vy: (((i + 1) % 3) - 1) * 0.00045,
      accent: i % 5 === 0,
    }))

    let pointerX = 0
    let pointerY = 0
    const onMouseMove = (e: MouseEvent) => {
      if (reducedMotion) return
      pointerX = (e.clientX / Math.max(window.innerWidth, 1) - 0.5) * 0.35
      pointerY = (e.clientY / Math.max(window.innerHeight, 1) - 0.5) * 0.35
    }
    const onResize = () => {
      if (!canvas) return
      width = canvas.width = canvas.offsetWidth || window.innerWidth
      height = canvas.height = canvas.offsetHeight || window.innerHeight
      if (reducedMotion) drawFrame(0)
    }

    window.addEventListener('mousemove', onMouseMove, { passive: true })
    window.addEventListener('resize', onResize, { passive: true })

    let angle = 0
    let rafId = 0
    let lastDraw = 0

    function drawFrame(now: number) {
      if (!ctx) return
      ctx.clearRect(0, 0, width, height)

      const cx = width * 0.5
      const cy = height * 0.5
      const scale = Math.min(width, height) * 0.62
      const rotY = angle + pointerX
      const rotX = pointerY * 0.6
      const cosY = Math.cos(rotY)
      const sinY = Math.sin(rotY)
      const cosX = Math.cos(rotX)
      const sinX = Math.sin(rotX)

      const projected = nodes.map((n) => {
        if (!reducedMotion) {
          n.x += n.vx
          n.y += n.vy
          if (n.x > 1 || n.x < -1) n.vx *= -1
          if (n.y > 0.9 || n.y < -0.9) n.vy *= -1
        }
        const x1 = n.x * cosY - n.z * sinY
        const z1 = n.z * cosY + n.x * sinY
        const y2 = n.y * cosX - z1 * sinX
        const z2 = z1 * cosX + n.y * sinX
        const depth = 2.4 / (2.4 - z2)
        return {
          sx: cx + x1 * scale * depth * 0.58,
          sy: cy + y2 * scale * depth * 0.48,
          depth,
          accent: n.accent,
        }
      })

      ctx.lineWidth = 0.8
      for (let i = 0; i < projected.length; i++) {
        for (let j = i + 1; j < projected.length; j++) {
          const dx = projected[i].sx - projected[j].sx
          const dy = projected[i].sy - projected[j].sy
          const dist = Math.hypot(dx, dy)
          if (dist < 155) {
            const alpha = (1 - dist / 155) * 0.22
            ctx.strokeStyle = `rgba(139, 92, 246, ${alpha.toFixed(3)})`
            ctx.beginPath()
            ctx.moveTo(projected[i].sx, projected[i].sy)
            ctx.lineTo(projected[j].sx, projected[j].sy)
            ctx.stroke()
          }
        }
      }

      for (const p of projected) {
        ctx.fillStyle = p.accent ? 'rgba(196, 181, 253, 0.72)' : 'rgba(139, 92, 246, 0.42)'
        ctx.beginPath()
        ctx.arc(p.sx, p.sy, Math.max(1.2, p.depth * (p.accent ? 2.1 : 1.3)), 0, Math.PI * 2)
        ctx.fill()
      }
      lastDraw = now
    }

    function loop(now: number) {
      if (document.visibilityState === 'hidden') {
        rafId = requestAnimationFrame(loop)
        return
      }
      if (now - lastDraw >= 30) {
        angle += 0.0022
        drawFrame(now)
      }
      rafId = requestAnimationFrame(loop)
    }

    drawFrame(0)
    if (!reducedMotion) {
      rafId = requestAnimationFrame(loop)
    }

    return () => {
      cancelAnimationFrame(rafId)
      window.removeEventListener('mousemove', onMouseMove)
      window.removeEventListener('resize', onResize)
    }
  }, [nodeCount])

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={`pointer-events-none h-full w-full ${className}`}
    />
  )
}


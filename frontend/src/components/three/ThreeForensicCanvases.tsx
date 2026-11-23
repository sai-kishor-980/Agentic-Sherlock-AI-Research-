import React, { useEffect, useMemo, useRef, useState } from 'react'
import * as THREE from 'three'
import { Pause, Play, RotateCcw, Sparkles, ShieldCheck } from 'lucide-react'
import { darkHudStatusClasses, shortHash } from '@/lib/utils'

function checkWebGLAvailable(): boolean {
  try {
    const canvas = document.createElement('canvas')
    return !!(
      window.WebGLRenderingContext &&
      (canvas.getContext('webgl2') || canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    )
  } catch {
    return false
  }
}

function useReducedMotionPreference() {
  const [reduced, setReduced] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false
    return window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false
  })
  return [reduced, setReduced] as const
}

interface TelemetryTarget {
  title: string
  subtitle: string
  status?: string
  meta?: string
  raw?: any
}

/* -------------------------------------------------------------------------- */
/* 1. HERO 3D FORENSIC ORBITAL CORE (Obsidian + Violet WebGL / Canvas Fallback) */
/* -------------------------------------------------------------------------- */
const HERO_AGENT_NODES = [
  {
    id: 'network',
    label: 'Network Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    detail: 'PCAP / DNS / HTTP / TLS Flow Reconstruction',
    meta: 'Qwen2.5-7B QLoRA · Adapter: network',
    color: 0x3b82f6,
    hex: '#3B82F6',
    angle: 0.25,
  },
  {
    id: 'memory',
    label: 'Memory Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    detail: 'Volatility 3 pslist / netscan / cmdline / malfind',
    meta: 'Qwen3-8B LoRA · Adapter: memory',
    color: 0xc026d3,
    hex: '#C026D3',
    angle: 1.5,
  },
  {
    id: 'disk',
    label: 'Disk Agent (+Email)',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    detail: 'E01 / $MFT / LNK / Prefetch & Stored EML Headers',
    meta: 'Qwen3-8B LoRA · Adapter: disk (disk + email)',
    color: 0x10b981,
    hex: '#10B981',
    angle: 2.75,
  },
  {
    id: 'logs',
    label: 'Logs Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    detail: 'EVTX / Sysmon / Auth 4624-4688 / RDP Trails',
    meta: 'Qwen3-8B LoRA · Adapter: logs',
    color: 0x06b6d4,
    hex: '#06B6D4',
    angle: 4.0,
  },
  {
    id: 'registry',
    label: 'Registry Agent',
    zone: 'Zone 02 · Multi-Agent Domain Analysis',
    detail: 'Hive Keys / Persistence Run / Services / BAM / SAM',
    meta: 'Qwen3-8B LoRA · Adapter: registry',
    color: 0x8b5cf6,
    hex: '#8B5CF6',
    angle: 5.25,
  },
]

const HERO_SUPERVISOR_TARGET: TelemetryTarget = {
  title: 'Master Supervisor Orchestrator',
  subtitle: 'Zone 03 · Pre-SIS Sufficiency Barrier, NOT_IN_SCOPE honesty & SIS synthesis',
  status: 'SYNTHESIS',
  meta: 'Qwen3-8B LoRA · Adapter: base_cybersecurity',
}

export function ThreeHeroCanvas({ className = '' }: { className?: string }) {
  const mountRef = useRef<HTMLDivElement | null>(null)
  const [reduced, setReduced] = useReducedMotionPreference()
  const [webglOk, setWebglOk] = useState<boolean>(true)
  const [selectedIdx, setSelectedIdx] = useState<number>(-1)
  const selectedIdxRef = useRef<number>(-1)
  const [hovered, setHovered] = useState<TelemetryTarget>(HERO_SUPERVISOR_TARGET)

  const handleSelectAgent = (idx: number) => {
    setSelectedIdx(idx)
    selectedIdxRef.current = idx
    if (idx < 0) {
      setHovered(HERO_SUPERVISOR_TARGET)
    } else {
      const ag = HERO_AGENT_NODES[idx]
      setHovered({
        title: ag.label,
        subtitle: `${ag.zone} — ${ag.detail}`,
        status: 'DOMAIN_ISOLATED',
        meta: ag.meta,
      })
    }
  }

  useEffect(() => {
    selectedIdxRef.current = selectedIdx
  }, [selectedIdx])

  useEffect(() => {
    const container = mountRef.current
    if (!container) return
    if (!checkWebGLAvailable()) {
      setWebglOk(false)
      return
    }

    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' })
    } catch {
      setWebglOk(false)
      return
    }

    const width = container.clientWidth || 560
    const height = container.clientHeight || 420
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    container.innerHTML = ''
    container.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100)
    camera.position.set(0, 1.8, 8.1)
    camera.lookAt(0, 0, 0)

    const ambient = new THREE.AmbientLight(0xd8b4fe, 0.8)
    scene.add(ambient)
    const violetLight = new THREE.PointLight(0x8b5cf6, 18, 24)
    violetLight.position.set(3.2, 3.6, 4.4)
    scene.add(violetLight)
    const cyanLight = new THREE.PointLight(0x06b6d4, 12, 22)
    cyanLight.position.set(-4.0, -1.6, 3.6)
    scene.add(cyanLight)

    const rootGroup = new THREE.Group()
    scene.add(rootGroup)

    // Perspective Cyber Grid beneath
    const grid = new THREE.GridHelper(16, 24, 0x7c3aed, 0x1e1b4b)
    grid.position.y = -2.35
    scene.add(grid)

    // Central Supervisor Core
    const coreGeo = new THREE.IcosahedronGeometry(1.18, 1)
    const coreMat = new THREE.MeshStandardMaterial({
      color: 0x4c1d95,
      emissive: 0x6d28d9,
      emissiveIntensity: 0.78,
      metalness: 0.45,
      roughness: 0.28,
      flatShading: true,
    })
    const coreMesh = new THREE.Mesh(coreGeo, coreMat)
    coreMesh.userData = { idx: -1, target: HERO_SUPERVISOR_TARGET }
    rootGroup.add(coreMesh)

    const wireCoreGeo = new THREE.IcosahedronGeometry(1.36, 1)
    const wireCoreMat = new THREE.MeshBasicMaterial({
      color: 0xa78bfa,
      wireframe: true,
      transparent: true,
      opacity: 0.42,
    })
    const wireCore = new THREE.Mesh(wireCoreGeo, wireCoreMat)
    rootGroup.add(wireCore)

    // Orbital telemetry rings
    const ring1Geo = new THREE.TorusGeometry(2.65, 0.018, 12, 96)
    const ring1Mat = new THREE.MeshBasicMaterial({ color: 0x8b5cf6, transparent: true, opacity: 0.6 })
    const ring1 = new THREE.Mesh(ring1Geo, ring1Mat)
    ring1.rotation.x = Math.PI * 0.43
    rootGroup.add(ring1)

    const ring2Geo = new THREE.TorusGeometry(3.25, 0.012, 10, 96)
    const ring2Mat = new THREE.MeshBasicMaterial({ color: 0x06b6d4, transparent: true, opacity: 0.34 })
    const ring2 = new THREE.Mesh(ring2Geo, ring2Mat)
    ring2.rotation.x = -Math.PI * 0.32
    ring2.rotation.y = Math.PI * 0.2
    rootGroup.add(ring2)

    // Orbiting Agent Nodes + Illuminating Beams
    const pickables: THREE.Object3D[] = [coreMesh]
    const disposableGeos: THREE.BufferGeometry[] = [coreGeo, wireCoreGeo, ring1Geo, ring2Geo]
    const disposableMats: THREE.Material[] = [coreMat, wireCoreMat, ring1Mat, ring2Mat]
    const satellites: {
      mesh: THREE.Mesh
      mat: THREE.MeshStandardMaterial
      halo: THREE.Mesh
      line: THREE.Line
      lineMat: THREE.LineBasicMaterial
      radius: number
      angle: number
      speed: number
      idx: number
    }[] = []

    HERO_AGENT_NODES.forEach((ag, idx) => {
      const satGeo = new THREE.OctahedronGeometry(0.28, 0)
      const satMat = new THREE.MeshStandardMaterial({
        color: ag.color,
        emissive: ag.color,
        emissiveIntensity: 0.65,
        metalness: 0.35,
        roughness: 0.25,
        flatShading: true,
      })
      const sat = new THREE.Mesh(satGeo, satMat)
      sat.userData = {
        idx,
        target: {
          title: ag.label,
          subtitle: `${ag.zone} — ${ag.detail}`,
          status: 'DOMAIN_ISOLATED',
          meta: ag.meta,
        },
      }
      const haloGeo = new THREE.TorusGeometry(0.42, 0.014, 8, 32)
      const haloMat = new THREE.MeshBasicMaterial({ color: ag.color, transparent: true, opacity: 0.65 })
      const halo = new THREE.Mesh(haloGeo, haloMat)
      sat.add(halo)

      const lineGeo = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(2, 0, 0),
      ])
      const lineMat = new THREE.LineBasicMaterial({ color: ag.color, transparent: true, opacity: 0.45 })
      const line = new THREE.Line(lineGeo, lineMat)

      rootGroup.add(sat)
      rootGroup.add(line)
      pickables.push(sat)
      disposableGeos.push(satGeo, haloGeo, lineGeo)
      disposableMats.push(satMat, haloMat, lineMat)

      satellites.push({
        mesh: sat,
        mat: satMat,
        halo,
        line,
        lineMat,
        radius: 2.75 + (idx % 2) * 0.32,
        angle: ag.angle,
        speed: 0.26 + idx * 0.028,
        idx,
      })
    })

    // Ambient forensic constellation particles
    const partCount = 240
    const pPositions = new Float32Array(partCount * 3)
    for (let i = 0; i < partCount; i++) {
      pPositions[i * 3] = (Math.random() - 0.5) * 14
      pPositions[i * 3 + 1] = (Math.random() - 0.5) * 7
      pPositions[i * 3 + 2] = (Math.random() - 0.5) * 10 - 1
    }
    const pGeo = new THREE.BufferGeometry()
    pGeo.setAttribute('position', new THREE.BufferAttribute(pPositions, 3))
    const pMat = new THREE.PointsMaterial({ color: 0xc4b5fd, size: 0.045, transparent: true, opacity: 0.68 })
    const particles = new THREE.Points(pGeo, pMat)
    scene.add(particles)
    disposableGeos.push(pGeo)
    disposableMats.push(pMat)

    // Interaction: Drag Orbit + Mouse Parallax + Raycast Pick
    const raycaster = new THREE.Raycaster()
    const pointer = new THREE.Vector2()
    let dragging = false
    let prevX = 0
    let prevY = 0
    let targetRotY = 0
    let targetRotX = 0.08
    let parallaxX = 0
    let parallaxY = 0

    const onPointerDown = (e: PointerEvent) => {
      dragging = true
      prevX = e.clientX
      prevY = e.clientY
    }
    const onPointerUp = () => {
      dragging = false
    }
    const onPointerMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      pointer.x = ((e.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1
      pointer.y = -((e.clientY - rect.top) / Math.max(rect.height, 1)) * 2 + 1
      parallaxX = pointer.x * 0.75
      parallaxY = pointer.y * 0.45

      if (dragging) {
        targetRotY += (e.clientX - prevX) * 0.008
        targetRotX = Math.max(-0.55, Math.min(0.65, targetRotX + (e.clientY - prevY) * 0.006))
        prevX = e.clientX
        prevY = e.clientY
      }
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(pickables, false)
      if (hits.length > 0 && hits[0].object.userData?.target) {
        renderer.domElement.style.cursor = 'pointer'
        const idx = hits[0].object.userData.idx as number
        selectedIdxRef.current = idx
        setSelectedIdx(idx)
        setHovered(hits[0].object.userData.target as TelemetryTarget)
      } else {
        renderer.domElement.style.cursor = dragging ? 'grabbing' : 'grab'
      }
    }

    const dom = renderer.domElement
    dom.addEventListener('pointerdown', onPointerDown)
    window.addEventListener('pointerup', onPointerUp)
    dom.addEventListener('pointermove', onPointerMove)

    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = entry.contentRect.width
        const h = entry.contentRect.height
        if (w > 40 && h > 40) {
          camera.aspect = w / h
          camera.updateProjectionMatrix()
          renderer.setSize(w, h)
        }
      }
    })
    ro.observe(container)

    let rafId = 0
    let t = 0
    const renderFrame = () => {
      if (!reduced) t += 0.012
      rootGroup.rotation.y += (targetRotY + (reduced ? 0 : t * 0.14) - rootGroup.rotation.y) * 0.08
      rootGroup.rotation.x += (targetRotX - rootGroup.rotation.x) * 0.08
      coreMesh.rotation.y += reduced ? 0 : 0.005
      coreMesh.scale.setScalar(reduced ? 1 : 1 + Math.sin(t * 2) * 0.03)
      wireCore.rotation.y -= reduced ? 0 : 0.004
      ring1.rotation.z += reduced ? 0 : 0.003
      ring2.rotation.z -= reduced ? 0 : 0.0025
      particles.rotation.y = reduced ? 0 : t * 0.04

      const activeIdx = selectedIdxRef.current
      satellites.forEach((s, idx) => {
        const a = s.angle + t * s.speed
        const yOff = Math.sin(a * 1.4 + idx) * 0.62
        s.mesh.position.set(Math.cos(a) * s.radius, yOff, Math.sin(a) * s.radius)
        s.mesh.rotation.y += reduced ? 0 : 0.02
        const isSel = activeIdx === s.idx
        const targetScale = isSel ? 1.48 : activeIdx >= 0 ? 0.88 : 1.0
        s.mesh.scale.setScalar(targetScale)
        s.mat.emissiveIntensity = isSel ? 1.15 : 0.65
        s.lineMat.opacity = isSel ? 0.98 : activeIdx >= 0 ? 0.18 : 0.45
        s.halo.lookAt(camera.position)
        const attr = s.line.geometry.getAttribute('position') as THREE.BufferAttribute
        attr.setXYZ(1, s.mesh.position.x, s.mesh.position.y, s.mesh.position.z)
        attr.needsUpdate = true
      })

      camera.position.x += (parallaxX - camera.position.x) * 0.05
      camera.position.y += (1.8 - parallaxY - camera.position.y) * 0.05
      camera.lookAt(0, 0, 0)

      renderer.render(scene, camera)
      if (!reduced) {
        rafId = requestAnimationFrame(renderFrame)
      }
    }
    renderFrame()

    return () => {
      cancelAnimationFrame(rafId)
      ro.disconnect()
      dom.removeEventListener('pointerdown', onPointerDown)
      window.removeEventListener('pointerup', onPointerUp)
      dom.removeEventListener('pointermove', onPointerMove)
      disposableGeos.forEach((g) => g.dispose())
      disposableMats.forEach((m) => m.dispose())
      grid.geometry.dispose()
      renderer.dispose()
    }
  }, [reduced])

  return (
    <div
      className={`obsidian-3d-frame relative overflow-hidden rounded-2xl ${className}`}
      aria-label="Interactive 3D H-MACFR forensic core with five orbiting domain agents around the Master Supervisor"
    >
      <div className="obsidian-grid-bg pointer-events-none absolute inset-0 opacity-45" />
      <div className="relative z-10 flex items-center justify-between border-b border-violet-500/25 bg-[#090912]/85 px-4 py-2.5 backdrop-blur-sm">
        <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-widest text-violet-200">
          <Sparkles className="h-3.5 w-3.5 text-violet-400" />
          <span>H-MACFR · 3D Forensic Orbital Core</span>
        </div>
        <button
          type="button"
          onClick={() => setReduced((r) => !r)}
          className="inline-flex items-center gap-1 rounded-md border border-violet-400/35 bg-violet-950/60 px-2.5 py-1 font-mono text-[10px] text-violet-100 transition hover:bg-violet-900/70 focus-visible:outline focus-visible:outline-2 focus-visible:outline-violet-400"
        >
          {reduced ? <Play className="h-2.5 w-2.5" /> : <Pause className="h-2.5 w-2.5" />}
          {reduced ? 'Play motion' : 'Pause motion'}
        </button>
      </div>

      {/* Interactive Node Selector Pills */}
      <div className="relative">
        <div className="absolute right-3 top-3 z-20 flex flex-col gap-1.5">
          <button
            type="button"
            onMouseEnter={() => handleSelectAgent(-1)}
            onClick={() => handleSelectAgent(-1)}
            className={`flex items-center gap-2 rounded-lg border px-2.5 py-1 text-left font-mono text-[10px] backdrop-blur-md transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-white ${
              selectedIdx === -1
                ? 'border-violet-400 bg-violet-600/35 text-white'
                : 'border-white/15 bg-[#090b16]/75 text-slate-300 hover:border-violet-400/60'
            }`}
          >
            <span className="h-2 w-2 rounded-sm bg-violet-400" />
            Supervisor
          </button>
          {HERO_AGENT_NODES.map((ag, idx) => (
            <button
              key={ag.id}
              type="button"
              onMouseEnter={() => handleSelectAgent(idx)}
              onClick={() => handleSelectAgent(idx)}
              onMouseLeave={() => handleSelectAgent(-1)}
              className={`flex items-center gap-2 rounded-lg border px-2.5 py-1 text-left font-mono text-[10px] backdrop-blur-md transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-white ${
                selectedIdx === idx
                  ? 'border-white/60 bg-white/15 text-white'
                  : 'border-white/15 bg-[#090b16]/75 text-slate-300 hover:border-white/40'
              }`}
            >
              <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: ag.hex }} />
              {ag.label.replace(' Agent', '')}
            </button>
          ))}
        </div>

        {webglOk ? (
          <div ref={mountRef} className="relative h-[350px] w-full sm:h-[400px]" />
        ) : (
          <Canvas2DFallback label="H-MACFR 3D Core (WebGL Fallback)" />
        )}
      </div>

      {/* Telemetry HUD Footer */}
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 border-t border-violet-500/25 bg-[#090912]/90 px-4 py-3 text-xs">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate font-semibold text-white">{hovered.title}</span>
            {hovered.status && (
              <span className={`rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${darkHudStatusClasses(hovered.status)}`}>
                {hovered.status}
              </span>
            )}
          </div>
          <div className="truncate font-mono text-[10px] text-slate-400">{hovered.subtitle}</div>
        </div>
        <div className="font-mono text-[10px] text-cyan-300">{hovered.meta}</div>
      </div>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* 2. 3D EVIDENCE VAULT & CHAIN-OF-CUSTODY CONSTELLATION                      */
/* -------------------------------------------------------------------------- */
export function ThreeVaultCanvas({
  evidence,
  caseNumber,
  onSelectEvidence,
}: {
  evidence: any[]
  caseNumber?: string
  onSelectEvidence?: (ev: any) => void
}) {
  const mountRef = useRef<HTMLDivElement | null>(null)
  const [reduced, setReduced] = useReducedMotionPreference()
  const [webglOk, setWebglOk] = useState(true)
  const [focused, setFocused] = useState<TelemetryTarget>({
    title: caseNumber ? `${caseNumber} Custody Vault` : 'Cryptographic Evidence Vault',
    subtitle: `${evidence.length} registered evidence item(s) protected by immutable SHA-256 chain`,
    status: evidence.some((e) => e.is_encrypted_at_rest) ? 'AES-256-GCM' : 'PRESERVED',
    meta: 'Hover or click orbiting nodes to verify custody',
  })

  useEffect(() => {
    setFocused({
      title: caseNumber ? `${caseNumber} Custody Vault` : 'Cryptographic Evidence Vault',
      subtitle: `${evidence.length} registered evidence item(s) protected by immutable SHA-256 chain`,
      status: evidence.some((e) => e.is_encrypted_at_rest) ? 'AES-256-GCM' : 'PRESERVED',
      meta: 'Drag to inspect · Click orbiting artifacts',
    })
  }, [caseNumber, evidence.length])

  useEffect(() => {
    const container = mountRef.current
    if (!container) return
    if (!checkWebGLAvailable()) {
      setWebglOk(false)
      return
    }
    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true })
    } catch {
      setWebglOk(false)
      return
    }

    const width = container.clientWidth || 520
    const height = container.clientHeight || 280
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    container.innerHTML = ''
    container.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 80)
    camera.position.set(0, 1.35, 6.4)
    camera.lookAt(0, 0, 0)

    scene.add(new THREE.AmbientLight(0xe9d5ff, 0.7))
    const pLight = new THREE.PointLight(0x8b5cf6, 15, 20)
    pLight.position.set(2.5, 3, 4)
    scene.add(pLight)
    const cLight = new THREE.PointLight(0x10b981, 8, 16)
    cLight.position.set(-3, -1, 3)
    scene.add(cLight)

    const grp = new THREE.Group()
    scene.add(grp)

    const vaultCube = new THREE.Mesh(
      new THREE.BoxGeometry(1.18, 1.18, 1.18),
      new THREE.MeshStandardMaterial({
        color: 0x1e1b4b,
        emissive: 0x6d28d9,
        emissiveIntensity: 0.6,
        metalness: 0.55,
        roughness: 0.25,
      }),
    )
    const vaultFrame = new THREE.Mesh(
      new THREE.BoxGeometry(1.42, 1.42, 1.42),
      new THREE.MeshBasicMaterial({ color: 0xa78bfa, wireframe: true, transparent: true, opacity: 0.4 }),
    )
    const shieldRing = new THREE.Mesh(
      new THREE.TorusGeometry(2.35, 0.015, 10, 84),
      new THREE.MeshBasicMaterial({ color: 0x7c3aed, transparent: true, opacity: 0.55 }),
    )
    shieldRing.rotation.x = Math.PI * 0.45
    grp.add(vaultCube, vaultFrame, shieldRing)

    const items = evidence.length > 0 ? evidence.slice(0, 14) : [{ id: 'vault-empty', filename: 'Vault Ready (Awaiting Upload)', custody_status: 'READY', sha256: '—', integrity_verified: false, placeholder: true }]
    const pickables: THREE.Object3D[] = []
    const nodeEntries: { mesh: THREE.Mesh; baseAngle: number; ev: any }[] = []

    items.forEach((ev, i) => {
      const hexColor = ev.placeholder
        ? 0x64748b
        : ev.integrity_verified
          ? 0x10b981
          : ev.is_encrypted_at_rest
            ? 0x8b5cf6
            : 0x3b82f6
      const orb = new THREE.Mesh(
        new THREE.OctahedronGeometry(0.22, 0),
        new THREE.MeshStandardMaterial({
          color: hexColor,
          emissive: hexColor,
          emissiveIntensity: 0.55,
          roughness: 0.3,
        }),
      )
      orb.userData = { ev }
      grp.add(orb)
      pickables.push(orb)
      nodeEntries.push({
        mesh: orb,
        baseAngle: (i / items.length) * Math.PI * 2,
        ev,
      })
    })

    const raycaster = new THREE.Raycaster()
    const pointer = new THREE.Vector2()
    let dragging = false
    let prevX = 0
    let rotY = 0

    const onDown = (e: PointerEvent) => {
      dragging = true
      prevX = e.clientX
    }
    const onUp = () => {
      dragging = false
    }
    const onMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1
      if (dragging) {
        rotY += (e.clientX - prevX) * 0.01
        prevX = e.clientX
      }
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(pickables, false)
      if (hits.length > 0) {
        const ev = hits[0].object.userData?.ev
        renderer.domElement.style.cursor = 'pointer'
        if (ev && !ev.placeholder) {
          setFocused({
            title: ev.filename,
            subtitle: `Type: ${ev.detected_type} · Key: ${ev.vault_key_id || 'Standard'} · Verified=${String(ev.integrity_verified)}`,
            status: ev.is_encrypted_at_rest ? 'PRESERVED_ENCRYPTED' : ev.custody_status,
            meta: `SHA-256 ${shortHash(ev.sha256, 12)}`,
            raw: ev,
          })
        }
      } else {
        renderer.domElement.style.cursor = dragging ? 'grabbing' : 'grab'
      }
    }
    const onClick = (e: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect()
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(pickables, false)
      const ev = hits[0]?.object?.userData?.ev
      if (ev && !ev.placeholder && onSelectEvidence) onSelectEvidence(ev)
    }

    const dom = renderer.domElement
    dom.addEventListener('pointerdown', onDown)
    window.addEventListener('pointerup', onUp)
    dom.addEventListener('pointermove', onMove)
    dom.addEventListener('click', onClick)

    const ro = new ResizeObserver((entries) => {
      for (const en of entries) {
        if (en.contentRect.width > 40 && en.contentRect.height > 40) {
          camera.aspect = en.contentRect.width / en.contentRect.height
          camera.updateProjectionMatrix()
          renderer.setSize(en.contentRect.width, en.contentRect.height)
        }
      }
    })
    ro.observe(container)

    let raf = 0
    let t = 0
    const tick = () => {
      if (!reduced) t += 0.01
      grp.rotation.y += (rotY + (reduced ? 0 : t * 0.22) - grp.rotation.y) * 0.08
      vaultCube.rotation.y += reduced ? 0 : 0.008
      vaultFrame.rotation.y -= reduced ? 0 : 0.006
      nodeEntries.forEach((n, idx) => {
        const a = n.baseAngle + t * 0.35
        n.mesh.position.set(Math.cos(a) * 2.35, Math.sin(a * 2 + idx) * 0.35, Math.sin(a) * 2.35)
        n.mesh.rotation.y += reduced ? 0 : 0.02
      })
      renderer.render(scene, camera)
      if (!reduced) raf = requestAnimationFrame(tick)
    }
    tick()

    return () => {
      cancelAnimationFrame(raf)
      ro.disconnect()
      dom.removeEventListener('pointerdown', onDown)
      window.removeEventListener('pointerup', onUp)
      dom.removeEventListener('pointermove', onMove)
      dom.removeEventListener('click', onClick)
      renderer.dispose()
    }
  }, [evidence, reduced, onSelectEvidence])

  return (
    <div className="obsidian-3d-frame overflow-hidden rounded-xl">
      <div className="flex items-center justify-between border-b border-violet-500/25 bg-[#090912]/90 px-4 py-2">
        <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-widest text-violet-200">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          <span>3D Evidence Vault Constellation ({evidence.length} sealed items)</span>
        </div>
        <button
          type="button"
          onClick={() => setReduced((r) => !r)}
          className="rounded border border-violet-500/35 bg-violet-950/50 px-2 py-0.5 font-mono text-[10px] text-violet-200 hover:bg-violet-900/60"
        >
          {reduced ? 'Resume' : 'Pause'}
        </button>
      </div>
      {webglOk ? <div ref={mountRef} className="h-[250px] w-full" /> : <Canvas2DFallback label="3D Evidence Vault" />}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-violet-500/25 bg-[#090912]/95 px-4 py-2 text-xs">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate font-semibold text-white">{focused.title}</span>
            {focused.status && (
              <span className={`rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${darkHudStatusClasses(focused.status)}`}>
                {focused.status}
              </span>
            )}
          </div>
          <div className="truncate font-mono text-[10px] text-slate-400">{focused.subtitle}</div>
        </div>
        <span className="font-mono text-[10px] text-emerald-300">{focused.meta}</span>
      </div>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* 3. 3D ATTACK & EPISTEMIC CORRELATION MESH TOGGLE FOR GRAPH TAB             */
/* -------------------------------------------------------------------------- */
export function ThreeGraphCanvas({
  nodes,
  edges,
  onSelectElement,
  onExplainXai,
}: {
  nodes: any[]
  edges: any[]
  onSelectElement?: (el: any) => void
  onExplainXai?: (el: any) => void
}) {
  const mountRef = useRef<HTMLDivElement | null>(null)
  const [reduced, setReduced] = useReducedMotionPreference()
  const [webglOk, setWebglOk] = useState(true)
  const [selected, setSelected] = useState<any | null>(null)
  const resetCamRef = useRef<(() => void) | null>(null)

  const layoutData = useMemo(() => {
    const pos = new Map<string, THREE.Vector3>()
    const groups: Record<string, any[]> = { Case: [], Evidence: [], Artifact: [], Entity: [] }
    nodes.forEach((n) => {
      const k = groups[n.kind] ? n.kind : 'Entity'
      groups[k].push(n)
    })
    groups.Case.forEach((n, i) => pos.set(n.id, new THREE.Vector3(i * 0.5, 2.2, 0)))
    groups.Evidence.forEach((n, i) => {
      const a = (i / Math.max(1, groups.Evidence.length)) * Math.PI * 2
      pos.set(n.id, new THREE.Vector3(Math.cos(a) * 2.1, 0.9, Math.sin(a) * 2.1))
    })
    groups.Artifact.forEach((n, i) => {
      const a = (i / Math.max(1, groups.Artifact.length)) * Math.PI * 2 + 0.3
      const r = 3.5 + (i % 3) * 0.45
      pos.set(n.id, new THREE.Vector3(Math.cos(a) * r, -0.4 + ((i % 2) - 0.5) * 0.6, Math.sin(a) * r))
    })
    groups.Entity.forEach((n, i) => {
      const a = (i / Math.max(1, groups.Entity.length)) * Math.PI * 2 + 0.7
      const r = 4.6 + (i % 2) * 0.55
      pos.set(n.id, new THREE.Vector3(Math.cos(a) * r, -1.6 + ((i % 3) - 1) * 0.45, Math.sin(a) * r))
    })
    return pos
  }, [nodes])

  useEffect(() => {
    const container = mountRef.current
    if (!container) return
    if (!checkWebGLAvailable()) {
      setWebglOk(false)
      return
    }
    let renderer: THREE.WebGLRenderer
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true })
    } catch {
      setWebglOk(false)
      return
    }

    const width = container.clientWidth || 720
    const height = container.clientHeight || 480
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
    renderer.setSize(width, height)
    container.innerHTML = ''
    container.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 120)
    let camDist = 11.5
    let rotX = 0.34
    let rotY = 0.25

    resetCamRef.current = () => {
      camDist = 11.5
      rotX = 0.34
      rotY = 0.25
    }

    scene.add(new THREE.AmbientLight(0xd8b4fe, 0.75))
    const l1 = new THREE.PointLight(0x8b5cf6, 18, 30)
    l1.position.set(5, 6, 5)
    scene.add(l1)
    const l2 = new THREE.PointLight(0x2563eb, 12, 26)
    l2.position.set(-5, -3, 5)
    scene.add(l2)

    scene.add(new THREE.GridHelper(16, 20, 0x6d28d9, 0x1e1b4b).translateY(-2.7))

    const root = new THREE.Group()
    scene.add(root)
    const pickables: THREE.Object3D[] = []

    const kindColor: Record<string, number> = {
      Case: 0x8b5cf6,
      Evidence: 0x3b82f6,
      Artifact: 0x94a3b8,
      Entity: 0x10b981,
    }
    nodes.forEach((n) => {
      const p = layoutData.get(n.id) || new THREE.Vector3()
      const radius = n.kind === 'Case' ? 0.38 : n.kind === 'Evidence' ? 0.27 : 0.18
      const col = kindColor[n.kind] || 0x22d3ee
      const mesh = new THREE.Mesh(
        n.kind === 'Case' ? new THREE.IcosahedronGeometry(radius, 1) : new THREE.SphereGeometry(radius, 16, 16),
        new THREE.MeshStandardMaterial({ color: col, emissive: col, emissiveIntensity: 0.5, roughness: 0.3 }),
      )
      mesh.position.copy(p)
      mesh.userData = { graphElement: { elementKind: 'node', ...n } }
      root.add(mesh)
      pickables.push(mesh)
    })

    edges.forEach((e) => {
      const p1 = layoutData.get(e.source)
      const p2 = layoutData.get(e.target)
      if (!p1 || !p2) return
      const col = e.causation_established
        ? 0xa855f7
        : e.relation === 'TEMPORAL_PROXIMITY'
          ? 0xf59e0b
          : 0x334155
      const geo = new THREE.BufferGeometry().setFromPoints([p1, p2])
      const line = new THREE.Line(
        geo,
        new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: e.causation_established ? 0.92 : 0.45 }),
      )
      root.add(line)
    })

    const raycaster = new THREE.Raycaster()
    const pointer = new THREE.Vector2()
    let dragging = false
    let prevX = 0
    let prevY = 0
    let moved = false

    const dom = renderer.domElement
    const onDown = (e: PointerEvent) => {
      dragging = true
      moved = false
      prevX = e.clientX
      prevY = e.clientY
    }
    const onUp = () => {
      dragging = false
    }
    const onMove = (e: PointerEvent) => {
      const rect = dom.getBoundingClientRect()
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1
      if (dragging) {
        if (Math.abs(e.clientX - prevX) > 2 || Math.abs(e.clientY - prevY) > 2) moved = true
        rotY += (e.clientX - prevX) * 0.008
        rotX = Math.max(-0.9, Math.min(1.1, rotX + (e.clientY - prevY) * 0.007))
        prevX = e.clientX
        prevY = e.clientY
      }
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(pickables, false)
      dom.style.cursor = hits.length > 0 ? 'pointer' : dragging ? 'grabbing' : 'grab'
    }
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      camDist = Math.max(5.5, Math.min(20, camDist + e.deltaY * 0.01))
    }
    const onClick = (e: MouseEvent) => {
      if (moved) return
      const rect = dom.getBoundingClientRect()
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1
      raycaster.setFromCamera(pointer, camera)
      const hits = raycaster.intersectObjects(pickables, false)
      const el = hits[0]?.object?.userData?.graphElement
      if (el) {
        setSelected(el)
        onSelectElement?.(el)
      }
    }

    dom.addEventListener('pointerdown', onDown)
    window.addEventListener('pointerup', onUp)
    dom.addEventListener('pointermove', onMove)
    dom.addEventListener('wheel', onWheel, { passive: false })
    dom.addEventListener('click', onClick)

    const ro = new ResizeObserver((entries) => {
      for (const en of entries) {
        if (en.contentRect.width > 40 && en.contentRect.height > 40) {
          camera.aspect = en.contentRect.width / en.contentRect.height
          camera.updateProjectionMatrix()
          renderer.setSize(en.contentRect.width, en.contentRect.height)
        }
      }
    })
    ro.observe(container)

    let raf = 0
    const tick = () => {
      if (!reduced && !dragging) rotY += 0.0018
      camera.position.set(
        Math.sin(rotY) * Math.cos(rotX) * camDist,
        Math.sin(rotX) * camDist,
        Math.cos(rotY) * Math.cos(rotX) * camDist,
      )
      camera.lookAt(0, 0, 0)
      renderer.render(scene, camera)
      if (!reduced) raf = requestAnimationFrame(tick)
    }
    tick()

    return () => {
      cancelAnimationFrame(raf)
      ro.disconnect()
      dom.removeEventListener('pointerdown', onDown)
      window.removeEventListener('pointerup', onUp)
      dom.removeEventListener('pointermove', onMove)
      dom.removeEventListener('wheel', onWheel)
      dom.removeEventListener('click', onClick)
      renderer.dispose()
    }
  }, [nodes, edges, layoutData, reduced, onSelectElement])

  return (
    <div className="obsidian-3d-frame overflow-hidden rounded-xl">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-violet-500/25 bg-[#090912]/90 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-3 font-mono text-[10px] text-slate-300">
          <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#8b5cf6]" /> Case</span>
          <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#3b82f6]" /> Evidence</span>
          <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#94a3b8]" /> Artifact</span>
          <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#10b981]" /> Entity</span>
          <span className="text-violet-300">━━ Causal</span>
          <span className="text-amber-300">━━ Temporal Assoc.</span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => resetCamRef.current?.()}
            className="inline-flex items-center gap-1 rounded border border-violet-500/35 bg-violet-950/50 px-2 py-0.5 font-mono text-[10px] text-violet-200 hover:bg-violet-900/60"
          >
            <RotateCcw className="h-2.5 w-2.5" /> Reset Camera
          </button>
          <button
            type="button"
            onClick={() => setReduced((r) => !r)}
            className="rounded border border-violet-500/35 bg-violet-950/50 px-2 py-0.5 font-mono text-[10px] text-violet-200 hover:bg-violet-900/60"
          >
            {reduced ? 'Animate' : 'Pause'}
          </button>
        </div>
      </div>

      {webglOk ? <div ref={mountRef} className="h-[440px] w-full" /> : <Canvas2DFallback label="3D Epistemic Topology" />}

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-violet-500/25 bg-[#090912]/95 px-4 py-2.5 text-xs">
        <div className="min-w-0 flex-1 text-slate-300">
          {selected ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${darkHudStatusClasses(selected.kind)}`}>
                {selected.kind}
              </span>
              <span className="font-semibold text-white">{selected.label || selected.id}</span>
              {selected.domain && <span className="font-mono text-[10px] text-violet-300">[{selected.domain}]</span>}
            </div>
          ) : (
            <span className="font-mono text-[11px] text-slate-400">
              Drag to orbit · Scroll to zoom · Click any 3D node to inspect provenance or Explain with XAI
            </span>
          )}
        </div>
        {selected && onExplainXai && (
          <button
            type="button"
            onClick={() => onExplainXai(selected)}
            className="inline-flex items-center gap-1.5 rounded-md border border-violet-400/50 bg-violet-600/30 px-3 py-1 font-mono text-[11px] font-semibold text-white hover:bg-violet-600/50"
          >
            <Sparkles className="h-3.5 w-3.5 text-violet-200" /> Explain with XAI
          </button>
        )}
      </div>
    </div>
  )
}

function Canvas2DFallback({ label }: { label: string }) {
  const ref = useRef<HTMLCanvasElement | null>(null)
  useEffect(() => {
    const c = ref.current
    if (!c) return
    const ctx = c.getContext('2d')
    if (!ctx) return
    c.width = c.clientWidth || 540
    c.height = c.clientHeight || 300
    const cx = c.width / 2
    const cy = c.height / 2
    ctx.fillStyle = '#07070d'
    ctx.fillRect(0, 0, c.width, c.height)
      ;[120, 82, 46].forEach((r, idx) => {
        ctx.beginPath()
        ctx.strokeStyle = idx === 1 ? 'rgba(139,92,246,0.55)' : 'rgba(6,182,212,0.3)'
        ctx.lineWidth = 1.5
        ctx.arc(cx, cy, r, 0, Math.PI * 2)
        ctx.stroke()
      })
    ctx.fillStyle = '#a78bfa'
    ctx.font = '12px JetBrains Mono, monospace'
    ctx.textAlign = 'center'
    ctx.fillText(label, cx, cy + 4)
  }, [label])
  return <canvas ref={ref} className="h-[320px] w-full" />
}


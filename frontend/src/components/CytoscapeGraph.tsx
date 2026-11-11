import React, { useEffect, useRef, useState } from 'react'
import cytoscape from 'cytoscape'

interface GraphProps {
  nodes: any[]
  edges: any[]
}

export function CytoscapeGraph({ nodes, edges }: GraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const [selected, setSelected] = useState<any | null>(null)
  const [layoutName, setLayoutName] = useState<'cose' | 'breadthfirst' | 'circle'>('cose')

  useEffect(() => {
    if (!containerRef.current) return
    const elements = [
      ...nodes.map((n) => ({ data: { ...n, label: String(n.label || n.id).slice(0, 32) } })),
      ...edges.map((e) => ({ data: { ...e } })),
    ]

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#E4E4E7',
            'font-size': '9px',
            'font-family': 'JetBrains Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 5,
            'background-color': '#27273A',
            'border-width': 1.5,
            'border-color': '#52526B',
            width: 24,
            height: 24,
          },
        },
        {
          selector: 'node[kind = "Case"]',
          style: { 'background-color': '#6D28D9', 'border-color': '#A78BFA', width: 34, height: 34 },
        },
        {
          selector: 'node[kind = "Evidence"]',
          style: { 'background-color': '#1D4ED8', 'border-color': '#60A5FA', width: 28, height: 28 },
        },
        {
          selector: 'node[kind = "Artifact"]',
          style: { 'background-color': '#1F2937', 'border-color': '#9CA3AF', width: 20, height: 20 },
        },
        {
          selector: 'node[kind = "Entity"]',
          style: { 'background-color': '#065F46', 'border-color': '#34D399', width: 22, height: 22 },
        },
        {
          selector: 'edge',
          style: {
            width: 1.4,
            'line-color': '#3F3F52',
            'target-arrow-color': '#3F3F52',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(relation)',
            'font-size': '7px',
            color: '#A1A1AA',
          },
        },
        {
          selector: 'edge[?causation_established]',
          style: {
            width: 2.2,
            'line-color': '#8B5CF6',
            'target-arrow-color': '#8B5CF6',
          },
        },
        {
          selector: 'edge[relation = "TEMPORAL_PROXIMITY"]',
          style: {
            'line-style': 'dashed',
            'line-color': '#F59E0B',
            'target-arrow-color': '#F59E0B',
          },
        },
      ],
      layout: { name: layoutName, animate: false } as any,
    })

    cy.on('tap', 'node, edge', (evt) => {
      setSelected(evt.target.data())
    })

    return () => {
      cy.destroy()
    }
  }, [nodes, edges, layoutName])

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div className="lg:col-span-8">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-3 font-mono text-[11px] text-[#A1A1AA]">
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 bg-[#6D28D9]" /> Case</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 bg-[#1D4ED8]" /> Evidence</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 bg-[#1F2937]" /> Artifact</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 bg-[#065F46]" /> Entity</span>
            <span className="text-[#A78BFA]">— Causal</span>
            <span className="text-amber-300">-- Temporal Proximity</span>
          </div>
          <div className="flex gap-1">
            {(['cose', 'breadthfirst', 'circle'] as const).map((l) => (
              <button
                key={l}
                onClick={() => setLayoutName(l)}
                className={`border px-2 py-1 font-mono text-[10px] uppercase ${
                  layoutName === l
                    ? 'border-[#8B5CF6] bg-[#8B5CF6]/20 text-white'
                    : 'border-[#292936] bg-[#191925] text-[#A1A1AA]'
                }`}
              >
                {l}
              </button>
            ))}
          </div>
        </div>
        <div ref={containerRef} className="h-[480px] w-full border border-[#292936] bg-[#0B0B10]" />
      </div>

      <div className="border border-[#292936] bg-[#0B0B10] p-4 lg:col-span-4">
        <div className="border-b border-[#292936] pb-2 text-xs font-semibold uppercase tracking-wider text-white">
          Node / Edge Provenance Inspector
        </div>
        {selected ? (
          <pre className="mt-3 max-h-[420px] overflow-auto whitespace-pre-wrap font-mono text-[11px] text-[#A1A1AA]">
            {JSON.stringify(selected, null, 2)}
          </pre>
        ) : (
          <div className="mt-6 text-xs text-[#6B6B7B]">
            Click any Case, Evidence, Artifact, Entity, or Correlation edge to inspect exact provenance and causation flags.
          </div>
        )}
      </div>
    </div>
  )
}


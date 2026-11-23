import React, { useEffect, useRef, useState } from 'react'
import cytoscape from 'cytoscape'
import { Sparkles } from 'lucide-react'

interface GraphProps {
  nodes: any[]
  edges: any[]
  onExplainXai?: (el: any) => void
}

export function CytoscapeGraph({ nodes, edges, onExplainXai }: GraphProps) {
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
            color: '#E2E8F0',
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
          style: { 'background-color': '#7C3AED', 'border-color': '#C4B5FD', width: 34, height: 34 },
        },
        {
          selector: 'node[kind = "Evidence"]',
          style: { 'background-color': '#2563EB', 'border-color': '#93C5FD', width: 28, height: 28 },
        },
        {
          selector: 'node[kind = "Artifact"]',
          style: { 'background-color': '#334155', 'border-color': '#94A3B8', width: 20, height: 20 },
        },
        {
          selector: 'node[kind = "Entity"]',
          style: { 'background-color': '#059669', 'border-color': '#6EE7B7', width: 22, height: 22 },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#475569',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(relation)',
            'font-size': '7px',
            color: '#94A3B8',
          },
        },
        {
          selector: 'edge[?causation_established]',
          style: {
            width: 2.3,
            'line-color': '#A855F7',
            'target-arrow-color': '#A855F7',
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
        {
          selector: '.dimmed',
          style: {
            opacity: 0.12,
          },
        },
        {
          selector: 'node.highlighted',
          style: {
            'border-width': 3.5,
            'border-color': '#38BDF8',
            opacity: 1,
          },
        },
        {
          selector: 'edge.highlighted',
          style: {
            width: 3.2,
            'line-color': '#38BDF8',
            'target-arrow-color': '#38BDF8',
            opacity: 1,
          },
        },
      ],
      layout: { name: layoutName, animate: false } as any,
    })

    cy.on('tap', 'node', (evt) => {
      const node = evt.target
      setSelected(node.data())
      cy.elements().removeClass('highlighted dimmed')
      node.addClass('highlighted')
      node.neighborhood().addClass('highlighted')
      cy.elements().difference(node.neighborhood().union(node)).addClass('dimmed')
    })

    cy.on('tap', 'edge', (evt) => {
      const edge = evt.target
      setSelected(edge.data())
      cy.elements().removeClass('highlighted dimmed')
      edge.addClass('highlighted')
      edge.connectedNodes().addClass('highlighted')
      cy.elements().difference(edge.connectedNodes().union(edge)).addClass('dimmed')
    })

    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        setSelected(null)
        cy.elements().removeClass('highlighted dimmed')
      }
    })

    return () => {
      cy.destroy()
    }
  }, [nodes, edges, layoutName])

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div className="lg:col-span-8">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-600">
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#7C3AED]" /> Case</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#2563EB]" /> Evidence</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#334155]" /> Artifact</span>
            <span className="inline-flex items-center gap-1"><span className="h-2.5 w-2.5 rounded-full bg-[#059669]" /> Entity</span>
            <span className="font-semibold text-violet-700">— Causal</span>
            <span className="font-semibold text-amber-700">-- Temporal Proximity</span>
          </div>
          <div className="flex gap-1">
            {(['cose', 'breadthfirst', 'circle'] as const).map((l) => (
              <button
                key={l}
                onClick={() => setLayoutName(l)}
                className={`rounded-md border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase ${
                  layoutName === l
                    ? 'border-blue-600 bg-blue-600 text-white'
                    : 'border-slate-300 bg-white text-slate-600 hover:text-slate-900'
                }`}
              >
                {l}
              </button>
            ))}
          </div>
        </div>
        <div ref={containerRef} className="obsidian-3d-frame h-[460px] w-full rounded-xl" />
      </div>

      <div className="flex flex-col rounded-xl border border-slate-200 bg-slate-50 p-4 lg:col-span-4">
        <div className="flex items-center justify-between border-b border-slate-200 pb-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-900">
            Node / Edge Inspector
          </span>
          {selected && onExplainXai && (
            <button
              type="button"
              onClick={() => onExplainXai(selected)}
              className="inline-flex items-center gap-1 rounded-md border border-violet-300 bg-violet-50 px-2 py-1 font-mono text-[10px] font-semibold text-violet-700 hover:bg-violet-100"
            >
              <Sparkles className="h-3 w-3" /> Explain with XAI
            </button>
          )}
        </div>
        {selected ? (
          <pre className="mt-3 max-h-[400px] flex-1 overflow-auto rounded-lg border border-violet-500/20 bg-[#090912] p-3 whitespace-pre-wrap font-mono text-[11px] text-violet-200">
            {JSON.stringify(selected, null, 2)}
          </pre>
        ) : (
          <div className="mt-6 text-xs text-slate-500">
            Click any Case, Evidence, Artifact, Entity, or Correlation edge to inspect exact provenance and open Explainable AI proof.
          </div>
        )}
      </div>
    </div>
  )
}

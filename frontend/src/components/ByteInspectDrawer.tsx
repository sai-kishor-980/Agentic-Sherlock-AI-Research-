import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Binary, ChevronLeft, ChevronRight, ShieldCheck, X } from 'lucide-react'
import { api } from '@/lib/api'
import { ActionButton, StatusPill } from '@/components/ui/Primitives'

export function ByteInspectDrawer({
  caseId,
  artifact,
  onClose,
}: {
  caseId: string
  artifact: { id: string; artifact_domain?: string; artifact_type?: string; source_filename?: string; source_locator?: string } | null
  onClose: () => void
}) {
  const [offset, setOffset] = useState<number | undefined>(undefined)
  const [length, setLength] = useState<number>(256)

  const inspectQuery = useQuery({
    queryKey: ['byte-inspect', caseId, artifact?.id, offset, length],
    queryFn: () => api.inspectArtifactBytes(caseId, artifact!.id, offset, length),
    enabled: !!artifact,
  })

  if (!artifact) return null
  const data = inspectQuery.data

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/75 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-3xl flex-col border-l border-[#292936] bg-[#0D0D14] text-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-[#292936] bg-[#12121B] px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center border border-[#8B5CF6]/50 bg-[#8B5CF6]/15">
              <Binary className="h-4 w-4 text-[#A78BFA]" />
            </div>
            <div>
              <div className="text-xs font-semibold uppercase tracking-[0.14em] text-white">
                Byte-Level XAI Inspector (Working Copy Only)
              </div>
              <div className="font-mono text-[11px] text-[#A1A1AA]">
                {artifact.source_filename} · {artifact.source_locator}
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close Inspector"
            className="border border-[#292936] bg-[#0B0B10] p-1.5 text-[#A1A1AA] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#292936] bg-[#0B0B10] px-5 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill status={artifact.artifact_domain} />
            <span className="font-mono text-[11px] text-[#A78BFA]">{artifact.artifact_type}</span>
            {data?.working_copy_sha256_verified && (
              <span className="inline-flex items-center gap-1 border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                <ShieldCheck className="h-3 w-3" /> Working Copy Verified · Audited
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <select
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
              className="border border-[#292936] bg-[#12121B] px-2 py-1 font-mono text-[11px] text-white"
            >
              <option value={128}>128 B</option>
              <option value={256}>256 B</option>
              <option value={512}>512 B</option>
              <option value={1024}>1024 B (Max)</option>
            </select>
            <ActionButton
              variant="secondary"
              className="px-2 py-1 text-[10px]"
              disabled={!data || data.offset === 0}
              onClick={() => setOffset(Math.max(0, (data?.offset || 0) - length))}
            >
              <ChevronLeft className="h-3 w-3" /> Prev
            </ActionButton>
            <ActionButton
              variant="secondary"
              className="px-2 py-1 text-[10px]"
              disabled={!data || data.offset + data.bytes_returned >= data.total_file_size_bytes}
              onClick={() => setOffset((data?.offset || 0) + length)}
            >
              Next <ChevronRight className="h-3 w-3" />
            </ActionButton>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {inspectQuery.isLoading ? (
            <div className="border border-[#292936] bg-[#12121B] p-6 font-mono text-xs text-[#A1A1AA]">
              Decrypting / verifying isolated working copy bytes...
            </div>
          ) : inspectQuery.error ? (
            <div className="border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
              {(inspectQuery.error as any)?.message || 'Failed reading bounded working copy slice.'}
            </div>
          ) : (
            data && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 gap-px bg-[#292936] sm:grid-cols-4">
                  <div className="bg-[#12121B] p-3">
                    <div className="font-mono text-[10px] uppercase text-[#6B6B7B]">Offset / Size</div>
                    <div className="mt-1 font-mono text-xs text-white">
                      0x{data.offset.toString(16).padStart(6, '0')} / {data.total_file_size_bytes} B
                    </div>
                  </div>
                  <div className="bg-[#12121B] p-3">
                    <div className="font-mono text-[10px] uppercase text-[#6B6B7B]">Shannon Entropy</div>
                    <div className="mt-1 font-mono text-xs text-[#A78BFA]">{data.shannon_entropy} bits/B</div>
                  </div>
                  <div className="bg-[#12121B] p-3">
                    <div className="font-mono text-[10px] uppercase text-[#6B6B7B]">Printable ASCII</div>
                    <div className="mt-1 font-mono text-xs text-emerald-300">
                      {Math.round(data.printable_ratio * 100)}%
                    </div>
                  </div>
                  <div className="bg-[#12121B] p-3">
                    <div className="font-mono text-[10px] uppercase text-[#6B6B7B]">Null Byte Ratio</div>
                    <div className="mt-1 font-mono text-xs text-[#A1A1AA]">
                      {Math.round(data.null_byte_ratio * 100)}%
                    </div>
                  </div>
                </div>

                <div className="overflow-x-auto border border-[#292936] bg-[#0B0B10] p-4 font-mono text-[11px]">
                  <div className="mb-2 grid grid-cols-12 border-b border-[#292936] pb-1.5 text-[10px] uppercase tracking-wider text-[#6B6B7B]">
                    <span className="col-span-2">Offset</span>
                    <span className="col-span-7">Hexadecimal Octets</span>
                    <span className="col-span-3">ASCII Preview</span>
                  </div>
                  <div className="space-y-1">
                    {(data.hex_rows || []).map((row: any) => (
                      <div key={row.offset_hex} className="grid grid-cols-12 items-center hover:bg-[#191925]">
                        <span className="col-span-2 text-[#8B5CF6]">{row.offset_hex}</span>
                        <span className="col-span-7 text-[#E4E4E7]">{row.hex}</span>
                        <span className="col-span-3 text-emerald-300/90">{row.ascii}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )
          )}
        </div>
      </div>
    </div>
  )
}


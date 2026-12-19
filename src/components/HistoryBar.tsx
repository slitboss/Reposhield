"use client";

import React from "react";
import { Clock, Trash2 } from "lucide-react";
import type { ScanHistoryItem } from "@/lib/types";

interface HistoryBarProps {
  items: ScanHistoryItem[];
  activeId: string | null;
  onSelect: (item: ScanHistoryItem) => void;
  onClear: () => void;
}

function scoreStyles(score: number) {
  if (score <= 25) {
    return {
      dot: "bg-emerald-400",
      badge: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    };
  }
  if (score <= 65) {
    return {
      dot: "bg-amber-400",
      badge: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    };
  }
  return {
    dot: "bg-rose-400",
    badge: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  };
}

function formatRelativeTime(iso: string): string {
  const ms = new Date(iso).getTime();
  if (Number.isNaN(ms)) return "recently";
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ms).toLocaleDateString();
}

export function HistoryBar({
  items,
  activeId,
  onSelect,
  onClear,
}: HistoryBarProps) {
  return (
    <section
      aria-label="Recent scan history"
      className="rounded-2xl border border-[#27272A] bg-[#111114] p-4 sm:p-5"
    >
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Clock className="h-3.5 w-3.5 text-zinc-500" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Recent Scans ({items.length}/5)
          </h2>
        </div>

        {items.length > 0 && (
          <button
            type="button"
            onClick={onClear}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium text-zinc-500 transition-colors hover:bg-zinc-800 hover:text-zinc-200"
          >
            <Trash2 className="h-3 w-3" />
            Clear
          </button>
        )}
      </div>

      {items.length === 0 ? (
        <p className="py-2 text-xs text-zinc-500">
          Your last 5 scans are stored locally in this browser for instant switching.
        </p>
      ) : (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {items.map((item) => {
            const style = scoreStyles(item.result.riskScore);
            const isActive = activeId === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item)}
                className={`group flex flex-col justify-between rounded-xl border p-3 text-left transition-all ${
                  isActive
                    ? "border-emerald-500/40 bg-emerald-500/5"
                    : "border-[#27272A] bg-[#09090B] hover:border-zinc-600"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${style.badge}`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
                    {item.result.riskScore}
                  </span>
                  <span className="text-[10px] text-zinc-500">
                    {formatRelativeTime(item.timestamp)}
                  </span>
                </div>

                <p className="mt-2 truncate text-xs font-medium text-zinc-200 group-hover:text-white">
                  {item.result.detectedType}
                </p>
                <p className="mt-0.5 truncate font-mono text-[10px] text-zinc-500">
                  {item.inputPreview}
                </p>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}

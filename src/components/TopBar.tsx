"use client";

import React from "react";
import { Github, History, ShieldCheck } from "lucide-react";

interface TopBarProps {
  engineMode: "loading" | "ai" | "demo";
  historyCount: number;
  historyOpen: boolean;
  onToggleHistory: () => void;
}

export function TopBar({
  engineMode,
  historyCount,
  historyOpen,
  onToggleHistory,
}: TopBarProps) {
  const isAi = engineMode === "ai";
  const isLoading = engineMode === "loading";

  return (
    <header className="sticky top-0 z-40 border-b border-[#27272A]/90 bg-[#09090B]/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 shadow-[0_0_20px_-6px_rgba(16,185,129,0.55)]">
            <ShieldCheck className="h-4.5 w-4.5" strokeWidth={2.2} />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold tracking-tight text-zinc-50">
              RepoShield <span className="text-emerald-400">AI</span>
            </span>
            <span className="hidden rounded-full border border-[#27272A] bg-[#111114] px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-zinc-400 sm:inline-flex">
              Cosmo Hacks 2026
            </span>
          </div>
        </div>

        {/* Status & Controls */}
        <div className="flex items-center gap-2 sm:gap-3">
          <div
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
              isLoading
                ? "border-[#27272A] bg-[#111114] text-zinc-400"
                : isAi
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-amber-500/30 bg-amber-500/10 text-amber-300"
            }`}
            title={
              isAi
                ? "Heuristic pre-scan paired with live LLM threat reasoning"
                : "Deterministic heuristic engine active with built-in smart fallback"
            }
          >
            <span className="relative flex h-2 w-2">
              <span
                className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-60 ${
                  isLoading
                    ? "bg-zinc-500"
                    : isAi
                    ? "bg-emerald-400"
                    : "bg-amber-400"
                }`}
              />
              <span
                className={`relative inline-flex h-2 w-2 rounded-full ${
                  isLoading
                    ? "bg-zinc-400"
                    : isAi
                    ? "bg-emerald-400"
                    : "bg-amber-400"
                }`}
              />
            </span>
            <span className="hidden sm:inline">
              {isLoading
                ? "Checking Engine..."
                : isAi
                ? "Engine Ready · AI Live"
                : "Demo Mode Active"}
            </span>
            <span className="sm:hidden">
              {isLoading ? "Ready" : isAi ? "AI Live" : "Demo Mode"}
            </span>
          </div>

          <button
            type="button"
            onClick={onToggleHistory}
            aria-expanded={historyOpen}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
              historyOpen
                ? "border-zinc-600 bg-zinc-800 text-zinc-100"
                : "border-[#27272A] bg-[#111114] text-zinc-300 hover:border-zinc-600 hover:text-zinc-100"
            }`}
          >
            <History className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">History</span>
            {historyCount > 0 && (
              <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                {historyCount}
              </span>
            )}
          </button>

          <a
            href="https://github.com/slitboss/Reposhield"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="View RepoShield AI on GitHub"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#27272A] bg-[#111114] text-zinc-400 transition-colors hover:border-zinc-600 hover:text-zinc-100"
          >
            <Github className="h-4 w-4" />
          </a>
        </div>
      </div>
    </header>
  );
}

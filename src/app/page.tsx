"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Code2,
  Eraser,
  Globe,
  Loader2,
  Mail,
  ScanSearch,
  Sparkles,
} from "lucide-react";
import { TopBar } from "@/components/TopBar";
import { ResultsDashboard } from "@/components/ResultsDashboard";
import { HistoryBar } from "@/components/HistoryBar";
import { SAMPLE_PRESETS } from "@/lib/samples";
import type {
  EngineStatusResponse,
  SamplePreset,
  ScanHistoryItem,
  ScanResult,
  ScanType,
} from "@/lib/types";

const HISTORY_STORAGE_KEY = "reposhield_scan_history_v1";
const MAX_HISTORY_ITEMS = 5;
const MAX_INPUT_CHARS = 8_000;

function isValidHistoryItem(item: unknown): item is ScanHistoryItem {
  if (!item || typeof item !== "object") return false;
  const obj = item as Record<string, unknown>;
  if (
    typeof obj.id !== "string" ||
    typeof obj.timestamp !== "string" ||
    typeof obj.inputPreview !== "string" ||
    typeof obj.fullInput !== "string" ||
    typeof obj.scanType !== "string" ||
    !obj.result ||
    typeof obj.result !== "object"
  ) {
    return false;
  }
  const res = obj.result as Record<string, unknown>;
  return (
    typeof res.riskScore === "number" &&
    Number.isFinite(res.riskScore) &&
    typeof res.verdict === "string" &&
    typeof res.detectedType === "string" &&
    typeof res.summary === "string" &&
    Array.isArray(res.indicators) &&
    Array.isArray(res.remediation)
  );
}

const SCAN_MODES: Array<{
  id: ScanType;
  label: string;
  Icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "auto", label: "Auto-Detect", Icon: Sparkles },
  { id: "url", label: "URL / Link", Icon: Globe },
  { id: "code", label: "Code / Script", Icon: Code2 },
  { id: "message", label: "Email / Text", Icon: Mail },
];

export default function HomePage() {
  const [input, setInput] = useState("");
  const [scanType, setScanType] = useState<ScanType>("auto");
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [lastScannedInput, setLastScannedInput] = useState("");
  const [lastScannedType, setLastScannedType] = useState<ScanType>("auto");
  const [engineMode, setEngineMode] = useState<"loading" | "ai" | "demo">("loading");
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);

  const resultsRef = useRef<HTMLDivElement | null>(null);
  const historyRef = useRef<HTMLDivElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Load saved history and probe backend engine mode on mount
  useEffect(() => {
    try {
      const saved = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (saved) {
        const parsed: unknown = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          const valid = parsed.filter(isValidHistoryItem).slice(0, MAX_HISTORY_ITEMS);
          if (valid.length > 0) {
            setHistory(valid);
            setHistoryOpen(true);
          }
        }
      }
    } catch {
      // Ignore storage access errors
    }

    fetch("/api/scan", { method: "GET" })
      .then((res) => res.json() as Promise<EngineStatusResponse>)
      .then((data) => {
        setEngineMode(data.mode === "ai" ? "ai" : "demo");
      })
      .catch(() => {
        setEngineMode("demo");
      });

    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const showToast = useCallback((message: string) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    setToastMessage(message);
    toastTimerRef.current = window.setTimeout(() => {
      setToastMessage((current) => (current === message ? null : current));
      toastTimerRef.current = null;
    }, 2400);
  }, []);

  const saveToHistory = useCallback(
    (payload: string, mode: ScanType, scanResult: ScanResult) => {
      const preview = payload.replace(/\s+/g, " ").trim().slice(0, 72);
      const entry: ScanHistoryItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toISOString(),
        inputPreview: preview || "(empty)",
        fullInput: payload,
        scanType: mode,
        result: scanResult,
      };

      setHistory((prev) => {
        const next = [entry, ...prev].slice(0, MAX_HISTORY_ITEMS);
        try {
          localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
        } catch {
          // Ignore storage quota errors
        }
        return next;
      });
      setActiveHistoryId(entry.id);
      setHistoryOpen(true);
    },
    []
  );

  const executeScan = useCallback(
    async (overrideInput?: string, overrideMode?: ScanType) => {
      const targetInput = overrideInput ?? input;
      const targetMode = overrideMode ?? scanType;

      if (!targetInput.trim()) {
        setError("Paste a suspicious URL, code snippet, terminal command, or message first.");
        return;
      }

      if (targetInput.length > MAX_INPUT_CHARS) {
        setError(
          `Input exceeds maximum length of ${MAX_INPUT_CHARS.toLocaleString()} characters.`
        );
        return;
      }

      setError(null);
      setIsScanning(true);

      try {
        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ input: targetInput, scanType: targetMode }),
        });

        const data = (await response.json()) as ScanResult & { error?: string };

        if (!response.ok) {
          throw new Error(data.error || "Scan failed. Please try again.");
        }

        setResult(data);
        setLastScannedInput(targetInput);
        setLastScannedType(targetMode);
        saveToHistory(targetInput, targetMode, data);

        window.setTimeout(() => {
          resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }, 80);
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "Network error while running scan.";
        setError(message);
      } finally {
        setIsScanning(false);
      }
    },
    [input, scanType, saveToHistory]
  );

  function handlePresetClick(preset: SamplePreset) {
    setActivePresetId(preset.id);
    setInput(preset.payload);
    setScanType(preset.scanType);
    setError(null);
    void executeScan(preset.payload, preset.scanType);
  }

  function handleSelectHistory(item: ScanHistoryItem) {
    setActiveHistoryId(item.id);
    setActivePresetId(null);
    setInput(item.fullInput);
    setScanType(item.scanType);
    setResult(item.result);
    setLastScannedInput(item.fullInput);
    setLastScannedType(item.scanType);
    setError(null);
  }

  function handleClearHistory() {
    setHistory([]);
    setActiveHistoryId(null);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
    showToast("Scan history cleared");
  }

  function handleClearInput() {
    setInput("");
    setActivePresetId(null);
    setError(null);
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      if (!isScanning) {
        void executeScan();
      }
    }
  }

  return (
    <div className="bg-obsidian-grid min-h-screen flex flex-col">
      <TopBar
        engineMode={engineMode}
        historyCount={history.length}
        historyOpen={historyOpen}
        onToggleHistory={() => {
          setHistoryOpen((prev) => {
            const next = !prev;
            if (next) {
              window.setTimeout(() => {
                historyRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
              }, 40);
            }
            return next;
          });
        }}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-16 pt-8 sm:px-6 sm:pt-10">
        {/* Compact Hero */}
        <section className="mx-auto max-w-3xl text-center">
          <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-[#27272A] bg-[#111114] px-3 py-1 text-[11px] font-medium text-zinc-400">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            Two-Layer Heuristic + AI Threat Intelligence
          </div>
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-50 sm:text-4xl">
            Inspect before you execute, commit, or click.
          </h1>
          <p className="mt-2.5 text-sm leading-relaxed text-zinc-400 sm:text-[15px]">
            Paste any suspicious URL, source snippet, shell command, or message
            for instant risk scoring, secret leak detection, and remediation guidance.
          </p>
        </section>

        {/* Scanner Workspace */}
        <section
          aria-label="Security threat scanner"
          className="mt-7 overflow-hidden rounded-2xl border border-[#27272A] bg-[#111114] shadow-[0_24px_80px_-32px_rgba(0,0,0,0.85)]"
        >
          {/* Mode Selector Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#27272A] px-4 py-3 sm:px-5">
            <div
              role="tablist"
              aria-label="Scan mode"
              className="flex flex-wrap items-center gap-1.5"
            >
              {SCAN_MODES.map(({ id, label, Icon }) => {
                const active = scanType === id;
                return (
                  <button
                    key={id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setScanType(id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-all ${
                      active
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-transparent bg-transparent text-zinc-400 hover:border-[#27272A] hover:bg-zinc-900 hover:text-zinc-200"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {label}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-3 text-[11px] text-zinc-500">
              <span
                className={`font-mono ${
                  input.length >= MAX_INPUT_CHARS
                    ? "text-rose-400"
                    : input.length > 7_000
                    ? "text-amber-400"
                    : "text-zinc-500"
                }`}
              >
                {input.length.toLocaleString()} / {MAX_INPUT_CHARS.toLocaleString()} chars
              </span>
              {input.length > 0 && (
                <button
                  type="button"
                  onClick={handleClearInput}
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  <Eraser className="h-3 w-3" />
                  Clear
                </button>
              )}
            </div>
          </div>

          {/* Input Textarea */}
          <div className="relative bg-[#09090B]/70">
            <textarea
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                if (activePresetId) setActivePresetId(null);
                if (error) setError(null);
              }}
              onKeyDown={handleKeyDown}
              placeholder="Paste a suspicious URL, raw code snippet, curl/bash command, .env config, or phishing message here..."
              spellCheck={false}
              maxLength={MAX_INPUT_CHARS}
              rows={7}
              aria-label="Payload to scan"
              className="w-full resize-y bg-transparent px-4 py-4 font-mono text-[13px] leading-relaxed text-zinc-100 placeholder:text-zinc-600 focus:outline-none sm:px-5"
            />
            {isScanning && (
              <div className="pointer-events-none absolute inset-x-0 bottom-0 h-0.5 overflow-hidden bg-zinc-900">
                <div className="animate-scan-shimmer h-full w-1/3 bg-gradient-to-r from-transparent via-emerald-400 to-transparent" />
              </div>
            )}
          </div>

          {/* Footer Action Row */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#27272A] px-4 py-3 sm:px-5">
            <div className="flex items-center gap-2 text-xs text-zinc-500">
              <span>Shortcut:</span>
              <kbd className="rounded border border-[#27272A] bg-[#09090B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                Cmd/Ctrl
              </kbd>
              <span>+</span>
              <kbd className="rounded border border-[#27272A] bg-[#09090B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300">
                Enter
              </kbd>
            </div>

            <button
              type="button"
              onClick={() => void executeScan()}
              disabled={isScanning}
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-zinc-950 shadow-[0_0_24px_-6px_rgba(16,185,129,0.7)] transition-all hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isScanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Scanning Payload...
                </>
              ) : (
                <>
                  <ScanSearch className="h-4 w-4" />
                  Run Security Scan
                </>
              )}
            </button>
          </div>
        </section>

        {/* Inline Error */}
        {error && (
          <div
            role="alert"
            className="mt-4 flex items-center gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs font-medium text-rose-200"
          >
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        {/* One-Click Judge Test Presets */}
        <section aria-label="One-click test presets" className="mt-5">
          <div className="mb-2.5 flex items-center justify-between px-0.5">
            <span className="text-[11px] font-semibold uppercase tracking-widest text-zinc-500">
              One-Click Test Presets
            </span>
            <span className="text-[11px] text-zinc-500">
              Click any sample to auto-fill &amp; scan instantly
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {SAMPLE_PRESETS.map((preset) => {
              const isSelected = activePresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  disabled={isScanning}
                  onClick={() => handlePresetClick(preset)}
                  className={`group flex flex-col justify-between rounded-xl border p-3.5 text-left transition-all disabled:opacity-60 ${
                    isSelected
                      ? "border-emerald-500/45 bg-emerald-500/5"
                      : "border-[#27272A] bg-[#111114] hover:border-zinc-600 hover:bg-zinc-900/90"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-base leading-none" aria-hidden="true">
                      {preset.emoji}
                    </span>
                    <span className="rounded-md border border-[#27272A] bg-[#09090B] px-2 py-0.5 font-mono text-[10px] font-medium text-zinc-400">
                      {preset.badge}
                    </span>
                  </div>
                  <p className="mt-2.5 text-xs font-semibold text-zinc-100 group-hover:text-white">
                    {preset.label}
                  </p>
                  <p className="mt-1 line-clamp-2 text-[11px] leading-snug text-zinc-500">
                    {preset.description}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        {/* Results Dashboard */}
        <div ref={resultsRef} className="mt-8 space-y-5">
          {result && (
            <ResultsDashboard
              result={result}
              rawInput={lastScannedInput}
              scanType={lastScannedType}
              onCopySuccess={() => showToast("Security report copied as Markdown")}
            />
          )}

          {/* Local Scan History Bar */}
          {historyOpen && (
            <div ref={historyRef}>
              <HistoryBar
                items={history}
                activeId={activeHistoryId}
                onSelect={handleSelectHistory}
                onClear={handleClearHistory}
              />
            </div>
          )}
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-[#27272A]/80 py-5">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 text-[11px] text-zinc-500 sm:px-6">
          <span>
            RepoShield AI · Built for{" "}
            <span className="text-zinc-300">Cosmo Hacks 2026</span> (AI + Cybersecurity)
          </span>
          <span>Zero data persisted on server · History stored locally in browser</span>
        </div>
      </footer>

      {/* Toast Notification */}
      {toastMessage && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-[#111114] px-4 py-2.5 text-xs font-medium text-emerald-200 shadow-xl"
        >
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
}

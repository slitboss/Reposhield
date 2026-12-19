"use client";

import React, { useEffect, useState } from "react";
import { Cpu, ShieldAlert, ShieldCheck, ShieldQuestion, Timer } from "lucide-react";

interface RiskGaugeProps {
  score: number;
  verdict: string;
  detectedType: string;
  analysisEngine?: string;
  scanDurationMs?: number;
  isDemoFallback: boolean;
}

function getTone(score: number) {
  if (score <= 25) {
    return {
      stroke: "#10B981",
      glow: "rgba(16, 185, 129, 0.22)",
      text: "text-emerald-400",
      badge: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
      Icon: ShieldCheck,
      label: "Low Risk",
    };
  }
  if (score <= 65) {
    return {
      stroke: "#F59E0B",
      glow: "rgba(245, 158, 11, 0.22)",
      text: "text-amber-400",
      badge: "border-amber-500/30 bg-amber-500/10 text-amber-300",
      Icon: ShieldQuestion,
      label: "Elevated Risk",
    };
  }
  return {
    stroke: "#EF4444",
    glow: "rgba(239, 68, 68, 0.25)",
    text: "text-rose-400",
    badge: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    Icon: ShieldAlert,
    label: score >= 85 ? "Critical Severity" : "High Severity",
  };
}

export function RiskGauge({
  score,
  verdict,
  detectedType,
  analysisEngine,
  scanDurationMs,
  isDemoFallback,
}: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const [displayedScore, setDisplayedScore] = useState(0);

  useEffect(() => {
    setDisplayedScore(0);
    const frame = requestAnimationFrame(() => {
      setDisplayedScore(clamped);
    });
    return () => cancelAnimationFrame(frame);
  }, [clamped]);

  const tone = getTone(clamped);
  const VerdictIcon = tone.Icon;

  const size = 168;
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (displayedScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-between rounded-2xl border border-[#27272A] bg-[#111114] p-6">
      <div className="relative flex items-center justify-center">
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="-rotate-90"
          role="img"
          aria-label={`Risk score ${clamped} out of 100: ${verdict}`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#27272A"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={tone.stroke}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="gauge-ring"
            style={{
              filter: `drop-shadow(0 0 10px ${tone.glow})`,
            }}
          />
        </svg>

        <div className="absolute flex flex-col items-center justify-center text-center">
          <span className={`font-mono text-4xl font-bold tracking-tight ${tone.text}`}>
            {clamped}
          </span>
          <span className="mt-0.5 text-[10px] font-medium uppercase tracking-widest text-zinc-500">
            Risk Score
          </span>
        </div>
      </div>

      <div className="mt-5 flex w-full flex-col items-center gap-2.5 text-center">
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold uppercase tracking-wide ${tone.badge}`}
        >
          <VerdictIcon className="h-3.5 w-3.5" />
          {verdict}
        </span>

        <p className="text-xs font-medium text-zinc-300">{detectedType}</p>

        <div className="mt-1 flex flex-wrap items-center justify-center gap-2 border-t border-[#27272A] pt-3 text-[11px] text-zinc-500">
          <span className="inline-flex items-center gap-1">
            <Cpu className="h-3 w-3" />
            {analysisEngine || (isDemoFallback ? "Heuristic Fallback" : "Hybrid AI")}
          </span>
          {typeof scanDurationMs === "number" && (
            <span className="inline-flex items-center gap-1 font-mono text-zinc-400">
              <Timer className="h-3 w-3" />
              {scanDurationMs}ms
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

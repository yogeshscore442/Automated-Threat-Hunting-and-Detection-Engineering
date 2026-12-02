export function formatUtc(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + "Z";
  } catch {
    return iso;
  }
}

export function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "high":
      return "bg-orange-500/20 text-orange-300 border-orange-500/40";
    case "medium":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    case "low":
      return "bg-sky-500/20 text-sky-300 border-sky-500/40";
    default:
      return "bg-slate-500/20 text-slate-300 border-slate-500/40";
  }
}

export function originBadgeClass(origin: string): string {
  switch (origin) {
    case "live_windows":
      return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
    case "offline_evtx":
      return "bg-violet-500/20 text-violet-300 border-violet-500/40";
    case "replayed_dataset":
      return "bg-cyan-500/20 text-cyan-300 border-cyan-500/40";
    case "synthetic":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    default:
      return "bg-slate-500/20 text-slate-300 border-slate-500/40";
  }
}

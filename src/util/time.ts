export function nowIso(): string {
  return new Date().toISOString();
}

export function daysSince(iso: string, now: Date): number | null {
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) return null;
  return Math.floor((now.getTime() - timestamp) / 86_400_000);
}

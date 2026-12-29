



export function parseSinceWindow(value, label = '窗口') {
  const raw = String(value ?? '').trim();
  if (!raw || raw === 'all') return null;
  const rel = /^(\d+)([mhd])$/i.exec(raw);
  if (rel) {
    const unit = { m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 }[rel[2].toLowerCase()];
    const ms = Number(rel[1]) * unit;
    if (!Number.isFinite(ms) || ms <= 0) throw new Error(`${label}需为正数，例如 30m / 12h / 7d`);
    return new Date(Date.now() - ms);
  }
  const at = new Date(raw);
  if (Number.isNaN(at.getTime())) throw new Error(`${label}只接受 30m / 12h / 7d 或 ISO 时间`);
  return at;
}

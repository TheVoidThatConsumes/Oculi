// grid.js — choose a KPI column count that avoids a lonely last card.

export function chooseKpiColumns(count, width, min = 170, gap = 12) {
  const cards = Math.max(0, Number(count) || 0);
  const available = Number(width) || 0;
  if (!cards) return 1;
  const fits = (k) => k === 1 || (available - (k - 1) * gap) / k >= min;
  let best = 1;
  let bestScore = Infinity;
  for (let k = 1; k <= Math.min(cards, 8); k++) {
    if (!fits(k)) break;
    const rows = Math.ceil(cards / k);
    const empty = rows * k - cards;
    // Fewer rows first, then fewer empty slots in the last row.
    const score = rows * 100 + empty;
    if (score < bestScore) {
      bestScore = score;
      best = k;
    }
  }
  return best;
}

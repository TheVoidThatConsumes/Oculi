// views/mitre.js — MITRE ATT&CK coverage from alert technique metadata/heuristics
import * as C from '../components.js';

export function renderMitre(state) {
  const m = state.mitre || {};
  const tactics = m.tactics || [];
  const techniques = m.techniques || [];
  const total = m.total_alerts || 0;
  const mapped = m.mapped_alerts || 0;
  const unmapped = m.unmapped_alerts || 0;
  const covered = tactics.filter((t) => t.count > 0).length;

  const cols = tactics.map((t) => {
    const cells = (t.techniques || []).map((x) => {
      const sig = (x.signatures && x.signatures[0] && x.signatures[0].signature) || '';
      return `<div class="mtech" data-mitre-sig="${C.esc(sig)}" title="${C.esc(sig)}">
        <div class="mid">${C.esc(x.id)}</div><div class="mname">${C.esc(x.name)}</div><div class="mct">${x.count}</div>
      </div>`;
    }).join('');
    return `<div class="mcol"><div class="mhead">${C.esc(t.name)}<span>${t.count}</span></div><div class="mbody">${cells || '<div class="mempty">—</div>'}</div></div>`;
  }).join('');

  const rows = techniques.map((x) => `<tr>
    <td class="mono">${C.esc(x.id)}</td>
    <td class="ti">${C.esc(x.name)}</td>
    <td class="dim">${C.esc(x.tactic_name)}</td>
    <td>${x.count}</td>
    <td class="dim">${(x.signatures || []).map((s) => C.esc(s.signature)).join(' · ')}</td>
  </tr>`).join('') || '<tr><td colspan="5" class="empty">no ATT&CK-tagged detections</td></tr>';

  return `
    <div class="kpis">
      ${C.stat('Mapped alerts', mapped, { accent: true, sub: `of ${total}` })}
      ${C.stat('Techniques', techniques.length)}
      ${C.stat('Tactics covered', covered, { sub: `of ${tactics.length}` })}
      ${C.stat('Unmapped', unmapped, { cls: unmapped ? 'crit' : '' })}
    </div>
    <div class="panel"><h3>ATT&amp;CK coverage — Enterprise</h3>
      <div class="mmatrix">${cols}</div>
      <div class="mnote">Alerts map to techniques from Sigma tags / Suricata metadata; signatures without ATT&amp;CK data use Ocelli's mapping table. Click a technique to hunt its signature.</div>
    </div>
    <div class="panel" style="padding:0">
      <table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th>Alerts</th><th>Top signatures</th></tr></thead><tbody>${rows}</tbody></table>
    </div>`;
}

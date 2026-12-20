// icons.js - the console's small icon set.
//
// These are original 24x24 stroke geometries written for this project: no
// third-party icon package is vendored, so there is no external copyright or
// license to carry. Icons are decorative by default (aria-hidden); pass a
// label only when the icon is the sole content of a control.
//
// Rules: an icon never replaces a visible text label for an action, and a
// state is never encoded by icon shape alone (the pill's text says it too).

const ICONS = {
  check: '<path d="m5 12.5 4.2 4.2L19 7"/>',
  alert: '<path d="M12 3.5 2.6 20h18.8L12 3.5z"/><path d="M12 10v4.6"/><circle cx="12" cy="17.3" r=".9" fill="currentColor" stroke="none"/>',
  stop: '<path d="M8.2 2.8h7.6l5.4 5.4v7.6l-5.4 5.4H8.2l-5.4-5.4V8.2l5.4-5.4z"/><path d="M12 7.5v5.2"/><circle cx="12" cy="16.2" r=".9" fill="currentColor" stroke="none"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.5 2.5 0 1 1 3.6 2.3c-.7.4-1.2 1-1.2 1.8v.4"/><circle cx="12" cy="17" r=".9" fill="currentColor" stroke="none"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.2"/><circle cx="12" cy="7.7" r=".9" fill="currentColor" stroke="none"/>',
  off: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.4-5.7"/><path d="M20 4v4.4h-4.4"/>',
  download: '<path d="M12 3.8v10.4"/><path d="m7.8 10 4.2 4.2 4.2-4.2"/><path d="M4.5 16.5v2.2a1.5 1.5 0 0 0 1.5 1.5h12a1.5 1.5 0 0 0 1.5-1.5v-2.2"/>',
  upload: '<path d="M12 14.2V3.8"/><path d="m7.8 8 4.2-4.2L16.2 8"/><path d="M4.5 16.5v2.2a1.5 1.5 0 0 0 1.5 1.5h12a1.5 1.5 0 0 0 1.5-1.5v-2.2"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.4 15.4 4.8 4.8"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  'chevron-left': '<path d="m14.5 6-6 6 6 6"/>',
  'chevron-right': '<path d="m9.5 6 6 6-6 6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2"/><path d="M15.5 8.5v-2a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>',
  trash: '<path d="M4.5 6.5h15"/><path d="M9 6.5V4.8a1.3 1.3 0 0 1 1.3-1.3h3.4A1.3 1.3 0 0 1 15 4.8v1.7"/><path d="M6.8 6.5 7.6 20a1.5 1.5 0 0 0 1.5 1.4h5.8a1.5 1.5 0 0 0 1.5-1.4l.8-13.5"/><path d="M10.2 10.5v6.6M13.8 10.5v6.6"/>',
  eye: '<path d="M2.5 12S6 5.6 12 5.6 21.5 12 21.5 12 18 18.4 12 18.4 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
  'eye-off': '<path d="M4 4l16 16"/><path d="M9.9 5.9A9.6 9.6 0 0 1 12 5.6c6 0 9.5 6.4 9.5 6.4a17 17 0 0 1-3 3.8M6.2 7.8A16.7 16.7 0 0 0 2.5 12S6 18.4 12 18.4a9.4 9.4 0 0 0 3.4-.6"/><path d="M10.2 10.3a2.4 2.4 0 0 0 3.4 3.4"/>',
  shield: '<path d="M12 3.2 20 6v6c0 4.8-3.4 7.8-8 8.8-4.6-1-8-4-8-8.8V6l8-2.8z"/>',
  // A host is one machine holding several internal blocks, each pointing out
  // to where it talks: the topology's source node in one glyph.
  host: '<rect x="3" y="4" width="18" height="14" rx="2"/><rect x="6.5" y="7.4" width="5" height="2.6" rx=".6"/><rect x="6.5" y="10.9" width="5" height="2.6" rx=".6"/><rect x="6.5" y="14.4" width="5" height="2.6" rx=".6"/><path d="M14 8.7h4M14 12.2h4M14 15.7h2.5"/><path d="M9 21h6M12 18v3"/>',
};

function attr(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function icon(name, opts = {}) {
  const body = ICONS[name];
  if (!body) return '';
  const size = Number(opts.size) || 16;
  const cls = opts.cls ? ` class="${attr(opts.cls)}"` : '';
  const label = opts.label
    ? ` role="img" aria-label="${attr(opts.label)}"`
    : ' aria-hidden="true" focusable="false"';
  return `<svg${cls} width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"${label}>${body}</svg>`;
}

export const iconNames = Object.keys(ICONS);

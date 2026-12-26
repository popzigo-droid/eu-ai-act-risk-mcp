/**
 * Embedded 512x512 SVG icon (identical to assets/icon.svg) served at GET /assets/icon.svg.
 * Zero avatars, zero text, zero external requests.
 */

export const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" role="img" aria-label="EU AI Act Risk Classifier MCP Server Icon">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#050814"/>
      <stop offset="55%" stop-color="#0A142E"/>
      <stop offset="100%" stop-color="#0F1F44"/>
    </linearGradient>
    <linearGradient id="accent" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#22D3EE"/>
      <stop offset="50%" stop-color="#10D9A3"/>
      <stop offset="100%" stop-color="#3B82F6"/>
    </linearGradient>
    <linearGradient id="euGold" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#FDE047"/>
      <stop offset="100%" stop-color="#F59E0B"/>
    </linearGradient>
    <radialGradient id="halo" cx="50%" cy="46%" r="52%">
      <stop offset="0%" stop-color="#22D3EE" stop-opacity="0.22"/>
      <stop offset="65%" stop-color="#1D4ED8" stop-opacity="0.08"/>
      <stop offset="100%" stop-color="#050814" stop-opacity="0"/>
    </radialGradient>
    <filter id="softGlow" x="-20%" y="-20%" width="140%" height="140%">
      <feGaussianBlur stdDeviation="8" result="blur"/>
      <feMerge>
        <feMergeNode in="blur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>

  <!-- Base rounded square -->
  <rect x="0" y="0" width="512" height="512" rx="108" fill="url(#bg)"/>
  <rect x="12" y="12" width="488" height="488" rx="96" fill="none" stroke="url(#accent)" stroke-opacity="0.34" stroke-width="4"/>
  <circle cx="256" cy="256" r="220" fill="url(#halo)"/>

  <!-- Subtle technical ring -->
  <circle cx="256" cy="256" r="204" fill="none" stroke="#3B82F6" stroke-opacity="0.18" stroke-width="2" stroke-dasharray="6 10"/>

  <!-- Ring of 12 EU geometric 5-point stars -->
  <g fill="url(#euGold)" filter="url(#softGlow)">
    <polygon points="256.0,50.0 259.6,61.0 271.2,61.1 261.9,67.9 265.4,78.9 256.0,72.2 246.6,78.9 250.1,67.9 240.8,61.1 252.4,61.0"/>
    <polygon points="351.0,75.5 354.6,86.4 366.2,86.5 356.9,93.4 360.4,104.4 351.0,97.7 341.6,104.4 345.1,93.4 335.8,86.5 347.4,86.4"/>
    <polygon points="420.5,145.0 424.2,156.0 435.8,156.1 426.4,162.9 429.9,173.9 420.5,167.2 411.1,173.9 414.6,162.9 405.3,156.1 416.9,156.0"/>
    <polygon points="446.0,240.0 449.6,251.0 461.2,251.1 451.9,257.9 455.4,268.9 446.0,262.2 436.6,268.9 440.1,257.9 430.8,251.1 442.4,251.0"/>
    <polygon points="420.5,335.0 424.2,346.0 435.8,346.1 426.4,352.9 429.9,363.9 420.5,357.2 411.1,363.9 414.6,352.9 405.3,346.1 416.9,346.0"/>
    <polygon points="351.0,404.5 354.6,415.5 366.2,415.6 356.9,422.5 360.4,433.5 351.0,426.7 341.6,433.5 345.1,422.5 335.8,415.6 347.4,415.5"/>
    <polygon points="256.0,430.0 259.6,441.0 271.2,441.1 261.9,447.9 265.4,458.9 256.0,452.2 246.6,458.9 250.1,447.9 240.8,441.1 252.4,441.0"/>
    <polygon points="161.0,404.5 164.6,415.5 176.2,415.6 166.9,422.5 170.4,433.5 161.0,426.7 151.6,433.5 155.1,422.5 145.8,415.6 157.4,415.5"/>
    <polygon points="91.5,335.0 95.1,346.0 106.7,346.1 97.4,352.9 100.9,363.9 91.5,357.2 82.1,363.9 85.6,352.9 76.2,346.1 87.8,346.0"/>
    <polygon points="66.0,240.0 69.6,251.0 81.2,251.1 71.9,257.9 75.4,268.9 66.0,262.2 56.6,268.9 60.1,257.9 50.8,251.1 62.4,251.0"/>
    <polygon points="91.5,145.0 95.1,156.0 106.7,156.1 97.4,162.9 100.9,173.9 91.5,167.2 82.1,173.9 85.6,162.9 76.2,156.1 87.8,156.0"/>
    <polygon points="161.0,75.5 164.6,86.4 176.2,86.5 166.9,93.4 170.4,104.4 161.0,97.7 151.6,104.4 155.1,93.4 145.8,86.5 157.4,86.4"/>
  </g>

  <!-- Central compliance shield -->
  <path d="M256 116 L364 156 V246 C364 320 314 368 256 396 C198 368 148 320 148 246 V156 Z" fill="#071024" stroke="url(#accent)" stroke-width="14" stroke-linejoin="round"/>
  <path d="M256 138 L344 171 V244 C344 304 304 344 256 368 C208 344 168 304 168 244 V171 Z" fill="none" stroke="#22D3EE" stroke-opacity="0.25" stroke-width="3"/>

  <!-- Geometric 4-tier risk classification bars inside shield -->
  <g stroke-linecap="round">
    <rect x="200" y="198" width="44" height="18" rx="9" fill="#EF4444"/>
    <rect x="256" y="198" width="56" height="18" rx="9" fill="#EF4444" fill-opacity="0.28"/>

    <rect x="200" y="232" width="76" height="18" rx="9" fill="#F59E0B"/>
    <rect x="288" y="232" width="24" height="18" rx="9" fill="#F59E0B" fill-opacity="0.28"/>

    <rect x="200" y="266" width="96" height="18" rx="9" fill="#22D3EE"/>

    <rect x="200" y="300" width="112" height="18" rx="9" fill="#10D9A3"/>
  </g>

  <!-- Crisp verification check badge at lower right of shield -->
  <circle cx="348" cy="340" r="38" fill="#050814" stroke="url(#accent)" stroke-width="6"/>
  <path d="M331 341 L343 353 L366 327" fill="none" stroke="#10D9A3" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
`;

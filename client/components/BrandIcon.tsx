import { useId } from 'react';

interface BrandIconProps {
  className?: string;
  size?: number;
}

/**
 * Custom Stark Scan hexagonal/octagonal precision crest featuring the "SS" monogram.
 */
export function BrandIcon({ className = 'w-7 h-7', size }: BrandIconProps) {
  const uid = useId().replace(/:/g, '');
  const crestGradId = `ss-crest-${uid}`;
  const rimGradId = `ss-rim-${uid}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 512 512"
      width={size}
      height={size}
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={crestGradId} x1="48" y1="36" x2="464" y2="476" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4338CA" />
          <stop offset="52%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#06B6D4" />
        </linearGradient>
        <linearGradient id={rimGradId} x1="48" y1="36" x2="464" y2="476" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#818CF8" stopOpacity="0.9" />
          <stop offset="100%" stopColor="#67E8F9" stopOpacity="0.85" />
        </linearGradient>
      </defs>

      {/* Chamfered Octagonal Armor Crest */}
      <path
        d="M120 28 H392 L484 120 V392 L392 484 H120 L28 392 V120 Z"
        fill={`url(#${crestGradId})`}
        stroke={`url(#${rimGradId})`}
        strokeWidth="16"
        strokeLinejoin="round"
      />

      {/* Subtle Inner Precision Frame */}
      <path
        d="M134 62 H378 L450 134 V378 L378 450 H134 L62 378 V134 Z"
        fill="#070B14"
        fillOpacity="0.22"
        stroke="#FFFFFF"
        strokeOpacity="0.16"
        strokeWidth="6"
        strokeLinejoin="round"
      />

      {/* Geometric "SS" Monogram */}
      {/* First S */}
      <path
        d="M112 180 L136 156 H240 V198 H154 V235 H216 L240 259 V332 L216 356 H112 V314 H198 V277 H136 L112 253 Z"
        fill="#FFFFFF"
      />
      {/* Second S */}
      <path
        d="M272 180 L296 156 H400 V198 H314 V235 H376 L400 259 V332 L376 356 H272 V314 H358 V277 H296 L272 253 Z"
        fill="#E0F2FE"
      />
    </svg>
  );
}

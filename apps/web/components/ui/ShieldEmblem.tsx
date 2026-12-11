import React, { useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';

interface ShieldEmblemProps {
  size?: 'sm' | 'md' | 'lg';
  animated?: boolean;
}

export const ShieldEmblem: React.FC<ShieldEmblemProps> = ({
  size = 'md',
  animated = true,
}) => {
  const [tilt, setTilt] = useState({ rx: 0, ry: 0 });
  const dimensions =
    size === 'sm' ? 'h-9 w-9' : size === 'lg' ? 'h-16 w-16' : 'h-11 w-11';
  const iconSize = size === 'sm' ? 20 : size === 'lg' ? 34 : 24;

  const handleMove = (event: React.MouseEvent<HTMLDivElement>) => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width - 0.5;
    const y = (event.clientY - rect.top) / rect.height - 0.5;
    setTilt({
      rx: Number((-y * 12).toFixed(2)),
      ry: Number((x * 12).toFixed(2)),
    });
  };

  return (
    <div
      onMouseMove={handleMove}
      onMouseLeave={() => setTilt({ rx: 0, ry: 0 })}
      className={`mantle-perspective inline-flex items-center justify-center select-none ${dimensions}`}
      aria-hidden="true"
    >
      <div
        className={`relative flex h-full w-full items-center justify-center rounded-xl transition-transform duration-200 ${
          animated ? 'mantle-shield-float' : ''
        }`}
        style={{
          background:
            'linear-gradient(145deg, #123C2F 0%, #0D2B23 68%, #09201A 100%)',
          boxShadow:
            '0 12px 24px -8px rgba(13, 43, 35, 0.55), inset 0 1px 1px rgba(184, 227, 198, 0.25)',
          border: '1px solid rgba(184, 227, 198, 0.26)',
          transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg) translateZ(2px)`,
          transformStyle: 'preserve-3d',
        }}
      >
        <div
          className="pointer-events-none absolute inset-1 rounded-lg"
          style={{
            border: '1px solid rgba(37, 132, 97, 0.38)',
            transform: 'translateZ(2px)',
          }}
        />
        <span
          className="relative flex items-center justify-center text-mint"
          style={{ transform: 'translateZ(6px)' }}
        >
          <MantleIcon name="shield" size={iconSize} strokeWidth={1.85} />
        </span>
      </div>
    </div>
  );
};

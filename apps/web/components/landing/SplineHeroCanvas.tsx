import React, { useEffect, useState } from 'react';

const SPLINE_SCENE_URL = 'https://prod.spline.design/Slk6b8kz3LRlKiyk/scene.splinecode';
const SPLINE_VIEWER_SCRIPT =
  'https://unpkg.com/@splinetool/viewer@1.9.82/build/spline-viewer.js';

declare global {
  namespace JSX {
    interface IntrinsicElements {
      'spline-viewer': React.DetailedHTMLProps<
        React.HTMLAttributes<HTMLElement> & {
          url?: string;
          loading?: string;
          'events-target'?: string;
        },
        HTMLElement
      >;
    }
  }
}

function canRenderInteractiveSpline(): boolean {
  if (typeof window === 'undefined') return false;
  if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
    return false;
  }
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    return false;
  }
  if (window.innerWidth < 640) {
    return false;
  }
  const nav = window.navigator as Navigator & { deviceMemory?: number };
  if (typeof nav.hardwareConcurrency === 'number' && nav.hardwareConcurrency <= 2) {
    return false;
  }
  if (typeof nav.deviceMemory === 'number' && nav.deviceMemory <= 2) {
    return false;
  }
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    return Boolean(gl);
  } catch {
    return false;
  }
}

export const SplineHeroCanvas: React.FC = () => {
  const [splineEligible, setSplineEligible] = useState(false);
  const [viewerReady, setViewerReady] = useState(false);
  const [viewerFailed, setViewerFailed] = useState(false);

  useEffect(() => {
    if (!canRenderInteractiveSpline()) {
      return;
    }
    setSplineEligible(true);

    if (typeof window !== 'undefined' && window.customElements?.get('spline-viewer')) {
      setViewerReady(true);
      return;
    }

    let cancelled = false;
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${SPLINE_VIEWER_SCRIPT}"]`
    );

    const onReady = () => {
      if (!cancelled) setViewerReady(true);
    };
    const onFail = () => {
      if (!cancelled) setViewerFailed(true);
    };

    const failTimer = window.setTimeout(() => {
      if (!cancelled && !window.customElements?.get('spline-viewer')) {
        setViewerFailed(true);
      }
    }, 6500);

    if (existing) {
      existing.addEventListener('load', onReady);
      existing.addEventListener('error', onFail);
      return () => {
        cancelled = true;
        window.clearTimeout(failTimer);
        existing.removeEventListener('load', onReady);
        existing.removeEventListener('error', onFail);
      };
    }

    const script = document.createElement('script');
    script.type = 'module';
    script.async = true;
    script.src = SPLINE_VIEWER_SCRIPT;
    script.addEventListener('load', onReady);
    script.addEventListener('error', onFail);
    document.head.appendChild(script);

    return () => {
      cancelled = true;
      window.clearTimeout(failTimer);
      script.removeEventListener('load', onReady);
      script.removeEventListener('error', onFail);
    };
  }, []);

  const showSpline = splineEligible && viewerReady && !viewerFailed;

  return (
    <div
      className="mantle-fallback-emerald pointer-events-none absolute inset-0 z-0 overflow-hidden"
      aria-hidden="true"
    >
      {/* Subtle architectural dark-emerald dot grid */}
      <div
        className="absolute inset-0 opacity-35"
        style={{
          backgroundImage:
            'radial-gradient(hsla(119, 99%, 46%, 0.16) 1px, transparent 1px)',
          backgroundSize: '28px 28px',
        }}
      />

      {/* Restrained cinematic lighting sphere fallback */}
      <div
        className={`absolute right-[-8%] top-[10%] h-[420px] w-[420px] rounded-full blur-3xl transition-opacity duration-700 sm:h-[560px] sm:w-[560px] ${
          showSpline ? 'opacity-20' : 'opacity-65'
        }`}
        style={{
          background:
            'radial-gradient(circle, hsla(119, 99%, 46%, 0.22) 0%, hsla(145, 70%, 24%, 0.12) 48%, transparent 72%)',
        }}
      />

      {/* Lazy non-blocking Spline 3D scene on capable devices */}
      {showSpline ? (
        <div className="pointer-events-none absolute inset-0 opacity-90 transition-opacity duration-700">
          <spline-viewer
            url={SPLINE_SCENE_URL}
            loading="lazy"
            events-target="global"
            style={{
              width: '100%',
              height: '100%',
              display: 'block',
              pointerEvents: 'none',
            }}
          />
        </div>
      ) : null}

      {/* Bottom-left readability scrim so hero text & CTAs stay legible */}
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            'linear-gradient(12deg, hsl(0 0% 8%) 16%, hsla(0, 0%, 8%, 0.72) 46%, hsla(0, 0%, 8%, 0.24) 100%)',
        }}
      />
    </div>
  );
};

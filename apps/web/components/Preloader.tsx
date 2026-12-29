import React, { useEffect, useState } from 'react';

const Preloader: React.FC = () => {
  const [isLoaded, setIsLoaded] = useState(false);

  // Always add the ready state listener - hooks called unconditionally
  useEffect(() => {
    // Server-side rendering guard
    if (typeof document === 'undefined') {
      setIsLoaded(true);
      return;
    }

    const handleReadyStateChange = () => {
      if (document.readyState === 'complete') {
        setIsLoaded(true);
        document.body.classList.remove('overflow-hidden');
      }
    };

    // Check if already complete
    if (document.readyState === 'complete') {
      setIsLoaded(true);
      document.body.classList.remove('overflow-hidden');
    } else {
      document.addEventListener('readystatechange', handleReadyStateChange);
      return () => document.removeEventListener('readystatechange', handleReadyStateChange);
    }
  }, []);

  // Hide body overflow while preloader is active - hook called unconditionally
  useEffect(() => {
    document.body.classList.add('overflow-hidden');
    return () => document.body.classList.remove('overflow-hidden');
  }, []);

  if (isLoaded) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[hsl(var(--hero-bg))]"
      style={{ backgroundColor: 'hsl(var(--hero-bg))' }}
    >
      {/* Preloader Container */}
      <div className="relative w-32 h-32">
        {/* Stag Logo - custom SVG since no existing stag icon exists */}
        <div className="relative z-10 flex items-center justify-center w-full h-full">
          <svg
            width="64"
            height="64"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="animate-pulse-slow"
          >
            <path
              d="M14 20a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm0-10c3.315 0 6 2.685 6 6v4"
            />
            <path d="M8 14a4 4 0 1 0 0-8 4 4 0 0 0 0 8z" />
            <path d="M12 4v12" />
            <path d="M18 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4z" />
          </svg>
        </div>
        {/* Animated orbiting rings - lightweight CSS transforms */}
        <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
          <div
            className="w-48 h-48 border border-[hsl(var(--primary))]/20 rounded-full animate-spin-slow opacity-70"
          />
          <div
            className="w-32 h-32 border border-[hsl(var(--primary))]/30 rounded-full animate-spin-reverse opacity-60"
          />
        </div>
      </div>
    </div>
  );
};

export default Preloader;
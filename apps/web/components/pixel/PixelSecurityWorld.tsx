import React from 'react';

export type PixelSceneId =
  | 'overview'
  | 'network'
  | 'attack-lab'
  | 'findings'
  | 'history'
  | 'evidence'
  | 'regressions'
  | 'admin'
  | 'targets'
  | 'assessments'
  | 'researcher'
  | 'settings'
  | 'approvals'
  | 'login';

/**
 * Original 16-bit style emerald digital fortress cityscape backdrop.
 * Pure CSS + crisp-edge SVG architecture (no external assets, no beach/tropical motifs).
 */
export const PixelFortressBackdrop: React.FC<{
  variant?: 'hero' | 'closing';
}> = ({ variant = 'hero' }) => {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 overflow-hidden select-none"
    >
      {/* Distant circuit horizon & sky glow */}
      <div
        className="absolute inset-0 opacity-90"
        style={{
          background:
            variant === 'hero'
              ? 'radial-gradient(circle at 68% 36%, rgba(37,132,97,0.34), transparent 52%), radial-gradient(circle at 20% 72%, rgba(184,227,198,0.12), transparent 46%), linear-gradient(180deg, #071914 0%, #0D2B23 55%, #123C2F 100%)'
              : 'radial-gradient(circle at 50% 42%, rgba(37,132,97,0.28), transparent 55%), linear-gradient(180deg, #081C16 0%, #0D2B23 100%)',
        }}
      />

      {/* Subtle binary stars & data particles */}
      <svg
        viewBox="0 0 1200 420"
        preserveAspectRatio="xMidYMid slice"
        shapeRendering="crispEdges"
        className="absolute inset-0 h-full w-full opacity-55"
      >
        {/* Pixel stars / telemetry pings */}
        <rect x="72" y="44" width="4" height="4" fill="#B8E3C6" opacity="0.55" />
        <rect x="196" y="78" width="4" height="4" fill="#258461" opacity="0.7" />
        <rect x="334" y="36" width="6" height="6" fill="#B8E3C6" opacity="0.45" />
        <rect x="520" y="62" width="4" height="4" fill="#B8E3C6" opacity="0.6" />
        <rect x="690" y="34" width="4" height="4" fill="#D69C42" opacity="0.65" />
        <rect x="860" y="54" width="6" height="6" fill="#B8E3C6" opacity="0.5" />
        <rect x="1040" y="42" width="4" height="4" fill="#258461" opacity="0.8" />
        <rect x="1132" y="88" width="4" height="4" fill="#B8E3C6" opacity="0.5" />

        {/* Back layer: Distant security monolith silhouettes */}
        <path
          d="M0 420 V290 H64 V240 H112 V290 H164 V210 H220 V290 H290 V255 H340 V290 H420 V195 H468 V175 H492 V195 H520 V290 H620 V230 H680 V290 H760 V200 H820 V290 H890 V250 H948 V290 H1020 V185 H1084 V290 H1148 V245 H1200 V420 Z"
          fill="#0A231C"
        />

        {/* Mid layer: Fortified pixel towers & illuminated data windows */}
        <rect x="44" y="268" width="68" height="152" fill="#0F3328" />
        <rect x="56" y="284" width="8" height="8" fill="#258461" />
        <rect x="72" y="284" width="8" height="8" fill="#B8E3C6" opacity="0.8" />
        <rect x="56" y="304" width="8" height="8" fill="#258461" />
        <rect x="88" y="304" width="8" height="8" fill="#258461" />

        {/* Left Sentinel Spire */}
        <rect x="176" y="196" width="56" height="224" fill="#123C2F" />
        <rect x="196" y="172" width="16" height="24" fill="#184C3C" />
        <rect x="202" y="156" width="4" height="16" fill="#B8E3C6" />
        <rect x="190" y="216" width="8" height="8" fill="#B8E3C6" opacity="0.75" />
        <rect x="210" y="216" width="8" height="8" fill="#258461" />
        <rect x="190" y="236" width="28" height="6" fill="#258461" />

        {/* Central Bridge Pathway */}
        <rect x="232" y="336" width="736" height="8" fill="#195240" />
        <rect x="272" y="338" width="32" height="4" fill="#B8E3C6" opacity="0.6" />
        <rect x="448" y="338" width="44" height="4" fill="#258461" />
        <rect x="640" y="338" width="32" height="4" fill="#B8E3C6" opacity="0.6" />
        <rect x="812" y="338" width="48" height="4" fill="#258461" />

        {/* Right Citadel Bastion */}
        <rect x="976" y="182" width="84" height="238" fill="#123C2F" />
        <rect x="1000" y="158" width="36" height="24" fill="#195240" />
        <rect x="1014" y="138" width="8" height="20" fill="#B8E3C6" opacity="0.9" />
        <rect x="992" y="204" width="12" height="8" fill="#B8E3C6" opacity="0.7" />
        <rect x="1014" y="204" width="12" height="8" fill="#258461" />
        <rect x="1036" y="204" width="12" height="8" fill="#258461" />
        <rect x="992" y="228" width="56" height="6" fill="#258461" />
        <rect x="1084" y="246" width="64" height="174" fill="#0F3328" />
        <rect x="1100" y="264" width="10" height="10" fill="#D69C42" opacity="0.7" />
        <rect x="1120" y="264" width="10" height="10" fill="#258461" />

        {/* Foreground pixel security wall */}
        <rect x="0" y="378" width="1200" height="42" fill="#09201A" />
        <rect x="0" y="374" width="1200" height="4" fill="#1E5D49" />
      </svg>
    </div>
  );
};

/**
 * Compact scene-specific emerald pixel-art illustrations used inside Mission Arena cards & views.
 */
export const PixelSceneArtwork: React.FC<{
  scene: PixelSceneId;
  className?: string;
}> = ({ scene, className = 'h-24 w-full' }) => {
  return (
    <svg
      viewBox="0 0 180 76"
      shapeRendering="crispEdges"
      aria-hidden="true"
      className={className}
    >
      <rect width="180" height="76" fill="#0D2B23" />
      {/* Base grid floor */}
      <rect x="0" y="64" width="180" height="12" fill="#091E18" />
      <rect x="0" y="62" width="180" height="2" fill="#258461" />

      {(scene === 'network' || scene === 'overview') && (
        <>
          <rect x="28" y="32" width="12" height="12" fill="#123C2F" />
          <rect x="30" y="34" width="8" height="8" fill="#258461" />
          <rect x="82" y="18" width="16" height="16" fill="#258461" />
          <rect x="86" y="22" width="8" height="8" fill="#B8E3C6" />
          <rect x="140" y="32" width="12" height="12" fill="#123C2F" />
          <rect x="142" y="34" width="8" height="8" fill="#B8E3C6" />
          <rect x="40" y="36" width="42" height="2" fill="#258461" />
          <rect x="98" y="36" width="42" height="2" fill="#B8E3C6" />
          <rect x="89" y="34" width="2" height="28" fill="#258461" />
        </>
      )}

      {(scene === 'attack-lab' || scene === 'researcher') && (
        <>
          <rect x="22" y="22" width="26" height="40" fill="#123C2F" />
          <rect x="28" y="28" width="14" height="8" fill="#D66B55" />
          <rect x="52" y="34" width="24" height="4" fill="#D69C42" />
          <rect x="84" y="16" width="12" height="46" fill="#258461" />
          <rect x="88" y="20" width="4" height="38" fill="#B8E3C6" />
          <rect x="116" y="24" width="38" height="38" fill="#123C2F" />
          <rect x="124" y="32" width="22" height="10" fill="#258461" />
        </>
      )}

      {(scene === 'findings' || scene === 'assessments' || scene === 'targets') && (
        <>
          <rect x="24" y="18" width="10" height="44" fill="#184C3C" />
          <rect x="28" y="12" width="2" height="6" fill="#B8E3C6" />
          <rect x="46" y="24" width="46" height="8" fill="#258461" />
          <rect x="46" y="38" width="66" height="8" fill="#123C2F" />
          <rect x="122" y="22" width="30" height="30" fill="#123C2F" />
          <rect x="128" y="28" width="18" height="18" fill="#D69C42" opacity="0.85" />
          <rect x="132" y="32" width="10" height="10" fill="#0D2B23" />
        </>
      )}

      {(scene === 'history' || scene === 'regressions' || scene === 'approvals') && (
        <>
          <rect x="20" y="36" width="140" height="4" fill="#184C3C" />
          <rect x="30" y="26" width="16" height="24" fill="#258461" />
          <rect x="34" y="30" width="8" height="8" fill="#B8E3C6" />
          <rect x="82" y="20" width="16" height="30" fill="#258461" />
          <rect x="86" y="24" width="8" height="12" fill="#B8E3C6" />
          <rect x="134" y="26" width="16" height="24" fill="#123C2F" />
          <rect x="138" y="30" width="8" height="8" fill="#258461" />
        </>
      )}

      {(scene === 'evidence' || scene === 'admin' || scene === 'settings' || scene === 'login') && (
        <>
          <rect x="64" y="14" width="52" height="48" fill="#123C2F" />
          <rect x="70" y="20" width="40" height="36" fill="#0A221B" />
          <rect x="80" y="28" width="20" height="20" fill="#258461" />
          <rect x="86" y="34" width="8" height="8" fill="#B8E3C6" />
          <rect x="24" y="34" width="32" height="4" fill="#258461" opacity="0.6" />
          <rect x="124" y="34" width="32" height="4" fill="#258461" opacity="0.6" />
        </>
      )}
    </svg>
  );
};

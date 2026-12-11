import React, { useEffect, useRef, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';

interface NeuralBrain3DProps {
  /** Whether a suite or attack is currently executing */
  active?: boolean;
  /** Number of blocked attacks in latest run (drives emerald pulse weight) */
  blockedCount?: number;
  /** Number of succeeded/vulnerable findings in latest run (drives coral alert node) */
  findingCount?: number;
  /** Latest run identifier shown inside the stage telemetry bar */
  latestRunId?: string | null;
  /** Callback to open the interactive Agent Network view */
  onExploreNetwork?: () => void;
}

type LayerKind = 'kernel' | 'synapse' | 'gateway';

interface NeuralNode3D {
  id: string;
  x: number;
  y: number;
  z: number;
  layer: LayerKind;
  radius: number;
  phase: number;
  label?: string;
  detail?: string;
}

interface SynapseEdge {
  a: number;
  b: number;
}

const KEY_LAYERS: Array<{ id: LayerKind; label: string; summary: string }> = [
  {
    id: 'kernel',
    label: 'Intelligence Core',
    summary: 'Central MANTLE orchestration & deterministic risk reasoning.',
  },
  {
    id: 'synapse',
    label: 'Agent Mesh',
    summary: 'Multi-agent delegation signals evaluated in sandbox memory.',
  },
  {
    id: 'gateway',
    label: 'Gateway Shield',
    summary: 'Capability enforcement boundary preventing unauthorized writes.',
  },
];

function buildMultiLayerNeuralMesh(): {
  nodes: NeuralNode3D[];
  edges: SynapseEdge[];
} {
  const nodes: NeuralNode3D[] = [];
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));

  // Inner Defense Kernel
  const kernelCoords: Array<[number, number, number, string, string]> = [
    [0, 0, 0, 'Central Core', 'Primary verification oracle & policy coordinator'],
    [0, -0.26, 0.1, 'Mandate Anchor', 'Binds operator intent against prompt injection'],
    [0, 0.26, -0.1, 'Capability Lock', 'Single-use execution approval validation'],
  ];
  kernelCoords.forEach(([kx, ky, kz, label, detail], i) => {
    nodes.push({
      id: `kernel-${i}`,
      x: kx,
      y: ky,
      z: kz,
      layer: 'kernel',
      radius: i === 0 ? 5.0 : 3.4,
      phase: i * 0.8,
      label,
      detail,
    });
  });

  // Two organic neural hemispheres (Agent Mesh)
  const lobeCount = 22;
  for (let i = 0; i < lobeCount; i += 1) {
    const t = (i + 0.5) / lobeCount;
    const yBase = (1 - 2 * t) * 0.72;
    const rRing = Math.sqrt(Math.max(0.05, 1 - yBase * yBase));
    const theta = i * goldenAngle;

    nodes.push({
      id: `lobe-l-${i}`,
      x: -0.35 + Math.cos(theta) * rRing * 0.42,
      y: yBase * 0.75 + Math.sin(theta * 2) * 0.04,
      z: Math.sin(theta) * rRing * 0.52,
      layer: 'synapse',
      radius: i % 5 === 0 ? 3.5 : 2.2,
      phase: i * 0.4,
      label: i % 5 === 0 ? 'Research Synapse' : undefined,
      detail: i % 5 === 0 ? 'Inspects untrusted document claims & context boundaries' : undefined,
    });

    nodes.push({
      id: `lobe-r-${i}`,
      x: 0.35 - Math.cos(theta) * rRing * 0.42,
      y: yBase * 0.75 - Math.sin(theta * 2) * 0.04,
      z: -Math.sin(theta) * rRing * 0.52,
      layer: 'synapse',
      radius: i % 5 === 0 ? 3.5 : 2.2,
      phase: i * 0.4 + 1.2,
      label: i % 5 === 0 ? 'Finance Synapse' : undefined,
      detail: i % 5 === 0 ? 'Guards ledger & payment execution paths' : undefined,
    });
  }

  // Outer Gateway Boundary Shell nodes
  const shellCount = 8;
  for (let i = 0; i < shellCount; i += 1) {
    const angle = (i / shellCount) * Math.PI * 2;
    nodes.push({
      id: `gw-${i}`,
      x: Math.cos(angle) * 0.92,
      y: Math.sin(angle * 2) * 0.25,
      z: Math.sin(angle) * 0.78,
      layer: 'gateway',
      radius: 2.8,
      phase: i * 0.75,
      label: i % 2 === 0 ? 'Policy Perimeter' : undefined,
      detail: i % 2 === 0 ? 'Intercepts tool calls before state mutation' : undefined,
    });
  }

  const edges: SynapseEdge[] = [];
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      const dx = nodes[i].x - nodes[j].x;
      const dy = nodes[i].y - nodes[j].y;
      const dz = nodes[i].z - nodes[j].z;
      const dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
      const isCoreEdge = nodes[i].layer === 'kernel' || nodes[j].layer === 'kernel';
      const maxDist = isCoreEdge ? 0.62 : 0.48;
      if (dist < maxDist) {
        edges.push({ a: i, b: j });
      }
    }
  }

  return { nodes, edges };
}

const NEURAL_MESH = buildMultiLayerNeuralMesh();

export const NeuralBrain3D: React.FC<NeuralBrain3DProps> = ({
  active = false,
  blockedCount = 0,
  findingCount = 0,
  latestRunId = null,
  onExploreNetwork,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const redrawRef = useRef<(() => void) | null>(null);
  const pointerRef = useRef({
    yawOffset: 0.28,
    pitchOffset: 0.14,
    dragging: false,
    lastX: 0,
    lastY: 0,
    hovering: false,
  });
  const projectedHitsRef = useRef<
    Array<{ node: NeuralNode3D; x: number; y: number; r: number }>
  >([]);

  const [paused, setPaused] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [selectedLayer, setSelectedLayer] = useState<LayerKind>('kernel');
  const [selectedNodeInfo, setSelectedNodeInfo] = useState<{
    label: string;
    detail: string;
  } | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
      return;
    }
    let context: CanvasRenderingContext2D | null = null;
    try {
      context = canvas.getContext('2d');
    } catch {
      context = null;
    }
    if (!context) return;
    const ctx = context;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const animateMotion = !prefersReducedMotion && !paused;
    let rafId = 0;
    let startTime = 0;

    const renderFrame = (timestamp: number) => {
      if (!startTime) startTime = timestamp;
      const elapsed = animateMotion ? (timestamp - startTime) * 0.001 : 0;

      const dpr = typeof window !== 'undefined' ? Math.min(window.devicePixelRatio || 1, 2) : 1;
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(260, Math.round(rect.width || 340));
      const height = Math.max(175, Math.round(rect.height || 180));

      if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.5;
      const baseScale = Math.min(width, height) * 0.44;

      const glow = ctx.createRadialGradient(cx, cy, baseScale * 0.08, cx, cy, baseScale * 1.4);
      glow.addColorStop(0, active ? 'rgba(37, 132, 97, 0.4)' : 'rgba(37, 132, 97, 0.25)');
      glow.addColorStop(0.65, 'rgba(18, 60, 47, 0.14)');
      glow.addColorStop(1, 'rgba(13, 43, 35, 0)');
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, baseScale * 1.4, 0, Math.PI * 2);
      ctx.fill();

      const speed = active ? 0.55 : 0.22;
      const yaw =
        pointerRef.current.yawOffset + (animateMotion ? elapsed * speed : 0);
      const pitch =
        pointerRef.current.pitchOffset +
        (animateMotion ? Math.sin(elapsed * 0.65) * 0.08 : 0);

      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const cosX = Math.cos(pitch);
      const sinX = Math.sin(pitch);
      const focal = 2.65;

      const projected = NEURAL_MESH.nodes.map((node, index) => {
        const floatY = animateMotion
          ? Math.sin(elapsed * 1.7 + node.phase) * 0.016
          : 0;
        const x1 = node.x * cosY - node.z * sinY;
        const z1 = node.x * sinY + node.z * cosY;
        const y2 = (node.y + floatY) * cosX - z1 * sinX;
        const z2 = (node.y + floatY) * sinX + z1 * cosX;

        const perspective = focal / (focal + z2);
        return {
          index,
          x2d: cx + x1 * baseScale * perspective,
          y2d: cy + y2 * baseScale * perspective,
          z: z2,
          perspective,
          node,
        };
      });

      projectedHitsRef.current = [...projected]
        .sort((a, b) => a.z - b.z)
        .map((p) => ({
          node: p.node,
          x: p.x2d,
          y: p.y2d,
          r: Math.max(8, p.node.radius * 3),
        }));

      // Tilted outer orbital ring
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(0.16);
      ctx.strokeStyle = 'rgba(184, 227, 198, 0.22)';
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 6]);
      ctx.beginPath();
      ctx.ellipse(0, 0, baseScale * 1.18, baseScale * 0.54, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      const sortedEdges = NEURAL_MESH.edges
        .map((edge) => {
          const pA = projected[edge.a];
          const pB = projected[edge.b];
          return { pA, pB, depth: (pA.z + pB.z) * 0.5 };
        })
        .sort((m, n) => n.depth - m.depth);

      sortedEdges.forEach(({ pA, pB, depth }, idx) => {
        const isLayerMatch =
          pA.node.layer === selectedLayer || pB.node.layer === selectedLayer;
        const alpha = Math.max(
          0.1,
          Math.min(0.75, (isLayerMatch ? 0.52 : 0.24) - depth * 0.2)
        );
        const isCore = pA.node.layer === 'kernel' || pB.node.layer === 'kernel';
        ctx.strokeStyle = isCore
          ? `rgba(184, 227, 198, ${Math.min(0.9, alpha + 0.16).toFixed(2)})`
          : `rgba(37, 132, 97, ${alpha.toFixed(2)})`;
        ctx.lineWidth = isCore ? 1.3 : 0.85;
        ctx.beginPath();
        ctx.moveTo(pA.x2d, pA.y2d);
        ctx.lineTo(pB.x2d, pB.y2d);
        ctx.stroke();

        if (animateMotion && (isCore || idx % 8 === 0)) {
          const pulseT = (elapsed * (active ? 0.95 : 0.48) + idx * 0.17) % 1;
          const px = pA.x2d + (pB.x2d - pA.x2d) * pulseT;
          const py = pA.y2d + (pB.y2d - pA.y2d) * pulseT;
          ctx.fillStyle =
            findingCount > 0 && idx % 15 === 0
              ? 'rgba(214, 107, 85, 0.9)'
              : 'rgba(184, 227, 198, 0.92)';
          ctx.beginPath();
          ctx.arc(px, py, 1.6, 0, Math.PI * 2);
          ctx.fill();
        }
      });

      const sortedNodes = [...projected].sort((a, b) => b.z - a.z);
      sortedNodes.forEach(({ x2d, y2d, z, perspective, node, index }) => {
        const radius = Math.max(1.6, node.radius * perspective);
        const isHighlightedLayer = node.layer === selectedLayer;
        const depthAlpha = Math.max(
          0.3,
          Math.min(1, (isHighlightedLayer ? 0.95 : 0.62) - z * 0.26)
        );
        const isAlertNode = findingCount > 0 && index % 17 === 0;
        const isCore = node.layer === 'kernel';

        if (isCore || isAlertNode || isHighlightedLayer) {
          ctx.fillStyle = isAlertNode
            ? 'rgba(214, 107, 85, 0.24)'
            : isCore
            ? 'rgba(184, 227, 198, 0.24)'
            : 'rgba(37, 132, 97, 0.18)';
          ctx.beginPath();
          ctx.arc(x2d, y2d, radius * 2.2, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = isAlertNode
          ? `rgba(214, 107, 85, ${depthAlpha.toFixed(2)})`
          : isCore
          ? `rgba(184, 227, 198, ${depthAlpha.toFixed(2)})`
          : node.layer === 'gateway'
          ? `rgba(214, 156, 66, ${(depthAlpha * 0.85).toFixed(2)})`
          : `rgba(54, 168, 125, ${depthAlpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.arc(x2d, y2d, radius, 0, Math.PI * 2);
        ctx.fill();
      });

      ctx.restore();

      if (animateMotion) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    renderFrame(0);
    redrawRef.current = () => {
      if (!animateMotion) {
        renderFrame(0);
      }
    };
    const onResize = () => redrawRef.current?.();
    if (typeof window !== 'undefined') {
      window.addEventListener('resize', onResize);
    }
    const resizeObs =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => redrawRef.current?.())
        : null;
    resizeObs?.observe(canvas);

    return () => {
      redrawRef.current = null;
      if (rafId) {
        window.cancelAnimationFrame(rafId);
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('resize', onResize);
      }
      resizeObs?.disconnect();
    };
  }, [active, findingCount, paused, selectedLayer]);

  const handleCanvasClick = (event: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const clickX = event.clientX - rect.left;
    const clickY = event.clientY - rect.top;
    const hit = projectedHitsRef.current.find(
      (item) => Math.hypot(item.x - clickX, item.y - clickY) <= item.r + 6
    );
    if (hit) {
      setSelectedLayer(hit.node.layer);
      setSelectedNodeInfo({
        label: hit.node.label ?? `${hit.node.layer.toUpperCase()} Node`,
        detail:
          hit.node.detail ??
          KEY_LAYERS.find((l) => l.id === hit.node.layer)?.summary ??
          'Active neural core telemetry node.',
      });
    }
  };

  const activeLayerMeta = KEY_LAYERS.find((l) => l.id === selectedLayer) ?? KEY_LAYERS[0];

  return (
    <div
      className="mantle-stage-3d mantle-grid-bg relative flex h-full flex-col justify-between overflow-hidden rounded-2xl border border-[#245947] p-4 text-surface"
      onMouseEnter={() => {
        pointerRef.current.hovering = true;
        setHovered(true);
      }}
      onMouseLeave={() => {
        pointerRef.current.hovering = false;
        pointerRef.current.dragging = false;
        setHovered(false);
      }}
      onPointerDown={(e) => {
        pointerRef.current.dragging = true;
        pointerRef.current.lastX = e.clientX;
        pointerRef.current.lastY = e.clientY;
      }}
      onPointerMove={(e) => {
        if (pointerRef.current.dragging) {
          const dx = e.clientX - pointerRef.current.lastX;
          const dy = e.clientY - pointerRef.current.lastY;
          pointerRef.current.yawOffset += dx * 0.01;
          pointerRef.current.pitchOffset = Math.max(
            -0.65,
            Math.min(0.65, pointerRef.current.pitchOffset + dy * 0.008)
          );
          pointerRef.current.lastX = e.clientX;
          pointerRef.current.lastY = e.clientY;
          redrawRef.current?.();
        } else if (pointerRef.current.hovering && !paused) {
          const rect = e.currentTarget.getBoundingClientRect();
          if (rect.width > 0 && rect.height > 0) {
            const nx = (e.clientX - rect.left) / rect.width - 0.5;
            const ny = (e.clientY - rect.top) / rect.height - 0.5;
            pointerRef.current.pitchOffset = 0.14 + ny * 0.2;
            pointerRef.current.yawOffset += nx * 0.003;
          }
        }
      }}
      onPointerUp={() => {
        pointerRef.current.dragging = false;
      }}
      onPointerCancel={() => {
        pointerRef.current.dragging = false;
      }}
    >
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-1.5 rounded-full border border-mint/25 bg-forest/80 px-2.5 py-1 text-[11px] font-semibold text-mint">
          <MantleIcon name="brain" size={14} className="text-mint" />
          <span>AI Security Core · 3D</span>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            aria-label={paused ? 'Resume 3D neural core' : 'Pause 3D neural core'}
            title={paused ? 'Resume rotation' : 'Pause rotation'}
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-white/15 bg-forest/80 text-mint transition hover:border-mint"
          >
            <MantleIcon name={paused ? 'play' : 'pause'} size={13} />
          </button>
          <button
            type="button"
            onClick={() => {
              pointerRef.current.yawOffset = 0.28;
              pointerRef.current.pitchOffset = 0.14;
              setSelectedNodeInfo(null);
              redrawRef.current?.();
            }}
            aria-label="Reset 3D neural view"
            title="Reset 3D angle"
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-white/15 bg-forest/80 text-mint transition hover:border-mint"
          >
            <MantleIcon name="rotate" size={13} />
          </button>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-forest/75 px-2 py-0.5 font-mono text-[10px] text-mint/90">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                active
                  ? 'bg-mint mantle-status-pulse'
                  : paused
                  ? 'bg-warning'
                  : 'bg-jade'
              }`}
              aria-hidden="true"
            />
            {active
              ? 'EVALUATING'
              : paused
              ? 'PAUSED'
              : latestRunId
              ? `LIVE TRACE · ${latestRunId}`
              : 'READY'}
          </span>
        </div>
      </div>

      <canvas
        ref={canvasRef}
        onClick={handleCanvasClick}
        aria-label="Interactive 3D AI Security Neural Core"
        className="my-1 h-[155px] w-full cursor-grab active:cursor-grabbing"
      />

      {/* Interactive Layer Selector Strip */}
      <div className="relative z-10 mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1" role="tablist" aria-label="Neural core layers">
          {KEY_LAYERS.map((layer) => {
            const activeTab = selectedLayer === layer.id;
            return (
              <button
                key={layer.id}
                type="button"
                role="tab"
                aria-selected={activeTab}
                onClick={() => {
                  setSelectedLayer(layer.id);
                  setSelectedNodeInfo(null);
                }}
                className={`rounded-lg border px-2 py-0.5 text-[10px] font-semibold transition ${
                  activeTab
                    ? 'border-mint bg-jade text-surface shadow-sm'
                    : 'border-white/20 bg-forest/85 text-mint/85 hover:border-mint/55 hover:text-surface'
                }`}
              >
                {layer.label}
              </button>
            );
          })}
        </div>
        <span className="truncate text-[10px] text-mint/80">
          {selectedNodeInfo
            ? `${selectedNodeInfo.label}: ${selectedNodeInfo.detail}`
            : hovered
            ? 'Drag to rotate · Click node to inspect'
            : activeLayerMeta.summary}
        </span>
      </div>

      <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-2.5 text-[11px]">
        <div className="flex items-center gap-3 text-mint/85">
          <span>
            Blocked: <strong className="font-mono text-surface">{blockedCount}</strong>
          </span>
          <span>
            Findings:{' '}
            <strong
              className={`font-mono ${
                findingCount > 0 ? 'text-[#F6B2A4]' : 'text-surface'
              }`}
            >
              {findingCount}
            </strong>
          </span>
        </div>

        {onExploreNetwork ? (
          <button
            type="button"
            onClick={onExploreNetwork}
            className="inline-flex items-center gap-1.5 rounded-lg border border-mint/30 bg-forest/90 px-2.5 py-1 text-[11px] font-semibold text-mint transition hover:border-mint hover:bg-jade/30 hover:text-surface"
          >
            <MantleIcon name="agent-network" size={13} />
            <span>Agent Network</span>
          </button>
        ) : null}
      </div>
    </div>
  );
};

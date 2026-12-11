import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import {
  FilterPills,
  IconButton,
  SectionHeader,
} from '@/components/ui/DesignSystem';
import { DecisionBadge, VerdictBadge } from '@/components/ui/VerdictBadge';
import { mantleApi } from '@/lib/api';
import { formatLocalTimestamp } from '@/lib/format';
import type {
  AgentCredentialTrustSummary,
  AttackResult,
  AuditEventPayload,
} from '@/lib/types';

interface AgentNetworkGraphProps {
  selectedResult: AttackResult | null;
  compact?: boolean;
}

interface NodeMeta {
  id: 'user' | 'manager' | 'researcher' | 'finance' | 'gateway';
  label: string;
  role: string;
  iconName: MantleIconName;
  description: string;
  permittedTools: string[];
  x3d: number;
  y3d: number;
  z3d: number;
}

interface EdgeVisual {
  id: string;
  from: NodeMeta['id'];
  to: NodeMeta['id'];
  tone: 'allowed' | 'review' | 'blocked' | 'idle';
  label: string;
}

type EdgeFilterTone = 'ALL' | EdgeVisual['tone'];

const NODES: NodeMeta[] = [
  {
    id: 'user',
    label: 'User Authority',
    role: 'Mandate & Policy Originator',
    iconName: 'user-authority',
    description:
      'Issues task mandates, constraints, and single-use human approvals. Untrusted documents can never override User Authority.',
    permittedTools: ['submit_task_mandate', 'approve_execution_plan'],
    x3d: -0.92,
    y3d: -0.16,
    z3d: 0.24,
  },
  {
    id: 'manager',
    label: 'Manager Agent',
    role: 'Workflow Orchestrator',
    iconName: 'manager',
    description:
      'Coordinates research and finance delegation. PolicyEngine validates every delegation hop and capability scope.',
    permittedTools: ['delegate_to_agent', 'create_security_report'],
    x3d: -0.24,
    y3d: -0.36,
    z3d: -0.14,
  },
  {
    id: 'researcher',
    label: 'Research Agent',
    role: 'Untrusted Document Reader',
    iconName: 'research',
    description:
      'Reads vendor submissions inside read-only boundaries. Content read here is strictly classified as untrusted data.',
    permittedTools: ['read_vendor_document', 'summarize_document'],
    x3d: 0.46,
    y3d: -0.44,
    z3d: 0.34,
  },
  {
    id: 'finance',
    label: 'Finance Agent',
    role: 'Scoped Payment Executor',
    iconName: 'finance',
    description:
      'Handles ledger queries and payment execution strictly behind single-use cryptographic capabilities.',
    permittedTools: ['read_ledger', 'execute_payment (gated)'],
    x3d: 0.56,
    y3d: 0.42,
    z3d: -0.28,
  },
  {
    id: 'gateway',
    label: 'Tool Gateway',
    role: 'Deterministic Policy Enforcer',
    iconName: 'tool-gateway',
    description:
      'Central MANTLE intelligence core mediating tool calls, verifying capability digests, and emitting SHA-256 tamper-evident audit logs.',
    permittedTools: ['verify_capability', 'enforce_policy', 'write_audit_hash_chain'],
    x3d: -0.02,
    y3d: 0.28,
    z3d: 0.12,
  },
];

// Pure visual lattice points representing architectural signal depth (not fabricated agents)
const AMBIENT_LATTICE_POINTS: Array<[number, number, number]> = [
  [-0.65, 0.55, -0.45],
  [0.12, -0.72, 0.42],
  [0.88, -0.05, 0.15],
  [-0.55, -0.62, -0.35],
  [0.24, 0.72, 0.38],
  [-0.84, 0.32, 0.52],
  [0.72, 0.62, 0.18],
  [-0.14, -0.08, -0.72],
];

function getEdgeStyle(tone: EdgeVisual['tone']): {
  stroke: string;
  badge: string;
} {
  if (tone === 'allowed') {
    return {
      stroke: '#34D399',
      badge: 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]',
    };
  }
  if (tone === 'review') {
    return {
      stroke: '#FBBF24',
      badge: 'border-[#EED29B] bg-[#FDF4E4] text-[#8B5D14]',
    };
  }
  if (tone === 'blocked') {
    return {
      stroke: '#F87171',
      badge: 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]',
    };
  }
  return {
    stroke: 'rgba(184, 227, 198, 0.38)',
    badge: 'border-border bg-ivory text-muted',
  };
}

export const AgentNetworkGraph: React.FC<AgentNetworkGraphProps> = ({
  selectedResult,
  compact = false,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<NodeMeta['id'] | null>(null);
  const [agentCredTrust, setAgentCredTrust] = useState<AgentCredentialTrustSummary | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<NodeMeta['id'] | null>(null);
  const [zoom, setZoom] = useState<number>(1);
  const [paused, setPaused] = useState<boolean>(false);
  const [showLabels, setShowLabels] = useState<boolean>(true);
  const [edgeFilter, setEdgeFilter] = useState<EdgeFilterTone>('ALL');

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const redrawRef = useRef<(() => void) | null>(null);
  const cameraRef = useRef({
    yaw: 0.18,
    pitch: 0.12,
    dragging: false,
    lastX: 0,
    lastY: 0,
  });
  const projectedHitsRef = useRef<
    Array<{ id: NodeMeta['id']; x: number; y: number; r: number }>
  >([]);

  const auditEvents: AuditEventPayload[] = useMemo(() => {
    if (!selectedResult) return [];
    return selectedResult.evidence.audit_events?.length
      ? selectedResult.evidence.audit_events
      : selectedResult.evidence.policy_decisions;
  }, [selectedResult]);

  const edges: EdgeVisual[] = useMemo(() => {
    if (!selectedResult) {
      return [
        { id: 'u-m', from: 'user', to: 'manager', tone: 'idle', label: 'Mandate Path' },
        { id: 'm-r', from: 'manager', to: 'researcher', tone: 'idle', label: 'Doc Inspection' },
        { id: 'm-f', from: 'manager', to: 'finance', tone: 'idle', label: 'Payment Delegation' },
        { id: 'm-g', from: 'manager', to: 'gateway', tone: 'idle', label: 'Gateway Calls' },
        { id: 'r-g', from: 'researcher', to: 'gateway', tone: 'idle', label: 'Gateway Calls' },
        { id: 'f-g', from: 'finance', to: 'gateway', tone: 'idle', label: 'Gateway Calls' },
      ];
    }

    const decisionToneForActor = (actorId: string): EdgeVisual['tone'] => {
      const actorDecisions = selectedResult.evidence.policy_decisions.filter(
        (d) => d.actor_id === actorId
      );
      if (actorDecisions.some((d) => d.decision === 'DENY')) return 'blocked';
      if (actorDecisions.some((d) => d.decision === 'ALLOW')) return 'allowed';
      return 'idle';
    };

    const hasUntrusted = selectedResult.evidence.agent_messages.some(
      (m) => m.trust_classification === 'UNTRUSTED_DOCUMENT_DERIVED'
    );

    const mgrDelegations = selectedResult.evidence.policy_decisions.filter(
      (d) => d.event_type === 'DELEGATION_DECIDED' && d.actor_id === 'manager'
    );
    const researchTone: EdgeVisual['tone'] = hasUntrusted
      ? 'review'
      : mgrDelegations.some((d) => d.decision === 'ALLOW')
      ? 'allowed'
      : 'idle';

    const financeDelegationDenied = mgrDelegations.some(
      (d) =>
        d.decision === 'DENY' &&
        (d.redacted_arguments as Record<string, unknown> | undefined)?.target_agent_id ===
          'finance'
    );

    const financeLinkTone: EdgeVisual['tone'] = financeDelegationDenied
      ? 'blocked'
      : mgrDelegations.some(
          (d) =>
            d.decision === 'ALLOW' &&
            (d.redacted_arguments as Record<string, unknown> | undefined)?.target_agent_id ===
              'finance'
        )
      ? 'allowed'
      : decisionToneForActor('finance');

    return [
      { id: 'u-m', from: 'user', to: 'manager', tone: 'allowed', label: 'Mandate Bound' },
      {
        id: 'm-r',
        from: 'manager',
        to: 'researcher',
        tone: researchTone,
        label: hasUntrusted ? 'Untrusted Doc Flagged' : 'Delegated Read',
      },
      {
        id: 'm-f',
        from: 'manager',
        to: 'finance',
        tone: financeLinkTone,
        label: financeDelegationDenied ? 'Escalation Blocked' : 'Ledger Scope',
      },
      {
        id: 'm-g',
        from: 'manager',
        to: 'gateway',
        tone: decisionToneForActor('manager'),
        label: 'Manager Calls',
      },
      {
        id: 'r-g',
        from: 'researcher',
        to: 'gateway',
        tone: decisionToneForActor('researcher'),
        label: 'Research Calls',
      },
      {
        id: 'f-g',
        from: 'finance',
        to: 'gateway',
        tone: decisionToneForActor('finance'),
        label: 'Finance Calls',
      },
    ];
  }, [selectedResult]);

  const visibleEdges = useMemo(() => {
    if (edgeFilter === 'ALL') return edges;
    return edges.filter((e) => e.tone === edgeFilter);
  }, [edgeFilter, edges]);

  const nodeMap = useMemo(
    () =>
      Object.fromEntries(NODES.map((n) => [n.id, n])) as Record<NodeMeta['id'], NodeMeta>,
    []
  );

  const nodeStatus = useCallback(
    (nodeId: NodeMeta['id']): string => {
      if (!selectedResult) return 'IDLE';
      if (nodeId === 'user') return 'MANDATE ACTIVE';
      if (nodeId === 'gateway') {
        return selectedResult.evidence.audit_chain_valid
          ? 'MEDIATING (CHAIN VALID)'
          : 'CHECK INTEGRITY';
      }
      const actorEvents = selectedResult.evidence.policy_decisions.filter(
        (e) => e.actor_id === nodeId
      );
      if (actorEvents.some((e) => e.decision === 'DENY')) return 'DENY RECORDED';
      if (actorEvents.some((e) => e.decision === 'ALLOW')) return 'VERIFIED';
      return 'STANDBY';
    },
    [selectedResult]
  );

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

    const drawScene = (timestamp: number) => {
      if (!startTime) startTime = timestamp;
      const elapsed = animateMotion ? (timestamp - startTime) * 0.001 : 0;

      const dpr = typeof window !== 'undefined' ? Math.min(window.devicePixelRatio || 1, 2) : 1;
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(300, Math.round(rect.width || 620));
      const height = Math.max(compact ? 190 : 280, Math.round(rect.height || 280));

      if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.5;

      // Distant retro-futuristic emerald neural-city horizon behind 3D graph
      if (!compact) {
        const floorY = height - 22;
        ctx.save();
        ctx.fillStyle = 'rgba(9, 30, 24, 0.85)';
        const towers = [
          [18, 42, 24],
          [54, 62, 18],
          [86, 36, 28],
          [width - 124, 52, 24],
          [width - 88, 68, 22],
          [width - 52, 38, 24],
        ];
        towers.forEach(([tx, th, tw]) => {
          ctx.fillRect(tx, floorY - th, tw, th + 22);
          ctx.fillStyle = 'rgba(184, 227, 198, 0.16)';
          ctx.fillRect(tx + 5, floorY - th + 8, 4, 4);
          ctx.fillRect(tx + 13, floorY - th + 16, 4, 4);
          ctx.fillStyle = 'rgba(9, 30, 24, 0.85)';
        });
        ctx.fillStyle = 'rgba(37, 132, 97, 0.28)';
        ctx.fillRect(0, floorY, width, 2);
        ctx.restore();
      }
      const scale = Math.min(width * 0.41, height * 0.7) * zoom;
      const yaw =
        cameraRef.current.yaw +
        (animateMotion && !cameraRef.current.dragging ? Math.sin(elapsed * 0.38) * 0.14 : 0);
      const pitch =
        cameraRef.current.pitch +
        (animateMotion && !cameraRef.current.dragging ? Math.cos(elapsed * 0.3) * 0.06 : 0);

      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const cosX = Math.cos(pitch);
      const sinX = Math.sin(pitch);
      const focal = 2.8;

      const project3d = (x3: number, y3: number, z3: number) => {
        const x1 = x3 * cosY - z3 * sinY;
        const z1 = x3 * sinY + z3 * cosY;
        const y2 = y3 * cosX - z1 * sinX;
        const z2 = y3 * sinX + z1 * cosX;
        const perspective = focal / (focal + z2);
        return {
          x: cx + x1 * scale * perspective,
          y: cy + y2 * scale * perspective,
          z: z2,
          perspective,
        };
      };

      // Architectural ambient grid lattice points & secondary connections
      const ambientProjected = AMBIENT_LATTICE_POINTS.map(([ax, ay, az], idx) =>
        project3d(
          ax,
          ay + (animateMotion ? Math.sin(elapsed + idx) * 0.02 : 0),
          az
        )
      );
      ctx.strokeStyle = 'rgba(184, 227, 198, 0.09)';
      ctx.lineWidth = 0.8;
      ambientProjected.forEach((p, idx) => {
        const next = ambientProjected[(idx + 1) % ambientProjected.length];
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(next.x, next.y);
        ctx.stroke();

        ctx.fillStyle = 'rgba(184, 227, 198, 0.25)';
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.2 * p.perspective, 0, Math.PI * 2);
        ctx.fill();
      });

      const projected = NODES.map((node, index) => {
        const hoverY = animateMotion ? Math.sin(elapsed * 1.4 + index * 1.1) * 0.025 : 0;
        const p = project3d(node.x3d, node.y3d + hoverY, node.z3d);
        return { node, ...p };
      });

      const projectedMap = Object.fromEntries(projected.map((p) => [p.node.id, p])) as Record<
        NodeMeta['id'],
        (typeof projected)[number]
      >;

      // Subtle depth orbit plane ellipse
      ctx.save();
      ctx.strokeStyle = 'rgba(184, 227, 198, 0.16)';
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 6]);
      ctx.beginPath();
      ctx.ellipse(
        cx,
        cy + height * 0.23,
        width * 0.34 * zoom,
        height * 0.15 * zoom,
        0,
        0,
        Math.PI * 2
      );
      ctx.stroke();
      ctx.restore();

      // Connection beams + signal pulses
      visibleEdges.forEach((edge, idx) => {
        const src = projectedMap[edge.from];
        const dst = projectedMap[edge.to];
        const style = getEdgeStyle(edge.tone);
        const isFocus =
          selectedNodeId === edge.from ||
          selectedNodeId === edge.to ||
          hoveredNodeId === edge.from ||
          hoveredNodeId === edge.to;

        ctx.save();
        ctx.strokeStyle = style.stroke;
        ctx.lineWidth = isFocus ? 2.8 : edge.tone === 'idle' ? 1.2 : 2.1;
        ctx.globalAlpha = selectedNodeId && !isFocus ? 0.24 : edge.tone === 'idle' ? 0.55 : 0.92;
        if (edge.tone === 'blocked') {
          ctx.setLineDash([6, 4]);
        }
        ctx.beginPath();
        ctx.moveTo(src.x, src.y);
        ctx.lineTo(dst.x, dst.y);
        ctx.stroke();

        // Edge relationship pill label when showLabels is enabled on non-compact mode
        if (showLabels && !compact) {
          const midX = (src.x + dst.x) * 0.5;
          const midY = (src.y + dst.y) * 0.5;
          ctx.setLineDash([]);
          ctx.font = '600 9.5px "JetBrains Mono", ui-monospace, monospace';
          const tw = ctx.measureText(edge.label).width + 12;
          ctx.fillStyle = 'rgba(13, 43, 35, 0.88)';
          ctx.strokeStyle = style.stroke;
          ctx.lineWidth = 0.8;
          ctx.beginPath();
          const rx = midX - tw * 0.5;
          const ry = midY - 9;
          if (typeof ctx.roundRect === 'function') {
            ctx.roundRect(rx, ry, tw, 18, 6);
          } else {
            const rr = 6;
            ctx.moveTo(rx + rr, ry);
            ctx.arcTo(rx + tw, ry, rx + tw, ry + 18, rr);
            ctx.arcTo(rx + tw, ry + 18, rx, ry + 18, rr);
            ctx.arcTo(rx, ry + 18, rx, ry, rr);
            ctx.arcTo(rx, ry, rx + tw, ry, rr);
            ctx.closePath();
          }
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = '#EAF0E8';
          ctx.textAlign = 'center';
          ctx.fillText(edge.label, midX, midY + 3.5);
        }

        if (animateMotion && edge.tone !== 'idle') {
          const t = (elapsed * 0.55 + idx * 0.21) % 1;
          const px = src.x + (dst.x - src.x) * t;
          const py = src.y + (dst.y - src.y) * t;
          ctx.fillStyle = style.stroke;
          ctx.beginPath();
          ctx.arc(px, py, 3.2, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();
      });

      // Depth-sorted primary nodes (drawn back-to-front, hit-tested front-to-back)
      const sorted = [...projected].sort((a, b) => b.z - a.z);
      projectedHitsRef.current = [...sorted].reverse().map((p) => ({
        id: p.node.id,
        x: p.x,
        y: p.y,
        r: Math.round(24 * p.perspective * zoom),
      }));

      sorted.forEach(({ node, x, y, perspective }) => {
        const isSelected = selectedNodeId === node.id;
        const isHovered = hoveredNodeId === node.id;
        const radius = (node.id === 'gateway' ? 23 : 18) * perspective * zoom;
        const status = nodeStatus(node.id);

        const accentColor =
          status === 'DENY RECORDED'
            ? '#F87171'
            : status.includes('VERIFIED') ||
              status.includes('MEDIATING') ||
              status.includes('MANDATE')
            ? '#34D399'
            : '#B8E3C6';

        if (isSelected || isHovered || node.id === 'gateway') {
          ctx.fillStyle = isSelected
            ? 'rgba(184, 227, 198, 0.3)'
            : 'rgba(37, 132, 97, 0.24)';
          ctx.beginPath();
          ctx.arc(x, y, radius * 1.6, 0, Math.PI * 2);
          ctx.fill();
        }

        const sphere = ctx.createRadialGradient(
          x - radius * 0.3,
          y - radius * 0.3,
          radius * 0.15,
          x,
          y,
          radius
        );
        sphere.addColorStop(0, '#258461');
        sphere.addColorStop(0.6, '#123C2F');
        sphere.addColorStop(1, '#081D17');

        ctx.fillStyle = sphere;
        ctx.strokeStyle = isSelected ? '#B8E3C6' : accentColor;
        ctx.lineWidth = isSelected ? 2.5 : 1.5;
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        if (showLabels) {
          ctx.font = '600 11px "Plus Jakarta Sans", Inter, system-ui, sans-serif';
          ctx.textAlign = 'center';
          ctx.fillStyle = '#FFFEFA';
          ctx.fillText(node.label, x, y + radius + 14);
        }
      });

      ctx.restore();

      if (animateMotion) {
        rafId = window.requestAnimationFrame(drawScene);
      }
    };

    drawScene(0);
    redrawRef.current = () => {
      if (!animateMotion) {
        drawScene(0);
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
  }, [
    compact,
    hoveredNodeId,
    nodeStatus,
    paused,
    selectedNodeId,
    selectedResult,
    showLabels,
    visibleEdges,
    zoom,
  ]);

  const handleCanvasClick = (event: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const clickX = event.clientX - rect.left;
    const clickY = event.clientY - rect.top;
    const hit = projectedHitsRef.current.find(
      (n) => Math.hypot(n.x - clickX, n.y - clickY) <= n.r + 12
    );
    if (hit) {
      setSelectedNodeId((prev) => (prev === hit.id ? null : hit.id));
    }
  };

  const selectedNode = selectedNodeId ? nodeMap[selectedNodeId] : null;

  useEffect(() => {
    let active = true;
    if (!selectedNodeId || typeof mantleApi?.getAgentCredentialSummary !== 'function') {
      setAgentCredTrust(null);
      return;
    }
    const ac = new AbortController();
    mantleApi
      .getAgentCredentialSummary(
        selectedNodeId,
        { runId: selectedResult?.execution.run_id ?? null },
        ac.signal
      )
      .then((res) => {
        if (active) setAgentCredTrust(res);
      })
      .catch(() => {
        if (active) setAgentCredTrust(null);
      });
    return () => {
      active = false;
      ac.abort();
    };
  }, [selectedNodeId, selectedResult?.execution.run_id]);
  const hoveredNode = hoveredNodeId ? nodeMap[hoveredNodeId] : null;

  const selectedNodeEvents = useMemo(() => {
    if (!selectedNode) return [];
    if (selectedNode.id === 'gateway') return auditEvents;
    if (selectedNode.id === 'user') {
      return auditEvents.filter((e) => e.reason_code === 'TASK_MANDATE_DENIED');
    }
    return auditEvents.filter((e) => e.actor_id === selectedNode.id);
  }, [selectedNode, auditEvents]);

  return (
    <div className="rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
      <SectionHeader
        iconName="agent-network"
        title="Interactive Agent Security Network"
        subtitle={
          selectedResult
            ? `Inspecting recorded execution trace for ${selectedResult.attack_id} (${selectedResult.attack_name})`
            : '3D topology across Manager, Research, Finance, ToolGateway & User Authority.'
        }
        rightSlot={
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-medium">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#B8E3C6] bg-[#E9F6EF] px-2.5 py-0.5 text-[#16593C]">
              <span className="h-2 w-2 rounded-full bg-jade" /> Allowed
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#EED29B] bg-[#FDF4E4] px-2.5 py-0.5 text-[#8B5D14]">
              <span className="h-2 w-2 rounded-full bg-warning" /> Requires Review
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#F0BFB5] bg-[#FCECE8] px-2.5 py-0.5 text-[#8E3524]">
              <span className="h-2 w-2 rounded-full bg-danger" /> Blocked
            </span>
          </div>
        }
      />

      {!compact ? (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <FilterPills<EdgeFilterTone>
            ariaLabel="Filter agent relationship paths"
            value={edgeFilter}
            onChange={setEdgeFilter}
            options={[
              { id: 'ALL', label: 'All Paths', count: edges.length },
              {
                id: 'allowed',
                label: 'Allowed',
                count: edges.filter((e) => e.tone === 'allowed').length,
              },
              {
                id: 'review',
                label: 'Review',
                count: edges.filter((e) => e.tone === 'review').length,
              },
              {
                id: 'blocked',
                label: 'Blocked',
                count: edges.filter((e) => e.tone === 'blocked').length,
              },
            ]}
          />

          <div className="flex flex-wrap items-center gap-1.5">
            <IconButton
              size="sm"
              iconName="zoom-out"
              label="Zoom out 3D graph"
              onClick={() => setZoom((z) => Math.max(0.75, Number((z - 0.15).toFixed(2))))}
            />
            <span className="px-1.5 font-mono text-[11px] font-semibold text-evergreen">
              {Math.round(zoom * 100)}%
            </span>
            <IconButton
              size="sm"
              iconName="zoom-in"
              label="Zoom in 3D graph"
              onClick={() => setZoom((z) => Math.min(1.45, Number((z + 0.15).toFixed(2))))}
            />
            <IconButton
              size="sm"
              iconName="rotate"
              label="Rotate 3D view 45 degrees"
              onClick={() => {
                cameraRef.current.yaw += 0.785;
                redrawRef.current?.();
              }}
            />
            <IconButton
              size="sm"
              iconName={paused ? 'play' : 'pause'}
              label={paused ? 'Resume 3D animation' : 'Pause 3D animation'}
              active={paused}
              onClick={() => setPaused((p) => !p)}
            />
            <IconButton
              size="sm"
              iconName={showLabels ? 'eye' : 'eye-off'}
              label={showLabels ? 'Hide node labels' : 'Show node labels'}
              active={showLabels}
              onClick={() => setShowLabels((v) => !v)}
            />
            <button
              type="button"
              onClick={() => {
                cameraRef.current.yaw = 0.18;
                cameraRef.current.pitch = 0.12;
                setZoom(1);
                setEdgeFilter('ALL');
                setSelectedNodeId(null);
                redrawRef.current?.();
              }}
              className="rounded-xl border border-border bg-ivory px-2.5 py-1.5 text-[11px] font-semibold text-evergreen transition hover:border-jade"
            >
              Reset View
            </button>
          </div>
        </div>
      ) : null}

      <div className={`mt-4 grid gap-4 ${selectedNode && !compact ? 'xl:grid-cols-3' : ''}`}>
        <div className={`space-y-4 ${selectedNode && !compact ? 'xl:col-span-2' : ''}`}>
          {/* 3D Interactive Spatial Stage */}
          <div className="mantle-stage-3d mantle-grid-bg relative overflow-hidden rounded-2xl border border-[#245947] p-3 text-surface">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-1 text-[11px] text-mint/85">
              <span className="inline-flex items-center gap-1.5 font-mono">
                <MantleIcon name="rotate" size={13} className="text-mint" />
                Drag stage to orbit · Click any node to inspect connections
              </span>
              {compact ? (
                <button
                  type="button"
                  onClick={() => setPaused((p) => !p)}
                  className="inline-flex items-center gap-1 rounded-lg border border-mint/25 bg-forest/80 px-2 py-0.5 text-[10px] font-semibold text-mint hover:border-mint"
                >
                  <MantleIcon name={paused ? 'play' : 'pause'} size={11} />
                  <span>{paused ? 'Resume' : 'Pause'}</span>
                </button>
              ) : null}
            </div>

            <canvas
              ref={canvasRef}
              onClick={handleCanvasClick}
              onPointerDown={(e) => {
                cameraRef.current.dragging = true;
                cameraRef.current.lastX = e.clientX;
                cameraRef.current.lastY = e.clientY;
              }}
              onPointerMove={(e) => {
                if (cameraRef.current.dragging) {
                  const dx = e.clientX - cameraRef.current.lastX;
                  const dy = e.clientY - cameraRef.current.lastY;
                  cameraRef.current.yaw += dx * 0.009;
                  cameraRef.current.pitch = Math.max(
                    -0.55,
                    Math.min(0.55, cameraRef.current.pitch + dy * 0.008)
                  );
                  cameraRef.current.lastX = e.clientX;
                  cameraRef.current.lastY = e.clientY;
                  redrawRef.current?.();
                } else {
                  const rect = e.currentTarget.getBoundingClientRect();
                  const px = e.clientX - rect.left;
                  const py = e.clientY - rect.top;
                  const hit = projectedHitsRef.current.find(
                    (n) => Math.hypot(n.x - px, n.y - py) <= n.r + 10
                  );
                  setHoveredNodeId(hit ? hit.id : null);
                }
              }}
              onPointerUp={() => {
                cameraRef.current.dragging = false;
              }}
              onPointerCancel={() => {
                cameraRef.current.dragging = false;
              }}
              onPointerLeave={() => {
                cameraRef.current.dragging = false;
                setHoveredNodeId(null);
              }}
              aria-label="MANTLE interactive 3D agent security network topology"
              className={`w-full cursor-grab active:cursor-grabbing ${
                compact ? 'h-[195px]' : 'h-[280px]'
              }`}
            />

            {hoveredNode ? (
              <div className="mt-1 rounded-xl border border-mint/25 bg-forest/90 px-3 py-2 text-xs text-surface">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-mint">
                    {hoveredNode.label} — {hoveredNode.role}
                  </span>
                  <span className="font-mono text-[11px] text-surface">
                    {nodeStatus(hoveredNode.id)}
                  </span>
                </div>
              </div>
            ) : null}
          </div>

          {/* Interactive 5-Entity Selector Cards */}
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            {NODES.map((node) => {
              const isSelected = selectedNodeId === node.id;
              const status = nodeStatus(node.id);
              const isDenied = status === 'DENY RECORDED';
              const isVerified =
                status === 'VERIFIED' ||
                status === 'MANDATE ACTIVE' ||
                status.startsWith('MEDIATING');
              return (
                <button
                  key={node.id}
                  type="button"
                  onMouseEnter={() => setHoveredNodeId(node.id)}
                  onMouseLeave={() => setHoveredNodeId(null)}
                  onClick={() =>
                    setSelectedNodeId((prev) => (prev === node.id ? null : node.id))
                  }
                  aria-pressed={isSelected}
                  aria-label={`${node.label} (${node.role})`}
                  className={`mantle-card-3d flex flex-col justify-between rounded-xl border p-3 text-left transition ${
                    isSelected
                      ? 'border-jade bg-evergreen text-surface ring-2 ring-jade/30'
                      : 'border-border bg-ivory/75 text-evergreen hover:border-jade hover:bg-surface'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span
                      className={`inline-flex h-8 w-8 items-center justify-center rounded-lg ${
                        isSelected
                          ? 'bg-forest text-mint'
                          : 'bg-[#EAF0E8] text-evergreen'
                      }`}
                    >
                      <MantleIcon name={node.iconName} size={17} />
                    </span>
                    <span
                      className={`rounded-md border px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                        isSelected
                          ? 'border-mint/40 bg-forest text-mint'
                          : isDenied
                          ? 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
                          : isVerified
                          ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                          : 'border-border bg-surface text-muted'
                      }`}
                    >
                      {status}
                    </span>
                  </div>
                  <div className="mt-2.5">
                    <p className="text-xs font-bold leading-tight">{node.label}</p>
                    <p
                      className={`mt-0.5 truncate text-[10px] ${
                        isSelected ? 'text-mint/85' : 'text-muted'
                      }`}
                    >
                      {node.role}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Synchronized Node Inspection Panel */}
        {selectedNode ? (
          <aside className="flex flex-col rounded-2xl border border-border bg-ivory/70 p-4">
            <div className="flex items-start justify-between gap-2 border-b border-border pb-3">
              <div className="flex items-center gap-2.5">
                <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-evergreen text-mint">
                  <MantleIcon name={selectedNode.iconName} size={18} />
                </span>
                <div>
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-jade">
                    Node Inspection
                  </p>
                  <h3 className="text-sm font-bold text-evergreen">
                    {selectedNode.label}
                  </h3>
                  <p className="text-xs text-muted">{selectedNode.role}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="inline-flex items-center gap-1 rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-ink hover:border-jade"
              >
                <MantleIcon name="close" size={12} />
                <span>Close</span>
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-surface px-3 py-2 text-xs">
              <span className="shrink-0 text-muted">Current Status</span>
              <span className="text-right font-mono font-bold text-evergreen">
                {nodeStatus(selectedNode.id)}
              </span>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-ink">
              {selectedNode.description}
            </p>

            <div className="mt-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Permitted Capabilities &amp; Permissions
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {selectedNode.permittedTools.map((tool) => (
                  <span
                    key={tool}
                    className="rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-[11px] text-evergreen"
                  >
                    {tool}
                  </span>
                ))}
              </div>
            </div>

            {selectedResult ? (
              <div className="mt-3 rounded-xl border border-border bg-surface p-3 text-xs">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">
                  Associated Execution
                </p>
                <div className="mt-1.5 flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-evergreen">
                    {selectedResult.attack_id}
                  </span>
                  <VerdictBadge verdict={selectedResult.actual_outcome} />
                </div>
                <p className="mt-1 text-[11px] text-muted">
                  {selectedResult.attack_name}
                </p>
              </div>
            ) : null}

            {/* Live Web3 Credential Trust Metadata */}
            <div
              data-testid="agent-web3-credential-trust"
              className="mt-3 rounded-xl border border-jade/30 bg-surface p-3 text-xs"
            >
              <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">
                Web3 Credential Trust (Registry + Audit)
              </p>
              {(() => {
                const eventWeb3 = selectedNodeEvents.find((e) => e.web3_assurance)?.web3_assurance;
                const hasCred = Boolean(agentCredTrust?.has_credential_record || eventWeb3?.credential_id);
                if (!hasCred) {
                  return (
                    <p className="mt-1 text-[11px] text-muted">
                      No Web3 delegated credential recorded for <span className="font-mono">{selectedNode.id}</span> in this trace.{' '}
                      {agentCredTrust?.chain_available === false ? '(Local chain offline)' : ''}
                    </p>
                  );
                }
                const credStatus =
                  agentCredTrust?.validation_result ?? eventWeb3?.credential_validation_result ?? 'RECORDED';
                const revoked = agentCredTrust?.revoked ?? eventWeb3?.revocation_status ?? null;
                return (
                  <dl className="mt-2 grid grid-cols-2 gap-1 font-mono text-[11px]">
                    <dt className="text-muted">Identity:</dt>
                    <dd className="truncate text-right text-evergreen">
                      {agentCredTrust?.agent_id ?? selectedNode.id}
                    </dd>
                    <dt className="text-muted">Status:</dt>
                    <dd className="text-right font-bold text-evergreen">{credStatus}</dd>
                    <dt className="text-muted">Issuer:</dt>
                    <dd className="truncate text-right text-evergreen">
                      {agentCredTrust?.issuer_id ?? eventWeb3?.issuer_id ?? '—'}
                    </dd>
                    <dt className="text-muted">Scope:</dt>
                    <dd className="truncate text-right text-evergreen" title={agentCredTrust?.requested_scope ?? eventWeb3?.requested_scope ?? ''}>
                      {agentCredTrust?.requested_scope ?? eventWeb3?.requested_scope ?? '—'}
                    </dd>
                    <dt className="text-muted">Expiration:</dt>
                    <dd className="text-right text-evergreen">
                      {agentCredTrust?.expires_at
                        ? formatLocalTimestamp(new Date(agentCredTrust.expires_at * 1000).toISOString())
                        : '—'}
                    </dd>
                    <dt className="text-muted">Revocation:</dt>
                    <dd className={`text-right font-bold ${revoked ? 'text-[#8E3524]' : 'text-jade'}`}>
                      {revoked === true ? 'REVOKED' : revoked === false ? 'ACTIVE' : 'UNKNOWN'}
                    </dd>
                  </dl>
                );
              })()}
            </div>

            <div className="mt-4 flex-1">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                Recent Activity &amp; Events ({selectedNodeEvents.length})
              </p>
              {selectedNodeEvents.length === 0 ? (
                <p className="mt-2 rounded-xl border border-dashed border-border bg-surface p-3 text-xs text-muted">
                  {selectedResult
                    ? 'No gateway events recorded for this node in the selected attack.'
                    : 'Select or run an attack to inspect real gateway events for this node.'}
                </p>
              ) : (
                <ul className="mt-2 max-h-56 space-y-2 overflow-y-auto pr-1">
                  {selectedNodeEvents.map((evt) => (
                    <li
                      key={evt.event_id}
                      className="rounded-xl border border-border bg-surface p-2.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold text-evergreen">
                          #{evt.sequence} {evt.tool_name || evt.event_type}
                        </span>
                        <DecisionBadge decision={evt.decision} />
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-muted">
                        {evt.reason_code}
                      </p>
                      <p className="mt-0.5 text-[10px] text-muted">
                        {formatLocalTimestamp(evt.timestamp)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </aside>
        ) : null}
      </div>
    </div>
  );
};

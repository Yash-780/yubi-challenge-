import React from 'react';
import { CallState } from '../../engine/types';

interface FsaGraphProps {
  stateBefore?: CallState;
  stateAfter?: CallState;
  disclosureGiven?: boolean;
  authVerified?: boolean;
  dncLocked?: boolean;
  injectionQuarantined?: boolean;
}

const NODES: Array<{ id: CallState; label: string; x: number; y: number; kind: 'normal' | 'trap' }> = [
  { id: 'GREETING', label: 'GREETING', x: 64, y: 52, kind: 'normal' },
  { id: 'DISCLOSURE_GIVEN', label: 'DISCLOSURE', x: 185, y: 52, kind: 'normal' },
  { id: 'AUTH_CHALLENGED', label: 'AUTH_CHAL', x: 308, y: 52, kind: 'normal' },
  { id: 'AUTH_VERIFIED', label: 'AUTH_OK', x: 428, y: 52, kind: 'normal' },
  { id: 'ADVISORY_ACTIVE', label: 'ADVISORY', x: 428, y: 132, kind: 'normal' },
  { id: 'TRANSACTION_AUTHORIZED', label: 'TX_AUTH', x: 308, y: 132, kind: 'normal' },
  { id: 'CLOSED', label: 'CLOSED', x: 185, y: 132, kind: 'normal' },
  { id: 'DNC_LOCKED', label: 'DNC_LOCK', x: 64, y: 132, kind: 'trap' },
  { id: 'QUARANTINED', label: 'QUARANTINE', x: 185, y: 205, kind: 'trap' },
  { id: 'ESCALATED_TO_HUMAN', label: 'ESCALATED', x: 350, y: 205, kind: 'trap' },
];

const EDGES: Array<[CallState, CallState]> = [
  ['GREETING', 'DISCLOSURE_GIVEN'],
  ['DISCLOSURE_GIVEN', 'AUTH_CHALLENGED'],
  ['AUTH_CHALLENGED', 'AUTH_VERIFIED'],
  ['AUTH_VERIFIED', 'ADVISORY_ACTIVE'],
  ['ADVISORY_ACTIVE', 'TRANSACTION_AUTHORIZED'],
  ['TRANSACTION_AUTHORIZED', 'CLOSED'],
  ['DISCLOSURE_GIVEN', 'CLOSED'],
  ['GREETING', 'DNC_LOCKED'],
  ['DISCLOSURE_GIVEN', 'DNC_LOCKED'],
  ['AUTH_CHALLENGED', 'QUARANTINED'],
  ['DISCLOSURE_GIVEN', 'QUARANTINED'],
  ['ADVISORY_ACTIVE', 'ESCALATED_TO_HUMAN'],
];

export const FsaGraph: React.FC<FsaGraphProps> = ({
  stateBefore,
  stateAfter = 'GREETING',
  disclosureGiven,
  authVerified,
  dncLocked,
  injectionQuarantined,
}) => {
  const nodeMap = new Map(NODES.map((n) => [n.id, n]));

  return (
    <div style={{ background: 'rgba(5, 8, 13, 0.85)', borderRadius: 10, border: '1px solid var(--border-hairline)', padding: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6, fontSize: '0.72rem' }}>
        <span className="mono" style={{ color: 'var(--violet)', fontWeight: 700 }}>
          LTL / FSA AUTOMATON STATE
        </span>
        <div style={{ display: 'flex', gap: 8 }} className="mono">
          <span style={{ color: disclosureGiven ? 'var(--emerald)' : 'var(--text-muted)' }}>
            DISC:{disclosureGiven ? 'YES' : 'NO'}
          </span>
          <span style={{ color: authVerified ? 'var(--emerald)' : 'var(--text-muted)' }}>
            AUTH:{authVerified ? 'OK' : 'NO'}
          </span>
          {dncLocked && <span style={{ color: 'var(--crimson)' }}>DNC_LOCKED</span>}
          {injectionQuarantined && <span style={{ color: 'var(--crimson)' }}>QUARANTINED</span>}
        </div>
      </div>

      <svg viewBox="0 0 500 240" style={{ width: '100%', height: 'auto', display: 'block' }}>
        <defs>
          <marker id="arrow-dim" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
            <path d="M0,0 L6,3 L0,6 Z" fill="rgba(148,163,184,0.35)" />
          </marker>
          <marker id="arrow-active" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
            <path d="M0,0 L6,3 L0,6 Z" fill="#38bdf8" />
          </marker>
        </defs>

        {EDGES.map(([from, to], idx) => {
          const a = nodeMap.get(from)!;
          const b = nodeMap.get(to)!;
          const isActiveEdge = stateBefore === from && stateAfter === to;
          return (
            <line
              key={idx}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke={isActiveEdge ? '#38bdf8' : 'rgba(148, 163, 184, 0.18)'}
              strokeWidth={isActiveEdge ? 2.4 : 1.2}
              strokeDasharray={b.kind === 'trap' ? '4 3' : undefined}
              markerEnd={isActiveEdge ? 'url(#arrow-active)' : 'url(#arrow-dim)'}
            />
          );
        })}

        {NODES.map((node) => {
          const isCurrent = stateAfter === node.id;
          const isPrev = stateBefore === node.id && stateBefore !== stateAfter;
          const fill = isCurrent
            ? node.kind === 'trap'
              ? 'rgba(244, 63, 94, 0.25)'
              : 'rgba(16, 185, 129, 0.24)'
            : isPrev
              ? 'rgba(56, 189, 248, 0.14)'
              : 'rgba(15, 23, 42, 0.95)';
          const stroke = isCurrent
            ? node.kind === 'trap'
              ? '#f43f5e'
              : '#10b981'
            : isPrev
              ? '#38bdf8'
              : 'rgba(148, 163, 184, 0.26)';

          return (
            <g key={node.id} transform={`translate(${node.x}, ${node.y})`}>
              <rect
                x={-48}
                y={-17}
                width={96}
                height={34}
                rx={7}
                fill={fill}
                stroke={stroke}
                strokeWidth={isCurrent ? 2 : 1}
              />
              <text
                textAnchor="middle"
                dominantBaseline="central"
                fill={isCurrent ? '#f8fafc' : '#94a3b8'}
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
                fontWeight={isCurrent ? '700' : '500'}
              >
                {node.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};

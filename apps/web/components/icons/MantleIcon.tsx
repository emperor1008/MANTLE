import React from 'react';

export type MantleIconName =
  | 'dashboard'
  | 'brain'
  | 'agent-network'
  | 'research'
  | 'finance'
  | 'manager'
  | 'shield'
  | 'attack'
  | 'findings'
  | 'evidence'
  | 'fingerprint'
  | 'verification'
  | 'history'
  | 'regression'
  | 'settings'
  | 'search'
  | 'notifications'
  | 'allowed'
  | 'blocked'
  | 'warning'
  | 'user-authority'
  | 'tool-gateway'
  | 'export'
  | 'copy'
  | 'refresh'
  | 'navigation'
  | 'targets'
  | 'assessments'
  | 'approvals'
  | 'admin'
  | 'chevron-left'
  | 'chevron-right'
  | 'lock'
  | 'play'
  | 'pause'
  | 'zoom-in'
  | 'zoom-out'
  | 'rotate'
  | 'filter'
  | 'eye'
  | 'eye-off'
  | 'close'
  | 'plus'
  | 'check'
  | 'timeline'
  | 'terminal'
  | 'database';

export interface MantleIconSpec {
  name: MantleIconName;
  label: string;
  category: 'Core' | 'Agents' | 'Security' | 'Investigation' | 'Controls';
}

export const MANTLE_ICON_CATALOG: MantleIconSpec[] = [
  { name: 'dashboard', label: 'Dashboard', category: 'Core' },
  { name: 'brain', label: 'AI Neural Core', category: 'Core' },
  { name: 'agent-network', label: 'Agent Network', category: 'Agents' },
  { name: 'manager', label: 'Manager Agent', category: 'Agents' },
  { name: 'research', label: 'Research Agent', category: 'Agents' },
  { name: 'finance', label: 'Finance Agent', category: 'Agents' },
  { name: 'tool-gateway', label: 'Tool Gateway', category: 'Agents' },
  { name: 'user-authority', label: 'User Authority', category: 'Agents' },
  { name: 'shield', label: 'Security Shield', category: 'Security' },
  { name: 'attack', label: 'Attack Testing', category: 'Security' },
  { name: 'findings', label: 'Findings', category: 'Security' },
  { name: 'allowed', label: 'Allowed', category: 'Security' },
  { name: 'blocked', label: 'Blocked', category: 'Security' },
  { name: 'warning', label: 'Warning', category: 'Security' },
  { name: 'evidence', label: 'Evidence', category: 'Investigation' },
  { name: 'fingerprint', label: 'Fingerprint', category: 'Investigation' },
  { name: 'verification', label: 'Verification', category: 'Investigation' },
  { name: 'history', label: 'Execution History', category: 'Investigation' },
  { name: 'regression', label: 'Regression', category: 'Investigation' },
  { name: 'targets', label: 'MCP Targets', category: 'Security' },
  { name: 'assessments', label: 'Assessments', category: 'Investigation' },
  { name: 'approvals', label: 'Approvals Inbox', category: 'Controls' },
  { name: 'admin', label: 'Admin & Audit', category: 'Controls' },
  { name: 'settings', label: 'Settings', category: 'Controls' },
  { name: 'search', label: 'Search', category: 'Controls' },
  { name: 'notifications', label: 'Notifications', category: 'Controls' },
  { name: 'export', label: 'Export', category: 'Controls' },
  { name: 'copy', label: 'Copy', category: 'Controls' },
  { name: 'refresh', label: 'Refresh', category: 'Controls' },
  { name: 'navigation', label: 'Navigation', category: 'Controls' },
  { name: 'chevron-left', label: 'Collapse', category: 'Controls' },
  { name: 'chevron-right', label: 'Expand', category: 'Controls' },
  { name: 'lock', label: 'Authentication', category: 'Controls' },
  { name: 'play', label: 'Run / Resume', category: 'Controls' },
  { name: 'pause', label: 'Pause', category: 'Controls' },
  { name: 'zoom-in', label: 'Zoom In', category: 'Controls' },
  { name: 'zoom-out', label: 'Zoom Out', category: 'Controls' },
  { name: 'rotate', label: 'Rotate 3D', category: 'Controls' },
  { name: 'filter', label: 'Filter', category: 'Controls' },
  { name: 'eye', label: 'Show Labels', category: 'Controls' },
  { name: 'eye-off', label: 'Hide Labels', category: 'Controls' },
  { name: 'close', label: 'Close', category: 'Controls' },
  { name: 'plus', label: 'Create New', category: 'Controls' },
  { name: 'check', label: 'Confirm Pass', category: 'Security' },
  { name: 'timeline', label: 'Execution Timeline', category: 'Investigation' },
  { name: 'terminal', label: 'Sandbox Terminal', category: 'Core' },
  { name: 'database', label: 'Local Knowledge DB', category: 'Core' },
];

interface MantleIconProps {
  name: MantleIconName;
  size?: number;
  className?: string;
  strokeWidth?: number;
  title?: string;
}

function renderDoodlePaths(name: MantleIconName, sw: number): React.ReactNode {
  const thin = Math.max(1.25, sw - 0.35);

  switch (name) {
    case 'dashboard':
      return (
        <>
          <path d="M3.8 4.4C6.1 4.1 8.4 4.2 10.3 4.4C10.5 6.8 10.4 8.7 10.2 10.5C8 10.7 5.7 10.6 3.7 10.4C3.5 8.2 3.6 6.2 3.8 4.4Z" />
          <path d="M13.6 4.2C15.9 4.3 18.2 4.1 20.1 4.5C20.3 6.2 20.2 7.8 20.0 9.1C17.8 9.3 15.6 9.2 13.5 9.0C13.3 7.3 13.4 5.7 13.6 4.2Z" />
          <path d="M13.7 12.6C16.2 12.4 18.4 12.5 20.2 12.8C20.4 15.4 20.2 17.9 19.9 19.8C17.6 20.0 15.4 19.9 13.5 19.7C13.3 17.3 13.4 14.8 13.7 12.6Z" />
          <path d="M3.9 13.7C6.2 13.5 8.5 13.6 10.4 13.9C10.5 16.0 10.4 18.0 10.1 19.8C8.0 20.0 5.8 19.9 3.7 19.6C3.6 17.5 3.7 15.6 3.9 13.7Z" />
          <path d="M5.4 7.4L8.3 7.3" strokeWidth={thin} />
        </>
      );

    case 'brain':
      return (
        <>
          <path d="M11.8 5.2C9.4 4.2 6.8 5.1 6.1 7.3C4.4 7.8 3.6 9.6 4.3 11.4C3.4 13.0 4.0 15.2 5.9 16.1C6.2 18.1 8.2 19.4 10.4 18.9C11.1 18.7 11.6 18.1 11.9 17.4" />
          <path d="M12.2 5.2C14.7 4.2 17.3 5.2 18.0 7.4C19.7 7.9 20.4 9.7 19.7 11.5C20.6 13.2 19.9 15.3 18.0 16.2C17.7 18.2 15.7 19.4 13.5 18.8C12.8 18.6 12.3 18.0 12.0 17.3" />
          <path d="M12 5.4C12.2 9.4 11.8 13.6 12 17.6" strokeWidth={thin} />
          <path d="M7.6 9.3C9.0 9.6 9.8 10.5 10.0 11.6" strokeWidth={thin} />
          <path d="M16.4 9.4C15.0 9.8 14.3 10.6 14.1 11.8" strokeWidth={thin} />
          <circle cx="8.4" cy="14.2" r="1.1" strokeWidth={thin} />
          <circle cx="15.7" cy="14.1" r="1.1" strokeWidth={thin} />
        </>
      );

    case 'agent-network':
      return (
        <>
          <circle cx="12" cy="5.2" r="2.3" />
          <circle cx="5.4" cy="17.8" r="2.3" />
          <circle cx="18.6" cy="17.5" r="2.3" />
          <path d="M10.7 7.3C9.2 10.1 7.9 12.8 6.5 15.6" />
          <path d="M13.4 7.2C14.9 9.9 16.3 12.6 17.6 15.3" />
          <path d="M7.9 17.9C10.5 17.5 13.5 17.6 16.1 17.7" />
          <circle cx="12" cy="13.2" r="1.1" strokeWidth={thin} />
        </>
      );

    case 'manager':
      return (
        <>
          <path d="M4.6 8.6L7.4 5.2L12.1 7.6L16.7 5.1L19.4 8.7L18.1 14.8C14.1 15.3 9.9 15.3 5.9 14.8L4.6 8.6Z" />
          <path d="M6.4 18.4C10.0 18.0 14.1 18.0 17.7 18.4" />
          <circle cx="12" cy="11.4" r="1.4" strokeWidth={thin} />
        </>
      );

    case 'research':
      return (
        <>
          <circle cx="10.4" cy="10.3" r="5.6" />
          <path d="M14.7 14.5C16.5 16.4 18.2 18.1 19.9 19.8" />
          <path d="M8.1 9.6C9.2 8.7 10.9 8.7 12.2 9.4" strokeWidth={thin} />
          <path d="M7.9 11.7C9.3 11.5 11.0 11.6 12.5 11.8" strokeWidth={thin} />
        </>
      );

    case 'finance':
      return (
        <>
          <path d="M4.3 7.2C8.9 6.8 15.1 6.9 19.7 7.3C19.9 11.1 19.8 14.5 19.5 17.8C14.8 18.1 9.1 18.0 4.4 17.7C4.1 14.4 4.1 10.8 4.3 7.2Z" />
          <path d="M12.2 9.4V15.6" strokeWidth={thin} />
          <path d="M14.2 10.6C13.3 9.9 10.9 9.9 10.4 11.1C9.9 12.3 14.1 12.3 13.8 13.7C13.5 15.0 10.9 15.0 10.0 14.3" strokeWidth={thin} />
        </>
      );

    case 'shield':
      return (
        <>
          <path d="M12.0 3.4C15.1 4.8 17.6 5.6 19.6 6.2C19.7 10.9 18.5 16.9 12.1 20.6C5.6 17.0 4.3 11.0 4.4 6.2C6.6 5.6 9.1 4.7 12.0 3.4Z" />
          <path d="M9.1 12.1L11.2 14.3L15.4 9.7" />
        </>
      );

    case 'attack':
      return (
        <>
          <path d="M13.3 3.4L6.8 12.2L11.7 12.4L10.4 20.5L17.4 11.4L12.4 11.2L13.3 3.4Z" />
          <path d="M4.4 6.2L6.3 7.4" strokeWidth={thin} />
          <path d="M18.1 16.8L19.8 17.9" strokeWidth={thin} />
        </>
      );

    case 'findings':
      return (
        <>
          <path d="M6.4 4.2L6.2 20.1" />
          <path d="M6.4 5.2C9.6 4.7 12.6 6.7 17.9 5.5C17.6 8.2 17.6 10.7 17.9 13.2C13.1 14.1 9.7 12.2 6.4 12.8" />
          <path d="M9.6 8.9C11.2 8.7 13.1 9.2 14.6 8.8" strokeWidth={thin} />
        </>
      );

    case 'evidence':
      return (
        <>
          <path d="M4.3 6.2C6.4 6.0 8.1 6.1 9.6 6.2L11.3 8.1C14.2 8.0 17.1 8.1 19.7 8.4C19.9 11.9 19.8 15.5 19.5 18.6C14.7 18.9 9.2 18.8 4.4 18.5C4.1 14.4 4.1 10.2 4.3 6.2Z" />
          <path d="M8.6 13.2L11.0 15.1L15.6 11.4" strokeWidth={thin} />
        </>
      );

    case 'fingerprint':
      return (
        <>
          <path d="M6.2 15.4C5.4 11.6 7.0 6.8 11.8 5.9C16.5 5.1 18.8 9.2 18.1 13.8" />
          <path d="M8.4 17.4C7.9 13.5 8.5 8.9 12.1 8.3C15.4 7.8 16.0 11.6 15.4 15.7" />
          <path d="M10.9 18.9C10.7 15.6 10.9 11.4 12.3 10.9C13.6 10.5 13.4 14.3 13.0 17.8" strokeWidth={thin} />
        </>
      );

    case 'verification':
      return (
        <>
          <path d="M12.0 3.7L14.6 5.2L17.6 5.3L18.7 8.1L20.4 10.6L19.1 13.4L19.2 16.4L16.5 17.7L14.2 19.7L11.3 18.9L8.4 19.6L6.6 17.2L4.2 15.4L4.8 12.5L3.8 9.6L5.9 7.5L7.1 4.8L10.1 4.9L12.0 3.7Z" />
          <path d="M9.0 12.0L11.2 14.2L15.3 9.8" />
        </>
      );

    case 'history':
      return (
        <>
          <path d="M5.2 8.7C6.8 5.4 10.6 3.9 14.1 4.9C17.8 5.9 20.0 9.6 19.2 13.5C18.4 17.4 14.7 19.9 10.8 19.3C7.4 18.8 4.9 16.1 4.6 12.8" />
          <path d="M4.6 5.5L5.0 9.0L8.4 8.5" />
          <path d="M12.1 8.2V12.4L14.9 14.0" strokeWidth={thin} />
        </>
      );

    case 'regression':
      return (
        <>
          <path d="M5.4 10.8C6.0 7.1 9.1 4.6 12.9 4.9C15.3 5.1 17.4 6.5 18.5 8.5" />
          <path d="M18.6 13.3C17.9 17.0 14.7 19.4 11.0 19.0C8.6 18.7 6.5 17.3 5.5 15.3" />
          <path d="M18.9 5.3L18.8 8.8L15.4 8.4" />
          <path d="M5.1 18.6L5.3 15.1L8.7 15.5" />
          <path d="M9.6 12.2L11.3 13.9L14.6 10.3" strokeWidth={thin} />
        </>
      );

    case 'settings':
      return (
        <>
          <circle cx="12" cy="12" r="3.1" />
          <path d="M12.0 3.8L13.3 5.7L15.6 5.2L16.1 7.4L18.4 8.2L17.9 10.5L19.9 12.0L18.1 13.6L18.6 15.9L16.3 16.5L15.7 18.8L13.4 18.3L12.0 20.2L10.5 18.3L8.2 18.7L7.6 16.4L5.3 15.8L5.9 13.5L4.1 12.0L5.9 10.4L5.5 8.1L7.8 7.5L8.4 5.2L10.7 5.7L12.0 3.8Z" />
        </>
      );

    case 'search':
      return (
        <>
          <circle cx="10.7" cy="10.7" r="6.1" />
          <path d="M15.4 15.3C17.1 17.1 18.5 18.5 20.1 20.0" />
          <path d="M7.6 9.0C8.1 7.9 9.1 7.2 10.3 7.1" strokeWidth={thin} />
        </>
      );

    case 'notifications':
      return (
        <>
          <path d="M6.4 15.9C6.6 12.1 6.7 8.7 8.4 6.7C9.6 5.4 11.1 4.9 12.1 4.9C13.1 4.9 14.5 5.4 15.7 6.8C17.3 8.8 17.4 12.1 17.6 15.9C14.1 16.3 9.9 16.3 6.4 15.9Z" />
          <path d="M4.6 16.1C9.5 16.5 14.6 16.4 19.4 16.0" />
          <path d="M10.1 18.2C10.8 19.6 13.2 19.6 13.9 18.2" />
          <path d="M12.0 3.5V4.8" />
        </>
      );

    case 'allowed':
      return (
        <>
          <circle cx="12" cy="12" r="8.2" />
          <path d="M8.4 12.3L10.9 14.8L15.9 9.3" />
        </>
      );

    case 'blocked':
      return (
        <>
          <path d="M8.3 4.2H15.7L19.8 8.3V15.7L15.7 19.8H8.3L4.2 15.7V8.3L8.3 4.2Z" />
          <path d="M8.1 8.2L15.9 15.8" />
          <path d="M15.8 8.1L8.2 15.9" strokeWidth={thin} />
        </>
      );

    case 'warning':
      return (
        <>
          <path d="M12.0 4.3C14.7 8.9 17.5 14.0 20.1 18.6C14.8 19.0 9.3 19.0 3.9 18.6C6.5 13.9 9.2 8.9 12.0 4.3Z" />
          <path d="M12.0 9.6V13.6" />
          <circle cx="12" cy="16.2" r="0.6" fill="currentColor" stroke="none" />
        </>
      );

    case 'user-authority':
      return (
        <>
          <circle cx="12" cy="8.1" r="3.2" />
          <path d="M5.6 19.4C6.4 15.6 8.8 13.8 12.0 13.8C15.2 13.8 17.6 15.7 18.4 19.4" />
          <path d="M9.0 4.2L10.4 2.9L12.0 4.1L13.6 2.9L15.0 4.2" strokeWidth={thin} />
        </>
      );

    case 'tool-gateway':
      return (
        <>
          <path d="M5.1 19.5V10.6C5.1 6.7 8.1 4.1 12.0 4.1C15.9 4.1 18.9 6.7 18.9 10.6V19.5" />
          <path d="M3.6 19.5H20.4" />
          <circle cx="12" cy="11.2" r="2.1" />
          <path d="M12.0 13.3V16.4" />
        </>
      );

    case 'export':
      return (
        <>
          <path d="M12.0 15.1V4.6" />
          <path d="M8.1 8.3L12.0 4.4L15.9 8.3" />
          <path d="M4.6 14.4V18.7C9.4 19.1 14.6 19.1 19.4 18.7V14.4" />
        </>
      );

    case 'copy':
      return (
        <>
          <path d="M8.6 8.2C11.9 7.9 15.3 8.0 18.6 8.2C18.8 12.1 18.7 15.9 18.4 19.7C15.1 19.9 11.8 19.8 8.5 19.6C8.3 15.8 8.4 12.0 8.6 8.2Z" />
          <path d="M5.4 15.6C5.2 11.8 5.2 8.1 5.4 4.3C8.7 4.1 12.1 4.1 15.4 4.3" />
        </>
      );

    case 'refresh':
      return (
        <>
          <path d="M19.1 10.7C18.3 6.9 14.8 4.4 11.0 4.8C7.4 5.1 4.7 8.1 4.8 11.8" />
          <path d="M5.0 13.6C6.0 17.3 9.5 19.6 13.3 19.1C16.8 18.6 19.3 15.6 19.2 12.0" />
          <path d="M16.1 11.1L19.3 11.3L19.6 8.0" />
          <path d="M8.0 13.2L4.8 13.1L4.6 16.4" />
        </>
      );

    case 'navigation':
      return (
        <>
          <path d="M4.2 6.8C9.3 6.5 14.7 6.6 19.8 6.9" />
          <path d="M4.4 12.1C9.5 11.9 14.5 12.0 19.6 12.2" />
          <path d="M4.3 17.4C8.4 17.2 12.5 17.3 16.7 17.5" />
        </>
      );

    case 'targets':
      return (
        <>
          <path d="M4.4 4.9C9.5 4.6 14.6 4.7 19.6 5.0C19.8 7.0 19.7 8.9 19.5 10.6C14.5 10.8 9.5 10.7 4.4 10.5C4.2 8.6 4.3 6.7 4.4 4.9Z" />
          <path d="M4.5 13.5C9.5 13.3 14.6 13.4 19.6 13.6C19.8 15.6 19.7 17.5 19.5 19.2C14.5 19.4 9.5 19.3 4.4 19.1C4.2 17.2 4.3 15.3 4.5 13.5Z" />
          <circle cx="7.6" cy="7.7" r="0.8" fill="currentColor" stroke="none" />
          <circle cx="7.6" cy="16.3" r="0.8" fill="currentColor" stroke="none" />
        </>
      );

    case 'assessments':
      return (
        <>
          <path d="M8.6 4.1H15.4L15.7 6.6H8.3L8.6 4.1Z" />
          <path d="M6.4 5.8C5.4 5.9 4.8 6.5 4.7 7.6V19.2C9.5 19.6 14.5 19.6 19.3 19.2V7.6C19.2 6.5 18.6 5.9 17.6 5.8" />
          <path d="M8.2 11.4H15.8" strokeWidth={thin} />
          <path d="M8.2 14.9H13.4" strokeWidth={thin} />
        </>
      );

    case 'approvals':
      return (
        <>
          <path d="M4.8 4.8C9.6 4.5 14.4 4.6 19.2 4.9C19.4 9.6 19.3 14.4 19.0 19.1C14.3 19.4 9.5 19.3 4.8 19.0C4.5 14.3 4.6 9.5 4.8 4.8Z" />
          <path d="M8.2 12.1L10.8 14.7L16.0 9.1" />
        </>
      );

    case 'admin':
      return (
        <>
          <circle cx="9.2" cy="8.2" r="2.9" />
          <path d="M4.2 18.6C4.9 15.4 6.8 13.8 9.2 13.8C11.6 13.8 13.5 15.4 14.2 18.6" />
          <path d="M17.3 9.4V15.4" />
          <path d="M14.4 12.4H20.2" />
        </>
      );

    case 'chevron-left':
      return <path d="M14.8 5.4L8.2 12.0L14.8 18.6" />;

    case 'chevron-right':
      return <path d="M9.2 5.4L15.8 12.0L9.2 18.6" />;

    case 'lock':
      return (
        <>
          <path d="M5.4 10.6C9.8 10.3 14.2 10.4 18.6 10.7C18.8 13.8 18.7 16.8 18.4 19.7C14.1 20.0 9.9 19.9 5.5 19.7C5.2 16.6 5.3 13.6 5.4 10.6Z" />
          <path d="M8.1 10.4V7.8C8.1 5.4 9.8 4.0 12.0 4.0C14.2 4.0 15.9 5.4 15.9 7.8V10.4" />
          <circle cx="12" cy="14.9" r="1.1" strokeWidth={thin} />
        </>
      );

    case 'play':
      return (
        <path d="M7.2 5.4C10.9 7.5 14.4 9.6 17.8 11.8C17.9 12.0 17.9 12.2 17.8 12.3C14.3 14.5 10.8 16.6 7.2 18.7C6.8 14.3 6.8 9.8 7.2 5.4Z" />
      );

    case 'pause':
      return (
        <>
          <path d="M7.2 5.2C8.3 5.1 9.4 5.1 10.2 5.3C10.4 9.7 10.3 14.2 10.1 18.6C9.1 18.8 8.0 18.7 7.1 18.5C6.9 14.0 7.0 9.6 7.2 5.2Z" />
          <path d="M13.8 5.2C14.9 5.1 16.0 5.1 16.8 5.3C17.0 9.7 16.9 14.2 16.7 18.6C15.7 18.8 14.6 18.7 13.7 18.5C13.5 14.0 13.6 9.6 13.8 5.2Z" />
        </>
      );

    case 'zoom-in':
      return (
        <>
          <circle cx="10.6" cy="10.6" r="6.0" />
          <path d="M15.1 15.1C16.8 16.8 18.3 18.3 20.0 19.8" />
          <path d="M10.6 8.1V13.1" strokeWidth={thin} />
          <path d="M8.1 10.6H13.1" strokeWidth={thin} />
        </>
      );

    case 'zoom-out':
      return (
        <>
          <circle cx="10.6" cy="10.6" r="6.0" />
          <path d="M15.1 15.1C16.8 16.8 18.3 18.3 20.0 19.8" />
          <path d="M8.1 10.6H13.1" strokeWidth={thin} />
        </>
      );

    case 'rotate':
      return (
        <>
          <path d="M19.3 10.2C18.3 6.5 14.8 4.3 11.0 4.6C7.6 4.9 5.0 7.3 4.4 10.6" />
          <path d="M19.6 6.2L19.4 10.4L15.3 9.7" />
          <path d="M4.7 14.2C5.8 17.7 9.2 19.8 13.0 19.4C16.3 19.1 18.9 16.8 19.5 13.7" strokeWidth={thin} />
        </>
      );

    case 'filter':
      return (
        <path d="M4.2 5.4C9.4 5.1 14.6 5.1 19.8 5.4C17.6 8.3 15.5 10.7 13.8 12.6V18.3L10.2 19.6V12.6C8.5 10.7 6.4 8.3 4.2 5.4Z" />
      );

    case 'eye':
      return (
        <>
          <path d="M3.2 12.0C5.4 8.2 8.5 6.4 12.0 6.4C15.5 6.4 18.6 8.2 20.8 12.0C18.6 15.8 15.5 17.6 12.0 17.6C8.5 17.6 5.4 15.8 3.2 12.0Z" />
          <circle cx="12" cy="12" r="2.7" />
        </>
      );

    case 'eye-off':
      return (
        <>
          <path d="M3.4 12.0C5.6 8.3 8.6 6.5 12.0 6.5C15.4 6.5 18.4 8.3 20.6 12.0C19.3 14.3 17.6 15.9 15.6 16.8" />
          <path d="M4.4 4.5L19.5 19.5" />
          <path d="M9.6 10.0C9.1 10.9 9.2 12.1 9.9 13.0" strokeWidth={thin} />
        </>
      );

    case 'close':
      return (
        <>
          <path d="M6.2 6.2C10.1 10.1 13.9 13.9 17.8 17.8" />
          <path d="M17.8 6.2C13.9 10.1 10.1 13.9 6.2 17.8" />
        </>
      );

    case 'plus':
      return (
        <>
          <path d="M12.0 5.0C12.1 9.7 12.0 14.3 12.0 19.0" />
          <path d="M5.0 12.0C9.7 11.9 14.3 12.0 19.0 12.0" />
        </>
      );

    case 'check':
      return <path d="M5.2 12.5C7.1 14.4 8.8 16.1 10.1 17.6C13.0 13.7 16.0 10.1 19.0 6.8" />;

    case 'timeline':
      return (
        <>
          <path d="M6.0 4.6V19.4" strokeWidth={thin} />
          <circle cx="6.0" cy="6.6" r="1.8" />
          <circle cx="6.0" cy="12.0" r="1.8" />
          <circle cx="6.0" cy="17.4" r="1.8" />
          <path d="M10.4 6.6H19.4" />
          <path d="M10.4 12.0H17.2" />
          <path d="M10.4 17.4H18.4" />
        </>
      );

    case 'terminal':
      return (
        <>
          <path d="M4.0 5.2C9.3 4.9 14.7 4.9 20.0 5.2C20.2 9.8 20.1 14.3 19.8 18.8C14.5 19.1 9.4 19.0 4.1 18.8C3.9 14.2 3.8 9.7 4.0 5.2Z" />
          <path d="M7.6 9.5L10.8 12.1L7.6 14.6" />
          <path d="M12.6 14.7H16.4" strokeWidth={thin} />
        </>
      );

    case 'database':
      return (
        <>
          <ellipse cx="12" cy="6.4" rx="6.8" ry="2.4" />
          <path d="M5.2 6.4V17.4C5.2 18.8 8.2 19.9 12.0 19.9C15.8 19.9 18.8 18.8 18.8 17.4V6.4" />
          <path d="M5.2 11.9C5.2 13.3 8.2 14.4 12.0 14.4C15.8 14.4 18.8 13.3 18.8 11.9" strokeWidth={thin} />
        </>
      );
  }
}

export const MantleIcon: React.FC<MantleIconProps> = ({
  name,
  size = 24,
  className = '',
  strokeWidth = 1.8,
  title,
}) => {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`shrink-0 ${className}`}
      aria-hidden={title ? undefined : true}
      role={title ? 'img' : undefined}
    >
      {title ? <title>{title}</title> : null}
      {renderDoodlePaths(name, strokeWidth)}
    </svg>
  );
};

import React from 'react';
import {
  History,
  Layers,
  Link2,
  Mail,
  QrCode,
  Sliders,
} from 'lucide-react';

export type WorkspaceModuleId =
  | 'link-guard'
  | 'message-email'
  | 'qr-lab'
  | 'batch-triage'
  | 'policy-studio'
  | 'history-intel';

export interface WorkspaceModuleMeta {
  id: WorkspaceModuleId;
  title: string;
  shortLabel: string;
  subtitle: string;
  group: 'inspect' | 'manage';
  icon: React.ReactNode;
}

export const WORKSPACE_MODULES: WorkspaceModuleMeta[] = [
  {
    id: 'link-guard',
    title: 'Link Safety Guard',
    shortLabel: 'Links',
    subtitle: 'Instant URL safety check',
    group: 'inspect',
    icon: <Link2 className="h-4 w-4" />,
  },
  {
    id: 'message-email',
    title: 'Message & EML',
    shortLabel: 'Messages',
    subtitle: 'SMS, Email & SPF/DKIM',
    group: 'inspect',
    icon: <Mail className="h-4 w-4" />,
  },
  {
    id: 'qr-lab',
    title: 'QR Quishing Lab',
    shortLabel: 'QR Lab',
    subtitle: 'Decode QR screenshots',
    group: 'inspect',
    icon: <QrCode className="h-4 w-4" />,
  },
  {
    id: 'batch-triage',
    title: 'Batch Triage',
    shortLabel: 'Batch',
    subtitle: 'Bulk .txt / .csv scan',
    group: 'inspect',
    icon: <Layers className="h-4 w-4" />,
  },
  {
    id: 'policy-studio',
    title: 'Policy & Rules',
    shortLabel: 'Policies',
    subtitle: 'Allowlist, regex & weights',
    group: 'manage',
    icon: <Sliders className="h-4 w-4" />,
  },
  {
    id: 'history-intel',
    title: 'Log & Intel Hub',
    shortLabel: 'Logs',
    subtitle: 'Scans, APIs & extension',
    group: 'manage',
    icon: <History className="h-4 w-4" />,
  },
];

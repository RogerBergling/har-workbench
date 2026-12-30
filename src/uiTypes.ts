export type TabId =
  | 'overview'
  | 'requests'
  | 'waterfall'
  | 'critical'
  | 'diagnostics'
  | 'security'
  | 'simulators'
  | 'protocols'
  | 'identity'
  | 'statistics'
  | 'evidence'
  | 'workspace'
  | 'compare'

export const TAB_ORDER: TabId[] = [
  'overview',
  'requests',
  'waterfall',
  'critical',
  'diagnostics',
  'security',
  'simulators',
  'protocols',
  'identity',
  'statistics',
  'evidence',
  'workspace',
  'compare',
]

export const TAB_LABELS: Record<TabId, string> = {
  overview: 'Overview',
  requests: 'Requests',
  waterfall: 'Waterfall',
  critical: 'Critical path',
  diagnostics: 'Diagnostics',
  security: 'Security',
  simulators: 'Simulators',
  protocols: 'Protocols',
  identity: 'Identity',
  statistics: 'Statistics',
  evidence: 'Evidence',
  workspace: 'Workspace',
  compare: 'Compare',
}

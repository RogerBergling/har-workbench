export type TabId =
  | 'overview'
  | 'requests'
  | 'waterfall'
  | 'diagnostics'
  | 'security'
  | 'statistics'

export const TAB_ORDER: TabId[] = [
  'overview',
  'requests',
  'waterfall',
  'diagnostics',
  'security',
  'statistics',
]

export const TAB_LABELS: Record<TabId, string> = {
  overview: 'Overview',
  requests: 'Requests',
  waterfall: 'Waterfall',
  diagnostics: 'Diagnostics',
  security: 'Security',
  statistics: 'Statistics',
}

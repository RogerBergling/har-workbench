import { useEffect } from 'react'

/**
 * Scrollable table wrappers are created across many views. Native horizontal
 * scrolling is not keyboard reachable unless the region is focusable, so mark
 * every current/future .table-scroll node as an accessible region.
 */
export function useAccessibleScrollRegions(): void {
  useEffect(() => {
    const apply = (): void => {
      for (const element of document.querySelectorAll<HTMLElement>('.table-scroll')) {
        if (!element.hasAttribute('tabindex')) element.tabIndex = 0
        if (!element.hasAttribute('role')) element.setAttribute('role', 'region')
        if (!element.hasAttribute('aria-label')) {
          element.setAttribute('aria-label', 'Scrollable table')
        }
      }
    }
    apply()
    const observer = new MutationObserver(apply)
    observer.observe(document.body, { childList: true, subtree: true })
    return () => observer.disconnect()
  }, [])
}

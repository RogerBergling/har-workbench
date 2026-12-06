import { useCallback, useEffect, useState } from 'react'

export type Theme = 'dark' | 'light'

function currentTheme(): Theme {
  if (typeof document !== 'undefined') {
    const value = document.documentElement.dataset.theme
    if (value === 'light' || value === 'dark') return value
  }
  return 'dark'
}

export function useTheme(): { theme: Theme; toggleTheme: () => void } {
  const [theme, setTheme] = useState<Theme>(currentTheme)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      window.localStorage.setItem('har-workbench.theme', theme)
    } catch {
      // Privacy mode may disable storage; the in-memory theme still works.
    }
  }, [theme])

  const toggleTheme = useCallback(() => {
    setTheme((value) => (value === 'dark' ? 'light' : 'dark'))
  }, [])

  return { theme, toggleTheme }
}

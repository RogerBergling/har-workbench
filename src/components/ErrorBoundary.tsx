import { Component, type ErrorInfo, type ReactNode } from 'react'

interface Props {
  children: ReactNode
}

interface State {
  hasError: boolean
}

export class ErrorBoundary extends Component<Props, State> {
  override state: State = { hasError: false }

  static getDerivedStateFromError(): State {
    return { hasError: true }
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('HAR Workbench render failure', error, info.componentStack)
  }

  override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <main className="fatal-screen">
          <div className="fatal-card">
            <span className="fatal-icon">!</span>
            <h1>The workspace hit an unexpected error</h1>
            <p>
              Your HAR was never uploaded. Reload the page to start clean; the file will need to be opened again.
            </p>
            <button type="button" className="button button-primary" onClick={() => window.location.reload()}>
              Reload HAR Workbench
            </button>
          </div>
        </main>
      )
    }
    return this.props.children
  }
}

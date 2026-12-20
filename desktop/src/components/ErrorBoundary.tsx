import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[ForensicDB Viewer] Uncaught render error:', error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          className="app"
          style={{
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <div
            className="glass-panel"
            style={{
              maxWidth: 560,
              padding: '22px 26px',
              background: 'rgba(240, 249, 255, 0.94)',
              display: 'flex',
              flexDirection: 'column',
              gap: 12,
            }}
          >
            <div style={{ fontWeight: 700, fontSize: 15, color: 'var(--status-danger)' }}>
              界面渲染异常（已自动拦截，原检材不受影响）
            </div>
            <div
              className="mono"
              style={{
                fontSize: 12,
                color: 'var(--text-secondary)',
                wordBreak: 'break-word',
                background: 'rgba(255, 255, 255, 0.7)',
                padding: '8px 10px',
                borderRadius: 8,
              }}
            >
              {this.state.error.message || String(this.state.error)}
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="btn-accent"
                onClick={() => this.setState({ error: null })}
              >
                尝试恢复视图
              </button>
              <button
                type="button"
                className="btn-soft"
                onClick={() => window.location.reload()}
              >
                重新加载窗口
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

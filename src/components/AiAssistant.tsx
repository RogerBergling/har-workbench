import { useEffect, useMemo, useState } from 'react'
import type { HarDocument } from '../lib/har/types'
import type { Analysis } from '../lib/analysis/types'
import type { EvidenceBundle } from '../lib/evidence/types'
import type { EvidenceInsight } from '../lib/evidence/insights'
import { buildAiCase, extractRequestNumbers } from '../lib/ai/context'
import {
  askAi,
  getAiModels,
  getAiStatus,
  loginAi,
  logoutAi,
} from '../lib/ai/client'
import type { AiAnswer, AiCase, AiModel, AiStatus } from '../lib/ai/types'
import { findPasswords, replacePasswords, type PasswordFinding } from '../lib/ai/passwords'
import { findSensitiveValues, redactSensitiveValues, type SensitiveFinding } from '../lib/ai/sensitive'
import { downloadText, reportBaseName } from '../lib/export'
import { formatNumber } from '../lib/format'
import { Badge, Card, SectionHeading } from './ui'
import { Icon } from './Icons'

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message
  return 'AI request failed.'
}

interface PendingAiRequest {
  caseData: AiCase
  question: string
  model: string
  rawEvidence: boolean
}

export function AiAssistant({
  document,
  analysis,
  evidence,
  insights,
}: {
  document: HarDocument
  analysis: Analysis
  evidence: EvidenceBundle | null
  insights: EvidenceInsight[]
}): React.ReactElement | null {
  const [status, setStatus] = useState<AiStatus | null>(null)
  const [statusFailed, setStatusFailed] = useState(false)
  const [sessionEnabled, setSessionEnabled] = useState(false)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [models, setModels] = useState<AiModel[]>([])
  const [model, setModel] = useState('')
  const [question, setQuestion] = useState('')
  const [sendConsent, setSendConsent] = useState(false)
  const [rawConsent, setRawConsent] = useState(false)
  const [answer, setAnswer] = useState<AiAnswer | null>(null)
  const [answerContext, setAnswerContext] = useState<{
    question: string
    rawEvidence: boolean
  } | null>(null)
  const [busy, setBusy] = useState(false)
  const [askingSince, setAskingSince] = useState<number | null>(null)
  const [elapsedSeconds, setElapsedSeconds] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [passwordPrompt, setPasswordPrompt] = useState<PasswordFinding[] | null>(null)
  const [sensitivePrompt, setSensitivePrompt] = useState<SensitiveFinding[] | null>(null)
  const [pendingRequest, setPendingRequest] = useState<PendingAiRequest | null>(null)
  const [passwordNote, setPasswordNote] = useState<string | null>(null)

  useEffect(() => {
    if (askingSince === null) return
    const tick = (): void => {
      setElapsedSeconds(Math.max(0, Math.floor((Date.now() - askingSince) / 1_000)))
    }
    const timer = window.setInterval(tick, 1_000)
    return () => window.clearInterval(timer)
  }, [askingSince])

  useEffect(() => {
    let cancelled = false
    void getAiStatus()
      .then((next) => {
        if (cancelled) return
        setStatus(next)
        if (next.defaultModel) setModel(next.defaultModel)
      })
      .catch(() => {
        if (!cancelled) setStatusFailed(true)
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!status?.authenticated || !sessionEnabled) return
    let cancelled = false
    void getAiModels(status.csrf)
      .then((result) => {
        if (cancelled) return
        setModels(result.models)
        setModel((current) => {
          if (current && result.models.some((candidate) => candidate.id === current)) return current
          return result.defaultModel ?? result.models[0]?.id ?? ''
        })
      })
      .catch((reason: unknown) => {
        if (!cancelled) setError(errorMessage(reason))
      })
    return () => {
      cancelled = true
    }
  }, [status?.authenticated, status?.csrf, sessionEnabled])

  const focusRequests = useMemo(() => extractRequestNumbers(question), [question])
  const caseData = useMemo(
    () => buildAiCase(document, evidence, insights, analysis, rawConsent, focusRequests),
    [document, evidence, insights, analysis, rawConsent, focusRequests],
  )
  const evidenceCount =
    (evidence?.console.length ?? 0) +
    (evidence?.onegate.length ?? 0) +
    (evidence?.netlog?.length ?? 0)
  const securityDetections =
    analysis.security.secrets.severityCounts.critical +
    analysis.security.secrets.severityCounts.warning

  const askSecurityReview = (): void => {
    setQuestion(
      "Review the security findings in the captured report and confirm or challenge them. Start with the app's counts.",
    )
    setPasswordPrompt(null)
    setSensitivePrompt(null)
    setPendingRequest(null)
  }
  const canSend =
    sessionEnabled &&
    Boolean(status?.authenticated) &&
    Boolean(question.trim()) &&
    Boolean(model) &&
    sendConsent &&
    !busy &&
    !passwordPrompt &&
    !sensitivePrompt

  if (statusFailed) return null
  if (!status) return null
  if (!status.enabled) {
    return (
      <Card className="ai-card">
        <SectionHeading
          title="AI assist"
          subtitle="Optional troubleshooting assistant."
          icon="sparkles"
          actions={<Badge tone="neutral">disabled</Badge>}
        />
        <p className="muted small">
          {status.reason ?? 'AI assist is not enabled on this deployment.'}
        </p>
      </Card>
    )
  }

  const login = (): void => {
    if (!status.csrf) return
    setBusy(true)
    setError(null)
    void loginAi(username, password, status.csrf)
      .then((next) => {
        setStatus(next)
        setPassword('')
        setSessionEnabled(true)
      })
      .catch((reason: unknown) => setError(errorMessage(reason)))
      .finally(() => setBusy(false))
  }

  const logout = (): void => {
    if (!status.csrf) return
    setBusy(true)
    setError(null)
    void logoutAi(status.csrf)
      .then((next) => {
        setStatus(next)
        setSessionEnabled(false)
        setModels([])
        setModel('')
        setAnswer(null)
        setAnswerContext(null)
        setSendConsent(false)
        setRawConsent(false)
        setPasswordPrompt(null)
        setSensitivePrompt(null)
        setPendingRequest(null)
        setPasswordNote(null)
        setAskingSince(null)
      })
      .catch((reason: unknown) => setError(errorMessage(reason)))
      .finally(() => setBusy(false))
  }

  const sendRequest = (request: PendingAiRequest): void => {
    if (!status.csrf) return
    setBusy(true)
    setElapsedSeconds(0)
    setAskingSince(Date.now())
    setError(null)
    setAnswer(null)
    void askAi({
      csrf: status.csrf,
      question: request.question,
      model: request.model,
      rawEvidence: request.rawEvidence,
      caseData: request.caseData,
    })
      .then((result) => {
        setAnswer(result)
        setAnswerContext({
          question: request.question,
          rawEvidence: request.rawEvidence,
        })
      })
      .catch((reason: unknown) => setError(errorMessage(reason)))
      .finally(() => {
        setBusy(false)
        setAskingSince(null)
      })
  }

  const send = (): void => {
    if (!canSend) return
    const findings = findPasswords(caseData)
    if (findings.length > 0) {
      setPasswordPrompt(findings)
      setSensitivePrompt(null)
      setPendingRequest({ caseData, question, model, rawEvidence: rawConsent })
      setPasswordNote(null)
      return
    }
    const sensitive = findSensitiveValues(caseData)
    if (sensitive.length > 0) {
      setSensitivePrompt(sensitive)
      setPasswordPrompt(null)
      setPendingRequest({ caseData, question, model, rawEvidence: rawConsent })
      setPasswordNote(null)
      return
    }
    setPasswordNote(null)
    sendRequest({ caseData, question, model, rawEvidence: rawConsent })
  }

  const replaceAndSend = (): void => {
    if (!pendingRequest) return
    const replaced = replacePasswords(pendingRequest.caseData)
    setPasswordNote(
      `${replaced.count} password value${replaced.count === 1 ? '' : 's'} replaced with the literal word "password" in the AI payload.`,
    )
    setPasswordPrompt(null)
    const next = { ...pendingRequest, caseData: replaced.value }
    setPendingRequest(null)
    const sensitive = findSensitiveValues(next.caseData)
    if (sensitive.length > 0) {
      setSensitivePrompt(sensitive)
      setPendingRequest(next)
      return
    }
    sendRequest(next)
  }

  const cancelPasswordReview = (): void => {
    setPasswordPrompt(null)
    setSensitivePrompt(null)
    setPendingRequest(null)
    setPasswordNote(null)
  }

  const redactSensitiveAndSend = (): void => {
    if (!pendingRequest) return
    const redacted = redactSensitiveValues(pendingRequest.caseData)
    setPasswordNote((current) =>
      current
        ? `${current} ${redacted.count} additional sensitive value${redacted.count === 1 ? '' : 's'} redacted.`
        : `${redacted.count} sensitive value${redacted.count === 1 ? '' : 's'} redacted from the AI payload.`,
    )
    setSensitivePrompt(null)
    const next = { ...pendingRequest, caseData: redacted.value }
    setPendingRequest(null)
    sendRequest(next)
  }

  const sendSensitiveAnyway = (): void => {
    if (!pendingRequest) return
    setSensitivePrompt(null)
    const next = pendingRequest
    setPendingRequest(null)
    sendRequest(next)
  }

  const cancelSensitiveReview = (): void => {
    setSensitivePrompt(null)
    setPendingRequest(null)
    setPasswordNote(null)
  }

  const exportAnswer = (): void => {
    if (!answer) return
    const asked = answerContext?.question ?? question.trim()
    const raw = answerContext?.rawEvidence ?? rawConsent
    const securityDetections =
      analysis.security.secrets.severityCounts.critical +
      analysis.security.secrets.severityCounts.warning
    const findings = analysis.findings.filter((finding) => finding.severity !== 'info').length
    const lines = [
      '# HAR Workbench AI answer',
      '',
      `- Capture: ${document.fileName}`,
      `- Model: ${answer.model}`,
      `- Provider: ${answer.provider}`,
      `- Evidence mode: ${raw ? 'raw console and OneGate logs included' : 'summary only'}`,
      `- Exported: ${new Date().toISOString()}`,
      `- Deterministic report: ${securityDetections} security detection${securityDetections === 1 ? '' : 's'} (critical + warning), ${findings} finding${findings === 1 ? '' : 's'} (critical + warning)`,
      '',
      '## Question',
      '',
      asked || '(no question text)',
      '',
      '## Answer',
      '',
      answer.answer,
      '',
      '> This is a hypothesis, not a verdict. Verify against server, gateway and identity-provider telemetry before changing production.',
      '',
    ]
    downloadText(
      lines.join('\n'),
      `${reportBaseName(document)}-ai-answer.md`,
      'text/markdown;charset=utf-8',
    )
  }

  return (
    <Card className="ai-card">
      <SectionHeading
        title="AI assist"
        subtitle="Ask about the loaded HAR and optional evidence. Console and OneGate logs are optional. Nothing is sent until you explicitly opt in and confirm this question."
        icon="sparkles"
        actions={
          <Badge tone={status.allowRaw ? 'warn' : 'good'}>
            {status.allowRaw ? 'raw logs permitted' : 'summaries only'}
          </Badge>
        }
      />

      <label className="ai-check">
        <input
          type="checkbox"
          checked={sessionEnabled}
          onChange={(event) => {
            setSessionEnabled(event.target.checked)
            if (!event.target.checked) {
              setSendConsent(false)
              setRawConsent(false)
              setAnswer(null)
            }
          }}
        />
        <span>
          <strong>Enable AI assistance for this session</strong>
          <small>Off by default. No evidence is sent just by opening this page.</small>
        </span>
      </label>

      {!sessionEnabled ? (
        <p className="notice notice-info compact-notice">
          <Icon name="lock" size={15} /> The AI companion is optional. Enable it only when you intend to send
          selected troubleshooting evidence to OpenCode.
        </p>
      ) : !status.authenticated ? (
        <div className="ai-login">
          <p className="muted small">
            This is a separate local AI account. OneGate still protects the application; this login only
            unlocks AI requests.
          </p>
          <div className="ai-login-grid">
            <label>
              <span>Local AI username</span>
              <input
                type="text"
                autoComplete="username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
              />
            </label>
            <label>
              <span>Local AI password</span>
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') login()
                }}
              />
            </label>
          </div>
          <button
            type="button"
            className="button button-primary button-sm"
            onClick={login}
            disabled={busy || !username || !password}
          >
            <Icon name="lock" size={14} /> {busy ? 'Signing in…' : 'Sign in to AI'}
          </button>
        </div>
      ) : (
        <>
          <div className="ai-session-line">
            <Badge tone="good"><Icon name="check" size={11} /> AI account {status.user}</Badge>
            <button type="button" className="text-button" onClick={logout} disabled={busy}>
              Sign out of AI
            </button>
          </div>

          <div className="ai-form">
            <label>
              <span>Model</span>
              <select value={model} onChange={(event) => {
                setModel(event.target.value)
                setPasswordPrompt(null)
                setSensitivePrompt(null)
                setPendingRequest(null)
              }}>
                {models.length === 0 ? <option value="">Loading models…</option> : null}
                {models.map((candidate) => (
                  <option value={candidate.id} key={candidate.id}>
                    {candidate.name} · {candidate.provider}
                  </option>
                ))}
              </select>
            </label>
            <label className="ai-question">
              <span>Question</span>
              <textarea
                rows={4}
                value={question}
                onChange={(event) => {
                  setQuestion(event.target.value)
                  setPasswordPrompt(null)
                  setPendingRequest(null)
                }}
                placeholder="Example: Why does request 236 take me to this site instead of the target app?"
              />
            </label>
            <small className="ai-hint">
              Mention a request number, such as “request 236”, to include its URL, status, redirect,
              initiator and timing in the payload.
            </small>
            <div className="inline-actions">
              <button type="button" className="text-button" onClick={askSecurityReview}>
                Review security findings
              </button>
            </div>
          </div>

          <div className="ai-evidence-summary">
            <span>{formatNumber(evidenceCount)} imported evidence events</span>
            <span>{formatNumber(insights.length)} deterministic insights</span>
            <span>{formatNumber(securityDetections)} security detections in report</span>
            <span>{formatNumber(caseData.console.length + caseData.onegate.length + caseData.netlog.length)} events in this request</span>
            {caseData.requests.length > 0 ? (
              <span>{formatNumber(caseData.requests.length)} focused request{caseData.requests.length === 1 ? '' : 's'}</span>
            ) : null}
          </div>

          <label className="ai-check">
            <input
              type="checkbox"
              checked={sendConsent}
              onChange={(event) => {
                setSendConsent(event.target.checked)
                setPasswordPrompt(null)
                setSensitivePrompt(null)
                setPendingRequest(null)
              }}
            />
            <span>
              <strong>Send this evidence to OpenCode</strong>
              <small>
                I understand that the selected summaries leave this browser and are processed by the
                OpenCode workspace.
              </small>
            </span>
          </label>

          <label className={`ai-check ${status.allowRaw ? '' : 'ai-check-disabled'}`}>
            <input
              type="checkbox"
              checked={rawConsent}
              disabled={!status.allowRaw}
              onChange={(event) => {
                setRawConsent(event.target.checked)
                setPasswordPrompt(null)
                setSensitivePrompt(null)
                setPendingRequest(null)
              }}
            />
            <span>
              <strong>Include raw console and OneGate logs for this question</strong>
              <small>
                Raw logs can contain cookies, bearer tokens, internal hostnames and personal data. This
                checkbox resets for every question.
              </small>
            </span>
          </label>

          <details className="ai-preview">
            <summary>Preview exactly what will be sent</summary>
            <pre>{JSON.stringify(caseData, null, 2)}</pre>
          </details>

          {passwordPrompt ? (
            <div className="ai-password-warning" role="alert">
              <strong>
                {passwordPrompt.length} password value{passwordPrompt.length === 1 ? '' : 's'} found
              </strong>
              <p>
                Replace every password with the literal word <code>password</code> before sending?
                Tokens and session cookies are not changed by this check.
              </p>
              <ul>
                {[...new Set(passwordPrompt.map((finding) => `${finding.path} (${finding.field})`))]
                  .slice(0, 6)
                  .map((location) => <li key={location}><code>{location}</code></li>)}
              </ul>
              <div className="inline-actions">
                <button type="button" className="button button-primary button-sm" onClick={replaceAndSend} disabled={busy}>
                  <Icon name="lock" size={14} /> Replace passwords and send
                </button>
                <button type="button" className="button button-quiet button-sm" onClick={cancelPasswordReview} disabled={busy}>
                  Cancel
                </button>
              </div>
            </div>
          ) : null}

          {sensitivePrompt ? (
            <div className="ai-password-warning" role="alert">
              <strong>
                {sensitivePrompt.length} sensitive value{sensitivePrompt.length === 1 ? '' : 's'} found in the raw payload
              </strong>
              <p>
                Tokens, cookies, authorization headers or other personal data were detected outside the
                password review. Redact them before sending?
              </p>
              <ul>
                {[...new Set(sensitivePrompt.map((finding) => finding.path))]
                  .slice(0, 6)
                  .map((location) => <li key={location}><code>{location}</code></li>)}
              </ul>
              <div className="inline-actions">
                <button type="button" className="button button-primary button-sm" onClick={redactSensitiveAndSend} disabled={busy}>
                  <Icon name="shield" size={14} /> Redact sensitive values and send
                </button>
                <button type="button" className="button button-quiet button-sm" onClick={sendSensitiveAnyway} disabled={busy}>
                  Send anyway
                </button>
                <button type="button" className="button button-quiet button-sm" onClick={cancelSensitiveReview} disabled={busy}>
                  Cancel
                </button>
              </div>
            </div>
          ) : null}

          {passwordNote ? <p className="notice notice-info compact-notice">{passwordNote}</p> : null}

          {error ? <p className="notice notice-warn compact-notice">{error}</p> : null}

          <div className="inline-actions">
            <button
              type="button"
              className="button button-primary button-sm"
              onClick={send}
              disabled={!canSend}
            >
              <Icon name="sparkles" size={14} /> {busy ? 'Asking…' : 'Ask AI'}
            </button>
            <span className="muted small">
              {rawConsent ? 'Raw logs included.' : 'Redacted summaries only.'}
            </span>
          </div>

          {askingSince !== null ? (
            <div className="ai-progress" role="status" aria-live="polite">
              <div className="ai-progress-head">
                <span>OpenCode is working…</span>
                <span>{elapsedSeconds}s</span>
              </div>
              <div className="ai-progress-track" role="progressbar" aria-label="Waiting for AI response">
                <span className="ai-progress-bar" />
              </div>
              <small>
                {elapsedSeconds >= 30
                  ? 'Still waiting for the model. Large captures and reasoning models can take a while.'
                  : 'The deterministic report and selected evidence have been sent. Waiting for the model.'}
              </small>
            </div>
          ) : null}

          {answer ? (
            <div className="ai-answer-wrap">
              <div className="ai-answer-head">
                <strong>AI response</strong>
                <Badge tone="neutral">{answer.model}</Badge>
                <button
                  type="button"
                  className="text-button ai-export"
                  onClick={exportAnswer}
                >
                  <Icon name="download" size={13} /> Export answer
                </button>
              </div>
              <div className="ai-answer" role="status">{answer.answer}</div>
              <p className="muted small">
                This is a hypothesis, not a verdict. Verify against server, gateway and identity-provider
                telemetry before changing production.
              </p>
            </div>
          ) : null}
        </>
      )}
    </Card>
  )
}

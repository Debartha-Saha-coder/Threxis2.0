import React, { useState, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, AlertCircle, CheckCircle, Loader2, Upload, ShieldAlert } from 'lucide-react'
import { motion, AnimatePresence } from 'framer-motion'
import { intakeService, scanService } from '../services'
import type { IntakeAnalysisResponse } from '../services'
import type { ScanListItem } from '../types'
import { RiskBadge } from '../components/RiskBadge'

type Phase = 'idle' | 'submitting' | 'polling' | 'done' | 'error'
type ScannerTab = 'url' | 'intake'

const ENGINE_LABELS = [
  { key: 'threat_engine_ran',    label: 'Threat Intelligence',       color: '#ef4444' },
  { key: 'web_engine_ran',       label: 'Web Security Assessment',    color: '#3b82f6' },
  { key: 'cert_engine_ran',      label: 'Certificate Analysis',       color: '#7c3aed' },
  { key: 'community_engine_ran', label: 'Community Intelligence',     color: '#10b981' },
]

export default function Scanner() {
  const navigate = useNavigate()
  const [activeTab, setActiveTab] = useState<ScannerTab>('url')
  const [url, setUrl] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [errorMsg, setErrorMsg] = useState('')
  const [scan, setScan] = useState<ScanListItem | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const [intakeText, setIntakeText] = useState('')
  const [screenshot, setScreenshot] = useState<File | null>(null)
  const [intakePhase, setIntakePhase] = useState<'idle' | 'submitting' | 'done' | 'error'>('idle')
  const [intakeError, setIntakeError] = useState('')
  const [intakeResult, setIntakeResult] = useState<IntakeAnalysisResponse | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!url.trim()) return
    setPhase('submitting')
    setErrorMsg('')
    setScan(null)

    try {
      const resp = await scanService.submit(url.trim())
      const scanId = resp.data.scan_id
      setPhase('polling')

      await scanService.pollUntilComplete(scanId, (s) => setScan(s))
      const finalResp = await scanService.get(scanId)
      setScan(finalResp.data)
      setPhase('done')
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Scan failed. Please try again.'
      setErrorMsg(msg)
      setPhase('error')
    }
  }

  const handleViewReport = () => {
    if (scan) navigate(`/scan/${scan.id}`)
  }

  const handleIntakeSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!intakeText.trim() && !screenshot) return
    setIntakePhase('submitting')
    setIntakeError('')
    setIntakeResult(null)
    try {
      const response = await intakeService.analyze(intakeText, screenshot)
      setIntakeResult(response.data)
      setIntakePhase('done')
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail
        || 'Intake analysis failed. Please try again.'
      setIntakeError(msg)
      setIntakePhase('error')
    }
  }

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Website Scanner</h1>
        <p className="text-gray-400 text-sm mt-1">
          Submit a URL for multi-engine threat analysis. All four engines run independently.
        </p>
      </div>

      {/* Input form */}
      <div className="card p-6 md:p-8">
        <div className="flex flex-wrap gap-2 border-b border-gray-800 pb-4 mb-5" role="tablist" aria-label="Scanner type">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'url'}
            onClick={() => setActiveTab('url')}
            className={activeTab === 'url' ? 'btn-primary text-sm py-2' : 'btn-secondary text-sm py-2'}
          >
            <Search size={16} /> URL Scanner
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'intake'}
            onClick={() => setActiveTab('intake')}
            className={activeTab === 'intake' ? 'btn-primary text-sm py-2' : 'btn-secondary text-sm py-2'}
          >
            <ShieldAlert size={16} /> Messy Message / Screenshot
          </button>
        </div>

        {activeTab === 'url' ? (
          <form onSubmit={handleSubmit} className="space-y-4">
            <label className="block text-sm font-medium text-gray-300">Target URL</label>
            <div className="flex gap-3">
              <div className="flex-1">
                <input
                  ref={inputRef}
                  type="text"
                  className="input-field"
                  placeholder="https://example.com/path"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  disabled={phase === 'submitting' || phase === 'polling'}
                />
              </div>
              <button
                type="submit"
                className="btn-primary"
                disabled={phase === 'submitting' || phase === 'polling' || !url.trim()}
              >
                {phase === 'submitting' || phase === 'polling' ? (
                  <><Loader2 size={16} className="animate-spin" /> Scanning…</>
                ) : (
                  <><Search size={16} /> Scan</>
                )}
              </button>
            </div>
            <p className="text-xs text-gray-500">
              Only HTTP/HTTPS URLs are accepted. Private IP addresses and cloud metadata endpoints are blocked.
            </p>
          </form>
        ) : (
          <form onSubmit={handleIntakeSubmit} className="space-y-4">
            <div>
              <label htmlFor="intake-message" className="block text-sm font-medium text-gray-300 mb-2">
                Suspicious message
              </label>
              <textarea
                id="intake-message"
                className="input-field min-h-36 resize-y"
                placeholder="Paste the SMS, email, or other message here…"
                value={intakeText}
                onChange={(e) => setIntakeText(e.target.value)}
                disabled={intakePhase === 'submitting'}
                maxLength={20000}
              />
            </div>
            <div>
              <label htmlFor="intake-screenshot" className="block text-sm font-medium text-gray-300 mb-2">
                Screenshot (optional)
              </label>
              <div className="flex flex-wrap items-center gap-3">
                <label htmlFor="intake-screenshot" className="btn-secondary text-sm cursor-pointer">
                  <Upload size={16} /> Choose image
                </label>
                <input
                  id="intake-screenshot"
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  className="sr-only"
                  onChange={(e) => setScreenshot(e.target.files?.[0] ?? null)}
                  disabled={intakePhase === 'submitting'}
                />
                <span className="text-xs text-gray-500">
                  {screenshot ? `${screenshot.name} · ${(screenshot.size / (1024 * 1024)).toFixed(1)} MB` : 'JPEG, PNG, or WebP; up to 10 MB'}
                </span>
              </div>
            </div>
            <p className="text-xs text-gray-500">
              Text and screenshots are analyzed for suspicious links and social-engineering tactics. Avoid sharing sensitive personal information.
            </p>
            <button
              type="submit"
              className="btn-primary"
              disabled={intakePhase === 'submitting' || (!intakeText.trim() && !screenshot)}
            >
              {intakePhase === 'submitting' ? (
                <><Loader2 size={16} className="animate-spin" /> Analyzing…</>
              ) : (
                <><ShieldAlert size={16} /> Analyze message</>
              )}
            </button>
          </form>
        )}
      </div>

      {/* Error state */}
      <AnimatePresence>
        {activeTab === 'url' && phase === 'error' && (
          <motion.div
            initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            className="card p-4 flex items-start gap-3 border-red-800 bg-red-900/10"
          >
            <AlertCircle size={18} className="text-red-400 mt-0.5 flex-shrink-0" />
            <p className="text-red-400 text-sm">{errorMsg}</p>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {activeTab === 'intake' && intakePhase === 'error' && (
          <motion.div
            initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            className="card p-4 flex items-start gap-3 border-red-800 bg-red-900/10"
          >
            <AlertCircle size={18} className="text-red-400 mt-0.5 flex-shrink-0" />
            <p className="text-red-400 text-sm">{intakeError}</p>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {activeTab === 'intake' && intakeResult && (
          <motion.section
            initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            className="space-y-4"
            aria-live="polite"
          >
            <div className="card p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-lg font-semibold">Message analysis</h2>
                <span className="text-xs px-2 py-1 rounded-full bg-yellow-900/40 text-yellow-400 capitalize">
                  {intakeResult.extraction.suspicion_level} suspicion
                </span>
              </div>
              <p className="text-sm text-gray-300">{intakeResult.extraction.summary}</p>
              <p className="text-sm text-gray-400">
                Impersonated brand: <span className="text-gray-200">{intakeResult.extraction.impersonated_brand || 'Not identified'}</span>
              </p>
              <div>
                <h3 className="text-sm font-semibold mb-2">Extracted URLs</h3>
                {intakeResult.extraction.extracted_urls.length ? (
                  <ul className="space-y-1">
                    {intakeResult.extraction.extracted_urls.map((extractedUrl, index) => (
                      <li key={`${extractedUrl}-${index}`} className="text-sm text-blue-400 break-all">{extractedUrl}</li>
                    ))}
                  </ul>
                ) : <p className="text-sm text-gray-500">No URLs detected.</p>}
              </div>
              <div>
                <h3 className="text-sm font-semibold mb-2">Social-engineering flags</h3>
                {intakeResult.extraction.social_engineering_flags.length ? (
                  <ul className="list-disc pl-5 space-y-1 text-sm text-gray-300">
                    {intakeResult.extraction.social_engineering_flags.map((flag, index) => <li key={`${flag}-${index}`}>{flag}</li>)}
                  </ul>
                ) : <p className="text-sm text-gray-500">No specific tactics identified.</p>}
              </div>
            </div>

            {intakeResult.scan_results && (
              <div className="card p-5 space-y-3">
                <div className="flex flex-wrap justify-between gap-2">
                  <h2 className="text-sm font-semibold">THREXIS URL checks</h2>
                  <span className="text-sm text-gray-300">
                    {intakeResult.scan_results.status === 'not_scanned'
                      ? 'Not scanned'
                      : `${intakeResult.scan_results.risk_classification || intakeResult.scan_results.status} · ${intakeResult.scan_results.overall_risk_score ?? '—'}/100`}
                  </span>
                </div>
                {intakeResult.scan_results.status === 'not_scanned' ? (
                  <p className="text-sm text-gray-400">
                    URL checks were skipped: {intakeResult.scan_results.error || 'URL could not be validated.'}
                  </p>
                ) : (
                  <div className="grid gap-2 sm:grid-cols-2">
                    {Object.entries(intakeResult.scan_results.engines).map(([engine, result]) => (
                      <div key={engine} className="flex justify-between gap-2 text-sm text-gray-300">
                        <span className="capitalize">{engine.replace('_', ' ')}</span>
                        <span>{result.ran_successfully ? `${result.score ?? '—'}/100` : 'Unavailable'}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="card p-5 space-y-4">
              <div>
                <p className="text-xs uppercase tracking-wide text-blue-400 mb-1">Verified Action Plan</p>
                <h2 className="text-xl font-semibold">{intakeResult.action_plan.verdict_headline}</h2>
              </div>
              <p className="text-sm leading-6 text-gray-300">{intakeResult.action_plan.plain_english_explanation}</p>
              <div>
                <h3 className="text-sm font-semibold mb-2">What to do now</h3>
                <ul className="list-disc pl-5 space-y-1 text-sm text-gray-300">
                  {intakeResult.action_plan.immediate_actions.map((action, index) => <li key={`${action}-${index}`}>{action}</li>)}
                </ul>
              </div>
              <div>
                <h3 className="text-sm font-semibold mb-2">If you already clicked</h3>
                <ul className="list-disc pl-5 space-y-1 text-sm text-gray-300">
                  {intakeResult.action_plan.what_to_do_if_clicked.map((action, index) => <li key={`${action}-${index}`}>{action}</li>)}
                </ul>
              </div>
              <p className="border-t border-gray-800 pt-3 text-xs text-gray-400">
                Confidence and limits: {intakeResult.action_plan.confidence_note}
              </p>
            </div>
          </motion.section>
        )}
      </AnimatePresence>

      {/* Progress */}
      <AnimatePresence>
        {activeTab === 'url' && (phase === 'polling' || phase === 'done') && scan && (
          <motion.div
            initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
            className="card p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-gray-300">Engine Progress</h2>
              <span className={`text-xs px-2 py-0.5 rounded-full ${
                scan.status === 'completed' ? 'bg-green-900/40 text-green-400' :
                scan.status === 'running'   ? 'bg-blue-900/40 text-blue-400' :
                scan.status === 'failed'    ? 'bg-red-900/40 text-red-400' :
                'bg-gray-800 text-gray-400'
              } capitalize`}>{scan.status}</span>
            </div>

            {ENGINE_LABELS.map(({ key, label, color }) => {
              const ran = (scan as unknown as Record<string, boolean>)[key]
              const running = scan.status === 'running' || scan.status === 'pending'
              return (
                <div key={key} className="flex items-center gap-3">
                  <div className="w-5 h-5 flex-shrink-0">
                    {ran ? (
                      <CheckCircle size={18} className="text-green-400" />
                    ) : running ? (
                      <Loader2 size={18} className="animate-spin text-blue-400" />
                    ) : (
                      <div className="w-4 h-4 rounded-full border border-gray-700" />
                    )}
                  </div>
                  <span className="text-sm text-gray-300 flex-1">{label}</span>
                  <div className="w-2 h-2 rounded-full" style={{ backgroundColor: ran ? color : '#374151' }} />
                </div>
              )
            })}

            {phase === 'done' && scan.risk_classification && (
              <div className="pt-2 border-t border-gray-800 flex items-center justify-between">
                <RiskBadge classification={scan.risk_classification} score={scan.overall_risk_score} size="lg" />
                <button onClick={handleViewReport} className="btn-primary text-sm py-2">
                  View Full Report →
                </button>
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

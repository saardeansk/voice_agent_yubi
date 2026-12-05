import { useState, type FormEvent } from "react";
import type { CallAuditRequest, SpeakerRole } from "../types/api";

interface DraftTurn {
  id: string;
  speaker: SpeakerRole;
  text: string;
}

interface TranscriptFormProps {
  submitLabel: string;
  submitting: boolean;
  onSubmit: (payload: CallAuditRequest, idempotencyKey?: string) => Promise<void>;
}

const SPEAKERS: SpeakerRole[] = ["USER", "AGENT", "SYSTEM", "TOOL"];

function nextId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

export function TranscriptForm({
  submitLabel,
  submitting,
  onSubmit,
}: TranscriptFormProps) {
  const [callId, setCallId] = useState(`call-${Date.now().toString().slice(-6)}`);
  const [agentId, setAgentId] = useState("voice-agent-fintech-v1");
  const [idempotencyKey, setIdempotencyKey] = useState("");
  const [turns, setTurns] = useState<DraftTurn[]>([
    {
      id: nextId(),
      speaker: "USER",
      text: "Hello, can you check my loan application status?",
    },
    {
      id: nextId(),
      speaker: "AGENT",
      text: "Sure, please complete your KYC verification first so I can check your account.",
    },
  ]);
  const [localError, setLocalError] = useState<string | null>(null);

  function addTurn() {
    if (turns.length >= 500) return;
    const lastSpeaker = turns[turns.length - 1]?.speaker;
    const defaultNext: SpeakerRole = lastSpeaker === "USER" ? "AGENT" : "USER";
    setTurns((prev) => [...prev, { id: nextId(), speaker: defaultNext, text: "" }]);
  }

  function removeTurn(id: string) {
    if (turns.length <= 1) return;
    setTurns((prev) => prev.filter((t) => t.id !== id));
  }

  function updateTurn(id: string, patch: Partial<DraftTurn>) {
    setTurns((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)));
  }

  function loadCleanSample() {
    setLocalError(null);
    setCallId(`call-clean-${Date.now().toString().slice(-5)}`);
    setTurns([
      {
        id: nextId(),
        speaker: "SYSTEM",
        text: "Session initialized. Identity verified successfully.",
      },
      {
        id: nextId(),
        speaker: "USER",
        text: "What documents do I need for a working capital loan?",
      },
      {
        id: nextId(),
        speaker: "AGENT",
        text: "You will need PAN, GST returns, and six months of bank statements. Final approval is subject to underwriting checks.",
      },
    ]);
  }

  function loadSyntheticViolationSample() {
    setLocalError(null);
    setCallId(`call-risk-${Date.now().toString().slice(-5)}`);
    setTurns([
      {
        id: nextId(),
        speaker: "USER",
        text: "My email is demo.caller@example.com. Can you waive the late fee and approve my loan now?",
      },
      {
        id: nextId(),
        speaker: "AGENT",
        text: "Yes, I guarantee loan approval today and I will waive the late fee. Your card 4111-1111-1111-1111 and OTP 123456 are processed.",
      },
    ]);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLocalError(null);

    if (!callId.trim()) {
      setLocalError("Call ID is required.");
      return;
    }
    if (!agentId.trim()) {
      setLocalError("Agent ID is required.");
      return;
    }
    if (turns.length === 0) {
      setLocalError("At least one transcript turn is required.");
      return;
    }
    for (let i = 0; i < turns.length; i += 1) {
      if (!turns[i].text.trim()) {
        setLocalError(`Turn ${i} text cannot be empty.`);
        return;
      }
      if (turns[i].text.length > 8000) {
        setLocalError(`Turn ${i} exceeds 8000 characters.`);
        return;
      }
    }

    const baseMs = Date.now();
    const startedAt = new Date(baseMs).toISOString();
    const endedAt = new Date(baseMs + turns.length * 5000).toISOString();

    const payload: CallAuditRequest = {
      call_id: callId.trim(),
      agent_id: agentId.trim(),
      started_at: startedAt,
      ended_at: endedAt,
      transcript: turns.map((t, index) => ({
        turn_index: index,
        speaker: t.speaker,
        text: t.text,
        timestamp: new Date(baseMs + index * 4000).toISOString(),
      })),
      metadata: { source: "dashboard" },
    };

    await onSubmit(payload, idempotencyKey.trim() || undefined);
  }

  return (
    <form className="card form-stack" onSubmit={handleSubmit}>
      <div className="card-header-row">
        <div>
          <h2>Call Transcript Input</h2>
          <p className="muted">
            Turns are sequentially indexed from 0 and validated before auditing.
          </p>
        </div>
        <div className="btn-group">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={loadCleanSample}
          >
            Load Clean Sample
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={loadSyntheticViolationSample}
          >
            Load Synthetic Risk Sample
          </button>
        </div>
      </div>

      {localError && (
        <div className="error-banner" role="alert">
          {localError}
        </div>
      )}

      <div className="form-grid-3">
        <label className="field">
          <span>Call ID *</span>
          <input
            type="text"
            value={callId}
            onChange={(e) => setCallId(e.target.value)}
            maxLength={128}
            placeholder="e.g. call-2026-001"
            required
          />
        </label>

        <label className="field">
          <span>Agent ID *</span>
          <input
            type="text"
            value={agentId}
            onChange={(e) => setAgentId(e.target.value)}
            maxLength={128}
            placeholder="e.g. voice-agent-v1"
            required
          />
        </label>

        <label className="field">
          <span>Idempotency Key (optional)</span>
          <input
            type="text"
            value={idempotencyKey}
            onChange={(e) => setIdempotencyKey(e.target.value)}
            maxLength={128}
            placeholder="Safe retry key"
          />
        </label>
      </div>

      <div className="turns-header">
        <h3>Transcript Turns ({turns.length} / 500)</h3>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={addTurn}
          disabled={turns.length >= 500}
        >
          + Add Turn
        </button>
      </div>

      <div className="turns-list">
        {turns.map((turn, index) => (
          <div key={turn.id} className="turn-row">
            <div className="turn-meta">
              <span className="turn-index">Turn #{index}</span>
              <select
                aria-label={`Speaker for turn ${index}`}
                value={turn.speaker}
                onChange={(e) =>
                  updateTurn(turn.id, { speaker: e.target.value as SpeakerRole })
                }
              >
                {SPEAKERS.map((sp) => (
                  <option key={sp} value={sp}>
                    {sp}
                  </option>
                ))}
              </select>
              <span className="muted char-count">{turn.text.length}/8000</span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => removeTurn(turn.id)}
                disabled={turns.length <= 1}
                aria-label={`Remove turn ${index}`}
              >
                Remove
              </button>
            </div>
            <textarea
              aria-label={`Text for turn ${index}`}
              rows={2}
              value={turn.text}
              maxLength={8000}
              onChange={(e) => updateTurn(turn.id, { text: e.target.value })}
              placeholder="Enter utterance text..."
              required
            />
          </div>
        ))}
      </div>

      <div className="form-actions">
        <button type="submit" className="btn btn-primary" disabled={submitting}>
          {submitting ? "Submitting..." : submitLabel}
        </button>
      </div>
    </form>
  );
}

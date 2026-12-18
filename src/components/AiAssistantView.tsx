import { FormEvent, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  BotMessageSquare,
  Check,
  Copy,
  Info,
  Loader2,
  Send,
  Trash2,
} from 'lucide-react';
import { askSecurityAssistant } from '../services/threatAnalyzer';
import { askAssistantServerAi } from '../services/virustotalApi';
import { ChatMessage, IntegrationStatus } from '../types/security';

interface AiAssistantViewProps {
  integrationStatus: IntegrationStatus;
}

const STARTER_PROMPTS = [
  'How do I spot a phishing email?',
  'Why is an authenticator app safer than SMS 2FA?',
  'How should I stay safe on public Wi-Fi?',
  'What should I do if I think my account was breached?',
];

const INITIAL_MESSAGE: ChatMessage = {
  id: 'welcome-msg',
  role: 'assistant',
  content:
    'Hello! I am the ThreatLens Security Assistant. Ask me about phishing detection, strong passphrases, MFA setup, malware safety, public Wi-Fi protection, or incident response steps.',
  timestamp: new Date().toISOString(),
  mode: 'local-knowledge',
};

export function AiAssistantView({ integrationStatus }: AiAssistantViewProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([INITIAL_MESSAGE]);
  const [input, setInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSending, setIsSending] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isSending]);

  const sendQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed) {
      setError('Please enter a cybersecurity question.');
      return;
    }

    setError(null);
    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setIsSending(true);

    try {
      const response = integrationStatus.geminiConfigured
        ? await askAssistantServerAi(trimmed)
        : await askSecurityAssistant(trimmed);

      const assistantMsg: ChatMessage = {
        id: `ast-${Date.now()}`,
        role: 'assistant',
        content: response.reply,
        timestamp: new Date().toISOString(),
        mode: response.mode,
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to process your question right now. Please try again.'
      );
    } finally {
      setIsSending(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void sendQuestion(input);
  };

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleClear = () => {
    setMessages([INITIAL_MESSAGE]);
    setError(null);
  };

  return (
    <div className="space-y-5 animate-view-enter">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            AI Security Assistant
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Interactive guidance for phishing verification, password hygiene, device hardening, and threat response.
          </p>
        </div>

        <button
          type="button"
          onClick={handleClear}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1C1C22] border border-[#2A2A32] text-xs font-medium text-[#A1A1AA] hover:text-[#FF3030] hover:border-[#E50914]/50 transition-colors self-start cursor-pointer whitespace-nowrap shrink-0"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>Clear Chat</span>
        </button>
      </div>

      {/* Mode Notice */}
      {integrationStatus.geminiConfigured ? (
        <div className="flex items-start gap-3 p-3.5 rounded-xl bg-gradient-to-r from-[#1C1C22] to-[#231417] border border-[#E50914]/35 text-xs text-[#A1A1AA]">
          <Info className="w-4 h-4 text-[#FF3030] shrink-0 mt-0.5" aria-hidden="true" />
          <p className="leading-relaxed">
            <span className="font-semibold text-[#FFFFFF]">
              Gemini AI Connected:
            </span>{' '}
            Questions are answered via server-side Gemini AI.
          </p>
        </div>
      ) : (
        <div className="flex items-start gap-3 p-3.5 rounded-xl bg-[#1C1C22] border border-[#F59E0B]/40 text-xs text-[#F59E0B]">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <p className="leading-relaxed">
            <span className="font-semibold">
              Gemini API Key Not Configured:
            </span>{' '}
            Using built-in cybersecurity knowledge topics. Set <code className="font-mono text-[#FFFFFF]">GEMINI_API_KEY</code> on the server for full conversational Gemini AI responses.
          </p>
        </div>
      )}

      {/* Chat Container */}
      <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl flex flex-col h-[560px] shadow-[0_12px_32px_rgba(0,0,0,0.4)]">
        {/* Starter Prompts */}
        <div className="px-4 py-3 border-b border-[#2A2A32] flex items-center gap-2 overflow-x-auto">
          <span className="text-xs text-[#A1A1AA] whitespace-nowrap shrink-0">
            Suggested:
          </span>
          {STARTER_PROMPTS.map((prompt) => (
            <button
              key={prompt}
              type="button"
              disabled={isSending}
              onClick={() => void sendQuestion(prompt)}
              className="px-3 py-1.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-xs text-[#A1A1AA] hover:border-[#E50914]/55 hover:text-[#FFFFFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {prompt}
            </button>
          ))}
        </div>

        {/* Messages Feed */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.map((msg) => {
            const isUser = msg.role === 'user';
            return (
              <div
                key={msg.id}
                className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[85%] sm:max-w-[75%] rounded-xl p-4 space-y-2 ${
                    isUser
                      ? 'bg-[#E50914]/15 border border-[#E50914]/45 text-[#FFFFFF]'
                      : 'bg-[#0D0D0F] border border-[#2A2A32] text-[#FFFFFF]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-4 text-[11px] text-[#A1A1AA]">
                    <span className="inline-flex items-center gap-1.5 font-medium text-[#FFFFFF]">
                      {!isUser && (
                        <BotMessageSquare className="w-3.5 h-3.5 text-[#FF3030]" />
                      )}
                      <span>{isUser ? 'You' : 'ThreatLens Assistant'}</span>
                    </span>
                    <div className="flex items-center gap-2">
                      <span className="font-mono tabular-nums">
                        {new Date(msg.timestamp).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                      {!isUser && (
                        <button
                          type="button"
                          onClick={() => void handleCopy(msg.id, msg.content)}
                          aria-label="Copy assistant response"
                          className="text-[#A1A1AA] hover:text-[#FFFFFF] transition-colors cursor-pointer"
                        >
                          {copiedId === msg.id ? (
                            <Check className="w-3.5 h-3.5 text-[#22C55E]" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                  <p className="text-sm leading-relaxed whitespace-pre-line text-[#FFFFFF]/90">
                    {msg.content}
                  </p>
                </div>
              </div>
            );
          })}

          {isSending && (
            <div className="flex justify-start">
              <div className="rounded-xl px-4 py-3 bg-[#0D0D0F] border border-[#E50914]/35 inline-flex items-center gap-2 text-xs text-[#FFFFFF]">
                <Loader2 className="w-4 h-4 animate-spin text-[#E50914]" />
                <span>ThreatLens is preparing security guidance...</span>
              </div>
            </div>
          )}
          <div ref={bottomRef} />
        </div>

        {/* Input Composer */}
        <form
          onSubmit={handleSubmit}
          className="p-4 border-t border-[#2A2A32] space-y-2"
        >
          {error && (
            <div
              role="alert"
              className="flex items-center gap-2 text-xs text-[#FF3030]"
            >
              <AlertCircle className="w-3.5 h-3.5 text-[#FF3030]" />
              <span>{error}</span>
            </div>
          )}
          <div className="flex items-center gap-2.5">
            <input
              type="text"
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                if (error) setError(null);
              }}
              placeholder="Ask about phishing, passwords, MFA, Wi-Fi, or malware..."
              aria-label="Ask the AI Security Assistant"
              className="flex-1 px-4 py-2.5 rounded-lg bg-[#0D0D0F] border border-[#2A2A32] text-sm text-[#FFFFFF] placeholder:text-[#A1A1AA]/50 focus:outline-none focus:border-[#E50914]"
            />
            <button
              type="submit"
              disabled={isSending}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_18px_rgba(229,9,20,0.32)] disabled:opacity-60 transition-all whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="w-4 h-4" />
              <span className="hidden sm:inline">Send</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

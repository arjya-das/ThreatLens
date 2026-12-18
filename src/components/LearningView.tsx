import { useState } from 'react';
import {
  AlertTriangle,
  Award,
  BookOpen,
  CheckCircle2,
  ChevronRight,
  GraduationCap,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  LEARNING_MODULES,
  QUIZ_QUESTIONS,
} from '../services/storageService';

interface LearningViewProps {
  completedModuleIds: string[];
  onToggleModuleComplete: (moduleId: string) => void;
  quizBestScore: number;
  onSaveQuizScore: (scorePercent: number) => void;
}

export function LearningView({
  completedModuleIds,
  onToggleModuleComplete,
  quizBestScore,
  onSaveQuizScore,
}: LearningViewProps) {
  const [activeTab, setActiveTab] = useState<'modules' | 'quiz'>('modules');
  const [selectedModuleId, setSelectedModuleId] = useState(
    LEARNING_MODULES[0].id
  );

  // Quiz state
  const [questionIndex, setQuestionIndex] = useState(0);
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [correctCount, setCorrectCount] = useState(0);
  const [quizFinished, setQuizFinished] = useState(false);

  const selectedModule =
    LEARNING_MODULES.find((m) => m.id === selectedModuleId) ??
    LEARNING_MODULES[0];
  const isSelectedComplete = completedModuleIds.includes(selectedModule.id);

  const currentQuestion = QUIZ_QUESTIONS[questionIndex];
  const hasAnswered = selectedOption !== null;

  const handleSelectOption = (idx: number) => {
    if (hasAnswered) return;
    setSelectedOption(idx);
    if (idx === currentQuestion.correctIndex) {
      setCorrectCount((prev) => prev + 1);
    }
  };

  const handleNextQuestion = () => {
    if (questionIndex + 1 < QUIZ_QUESTIONS.length) {
      setQuestionIndex((prev) => prev + 1);
      setSelectedOption(null);
    } else {
      const finalScore = Math.round(
        (correctCount / QUIZ_QUESTIONS.length) * 100
      );
      onSaveQuizScore(finalScore);
      setQuizFinished(true);
    }
  };

  const handleRetakeQuiz = () => {
    setQuestionIndex(0);
    setSelectedOption(null);
    setCorrectCount(0);
    setQuizFinished(false);
  };

  const finalPercentage = Math.round(
    (correctCount / QUIZ_QUESTIONS.length) * 100
  );

  return (
    <div className="space-y-6 animate-view-enter">
      {/* Header + Segmented View Tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-[#FFFFFF]">
            Learning Center
          </h1>
          <p className="text-sm text-[#A1A1AA]">
            Build everyday threat recognition across phishing, passwords, social engineering, malware, and safe browsing.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Learning sections"
          className="inline-flex items-center p-1 rounded-lg bg-[#1C1C22] border border-[#2A2A32] self-start shrink-0"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'modules'}
            onClick={() => setActiveTab('modules')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium transition-all whitespace-nowrap cursor-pointer ${
              activeTab === 'modules'
                ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_14px_rgba(229,9,20,0.3)]'
                : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>
              Training Modules ({completedModuleIds.length}/{LEARNING_MODULES.length})
            </span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'quiz'}
            onClick={() => setActiveTab('quiz')}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium transition-all whitespace-nowrap cursor-pointer ${
              activeTab === 'quiz'
                ? 'bg-[#E50914] text-[#FFFFFF] shadow-[0_0_14px_rgba(229,9,20,0.3)]'
                : 'text-[#A1A1AA] hover:text-[#FFFFFF]'
            }`}
          >
            <GraduationCap className="w-3.5 h-3.5" />
            <span>Interactive Quiz</span>
          </button>
        </div>
      </div>

      {activeTab === 'modules' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Module List */}
          <div className="lg:col-span-4 space-y-2.5">
            {LEARNING_MODULES.map((mod) => {
              const active = mod.id === selectedModule.id;
              const done = completedModuleIds.includes(mod.id);
              return (
                <button
                  key={mod.id}
                  type="button"
                  onClick={() => setSelectedModuleId(mod.id)}
                  className={`w-full text-left p-4 rounded-xl border transition-all cursor-pointer space-y-1.5 ${
                    active
                      ? 'bg-gradient-to-r from-[#1C1C22] to-[#261216] border-[#E50914]/60 shadow-[0_0_18px_rgba(229,9,20,0.16)]'
                      : 'bg-[#1C1C22]/80 border-[#2A2A32] hover:border-[#E50914]/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs text-[#A1A1AA]">
                    <span>{mod.category}</span>
                    <span className="font-mono tabular-nums">
                      {mod.estimatedMinutes} min
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-[#FFFFFF]">
                      {mod.title}
                    </span>
                    {done && (
                      <CheckCircle2
                        className="w-4 h-4 text-[#22C55E] shrink-0"
                        aria-label="Completed"
                      />
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Module Detail */}
          <div className="lg:col-span-8 bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 space-y-6 shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
            <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 pb-4 border-b border-[#2A2A32]">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs text-[#FF3030]">
                  <span>{selectedModule.category}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedModule.estimatedMinutes} min lesson</span>
                </div>
                <h2 className="text-xl font-semibold text-[#FFFFFF]">
                  {selectedModule.title}
                </h2>
                <p className="text-sm text-[#A1A1AA] leading-relaxed pt-1">
                  {selectedModule.summary}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onToggleModuleComplete(selectedModule.id)}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isSelectedComplete
                    ? 'bg-[#22C55E]/15 border-[#22C55E]/40 text-[#22C55E]'
                    : 'bg-[#0D0D0F] border-[#E50914]/45 text-[#FFFFFF] hover:bg-[#E50914] hover:border-[#E50914]'
                }`}
              >
                <CheckCircle2 className="w-4 h-4" />
                <span>
                  {isSelectedComplete ? 'Completed' : 'Mark Completed'}
                </span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <div className="space-y-2.5">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Warning Signs to Watch For
                </h3>
                <ul className="space-y-2">
                  {selectedModule.keySigns.map((sign, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2 text-xs text-[#FFFFFF]/90 leading-relaxed"
                    >
                      <AlertTriangle className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5" />
                      <span>{sign}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2.5">
                <h3 className="text-xs font-semibold text-[#A1A1AA] uppercase tracking-wider">
                  Actionable Defense Steps
                </h3>
                <ul className="space-y-2">
                  {selectedModule.defenseSteps.map((step, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2 text-xs text-[#FFFFFF]/90 leading-relaxed"
                    >
                      <ShieldCheck className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Real-World Scenario */}
            <div className="p-4 rounded-xl bg-[#0D0D0F] border border-[#E50914]/35 space-y-2">
              <div className="text-xs font-semibold text-[#FF3030]">
                Practical Scenario Analysis
              </div>
              <p className="text-xs font-mono text-[#FFFFFF] leading-relaxed">
                {selectedModule.exampleScenario.scenario}
              </p>
              <p className="text-xs text-[#A1A1AA] leading-relaxed pt-1 border-t border-[#2A2A32]">
                <span className="font-semibold text-[#FFFFFF]">Verdict: </span>
                {selectedModule.exampleScenario.verdict}
              </p>
            </div>
          </div>
        </div>
      ) : (
        /* Interactive Quiz */
        <div className="bg-[#1C1C22] border border-[#2A2A32] rounded-xl p-6 max-w-3xl shadow-[0_10px_28px_rgba(0,0,0,0.35)]">
          {quizFinished ? (
            <div className="py-6 text-center space-y-5">
              <div className="mx-auto w-14 h-14 rounded-2xl bg-[#0D0D0F] border border-[#E50914]/45 shadow-[0_0_20px_rgba(229,9,20,0.25)] flex items-center justify-center text-[#FF3030]">
                <Award className="w-7 h-7" />
              </div>
              <div className="space-y-1">
                <h2 className="text-xl font-semibold text-[#FFFFFF]">
                  Quiz Complete
                </h2>
                <p className="text-sm text-[#FFFFFF] font-mono tabular-nums">
                  You scored {correctCount} out of {QUIZ_QUESTIONS.length} ({finalPercentage}%)
                </p>
                <p className="text-xs text-[#A1A1AA]">
                  Best recorded score: {Math.max(quizBestScore, finalPercentage)}%
                </p>
              </div>
              <button
                type="button"
                onClick={handleRetakeQuiz}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-[#E50914] text-[#FFFFFF] text-sm font-semibold hover:bg-[#8B0000] shadow-[0_0_18px_rgba(229,9,20,0.32)] transition-all cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" />
                <span>Retake Quiz</span>
              </button>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex items-center justify-between text-xs text-[#A1A1AA] pb-3 border-b border-[#2A2A32]">
                <span>
                  Question {questionIndex + 1} of {QUIZ_QUESTIONS.length} ·{' '}
                  {currentQuestion.category}
                </span>
                <span className="font-mono tabular-nums text-[#FF3030]">
                  Best: {quizBestScore}%
                </span>
              </div>

              <h2 className="text-base sm:text-lg font-semibold text-[#FFFFFF] leading-snug">
                {currentQuestion.question}
              </h2>

              <div className="space-y-2.5">
                {currentQuestion.options.map((opt, idx) => {
                  const isCorrect = idx === currentQuestion.correctIndex;
                  const isChosen = idx === selectedOption;

                  let styleClass =
                    'bg-[#0D0D0F] border-[#2A2A32] text-[#FFFFFF] hover:border-[#E50914]/60';
                  if (hasAnswered) {
                    if (isCorrect) {
                      styleClass =
                        'bg-[#22C55E]/10 border-[#22C55E]/60 text-[#FFFFFF]';
                    } else if (isChosen) {
                      styleClass =
                        'bg-[#E50914]/15 border-[#FF3030]/60 text-[#FF3030]';
                    } else {
                      styleClass =
                        'bg-[#0D0D0F]/60 border-[#2A2A32] text-[#A1A1AA]';
                    }
                  }

                  return (
                    <button
                      key={idx}
                      type="button"
                      disabled={hasAnswered}
                      onClick={() => handleSelectOption(idx)}
                      className={`w-full text-left flex items-center justify-between gap-3 p-4 rounded-xl border text-sm transition-colors cursor-pointer disabled:cursor-default ${styleClass}`}
                    >
                      <span>{opt}</span>
                      {hasAnswered && isCorrect && (
                        <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" />
                      )}
                      {hasAnswered && isChosen && !isCorrect && (
                        <XCircle className="w-4 h-4 text-[#FF3030] shrink-0" />
                      )}
                    </button>
                  );
                })}
              </div>

              {hasAnswered && (
                <div className="p-4 rounded-xl bg-[#0D0D0F] border border-[#2A2A32] space-y-3">
                  <div className="text-xs font-semibold text-[#FF3030]">
                    {selectedOption === currentQuestion.correctIndex
                      ? 'Correct Answer'
                      : 'Review Explanation'}
                  </div>
                  <p className="text-xs text-[#A1A1AA] leading-relaxed">
                    {currentQuestion.explanation}
                  </p>
                  <button
                    type="button"
                    onClick={handleNextQuestion}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#E50914] text-[#FFFFFF] text-xs font-semibold hover:bg-[#8B0000] shadow-[0_0_14px_rgba(229,9,20,0.3)] transition-all cursor-pointer"
                  >
                    <span>
                      {questionIndex + 1 < QUIZ_QUESTIONS.length
                        ? 'Next Question'
                        : 'Finish Quiz'}
                    </span>
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

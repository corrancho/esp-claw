import {
  createEffect,
  createSignal,
  For,
  onCleanup,
  onMount,
  Show,
  type Component,
} from 'solid-js';
import {
  consoleWebSocketUrl,
  execConsole,
  fetchConsoleState,
  setConsoleEnabled,
} from '../api/client';
import { pushToast } from '../state/toast';
import { PageHeader } from '../components/ui/PageHeader';
import { TabShell } from '../components/layout/TabShell';
import { Button } from '../components/ui/Button';
import { t } from '../i18n';

// One row in the unified output area. `kind` keeps live logs visually distinct
// from command echoes and their responses.
type Line =
  | { kind: 'log'; text: string }
  | { kind: 'cmd'; text: string }
  | { kind: 'out'; text: string; error?: boolean; truncated?: boolean; ret?: number };

const MAX_LINES = 1000;

export const ConsolePage: Component = () => {
  const [lines, setLines] = createSignal<Line[]>([]);
  const [input, setInput] = createSignal('');
  const [running, setRunning] = createSignal(false);
  const [enabled, setEnabled] = createSignal(false);
  const [toggling, setToggling] = createSignal(false);
  const [paused, setPaused] = createSignal(false);
  const [wsConnected, setWsConnected] = createSignal(false);

  let ws: WebSocket | null = null;

  const pushLine = (line: Line) => {
    setLines((ls) => {
      const next = ls.length >= MAX_LINES ? [...ls.slice(ls.length - MAX_LINES + 1), line] : [...ls, line];
      return next;
    });
  };

  const closeWs = () => {
    if (ws) {
      ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null;
      try {
        ws.close();
      } catch {
        /* ignore */
      }
      ws = null;
    }
    setWsConnected(false);
  };

  const openWs = () => {
    if (ws || !enabled()) return;
    try {
      const socket = new WebSocket(consoleWebSocketUrl());
      ws = socket;
      socket.onopen = () => setWsConnected(true);
      socket.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data as string);
          if (msg?.type === 'history' && Array.isArray(msg.lines)) {
            // Scrollback replayed on connect — like attaching a serial monitor.
            for (const raw of msg.lines) {
              if (typeof raw === 'string') pushLine({ kind: 'log', text: raw.replace(/\n$/, '') });
            }
          } else if (msg?.type === 'log' && typeof msg.line === 'string') {
            // Lines already carry their own trailing newline from the firmware.
            pushLine({ kind: 'log', text: msg.line.replace(/\n$/, '') });
          }
        } catch {
          /* ignore malformed frame */
        }
      };
      socket.onclose = () => {
        if (ws === socket) ws = null;
        setWsConnected(false);
      };
      socket.onerror = () => {
        setWsConnected(false);
      };
    } catch {
      setWsConnected(false);
    }
  };

  onMount(async () => {
    try {
      const s = await fetchConsoleState();
      setEnabled(!!s.enabled);
      if (s.enabled) openWs();
    } catch {
      /* leave disabled */
    }
  });

  onCleanup(() => closeWs());

  const toggle = async () => {
    if (toggling()) return;
    setToggling(true);
    try {
      const next = !enabled();
      const res = await setConsoleEnabled(next);
      setEnabled(!!res.enabled);
      if (res.enabled) {
        openWs();
      } else {
        closeWs();
      }
    } catch (err) {
      pushToast((err as Error)?.message ?? 'failed', 'error');
    } finally {
      setToggling(false);
    }
  };

  // Command history for arrow-up/down navigation.
  const [history, setHistory] = createSignal<string[]>([]);
  const [histIndex, setHistIndex] = createSignal(-1); // -1 = editing a fresh line

  let scrollRef: HTMLDivElement | undefined;

  // Auto-scroll to the bottom as the output grows, unless the user paused it.
  createEffect(() => {
    lines();
    running();
    if (scrollRef && !paused()) {
      scrollRef.scrollTop = scrollRef.scrollHeight;
    }
  });

  const submit = async () => {
    const cmd = input().trim();
    if (!cmd || running() || !enabled()) return;

    setHistory((h) => (h[h.length - 1] === cmd ? h : [...h, cmd]));
    setHistIndex(-1);
    setInput('');
    setRunning(true);
    pushLine({ kind: 'cmd', text: cmd });
    try {
      const res = await execConsole(cmd);
      const out = res.output ?? '';
      pushLine({ kind: 'out', text: out.replace(/\n$/, ''), ret: res.ret ?? 0, truncated: res.truncated });
    } catch (err) {
      pushLine({ kind: 'out', text: (err as Error)?.message ?? 'request failed', ret: -1, error: true });
    } finally {
      setRunning(false);
    }
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submit();
      return;
    }
    const hist = history();
    if (e.key === 'ArrowUp') {
      if (hist.length === 0) return;
      e.preventDefault();
      const idx = histIndex() < 0 ? hist.length - 1 : Math.max(0, histIndex() - 1);
      setHistIndex(idx);
      setInput(hist[idx] ?? '');
    } else if (e.key === 'ArrowDown') {
      if (histIndex() < 0) return;
      e.preventDefault();
      const idx = histIndex() + 1;
      if (idx >= hist.length) {
        setHistIndex(-1);
        setInput('');
      } else {
        setHistIndex(idx);
        setInput(hist[idx] ?? '');
      }
    }
  };

  const clear = () => setLines([]);

  return (
    <TabShell>
      <PageHeader
        title={t('navConsole') as string}
        description={t('consolePageSubtitle') as string}
        actions={
          <>
            <Button
              size="sm"
              variant="secondary"
              active={enabled()}
              disabled={toggling()}
              onClick={toggle}
            >
              {enabled() ? t('consoleEnabledLabel') : t('consoleEnable')}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              active={paused()}
              onClick={() => setPaused((p) => !p)}
            >
              {paused() ? t('consoleResume') : t('consolePause')}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={clear}
              disabled={lines().length === 0}
            >
              {t('consoleClear')}
            </Button>
          </>
        }
      />

      <div class="mt-2 flex flex-col gap-3">
        <div
          ref={scrollRef}
          class="h-[55vh] overflow-y-auto rounded-[var(--radius-sm)] border border-[var(--color-border-subtle)] bg-[var(--color-bg-subtle)] p-3 font-mono text-[0.82rem] leading-relaxed"
        >
          <Show
            when={lines().length > 0}
            fallback={<p class="text-[var(--color-text-muted)]">{t('consoleEmpty')}</p>}
          >
            <For each={lines()}>
              {(l) => (
                <Show when={l.kind === 'cmd'} fallback={
                  <Show when={l.kind === 'out'} fallback={
                    /* live log line */
                    <pre class="whitespace-pre-wrap break-all m-0 text-[var(--color-text-muted)]">{(l as { text: string }).text}</pre>
                  }>
                    <div class="mb-2">
                      <Show when={(l as { text: string }).text}>
                        <pre
                          class={`whitespace-pre-wrap break-all m-0 ${
                            (l as { error?: boolean }).error
                              ? 'text-[var(--color-orange)]'
                              : 'text-[var(--color-text-primary)]'
                          }`}
                        >
                          {(l as { text: string }).text}
                        </pre>
                      </Show>
                      <Show when={(l as { truncated?: boolean }).truncated}>
                        <div class="text-[var(--color-orange)] opacity-80">{t('consoleTruncated')}</div>
                      </Show>
                      <Show when={!(l as { error?: boolean }).error}>
                        <div class="text-[var(--color-text-muted)] opacity-70">ret={(l as { ret?: number }).ret}</div>
                      </Show>
                    </div>
                  </Show>
                }>
                  <div class="text-[var(--color-accent)] break-all">
                    <span class="select-none opacity-60">$ </span>
                    {(l as { text: string }).text}
                  </div>
                </Show>
              )}
            </For>
          </Show>
        </div>

        <Show when={!enabled()}>
          <p class="text-[0.82rem] text-[var(--color-orange)] bg-[var(--color-orange)]/10 border border-[var(--color-orange)]/30 rounded-[var(--radius-sm)] px-3 py-2">
            {t('consoleDisabledNotice')}
          </p>
        </Show>

        <Show when={enabled() && !wsConnected()}>
          <p class="text-[0.78rem] text-[var(--color-text-muted)]">{t('consoleWsDisconnected')}</p>
        </Show>

        <div class="flex items-center gap-2">
          <span class="select-none font-mono text-[var(--color-accent)]">$</span>
          <input
            type="text"
            class="flex-1 rounded-[var(--radius-sm)] border border-[var(--color-border-subtle)] bg-[var(--color-bg-subtle)] px-3 py-2 font-mono text-[0.85rem] text-[var(--color-text-primary)] outline-none focus:border-[var(--color-accent-soft)] disabled:opacity-50 disabled:cursor-not-allowed"
            placeholder={
              enabled() ? (t('consolePlaceholder') as string) : (t('consoleDisabledPlaceholder') as string)
            }
            value={input()}
            spellcheck={false}
            autocomplete="off"
            disabled={!enabled()}
            onInput={(e) => setInput(e.currentTarget.value)}
            onKeyDown={onKeyDown}
          />
          <Button onClick={submit} disabled={!enabled() || running() || !input().trim()}>
            {running() ? t('consoleRunning') : t('consoleSend')}
          </Button>
        </div>

        <p class="text-[0.78rem] text-[var(--color-text-muted)]">{t('consoleHint')}</p>
      </div>
    </TabShell>
  );
};

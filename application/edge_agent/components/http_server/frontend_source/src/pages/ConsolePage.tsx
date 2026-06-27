import { createEffect, createSignal, For, onMount, Show, type Component } from 'solid-js';
import { execConsole, fetchConsoleState, setConsoleEnabled } from '../api/client';
import { pushToast } from '../state/toast';
import { PageHeader } from '../components/ui/PageHeader';
import { TabShell } from '../components/layout/TabShell';
import { Button } from '../components/ui/Button';
import { t } from '../i18n';

type Entry = {
  cmd: string;
  output: string;
  ret: number;
  truncated?: boolean;
  error?: boolean;
};

export const ConsolePage: Component = () => {
  const [entries, setEntries] = createSignal<Entry[]>([]);
  const [input, setInput] = createSignal('');
  const [running, setRunning] = createSignal(false);
  const [enabled, setEnabled] = createSignal(false);
  const [toggling, setToggling] = createSignal(false);

  onMount(async () => {
    try {
      const s = await fetchConsoleState();
      setEnabled(!!s.enabled);
    } catch {
      /* leave disabled */
    }
  });

  const toggle = async () => {
    if (toggling()) return;
    setToggling(true);
    try {
      const next = !enabled();
      const res = await setConsoleEnabled(next);
      setEnabled(!!res.enabled);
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

  // Auto-scroll the output to the bottom whenever it grows.
  createEffect(() => {
    entries();
    running();
    if (scrollRef) {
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
    try {
      const res = await execConsole(cmd);
      setEntries((e) => [
        ...e,
        { cmd, output: res.output ?? '', ret: res.ret ?? 0, truncated: res.truncated },
      ]);
    } catch (err) {
      setEntries((e) => [
        ...e,
        { cmd, output: (err as Error)?.message ?? 'request failed', ret: -1, error: true },
      ]);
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

  const clear = () => setEntries([]);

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
              onClick={clear}
              disabled={entries().length === 0}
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
            when={entries().length > 0}
            fallback={
              <p class="text-[var(--color-text-muted)]">{t('consoleEmpty')}</p>
            }
          >
            <For each={entries()}>
              {(e) => (
                <div class="mb-3">
                  <div class="text-[var(--color-accent)] break-all">
                    <span class="select-none opacity-60">$ </span>
                    {e.cmd}
                  </div>
                  <Show when={e.output}>
                    <pre
                      class={`whitespace-pre-wrap break-all m-0 ${
                        e.error ? 'text-[var(--color-orange)]' : 'text-[var(--color-text-primary)]'
                      }`}
                    >
                      {e.output}
                    </pre>
                  </Show>
                  <Show when={e.truncated}>
                    <div class="text-[var(--color-orange)] opacity-80">{t('consoleTruncated')}</div>
                  </Show>
                  <Show when={!e.error}>
                    <div class="text-[var(--color-text-muted)] opacity-70">ret={e.ret}</div>
                  </Show>
                </div>
              )}
            </For>
          </Show>
        </div>

        <Show when={!enabled()}>
          <p class="text-[0.82rem] text-[var(--color-orange)] bg-[var(--color-orange)]/10 border border-[var(--color-orange)]/30 rounded-[var(--radius-sm)] px-3 py-2">
            {t('consoleDisabledNotice')}
          </p>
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

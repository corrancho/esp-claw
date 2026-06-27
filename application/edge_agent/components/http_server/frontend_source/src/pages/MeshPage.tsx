import { Check, Copy } from 'lucide-solid';
import { createSignal, For, onCleanup, onMount, Show, type Component } from 'solid-js';
import { fetchMeshPeers, type MeshPeer } from '../api/client';
import { StaticConfigBlock } from '../components/ui/ConfigBlocks';
import { PageHeader } from '../components/ui/PageHeader';
import { TabShell } from '../components/layout/TabShell';
import { Button } from '../components/ui/Button';
import { t, tf } from '../i18n';
import { appStatus } from '../state/config';
import { pushToast } from '../state/toast';

const REFRESH_MS = 5000;

/** Local copy of EccPage's copyable value (EccPage does not export it). */
const CopyableValue: Component<{ label: string; value?: string }> = (props) => {
  const [copied, setCopied] = createSignal(false);
  const none = t('sysInfoNone') as string;

  const copy = async () => {
    if (!props.value) return;
    try {
      await navigator.clipboard.writeText(props.value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      pushToast(t('eccCopyFailed') as string, 'error');
    }
  };

  return (
    <div class="flex flex-col gap-2 py-1">
      <span class="text-[0.78rem] uppercase tracking-wider text-[var(--color-text-muted)] font-semibold">
        {props.label}
      </span>
      <div class="flex items-start gap-2">
        <code class="flex-1 break-all text-[0.82rem] font-mono text-[var(--color-text-primary)] bg-[var(--color-bg-subtle)] px-3 py-2 rounded-[var(--radius-sm)] border border-[var(--color-border-subtle)]">
          {props.value || none}
        </code>
        <Show when={props.value}>
          <Button size="sm" variant="secondary" onClick={copy} title={t('eccCopy') as string}>
            <Show when={copied()} fallback={<Copy class="w-4 h-4" />}>
              <Check class="w-4 h-4 text-green-400" />
            </Show>
          </Button>
        </Show>
      </div>
    </div>
  );
};

/** Format an age in ms as a short relative string ("5s", "3 min", "2 h"). */
function formatAge(ageMs: number): string {
  const sec = Math.max(0, Math.floor(ageMs / 1000));
  if (sec < 60) return tf('meshAgoSeconds', { n: sec });
  const min = Math.floor(sec / 60);
  if (min < 60) return tf('meshAgoMinutes', { n: min });
  const hours = Math.floor(min / 60);
  if (hours < 24) return tf('meshAgoHours', { n: hours });
  return tf('meshAgoDays', { n: Math.floor(hours / 24) });
}

const ShortId: Component<{ id: string }> = (props) => {
  const [copied, setCopied] = createSignal(false);
  const short = () => `${props.id.slice(0, 16)}…`;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(props.id);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      pushToast(t('eccCopyFailed') as string, 'error');
    }
  };

  return (
    <button
      type="button"
      onClick={copy}
      title={props.id}
      class="inline-flex items-center gap-1.5 font-mono text-[0.82rem] text-[var(--color-text-primary)] hover:text-[var(--color-accent)] transition"
    >
      {short()}
      <Show when={copied()} fallback={<Copy class="w-3.5 h-3.5 opacity-60" />}>
        <Check class="w-3.5 h-3.5 text-green-400" />
      </Show>
    </button>
  );
};

export const MeshPage: Component = () => {
  const nodeId = () => appStatus()?.node_id;
  const [peers, setPeers] = createSignal<MeshPeer[]>([]);
  const [total, setTotal] = createSignal(0);
  const [online, setOnline] = createSignal(0);
  const [loaded, setLoaded] = createSignal(false);

  let controller: AbortController | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;

  const refresh = async () => {
    controller?.abort();
    controller = new AbortController();
    try {
      const data = await fetchMeshPeers(controller.signal);
      // Online first, then most-recently-seen first.
      const sorted = [...(data.peers ?? [])].sort((a, b) => {
        if (a.online !== b.online) return a.online ? -1 : 1;
        return a.age_ms - b.age_ms;
      });
      setPeers(sorted);
      setTotal(data.total ?? sorted.length);
      setOnline(data.online ?? sorted.filter((p) => p.online).length);
      setLoaded(true);
    } catch (err) {
      if ((err as Error)?.name !== 'AbortError') {
        // Keep the last good list; surface transient errors quietly.
        setLoaded(true);
      }
    }
  };

  onMount(() => {
    refresh();
    timer = setInterval(refresh, REFRESH_MS);
  });

  onCleanup(() => {
    if (timer) clearInterval(timer);
    controller?.abort();
  });

  return (
    <TabShell>
      <PageHeader title={t('navMesh') as string} description={t('meshPageSubtitle') as string} />
      <div class="divide-y divide-[var(--color-border-subtle)] mt-2">
        <StaticConfigBlock title={t('meshSelfSection') as string}>
          <div class="flex flex-col gap-4 pt-2">
            <CopyableValue label={t('eccNodeId') as string} value={nodeId()} />
          </div>
        </StaticConfigBlock>

        <StaticConfigBlock title={t('meshPeersSection') as string}>
          <div class="flex flex-col gap-3 pt-2">
            <span class="text-[0.85rem] text-[var(--color-text-secondary)]">
              {tf('meshCount', { total: total(), online: online() })}
            </span>

            <Show
              when={peers().length > 0}
              fallback={
                <p class="text-[0.82rem] text-[var(--color-text-muted)] py-2">
                  {loaded() ? t('meshNoPeers') : t('sysInfoNone')}
                </p>
              }
            >
              <div class="flex flex-col divide-y divide-[var(--color-border-subtle)]">
                <For each={peers()}>
                  {(peer) => (
                    <div class="flex items-center gap-3 py-2.5">
                      <span
                        class={`w-2.5 h-2.5 rounded-full shrink-0 ${
                          peer.online ? 'bg-green-400' : 'bg-[var(--color-text-muted)]'
                        }`}
                        title={peer.online ? (t('meshOnline') as string) : (t('meshOffline') as string)}
                      />
                      <div class="flex-1 min-w-0">
                        <ShortId id={peer.node_id} />
                      </div>
                      <span class="text-[0.78rem] text-[var(--color-text-muted)] shrink-0">
                        {tf('meshLastSeen', { age: formatAge(peer.age_ms) })}
                      </span>
                    </div>
                  )}
                </For>
              </div>
            </Show>
          </div>
        </StaticConfigBlock>

        {/* Layer 2B will add a "recent conversations" section here. */}
      </div>
    </TabShell>
  );
};

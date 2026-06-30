import { Check, Copy } from 'lucide-solid';
import { createSignal, Show, type Component } from 'solid-js';
import { StaticConfigBlock } from '../components/ui/ConfigBlocks';
import { PageHeader } from '../components/ui/PageHeader';
import { TabShell } from '../components/layout/TabShell';
import { Button } from '../components/ui/Button';
import { t } from '../i18n';
import { appStatus } from '../state/config';
import { pushToast } from '../state/toast';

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

export const EccPage: Component = () => {
  const nodeId = () => appStatus()?.node_id;
  const shortId = () => nodeId()?.slice(0, 16);

  return (
    <TabShell>
      <PageHeader
        title={t('navEcc') as string}
        description={t('eccPageSubtitle') as string}
      />
      <div class="divide-y divide-[var(--color-border-subtle)] mt-2">
        <StaticConfigBlock title={t('sectionEccIdentity') as string}>
          <div class="flex flex-col gap-4 pt-2">
            <CopyableValue label={t('eccNodeId') as string} value={nodeId()} />
            <CopyableValue label={t('eccPublicKey') as string} value={appStatus()?.public_key} />
            <Show when={shortId()}>
              <div class="flex flex-col gap-1 py-1">
                <span class="text-[0.78rem] uppercase tracking-wider text-[var(--color-text-muted)] font-semibold">
                  {t('eccShortId')}
                </span>
                <code class="text-[0.82rem] font-mono text-[var(--color-text-primary)] bg-[var(--color-bg-subtle)] px-3 py-2 rounded-[var(--radius-sm)] border border-[var(--color-border-subtle)] w-fit">
                  {shortId()}
                </code>
              </div>
            </Show>
            <p class="text-[0.82rem] text-[var(--color-text-muted)] leading-relaxed border-t border-[var(--color-border-subtle)] pt-4 mt-1">
              {t('eccDescription')}
            </p>
          </div>
        </StaticConfigBlock>
      </div>
    </TabShell>
  );
};

import { createEffect, createMemo, createResource, createSignal, For, Show, type Component } from 'solid-js';
import { createStore, produce, unwrap } from 'solid-js/store';
import { t } from '../i18n';
import {
  fetchResourceMap,
  saveResourceMap,
  type ResourceEntry,
  type ResourceMap,
} from '../api/client';
import { useDirtyTracker } from '../state/dirty';
import { pushToast } from '../state/toast';
import { TabShell } from '../components/layout/TabShell';
import { PageHeader } from '../components/ui/PageHeader';
import { TextInput, SelectInput } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Banner } from '../components/ui/Banner';
import { SavePanel } from '../components/ui/SavePanel';
import { RestartConfirmModal } from '../components/system/RestartConfirmModal';

/* ESP32-S3 exposes GPIO0..GPIO48; the firmware re-validates each pin with
 * GPIO_IS_VALID_GPIO, so an out-of-range pick is rejected server-side. */
const MAX_GPIO = 48;

function parseReserved(text: string): number[] {
  return text
    .split(',')
    .map((tok) => tok.trim())
    .filter((tok) => tok.length > 0)
    .map((tok) => Number.parseInt(tok, 10))
    .filter((n) => Number.isInteger(n));
}

export const ResourceMapPage: Component<{ onRestartRequest: () => void }> = (props) => {
  const [data, { mutate }] = createResource<ResourceMap>(() => fetchResourceMap());

  // Fine-grained store so editing one field does not recreate the row DOM
  // (a plain signal array would lose input focus on every keystroke).
  const [rows, setRows] = createStore<ResourceEntry[]>([]);
  const [reservedText, setReservedText] = createSignal('');
  const [loaded, setLoaded] = createSignal(false);
  const [saving, setSaving] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [confirmOpen, setConfirmOpen] = createSignal(false);
  // Editing pin assignments can disable peripherals or conflict with board
  // hardware, so gate all mutations behind an explicit dev-mode opt-in.
  const [devMode, setDevMode] = createSignal(false);

  const toggleDevMode = () => {
    if (!devMode()) {
      if (!window.confirm(t('resourcesDevModeConfirm') as string)) return;
    }
    setDevMode(!devMode());
  };
  const requireDevMode = () => {
    if (!devMode()) {
      pushToast(t('resourcesDevModeRequired') as string, 'error');
      return false;
    }
    return true;
  };

  // Seed local editable state once the map arrives.
  createEffect(() => {
    const map = data();
    if (map && !loaded()) {
      setRows(map.resources.map((r) => ({ ...r })));
      setReservedText(map.reserved_pins.join(', '));
      setLoaded(true);
    }
  });

  const types = () => data()?.types ?? [];
  const factoryReserved = () => data()?.factory_reserved ?? [];

  // Pins blocked from assignment: board-reserved plus the user's manual list.
  const blockedPins = createMemo(() => {
    const set = new Map<number, string>();
    for (const f of factoryReserved()) set.set(f.pin, f.owner);
    for (const p of parseReserved(reservedText())) {
      if (!set.has(p)) set.set(p, t('resourcesPinReserved') as string);
    }
    return set;
  });

  const dirty = createMemo(() => {
    const map = data();
    if (!map) return false;
    const cur = JSON.stringify({ rows: rows, reserved: parseReserved(reservedText()) });
    const orig = JSON.stringify({ rows: map.resources, reserved: map.reserved_pins });
    return cur !== orig;
  });
  useDirtyTracker('resources', dirty);

  const addRow = () => {
    if (!requireDevMode()) return;
    const firstType = types()[0]?.key ?? 'gpio_out';
    setRows(rows.length, { name: '', type: firstType, pin: 0 });
  };
  const updateRow = (index: number, patch: Partial<ResourceEntry>) => {
    setRows(index, patch);
  };
  const removeRow = (index: number) => {
    if (!requireDevMode()) return;
    setRows(produce((arr) => arr.splice(index, 1)));
  };

  const handleSave = async () => {
    if (!requireDevMode()) return;
    setSaving(true);
    setError(null);
    try {
      const snapshot = unwrap(rows).map((r) => ({ ...r }));
      const reserved = parseReserved(reservedText());
      await saveResourceMap({ resources: snapshot, reserved_pins: reserved });
      // Adopt the saved state as the new baseline.
      mutate((prev) =>
        prev ? { ...prev, resources: snapshot, reserved_pins: reserved } : prev,
      );
      setConfirmOpen(true);
    } catch (err) {
      setError((err as Error).message || 'Failed to save resource map');
    } finally {
      setSaving(false);
    }
  };

  const discard = () => {
    const map = data();
    if (!map) return;
    setRows(map.resources.map((r) => ({ ...r })));
    setReservedText(map.reserved_pins.join(', '));
    setError(null);
  };

  return (
    <TabShell>
      <PageHeader
        title={t('resourcesTitle') as string}
        description={t('resourcesSubtitle') as string}
        actions={
          <Button size="sm" variant="secondary" active={devMode()} onClick={toggleDevMode}>
            {devMode() ? t('resourcesDevModeOn') : t('resourcesDevMode')}
          </Button>
        }
      />

      <Show when={error()}>
        <div class="px-5 pt-4">
          <Banner kind="error" message={error() ?? undefined} />
        </div>
      </Show>

      <div class="px-5 pt-4">
        <Show
          when={rows.length > 0}
          fallback={
            <p class="text-[0.85rem] text-[var(--color-text-muted)] py-3">{t('resourcesEmpty')}</p>
          }
        >
          <table class="w-full border-collapse text-sm">
            <thead>
              <tr class="text-left text-[0.78rem] text-[var(--color-text-muted)]">
                <th class="py-2 pr-3">{t('resourcesName')}</th>
                <th class="py-2 pr-3">{t('resourcesType')}</th>
                <th class="py-2 pr-3">{t('resourcesPin')}</th>
                <th class="py-2 w-16">{t('resourcesActions')}</th>
              </tr>
            </thead>
            <tbody>
              <For each={rows}>
                {(row, index) => (
                  <tr class="align-top border-t border-[var(--color-border-subtle)]">
                    <td class="py-2 pr-3">
                      <TextInput
                        value={row.name}
                        disabled={!devMode()}
                        placeholder={t('resourcesNamePlaceholder') as string}
                        onInput={(e) => updateRow(index(), { name: e.currentTarget.value })}
                      />
                    </td>
                    <td class="py-2 pr-3">
                      <SelectInput
                        value={row.type}
                        disabled={!devMode()}
                        onChange={(e) => updateRow(index(), { type: e.currentTarget.value })}
                      >
                        <For each={types()}>
                          {(opt) => (
                            <option value={opt.key} selected={opt.key === row.type}>
                              {opt.label}
                            </option>
                          )}
                        </For>
                      </SelectInput>
                    </td>
                    <td class="py-2 pr-3">
                      <SelectInput
                        value={String(row.pin)}
                        disabled={!devMode()}
                        onChange={(e) =>
                          updateRow(index(), { pin: Number.parseInt(e.currentTarget.value, 10) })
                        }
                      >
                        <For each={Array.from({ length: MAX_GPIO + 1 }, (_, i) => i)}>
                          {(pin) => {
                            const owner = blockedPins().get(pin);
                            const blocked = owner !== undefined && pin !== row.pin;
                            return (
                              <option
                                value={String(pin)}
                                disabled={blocked}
                                selected={pin === row.pin}
                              >
                                {`GPIO${pin}` + (owner ? ` (${owner})` : '')}
                              </option>
                            );
                          }}
                        </For>
                      </SelectInput>
                    </td>
                    <td class="py-2">
                      <Button
                        variant="danger-ghost"
                        size="sm"
                        disabled={!devMode()}
                        onClick={() => removeRow(index())}
                      >
                        {t('resourcesDelete')}
                      </Button>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </Show>

        <div class="pt-3">
          <Button variant="secondary" size="sm" disabled={!devMode()} onClick={addRow}>
            + {t('resourcesAdd')}
          </Button>
        </div>
      </div>

      <div class="px-5 pt-6">
        <TextInput
          full
          label={t('resourcesReservedTitle') as string}
          hint={t('resourcesReservedNote') as string}
          placeholder="0, 3, 19, 20, 35, 36, 37, 43, 44, 45, 46"
          value={reservedText()}
          disabled={!devMode()}
          onInput={(e) => setReservedText(e.currentTarget.value)}
        />
        <Show when={factoryReserved().length > 0}>
          <p class="text-[0.78rem] text-[var(--color-text-muted)] m-0 pt-3">
            {t('resourcesFactoryReservedNote')}{' '}
            {factoryReserved()
              .map((f) => `GPIO${f.pin} (${f.owner})`)
              .join(', ')}
          </p>
        </Show>
      </div>

      <SavePanel
        dirty={dirty()}
        saving={saving()}
        onSave={() => handleSave().catch(() => undefined)}
        onDiscard={discard}
        note={t('restartHint') as string}
      />
      <RestartConfirmModal
        open={confirmOpen()}
        onClose={() => setConfirmOpen(false)}
        onConfirm={() => {
          setConfirmOpen(false);
          props.onRestartRequest();
        }}
        subtitle={t('restartHint') as string}
      />
    </TabShell>
  );
};

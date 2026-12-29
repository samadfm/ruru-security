<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Card, EmptyState, InfoTip, Badge } from '../lib/ui';
  import { findReused, isOld, passwordStrength, type VaultItem } from '../lib/vault/health';

  interface Props {
    readonly items: readonly VaultItem[];
  }

  let { items }: Props = $props();

  const OLD_DAYS = 90;

  const weakItems = $derived(items.filter((item) => passwordStrength(item.password) <= 1));
  const reusedGroups = $derived(findReused(items));
  const reusedItemIds = $derived(new Set(reusedGroups.flat()));
  const oldItems = $derived(items.filter((item) => isOld(item, OLD_DAYS)));

  const weakCount = $derived(weakItems.length);
  const reusedCount = $derived(reusedItemIds.size);
  const oldCount = $derived(oldItems.length);
</script>

<Card heading="Password health" subheading="Checks for weak, reused and old passwords across your vault items.">
  {#if items.length === 0}
    <EmptyState title="No items to check" detail="Add vault items first, then check password health." />
  {:else}
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: var(--glass-space-4); margin-bottom: var(--glass-space-4);">
      <div class="glass-surface-dense" style="padding: var(--glass-space-4); border-radius: var(--glass-radius-md); display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <span style="font-size: var(--glass-type-xs); color: var(--glass-text-muted);">Weak passwords</span>
        <span style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold);">{weakCount}</span>
        <InfoTip text="A weak password is shorter than eight characters or missing character classes." />
      </div>
      <div class="glass-surface-dense" style="padding: var(--glass-space-4); border-radius: var(--glass-radius-md); display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <span style="font-size: var(--glass-type-xs); color: var(--glass-text-muted);">Reused passwords</span>
        <span style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold);">{reusedCount}</span>
        <InfoTip text="Items that share the same password. Reusing a password puts all those items at risk if one is compromised." />
      </div>
      <div class="glass-surface-dense" style="padding: var(--glass-space-4); border-radius: var(--glass-radius-md); display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <span style="font-size: var(--glass-type-xs); color: var(--glass-text-muted);">Old passwords</span>
        <span style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold);">{oldCount}</span>
        <InfoTip text="Passwords not changed in the last ninety days." />
      </div>
    </div>

    {#if weakCount > 0}
      <div style="margin-bottom: var(--glass-space-4);">
        <h3 style="font-size: var(--glass-type-sm); font-weight: var(--glass-weight-semibold); margin: 0 0 var(--glass-space-2) 0;">Weak passwords ({weakCount})</h3>
        <ul style="margin: 0; padding-left: var(--glass-space-4);">
          {#each weakItems as item (item.id)}
            <li style="margin-bottom: var(--glass-space-1); font-size: var(--glass-type-sm); display: flex; justify-content: space-between; align-items: center;">
              {item.id}
              <Badge tone="danger">Weak</Badge>
            </li>
          {/each}
        </ul>
      </div>
    {/if}

    {#if reusedCount > 0}
      <div style="margin-bottom: var(--glass-space-4);">
        <h3 style="font-size: var(--glass-type-sm); font-weight: var(--glass-weight-semibold); margin: 0 0 var(--glass-space-2) 0;">Reused passwords ({reusedCount})</h3>
        <ul style="margin: 0; padding-left: var(--glass-space-4);">
          {#each reusedGroups as group (group[0])}
            <li style="margin-bottom: var(--glass-space-1); font-size: var(--glass-type-sm); display: flex; justify-content: space-between; align-items: center;">
              {group.join(', ')}
              <Badge tone="warning">Reused</Badge>
            </li>
          {/each}
        </ul>
      </div>
    {/if}

    {#if oldCount > 0}
      <div>
        <h3 style="font-size: var(--glass-type-sm); font-weight: var(--glass-weight-semibold); margin: 0 0 var(--glass-space-2) 0;">Old passwords ({oldCount})</h3>
        <ul style="margin: 0; padding-left: var(--glass-space-4);">
          {#each oldItems as item (item.id)}
            <li style="margin-bottom: var(--glass-space-1); font-size: var(--glass-type-sm); display: flex; justify-content: space-between; align-items: center;">
              {item.id}
              <Badge tone="warning">Old</Badge>
            </li>
          {/each}
        </ul>
      </div>
    {/if}

    {#if weakCount === 0 && reusedCount === 0 && oldCount === 0}
      <div class="glass-notice glass-notice--success" role="status">
        No weak, reused or old passwords found.
      </div>
    {/if}
  {/if}
</Card>

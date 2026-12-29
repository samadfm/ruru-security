<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiAuditEntry } from '../lib/api';
  import { Button, Card, EmptyState, InfoTip, Input, PageHeader, Select, Skeleton } from '../lib/ui';
  import help from '../lib/help/activity';

  let { clientId = '' }: { clientId?: string } = $props();
  let items = $state<ApiAuditEntry[]>([]);
  let nextBefore = $state<number | undefined>(undefined);
  let loading = $state(false);
  let error = $state('');
  let filter = $state('');
  let eventFilter = $state('all');

  const visible = $derived(items.filter((entry) => {
    const query = filter.trim().toLowerCase();
    const matchesText = query === '' || [entry.action, entry.actor, entry.target ?? '', entry.details?.email ?? ''].some((value) => value.toLowerCase().includes(query));
    const matchesKind = eventFilter === 'all' || (eventFilter === 'sign-in' ? /sign.?in|login|logout|auth/i.test(entry.action) : !/sign.?in|login|logout|auth/i.test(entry.action));
    return matchesText && matchesKind;
  }));

  async function load(more = false): Promise<void> {
    loading = true;
    error = '';
    try {
      const before = more ? nextBefore : undefined;
      const resp = clientId ? await ruruApi.getClientAudit(clientId, before) : await ruruApi.getAudit(before);
      items = more ? [...items, ...resp.items] : resp.items;
      nextBefore = resp.next_before;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load the audit log.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void clientId;
    void load(false);
  });

  function friendlyAction(action: string): string {
    return action.startsWith('api.') ? action.slice(4) : action;
  }

  function when(value: string): string {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  }

  function timeAgo(value: string): string {
    const date = new Date(value);
    const elapsed = Date.now() - date.getTime();
    if (Number.isNaN(elapsed)) return value;
    const minutes = Math.max(0, Math.floor(elapsed / 60000));
    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours} hr ago`;
    const days = Math.floor(hours / 24);
    return `${days} day${days === 1 ? '' : 's'} ago`;
  }
</script>

<div class="activity-page">
  <PageHeader title={clientId ? 'Client activity' : 'Activity'} detail="A record of sign ins and changes made in the console." {help}>
    {#snippet actions()}
      <Button variant="secondary" loading={loading} onclick={() => void load(false)}>Refresh</Button>
    {/snippet}
  </PageHeader>

  <Card>
    <div class="activity-filters">
      <Input id="activity-search" label="Search activity" help="Search by person, action, email or target." type="search" bind:value={filter} />
      <div class="activity-type-filter"><Select id="activity-kind" label="Activity type" bind:value={eventFilter} options={[
        { value: 'all', label: 'All activity' },
        { value: 'sign-in', label: 'Sign ins' },
        { value: 'changes', label: 'Changes' },
      ]} /><InfoTip text="Sign ins includes authentication events. Changes includes other recorded console actions." /></div>
    </div>

    {#if loading && items.length === 0}
      <Skeleton lines={6} label="Loading activity" />
    {:else if error && items.length === 0}
      <EmptyState title="Activity could not load" detail={error}>
        {#snippet action()}<Button variant="secondary" onclick={() => void load(false)}>Try again</Button>{/snippet}
      </EmptyState>
    {:else}
      {#if error}<p class="inline-error" role="status">{error} <Button variant="secondary" onclick={() => void load(false)}>Try again</Button></p>{/if}
      {#if visible.length === 0}
        <EmptyState title="No activity found" detail={filter || eventFilter !== 'all' ? 'Try changing your search or activity type.' : 'Activity will appear here as people use the console.'} />
      {:else}
        <ol class="timeline" aria-label="Console activity timeline">
          {#each visible as entry (entry.id)}
            <li class="timeline-entry">
              <span class="timeline-mark" aria-hidden="true"></span>
              <div class="timeline-card">
                <div class="entry-heading">
                  <div><h2>{friendlyAction(entry.action)}</h2><p>{entry.details?.email || entry.actor}</p></div>
                  <time datetime={entry.at} title={when(entry.at)}>{timeAgo(entry.at)}</time>
                </div>
                <dl>
                  {#if entry.target}<div><dt>Target</dt><dd>{entry.target}</dd></div>{/if}
                  {#if entry.details?.outcome}<div><dt>Result</dt><dd class:failed={entry.details.outcome === 'failure'}>{entry.details.outcome === 'failure' ? 'Failed' : entry.details.outcome === 'rate_limited' ? 'Rate limited' : 'Completed'}{entry.details.status ? ` (${entry.details.status})` : ''}{entry.details.detail ? `: ${entry.details.detail}` : ''}</dd></div>{/if}
                  {#if entry.details?.source_ip}<div><dt>Source</dt><dd>{entry.details.source_ip}</dd></div>{/if}
                </dl>
              </div>
            </li>
          {/each}
        </ol>
      {/if}
      {#if nextBefore}
        <div class="older-row"><Button variant="secondary" loading={loading} onclick={() => void load(true)}>Load older activity</Button></div>
      {/if}
      <p class="privacy-note">Request contents such as passwords and codes are never stored in this activity log.</p>
    {/if}
  </Card>
</div>

<style>
  .activity-page { display: grid; gap: var(--glass-space-4); color: var(--glass-text-primary); }
  .activity-filters { display: grid; grid-template-columns: minmax(220px, 1fr) minmax(170px, 240px); gap: var(--glass-space-4); margin-bottom: var(--glass-space-6); }
  .activity-type-filter { display: flex; align-items: end; gap: var(--glass-space-1); }
  .timeline { list-style: none; margin: 0; padding: 0 0 0 var(--glass-space-5); border-left: 2px solid var(--glass-border-subtle); }
  .timeline-entry { position: relative; padding: 0 0 var(--glass-space-4) var(--glass-space-5); }
  .timeline-mark { position: absolute; top: var(--glass-space-4); left: -7px; width: 12px; height: 12px; border-radius: 50%; background: var(--glass-status-info); box-shadow: var(--glass-shadow-sm); }
  .timeline-card { border: 1px solid var(--glass-border-subtle); border-radius: var(--glass-radius-md); padding: var(--glass-space-4); background: var(--glass-surface-fill); box-shadow: var(--glass-shadow-sm); }
  .entry-heading { display: flex; justify-content: space-between; align-items: flex-start; gap: var(--glass-space-4); }
  .entry-heading h2 { margin: 0; font-size: var(--glass-type-md); font-weight: var(--glass-weight-bold); overflow-wrap: anywhere; }
  .entry-heading p { margin: var(--glass-space-1) 0 0; color: var(--glass-text-secondary); font-size: var(--glass-type-base); }
  .entry-heading time { flex: 0 0 auto; color: var(--glass-text-secondary); font-size: var(--glass-type-xs); }
  .timeline-card dl { display: flex; flex-wrap: wrap; gap: var(--glass-space-2) var(--glass-space-5); margin: var(--glass-space-4) 0 0; }
  .timeline-card dl div { display: flex; flex-wrap: wrap; gap: var(--glass-space-1) var(--glass-space-2); min-width: 0; }
  .timeline-card dt { color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  .timeline-card dd { margin: 0; font-size: var(--glass-type-base); overflow-wrap: anywhere; }
  .timeline-card dd.failed { color: var(--glass-status-danger); font-weight: var(--glass-weight-semibold); }
  .inline-error { color: var(--glass-status-danger); }
  .older-row { display: flex; justify-content: center; margin-top: var(--glass-space-4); }
  .privacy-note { margin: var(--glass-space-6) 0 0; color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  @media (max-width: 640px) { .activity-filters { grid-template-columns: 1fr; } .entry-heading { flex-direction: column; gap: var(--glass-space-2); } }
</style>

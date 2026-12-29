<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Input, Select, Toggle, Card, Badge, StatusPill, Table, Tabs, Drawer, Modal, Toast, Skeleton, EmptyState, PageHeader, showToast } from './index';
  let selected = $state('one');
  let enabled = $state(true);
  let modalOpen = $state(true);
  let drawerOpen = $state(true);
  let inputValue = $state('Example value');
  const tabs = [{ id: 'one', label: 'Overview' }, { id: 'two', label: 'Details' }, { id: 'three', label: 'History' }];
  const columns = [{ key: 'name', label: 'Name', sortable: true }, { key: 'state', label: 'State' }];
  const rows = [{ name: 'Workstation 01', state: 'Protected' }, { name: 'Laptop 02', state: 'Review needed' }];
</script>

<main class="ui-gallery">
  <PageHeader title="UI component gallery" detail="Keyboard usable controls in both themes." />
  <section class="ui-gallery-grid">
    <Card heading="Actions and status"><div class="ui-gallery-row"><Button>Primary</Button><Button variant="secondary">Secondary</Button><Button variant="quiet">Quiet</Button><Button variant="danger">Danger</Button><Button loading>Loading</Button></div><p><Badge>Default badge</Badge> <StatusPill tone="good">Protected</StatusPill> <StatusPill tone="warning">Needs review</StatusPill> <StatusPill tone="critical">Action needed</StatusPill></p></Card>
    <Card heading="Form controls"><div class="ui-gallery-stack"><Input id="gallery-input" label="Device name" bind:value={inputValue} help="A short label for this device." /><Select id="gallery-select" label="Client" options={[{ value: 'a', label: 'Acme' }, { value: 'b', label: 'Example' }]} /><Toggle id="gallery-toggle" label="Send updates" bind:checked={enabled} /></div></Card>
    <Card heading="Table"><Table {columns} {rows} caption="Example devices" onSort={(key) => showToast(`Sorted by ${key}`)} /></Card>
    <Card heading="Tabs and loading"><Tabs {tabs} active={selected} onchange={(id) => selected = id} /><Skeleton lines={3} /></Card>
    <Card heading="Empty and notifications"><EmptyState title="No alerts yet" detail="New alerts will appear here." /><div class="ui-gallery-row"><Button variant="secondary" onclick={() => showToast('Saved changes', 'good')}>Show toast</Button><Button variant="secondary" onclick={() => showToast('Please check this setting', 'warning')}>Show warning</Button></div><Toast /></Card>
    <Card heading="Overlays"><div class="ui-gallery-row"><Button variant="secondary" onclick={() => modalOpen = true}>Open modal</Button><Button variant="secondary" onclick={() => drawerOpen = true}>Open drawer</Button></div></Card>
  </section>
  <Modal open={modalOpen} title="Example dialog" onclose={() => modalOpen = false}><p>Press Escape to close this dialog. Tab stays within the dialog.</p><Button onclick={() => modalOpen = false}>Done</Button></Modal>
  <Drawer open={drawerOpen} title="Example side panel" onclose={() => drawerOpen = false}><p>Press Escape or use the close control to return.</p></Drawer>
</main>

<style>
  .ui-gallery { min-height: 100vh; padding: 32px; background: var(--ui-neutral-50); color: var(--ui-neutral-900); }
  .ui-gallery-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; margin-top: 24px; }
  .ui-gallery-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .ui-gallery-stack { display: grid; gap: 16px; }
</style>

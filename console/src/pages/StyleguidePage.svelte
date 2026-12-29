<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Card, Button, Input, Select, Textarea, Toggle, Tabs, Table, Badge, StatusPill, Modal, Toast, EmptyState, Spinner, Skeleton, Sidebar, Topbar, showToast } from '../lib/ui';

  let modalOpen = $state(false);
  let drawerOpen = $state(false);
  let selectedTab = $state('overview');
  let inputValue = $state('Example device name');
  let toggleValue = $state(true);
  let textareaValue = $state('Example description text...');
  let selectValue = $state('a');
  let toastCount = $state(0);

  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'details', label: 'Details' },
    { id: 'history', label: 'History' },
  ];

  const tableColumns = [
    { key: 'name', label: 'Device', sortable: true },
    { key: 'status', label: 'Status', nowrap: true },
    { key: 'version', label: 'Agent Version' },
  ];

  const tableRows = [
    { name: 'Workstation-01', status: 'Protected', version: '1.2.3' },
    { name: 'Laptop-02', status: 'Review needed', version: '1.2.2' },
    { name: 'Server-03', status: 'Action needed', version: '1.1.0' },
    { name: 'Mobile-04', status: 'Protected', version: '1.2.3' },
  ];

  function showToastDemo(tone: 'info' | 'good' | 'warning' | 'critical') {
    toastCount++;
    showToast(`Toast #${toastCount} — ${tone} message`, tone);
  }

  function openDrawer() {
    drawerOpen = true;
  }

  function closeDrawer() {
    drawerOpen = false;
  }

  // Icon paths for Sidebar
  const iconDashboard = 'M3 12l9-8 9 8M5 10v10h14V10';
  const iconClients = 'M4 20h16M6 20V7l6-3 6 3v13';
  const iconDevices = 'M4 5h16v11H4zM8 20h8M12 16v4';
  const iconAv = 'M12 3v18M19 12H5';
  const iconWeb = 'M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z';
  const iconPolicies = 'M5 7h14M5 12h14M5 17h14';
  const iconTeam = 'M9 11a3 3 0 100-6 3 3 0 000 6zM3 20a6 6 0 0112 0';

</script>

{#snippet emptyAction()}
  <Button variant="secondary" onclick={() => showToast('Create alert demo', 'info')}>
    Create demo alert
  </Button>
{/snippet}

<svelte:head>
  <title>Styleguide — Ruru Console</title>
</svelte:head>

<div class="glass-layout">
  <Sidebar
    items={[
      { key: 'dashboard', id: 'dashboard', label: 'Dashboard', iconPath: iconDashboard, active: true },
      { key: 'clients', id: 'clients', label: 'Clients', iconPath: iconClients },
      { key: 'devices', id: 'devices', label: 'Devices', iconPath: iconDevices },
    ]}
    protectedItems={[
      { key: 'av', id: 'protection-antivirus', label: 'Antivirus', iconPath: iconAv },
      { key: 'web', id: 'protection-web', label: 'Web Protection', iconPath: iconWeb },
    ]}
    settingsItems={[
      { key: 'policies', id: 'policies', label: 'Rules', iconPath: iconPolicies },
      { key: 'team', id: 'team', label: 'Team', iconPath: iconTeam },
    ]}
    brandTitle="Ruru"
    brandSubtitle="Styleguide"
    version="0.1.0"
  />

  <div class="glass-main">
    <Topbar
      title="Design System Styleguide"
      detail="All Ruru Glass components in every state. Resize to test responsive behaviour."
      updatedLabel="Last updated just now"
      userEmail="admin@example.com"
    />

    <main class="glass-content">
      <section class="glass-grid-2">
        <Card heading="Buttons" subheading="Primary, secondary, danger, ghost variants with loading and disabled states">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3); align-items: center; margin-bottom: var(--glass-space-4);">
            <Button>Primary</Button>
            <Button variant="secondary">Secondary</Button>
            <Button variant="danger">Danger</Button>
            <Button variant="ghost">Ghost</Button>
            <Button loading>Loading</Button>
            <Button disabled>Disabled</Button>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3); align-items: center;">
            <Button size="sm">Small</Button>
            <Button size="md">Medium</Button>
            <Button size="lg">Large</Button>
          </div>
        </Card>

        <Card heading="Form Controls" subheading="Input, Select, Textarea, Toggle with help, error, and disabled states">
          <div style="display: grid; gap: var(--glass-space-4);">
            <Input
              id="sg-input"
              label="Device name"
              bind:value={inputValue}
              help="A short label for this device."
              tip="Use a recognisable name like 'John's Laptop'."
            />
            <Select
              id="sg-select"
              label="Client"
              options={[{ value: 'a', label: 'Acme Corp' }, { value: 'b', label: 'Example Inc' }]}
              bind:value={selectValue}
              help="Select the client this device belongs to."
            />
            <Textarea
              id="sg-textarea"
              label="Description"
              bind:value={textareaValue}
              help="Optional description for this device."
              rows={3}
            />
            <Toggle
              id="sg-toggle"
              label="Send updates"
              bind:checked={toggleValue}
              help="Enable automatic update notifications."
            />
          </div>
          <div style="display: grid; gap: var(--glass-space-4); margin-top: var(--glass-space-4); padding-top: var(--glass-space-4); border-top: 1px solid rgba(255,255,255,0.08);">
            <Input id="sg-input-error" label="With error" value="Invalid value" error="This field has an error" />
            <Input id="sg-input-disabled" label="Disabled" value="Cannot edit" disabled />
          </div>
        </Card>
      </section>

      <section class="glass-grid-2">
        <Card heading="Tabs" subheading="Keyboard navigable tab groups">
          <Tabs tabs={tabs} active={selectedTab} onchange={(id) => selectedTab = id} />
          <div style="margin-top: var(--glass-space-4); padding: var(--glass-space-4); background: var(--glass-surface-fill); border-radius: var(--glass-radius-sm);">
            <p style="margin: 0; color: var(--glass-text-secondary);">Active tab: <strong>{selectedTab}</strong></p>
          </div>
        </Card>

        <Card heading="Table" subheading="Sortable, responsive, dense glass surface">
          <Table
            columns={tableColumns}
            rows={tableRows}
            caption="Example devices"
            onSort={(key) => showToast(`Sorted by ${key}`, 'info')}
          />
        </Card>
      </section>

      <section class="glass-grid-2">
        <Card heading="Badges &amp; Status" subheading="Semantic colours with soft glow">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-2); align-items: center; margin-bottom: var(--glass-space-4);">
            <Badge>Default badge</Badge>
            <Badge tone="protected">Protected</Badge>
            <Badge tone="warning">Warning</Badge>
            <Badge tone="danger">Danger</Badge>
            <Badge tone="info">Info</Badge>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-2); align-items: center;">
            <StatusPill tone="protected">Protected</StatusPill>
            <StatusPill tone="warning">Needs review</StatusPill>
            <StatusPill tone="danger">Action needed</StatusPill>
            <StatusPill tone="critical">Critical</StatusPill>
            <StatusPill tone="info">Information</StatusPill>
          </div>
        </Card>

        <Card heading="Empty States" subheading="Illustrated empty states with actions">
          <EmptyState
            title="No alerts yet"
            detail="New alerts will appear here automatically."
            action={emptyAction}
          />
        </Card>
      </section>

      <section class="glass-grid-2">
        <Card heading="Skeleton Loaders" subheading="Animated placeholders for loading content">
          <Skeleton lines={3} label="Loading card content" />
        </Card>

        <Card heading="Spinners" subheading="Loading indicators in multiple sizes">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-4); align-items: center;">
            <Spinner size="sm" label="Small spinner" />
            <Spinner size="md" label="Medium spinner" />
            <Spinner size="lg" label="Large spinner" />
            <Spinner size="inline" label="Inline spinner" />
            <span style="color: var(--glass-text-secondary);">Inline with text</span>
          </div>
        </Card>
      </section>

      <section class="glass-grid-2">
        <Card heading="Modal Dialog" subheading="Focus-trapped, accessible dialog with ESC to close">
          <div style="display: flex; gap: var(--glass-space-3);">
            <Button variant="secondary" onclick={() => modalOpen = true}>Open modal</Button>
            <Button variant="secondary" onclick={() => openDrawer()}>Open drawer</Button>
          </div>
        </Card>

        <Card heading="Toasts" subheading="Auto-dismissing notifications with semantic tones">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-2);">
            <Button variant="secondary" onclick={() => showToastDemo('info')}>Info toast</Button>
            <Button variant="secondary" onclick={() => showToastDemo('good')}>Success toast</Button>
            <Button variant="secondary" onclick={() => showToastDemo('warning')}>Warning toast</Button>
            <Button variant="secondary" onclick={() => showToastDemo('critical')}>Critical toast</Button>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Cards" subheading="Glass surfaces with hover elevation and dense variant">
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: var(--glass-space-4);">
            <Card heading="Standard Card" subheading="Default glass surface" interactive>
              <p style="margin: 0; color: var(--glass-text-secondary);">Hover to see elevation effect. Click for interaction feedback.</p>
            </Card>
            <Card heading="Dense Card" subheading="Denser glass for tables and lists" dense>
              <p style="margin: 0; color: var(--glass-text-secondary);">Use for table cards and data-dense views. Max 2 glass layers per view.</p>
            </Card>
            <Card heading="Interactive Card" subheading="Clickable with transform feedback" interactive>
              <p style="margin: 0; color: var(--glass-text-secondary);">Transforms on hover, depresses on active.</p>
            </Card>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Form Layout" subheading="Responsive grid with labels and fields">
          <form class="glass-form">
            <div class="glass-form-row">
              <label for="fl-name">Full name</label>
              <Input id="fl-name" label="Full name" placeholder="John Doe" />
            </div>
            <div class="glass-form-row">
              <label for="fl-email">Email</label>
              <Input id="fl-email" label="Email" type="email" placeholder="john@example.com" />
            </div>
            <div class="glass-form-row glass-form-row--full">
              <Input id="fl-bio" label="Bio" placeholder="Tell us about yourself..." />
            </div>
            <div class="glass-form-row">
              <label for="fl-role">Role</label>
              <Select
                id="fl-role"
                label="Role"
                options={[{ value: 'admin', label: 'Admin' }, { value: 'user', label: 'User' }]}
              />
            </div>
            <div style="display: flex; gap: var(--glass-space-3); margin-top: var(--glass-space-4);">
              <Button>Save</Button>
              <Button variant="secondary">Cancel</Button>
            </div>
          </form>
        </Card>
      </section>

      <section>
        <Card heading="Colour Tokens" subheading="Semantic colour palette with glow effects">
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: var(--glass-space-3);">
            <div style="padding: var(--glass-space-4); background: var(--glass-status-protected-bg); border: 1px solid var(--glass-status-protected-border); border-radius: var(--glass-radius-sm); box-shadow: var(--glass-status-protected-glow);">
              <div style="font-weight: var(--glass-weight-bold); color: var(--glass-status-protected);">Protected</div>
              <div style="font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-top: var(--glass-space-1);">#10b981</div>
            </div>
            <div style="padding: var(--glass-space-4); background: var(--glass-status-warning-bg); border: 1px solid var(--glass-status-warning-border); border-radius: var(--glass-radius-sm); box-shadow: var(--glass-status-warning-glow);">
              <div style="font-weight: var(--glass-weight-bold); color: var(--glass-status-warning);">Warning</div>
              <div style="font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-top: var(--glass-space-1);">#f59e0b</div>
            </div>
            <div style="padding: var(--glass-space-4); background: var(--glass-status-danger-bg); border: 1px solid var(--glass-status-danger-border); border-radius: var(--glass-radius-sm); box-shadow: var(--glass-status-danger-glow);">
              <div style="font-weight: var(--glass-weight-bold); color: var(--glass-status-danger);">Danger</div>
              <div style="font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-top: var(--glass-space-1);">#ef4444</div>
            </div>
            <div style="padding: var(--glass-space-4); background: var(--glass-status-info-bg); border: 1px solid var(--glass-status-info-border); border-radius: var(--glass-radius-sm); box-shadow: var(--glass-status-info-glow);">
              <div style="font-weight: var(--glass-weight-bold); color: var(--glass-status-info);">Info</div>
              <div style="font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-top: var(--glass-space-1);">#3b82f6</div>
            </div>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Typography Scale" subheading="Inter font, bundled locally">
          <div style="display: grid; gap: var(--glass-space-3);">
            <div style="font-size: var(--glass-type-4xl); font-weight: var(--glass-weight-bold);">Display 4xl — 40px</div>
            <div style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold);">Display 3xl — 32px</div>
            <div style="font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold);">Heading 2xl — 24px</div>
            <div style="font-size: var(--glass-type-xl); font-weight: var(--glass-weight-semibold);">Heading xl — 20px</div>
            <div style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold);">Heading lg — 18px</div>
            <div style="font-size: var(--glass-type-md); font-weight: var(--glass-weight-medium);">Body md — 16px</div>
            <div style="font-size: var(--glass-type-base); font-weight: var(--glass-weight-normal);">Body base — 14px</div>
            <div style="font-size: var(--glass-type-sm); font-weight: var(--glass-weight-normal); color: var(--glass-text-secondary);">Caption sm — 12px</div>
            <div style="font-size: var(--glass-type-xs); font-weight: var(--glass-weight-normal); color: var(--glass-text-muted);">Caption xs — 11px</div>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Spacing Scale" subheading="Consistent 4px base unit">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3); align-items: center;">
            <span style="padding: var(--glass-space-1); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-1: 4px</span>
            <span style="padding: var(--glass-space-2); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-2: 8px</span>
            <span style="padding: var(--glass-space-3); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-3: 12px</span>
            <span style="padding: var(--glass-space-4); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-4: 16px</span>
            <span style="padding: var(--glass-space-5); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-5: 20px</span>
            <span style="padding: var(--glass-space-6); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); font-family: monospace; font-size: var(--glass-type-xs);">space-6: 24px</span>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Border Radius" subheading="Rounded corners for glass surfaces">
          <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3); align-items: center;">
            <span style="width: 60px; height: 60px; background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); display: flex; align-items: center; justify-content: center; font-size: var(--glass-type-xs);">sm 14px</span>
            <span style="width: 60px; height: 60px; background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-md); display: flex; align-items: center; justify-content: center; font-size: var(--glass-type-xs);">md 16px</span>
            <span style="width: 60px; height: 60px; background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-lg); display: flex; align-items: center; justify-content: center; font-size: var(--glass-type-xs);">lg 20px</span>
            <span style="width: 60px; height: 60px; background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-full); display: flex; align-items: center; justify-content: center; font-size: var(--glass-type-xs);">full</span>
          </div>
        </Card>
      </section>

      <section>
        <Card heading="Shadows &amp; Glow" subheading="Layered depth and status glows">
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: var(--glass-space-4);">
            <div style="padding: var(--glass-space-4); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-md); box-shadow: var(--glass-shadow-sm);">shadow-sm</div>
            <div style="padding: var(--glass-space-4); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-md); box-shadow: var(--glass-shadow-md);">shadow-md</div>
            <div style="padding: var(--glass-space-4); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-md); box-shadow: var(--glass-shadow-lg);">shadow-lg</div>
            <div style="padding: var(--glass-space-4); background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-md); box-shadow: var(--glass-shadow-glow);">glow (teal)</div>
          </div>
        </Card>
      </section>

      <Toast />
    </main>
  </div>
</div>

<Modal open={modalOpen} title="Example Dialog" onclose={() => modalOpen = false}>
  <p style="margin: 0 0 var(--glass-space-4); color: var(--glass-text-secondary);">Press Escape to close this dialog. Tab stays within the dialog. Focus is trapped.</p>
  <div style="display: flex; justify-content: flex-end; gap: var(--glass-space-2);">
    <Button variant="secondary" onclick={() => modalOpen = false}>Cancel</Button>
    <Button onclick={() => modalOpen = false}>Done</Button>
  </div>
</Modal>

{#if drawerOpen}
  <button
    type="button"
    class="glass-drawer-overlay"
    onclick={closeDrawer}
    aria-label="Close side panel"
  >
    <div class="glass-drawer" aria-modal="true" aria-label="Example side panel">
      <header class="glass-drawer__header">
        <h2 class="glass-drawer__title">Example Side Panel</h2>
        <Button variant="ghost" size="sm" onclick={closeDrawer} ariaLabel="Close panel">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </Button>
      </header>
      <p style="margin: 0 0 var(--glass-space-4); color: var(--glass-text-secondary);">Press Escape or use the close control to return. Content scrolls independently.</p>
      <div style="display: grid; gap: var(--glass-space-3);">
        <Input id="dw-input" label="Setting one" placeholder="Value" />
        <Input id="dw-input2" label="Setting two" placeholder="Value" />
        <Toggle id="dw-toggle" label="Enable feature" />
      </div>
    </div>
  </button>
{/if}

<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Card, PageHeader } from '../lib/ui';

  interface Props {
    onOpenSettings: () => void;
  }

  let { onOpenSettings }: Props = $props();
</script>

<PageHeader
  title="Cloud Email Connectors"
  detail="Endpoint monitoring and local protection work completely offline without cloud email integration."
/>

<Card
  heading="Cloud Email Connectors (Graph / Gmail)"
  subheading="Connect Microsoft 365 (Graph) or Google Workspace (Gmail API) when you want Ruru to correlate suspicious inbox forwarding rules, risky cloud sign-ins, and phishing alerts. No connector is enabled until an administrator authorises it."
>
  <div class="glass-notice glass-notice--info" role="status">
    <strong>No cloud mailbox connector configured yet (scheduled for Wave 3).</strong>
    Looking for outbound alert emails and weekly PDF/HTML reports? Outbound SMTP with mandatory TLS
    is configured once for the whole installation under Settings.
  </div>

  <div class="glass-action-row">
    <Button variant="secondary" onclick={onOpenSettings}>
      Configure outbound alert SMTP in Settings
    </Button>
  </div>
</Card>

<style>
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
    margin-top: var(--glass-space-4);
  }

  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
  }
  .glass-notice--info {
    background: var(--glass-status-info-bg);
    border: 1px solid var(--glass-status-info-border);
    color: var(--glass-status-info);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-info-glow);
  }
</style>

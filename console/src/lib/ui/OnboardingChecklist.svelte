<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, InfoTip } from './index';

  export interface OnboardingStep {
    id: string;
    title: string;
    description: string;
    done: boolean;
    buttonText: string;
    buttonAction: () => void;
    infoTipText: string;
  }

  interface Props {
    steps: OnboardingStep[];
    onDismiss: () => void;
    heading?: string;
    subHeading?: string;
  }

  let { steps, onDismiss, heading = 'Getting started', subHeading = 'Complete these steps to protect your devices.' }: Props = $props();

  let dismissed = $state(false);

  const completedCount = $derived(steps.filter((s) => s.done).length);
  const totalCount = $derived(steps.length);
  const progressPercent = $derived(totalCount > 0 ? Math.round((completedCount / totalCount) * 100) : 0);

  function handleDismiss(): void {
    dismissed = true;
    onDismiss();
  }

  function getStatusIcon(done: boolean): string {
    return done ? '✓' : '○';
  }

  function getStatusClass(done: boolean): string {
    return done ? 'step-done' : 'step-pending';
  }
</script>

{#if !dismissed}
  <section class="onboarding-checklist card">
    <div class="onboarding-header">
      <div>
        <h2>{heading}</h2>
        <p class="onboarding-subheading">{subHeading}</p>
      </div>
      <div class="onboarding-progress">
        <div class="progress-bar" role="progressbar" aria-valuenow={progressPercent} aria-valuemin="0" aria-valuemax="100" aria-label="Onboarding progress">
          <div class="progress-fill" style="width: {progressPercent}%"></div>
        </div>
        <span class="progress-text">{completedCount} of {totalCount} steps done</span>
      </div>
      <Button variant="secondary" size="sm" onclick={handleDismiss} ariaLabel="Dismiss onboarding checklist">Dismiss</Button>
    </div>

    <ol class="onboarding-steps" aria-label="Onboarding steps">
      {#each steps as step (step.id)}
        <li class="onboarding-step {getStatusClass(step.done)}">
          <div class="step-indicator" aria-hidden="true">
            <span class="step-status">{getStatusIcon(step.done)}</span>
          </div>
          <div class="step-content">
            <div class="step-title-row">
              <h3>{step.title}</h3>
              <InfoTip text={step.infoTipText} label={`More about ${step.title}`} />
            </div>
            <p class="step-description">{step.description}</p>
            <div class="step-action">
              {#if step.done}
                <span class="badge badge-ok">Done</span>
              {:else}
                <Button variant="primary" onclick={step.buttonAction} class="btn-sm">
                  {step.buttonText}
                </Button>
              {/if}
            </div>
          </div>
        </li>
      {/each}
    </ol>
  </section>
{/if}

<style>
  .onboarding-checklist {
    border-left: 4px solid var(--ui-accent);
    background: var(--ui-neutral-50);
  }

  .onboarding-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--ui-space-4);
    margin-bottom: var(--ui-space-4);
    flex-wrap: wrap;
  }

  .onboarding-header h2 {
    margin: 0;
    font-size: var(--ui-type-18);
    color: var(--ui-neutral-900);
  }

  .onboarding-subheading {
    margin: var(--ui-space-1) 0 0;
    font-size: var(--ui-type-14);
    color: var(--ui-neutral-600);
  }

  .onboarding-progress {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
    min-width: 200px;
    flex: 1;
    max-width: 300px;
  }

  .progress-bar {
    flex: 1;
    height: 8px;
    background: var(--ui-neutral-200);
    border-radius: 999px;
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    background: var(--ui-accent);
    border-radius: 999px;
    transition: width 300ms ease;
  }

  .progress-text {
    font-size: var(--ui-type-12);
    color: var(--ui-neutral-600);
    white-space: nowrap;
  }

  .btn-sm {
    padding: var(--ui-space-1) var(--ui-space-3);
    font-size: var(--ui-type-13);
  }

  .onboarding-steps {
    list-style: none;
    padding: 0;
    margin: 0;
    display: grid;
    gap: var(--ui-space-3);
  }

  .onboarding-step {
    display: grid;
    grid-template-columns: 32px 1fr auto;
    gap: var(--ui-space-3);
    align-items: start;
    padding: var(--ui-space-3);
    background: var(--ui-neutral-0);
    border: 1px solid var(--ui-neutral-200);
    border-radius: var(--ui-radius-sm);
    transition: border-color 150ms ease, box-shadow 150ms ease;
  }

  .onboarding-step:hover {
    border-color: var(--ui-accent);
    box-shadow: var(--ui-shadow-sm);
  }

  .onboarding-step.step-done {
    border-color: var(--ui-success-300);
    background: var(--ui-success-50);
  }

  .step-indicator {
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .step-status {
    width: 24px;
    height: 24px;
    border-radius: 50%;
    border: 2px solid var(--ui-neutral-300);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: var(--ui-type-14);
    font-weight: 700;
    color: var(--ui-neutral-500);
    background: var(--ui-neutral-0);
  }

  .step-done .step-status {
    border-color: var(--ui-success);
    background: var(--ui-success);
    color: var(--ui-neutral-0);
  }

  .step-content {
    min-width: 0;
  }

  .step-title-row {
    display: flex;
    align-items: baseline;
    gap: var(--ui-space-2);
    margin-bottom: var(--ui-space-1);
  }

  .step-content h3 {
    margin: 0;
    font-size: var(--ui-type-15);
    font-weight: 600;
    color: var(--ui-neutral-900);
  }

  .step-done .step-content h3 {
    color: var(--ui-success-700);
  }

  .step-description {
    margin: 0 0 var(--ui-space-2);
    font-size: var(--ui-type-13);
    color: var(--ui-neutral-600);
    line-height: 1.5;
  }

  .step-action {
    display: flex;
    align-items: center;
    flex-shrink: 0;
  }

  .badge {
    font-size: var(--ui-type-12);
    padding: 2px 8px;
  }

  @media (max-width: 640px) {
    .onboarding-step {
      grid-template-columns: 32px 1fr;
    }
    .step-action {
      grid-column: 2;
      margin-top: var(--ui-space-2);
    }
    .onboarding-progress {
      order: 3;
      width: 100%;
      max-width: none;
    }
  }
</style>
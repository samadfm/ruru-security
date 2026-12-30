// SPDX-License-Identifier: AGPL-3.0-only
import type {
  ApiClientSoftwareCatalogueEntry,
  ApiSoftwareCatalogueEntry,
  ApiSignedCommand,
  ApiSoftwareCommandResult,
} from './api';

export interface InstalledProgram {
  name: string;
  version: string;
  publisher: string;
  registry_key?: string;
  msi_product_code?: string;
  install_source?: string;
  system_component?: boolean;
}

export type UninstallStatus = 'queued' | 'running' | 'succeeded' | 'failed';

export interface UninstallProgress {
  status: UninstallStatus;
  message: string;
}

const statusLabels: Record<UninstallStatus, string> = {
  queued: 'Queued',
  running: 'Running',
  succeeded: 'Succeeded',
  failed: 'Failed',
};

const statusTones: Record<UninstallStatus, 'info' | 'warning' | 'protected' | 'danger'> = {
  queued: 'info',
  running: 'warning',
  succeeded: 'protected',
  failed: 'danger',
};

// manualRemovalReason is shown for programs without a safe silent uninstall
// path. Ruru cannot remove this kind of program remotely yet, so the admin
// removes it on the device itself.
const manualRemovalReason =
  'Needs manual removal, this program has no safe silent uninstall yet. Ruru cannot remove this kind of program remotely yet and the admin should remove it on the computer.';

// findVettedCatalogueEntry returns the catalogue entry that authorises an
// uninstall for this exact program. Matching is deliberately strict: both the
// display name and the publisher must agree, and the entry must be allowed for
// this Client, so an unrelated package can never be removed by mistake.
export function findVettedCatalogueEntry(
  app: InstalledProgram,
  catalogue: ApiSoftwareCatalogueEntry[],
  clientCatalogue: ApiClientSoftwareCatalogueEntry[]
): ApiSoftwareCatalogueEntry | undefined {
  const allowed = new Set(clientCatalogue.map((entry) => entry.catalogue_id));
  return catalogue.find(
    (entry) =>
      entry.is_enabled &&
      allowed.has(entry.id) &&
      entry.display_name.toLowerCase() === app.name.toLowerCase() &&
      (!entry.publisher || entry.publisher.toLowerCase() === app.publisher.toLowerCase())
  );
}

// uninstallUnavailableReason returns a plain English reason why uninstall is not
// available for this program on this device, or an empty string when uninstall
// can be offered. Only MSI and winget programs that are not system components
// have a safe silent uninstall path.
export function uninstallUnavailableReason(
  app: InstalledProgram,
  deviceOnline: boolean
): string {
  if (!deviceOnline) {
    return 'Device is offline, so uninstall is not available until it comes back online.';
  }
  if (app.system_component) {
    return 'System component cannot be uninstalled remotely.';
  }
  const source = (app.install_source ?? '').toLowerCase();
  if (source === 'msi') {
    if (!app.msi_product_code) {
      return manualRemovalReason;
    }
    return '';
  }
  if (source === 'winget') {
    return '';
  }
  return manualRemovalReason;
}

// resolveWingetPackageId extracts a winget package ID from a registry_key path
// or falls back to a matching vetted catalogue entry when available.
export function resolveWingetPackageId(
  app: InstalledProgram,
  catalogue: ApiSoftwareCatalogueEntry[],
  clientCatalogue: ApiClientSoftwareCatalogueEntry[]
): string {
  const vetted = findVettedCatalogueEntry(app, catalogue, clientCatalogue);
  if (vetted?.package_id) {
    return vetted.package_id;
  }
  const regKey = (app.registry_key ?? '').trim();
  if (!regKey) return '';
  const parts = regKey.split('\\');
  return parts[parts.length - 1] ?? '';
}

// buildUninstallString mirrors the server's approved command. The server
// rebuilds and compares it, so a caller can never smuggle in another command.
export function buildUninstallString(packageId: string, version: string): string {
  return `winget uninstall --id ${packageId} --version ${version} --disable-interactivity`;
}

function hasCompleted(result: ApiSoftwareCommandResult): boolean {
  if (!result.completed_at) return false;
  const completed = Date.parse(result.completed_at);
  // The API serialises a missing completion time as the zero time.
  return Number.isFinite(completed) && completed > 0;
}

export function softwareResultProgress(result: ApiSoftwareCommandResult): UninstallProgress {
  if (!hasCompleted(result)) {
    return { status: 'running', message: 'The device is running this command.' };
  }
  if ((result.exit_code ?? 1) === 0) {
    return { status: 'succeeded', message: 'Completed.' };
  }
  const detail = (result.stderr || result.stdout || '').trim();
  return {
    status: 'failed',
    message: detail || `The device reported exit code ${result.exit_code ?? 'unknown'}.`,
  };
}

// evaluateUninstallProgress maps the newest result for one command to the four
// states the console shows. No result means the device has not collected the
// signed command yet, so the honest state is queued.
export function evaluateUninstallProgress(
  results: ApiSoftwareCommandResult[],
  commandId: string
): UninstallProgress {
  const result = results.find((entry) => entry.command_id === commandId);
  if (!result) {
    return { status: 'queued', message: 'Waiting for the device to collect the signed command.' };
  }
  return softwareResultProgress(result);
}

export function uninstallStatusLabel(status: UninstallStatus): string {
  return statusLabels[status];
}

export function uninstallStatusTone(
  status: UninstallStatus
): 'info' | 'warning' | 'protected' | 'danger' {
  return statusTones[status];
}

// commandOutcomeProgress reads the signed command record itself. The device can
// refuse a command (for example when its trust data is out of date) before any
// software result exists, so the software results alone would stay Queued for
// ever. Returns null while the command is still waiting for the device.
export function commandOutcomeProgress(
  command: ApiSignedCommand | undefined,
  nowMs: number = Date.now()
): UninstallProgress | null {
  if (!command) return null;
  const result = (command.results ?? [])[0];
  if (result) {
    const detail = (result.detail ?? '').trim();
    if (result.status === 'executed') {
      return { status: 'succeeded', message: detail || 'Completed.' };
    }
    const verb =
      result.status === 'refused'
        ? 'The device refused this command'
        : 'The device could not finish this command';
    return { status: 'failed', message: detail ? `${verb}: ${detail}` : `${verb}.` };
  }
  if (command.status === 'cancelled') {
    return { status: 'failed', message: 'This command was cancelled before the device collected it.' };
  }
  if (command.status === 'expired' || Date.parse(command.expires_at) < nowMs) {
    return {
      status: 'failed',
      message:
        'The command expired before the device collected it. Check that the device is online, then try again.',
    };
  }
  return null;
}
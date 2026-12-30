<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { MODULE_CATALOG } from '../lib/catalog';
  import { isLinux } from '../lib/device';
  import { formatRelativeTime } from '../lib/time';
  import {
    getPostureCatalogue,
    performPasskeyStepUp,
    sha256Hex,
    stableStringify,
    coSignPendingCommand,
    type ApiAlert,
    type ApiDevice,
    type ApiPostureCatalogueCheck,
    type ApiDetectionSummary,
    type ApiSoftwareCatalogueEntry,
    type ApiClientSoftwareCatalogueEntry,
    type ApiSoftwareCommandResult,
    type ApiScriptLibrary,
    type ApiScriptExecution,
    type ApiShadowCopySchedule,
    type ApiShadowCopy,
    type ApiRansomwareRestoreRequest,
    type ApiSignedCommand,
    type ApiRemoteSession,
    ruruApi,
  } from '../lib/api';
  import { severityLabel } from '../lib/types';
  import SignedCommandModal from '../components/SignedCommandModal.svelte';
  import SoftwareUninstallDialog from '../components/SoftwareUninstallDialog.svelte';
  import DevicePerformancePanel from '../components/DevicePerformancePanel.svelte';
  import { BitlockerKeyReveal, Button, Badge, Skeleton, Table, Card, StatusPill, Modal, Drawer } from '../lib/ui';
  import { postureCheckStateLabel, fixActionText } from '../lib/findingLabels';
  import {
    resolveWingetPackageId,
    softwareResultProgress,
    uninstallStatusLabel,
    uninstallStatusTone,
    uninstallUnavailableReason,
    type InstalledProgram,
  } from '../lib/software';
  import { commandStatusLabel, commandRefusalHint } from '../lib/commandResult';
  import {
    MSG_FRAME,
    MSG_SESSION_STATUS,
    STATUS_ACCEPTED,
    STATUS_AWAITING_CONSENT,
    STATUS_DENIED,
    STATUS_ENDED,
    STATUS_NO_USER_SESSION,
    STATUS_TRAY_UNAVAILABLE,
    decodeRemoteFrame,
    decodeRemoteStatus,
    domKeyToWindowsVK,
    encodeKeyEvent,
    encodeMouseButton,
    encodeMouseMove,
    encodeMouseWheel,
  } from '../lib/remoteProtocol';

  interface Props {
    clientId: string;
    device: ApiDevice;
    alerts: ApiAlert[];
    loadingDetail?: boolean;
    onBack: () => void;
    onOpenAccount?: () => void;
    onUpdateModules: (
      clientId: string,
      deviceId: string,
      modules: Record<string, boolean>
    ) => Promise<void>;
  }

  let {
    clientId,
    device,
    alerts,
    loadingDetail = false,
    onBack,
    onOpenAccount,
    onUpdateModules,
  }: Props = $props();

  // Remote actions need a registered Remote action passkey. Say so at the top of the page instead of failing later.
  let missingRemotePasskey = $state(false);
  let ownerKeyApprovalPending = $derived(Boolean(device.owner_key_approval_pending));
  let requestingOwnerKey = $state(false);
  let ownerKeyErr = $state('');

  async function requestOwnerKeyApproval() {
    ownerKeyErr = '';
    requestingOwnerKey = true;
    try {
      const stepup = await performPasskeyStepUp('device.owner_key_approve', {
        client_id: clientId,
        device_id: device.id,
      });
      const res = await ruruApi.requestOwnerKeyApproval(clientId, device.id, stepup);
      ownerKeyApprovalPending = Boolean(res.pending);
    } catch (e) {
      ownerKeyErr = e instanceof Error ? e.message : 'Could not start owner key approval.';
    } finally {
      requestingOwnerKey = false;
    }
  }

  type TabId = 'overview' | 'detections' | 'disks' | 'software' | 'modules' | 'alerts' | 'bitlocker' | 'ransomware-restore' | 'processes' | 'services' | 'eventlog' | 'files' | 'remote-desktop';
  let activeTab = $state<TabId>('overview');

  // Client feature flags (installation flag + Client override via server)
  let remoteDesktopEnabled = $state(false);
  let bitlockerControlEnabled = $state(false);
  let remoteSessions = $state<ApiRemoteSession[]>([]);
  let loadingRemoteSessions = $state(false);
  let remoteSessionMode = $state<'attended' | 'unattended'>('attended');
  let startingRemoteSession = $state(false);
  let endingRemoteSessionId = $state('');
  let activeRemoteSession = $state<ApiRemoteSession | null>(null);
  let remoteSessionErr = $state('');
  let remoteSessionNotice = $state('');
  let remoteWs = $state<WebSocket | null>(null);
  let remoteCanvas = $state<HTMLCanvasElement | null>(null);
  let remoteViewerStatus = $state<'idle' | 'connecting' | 'awaiting_consent' | 'connected' | 'denied' | 'unavailable' | 'ended'>('idle');
  let remoteScreenWidth = $state(0);
  let remoteScreenHeight = $state(0);
  let lastPointerMoveAt = 0;

  // Per-drive BitLocker enable / disable state
  let bitlockerActionBusy = $state('');
  let bitlockerActionErr = $state('');
  let bitlockerActionNotice = $state('');

  let fixedDrives = $derived.by(() => {
    const raw = (device.fixed_drives && device.fixed_drives.length > 0)
      ? device.fixed_drives
      : (device.disks ?? []).map((d) => d.mount);
    const out: string[] = [];
    for (const item of raw) {
      const m = (item ?? '').trim().replace(/[\\/]+$/, '').toUpperCase();
      if (m && !out.includes(m)) {
        out.push(m);
      }
    }
    return out.length > 0 ? out : ['C:'];
  });
  let restoreTab = $state<'schedules' | 'copies' | 'requests'>('schedules');
  let showScoreDrawer = $state(false);
  let showAllAdapters = $state(false);
  let savingMod = $state(false);
  let modErr = $state('');
  let modSavedMsg = $state('');
  let postureCatalogue = $state<Record<string, ApiPostureCatalogueCheck>>({});

  // Software catalogue state
  let softwareCatalogue = $state<ApiSoftwareCatalogueEntry[]>([]);
  let clientSoftwareCatalogue = $state<ApiClientSoftwareCatalogueEntry[]>([]);
  let softwareResults = $state<ApiSoftwareCommandResult[]>([]);

  // Pending signed commands awaiting co-signature
  let pendingCommands = $state<ApiSignedCommand[]>([]);
  let loadingPending = $state(false);
  let pendingErr = $state('');
  let coSigningId = $state<string>('');
  let cancellingId = $state<string>('');

  // Script run state
  let clientScriptLibrary = $state<ApiScriptLibrary[]>([]);
  let scriptLoadErr = $state('');
  let scriptRunErr = $state('');
  let selectedScriptId = $state<string>('');
  let selectedScriptVersion = $state<number>(1);
  let scriptVersions = $state<{ version: number; id: string }[]>([]);
  let scriptExecutionResults = $state<ApiScriptExecution[]>([]);
  let windowsUpdateKB = $state('');
  let loadingCatalogue = $state(false);
  let catalogueErr = $state('');

  // RMM remote background tools state
  let processes = $state<{ pid: number; name: string }[]>([]);
  let processesFilter = $state('');
  let processesErr = $state('');
  let loadingProcesses = $state(false);
  let killProcessName = $state('');
  let killProcessErr = $state('');
  let killingProcess = $state(false);
  let services = $state<{ name: string; display_name: string; status: string }[]>([]);
  let servicesFilter = $state('');
  let servicesErr = $state('');
  let loadingServices = $state(false);
  let restartServiceName = $state('');
  let restartServiceErr = $state('');
  let restartingService = $state(false);
  let rmmResults = $state<{ command_id: string; status: string; detail?: string; action?: string; reported_at: string }[]>([]);
  // Each tab shows only the results of its own actions, so Processes, Services
  // and Event log no longer repeat the same output.
  function resultsFor(actions: string[]) {
    return rmmResults.filter((r) => r.action !== undefined && actions.includes(r.action));
  }
  let eventLogName = $state('');
  let eventLogMax = $state(50);
  let eventLogEntries = $state<string>('');
  let eventLogErr = $state('');
  let loadingEventLog = $state(false);
  let filePath = $state('');
  // The agent returns one line per entry: kind, size and name separated by tabs.
  // The newest file.browse result is parsed so the table fills in by itself.
  let fileEntries = $derived.by(() => {
    const latest = resultsFor(['file.browse'])[0];
    if (!latest || !latest.detail) return [] as { kind: string; size: number; name: string }[];
    const rows: { kind: string; size: number; name: string }[] = [];
    for (const line of latest.detail.split('\n')) {
      const parts = line.split('\t');
      if (parts.length < 3 || (parts[0] !== 'file' && parts[0] !== 'dir')) continue;
      rows.push({ kind: parts[0], size: Number(parts[1]) || 0, name: parts.slice(2).join('\t') });
    }
    return rows;
  });
  let fileErr = $state('');
  let loadingFiles = $state(false);

  let showSignedCommandModal = $state(false);
  let signedCommandAction = $state('');
  let signedCommandLabel = $state('');
  let signedCommandTargetIds = $state<string[]>([]);
  let signedCommandTargetNames = $state<string[]>([]);
  let softwareInstallErr = $state('');
  let softwareUninstallErr = $state('');
  let uninstallTarget = $state<{
    deviceId: string;
    deviceName: string;
    programName: string;
    programVersion: string;
    publisher: string;
    source: 'msi' | 'winget';
    msiProductCode: string;
    packageId: string;
  } | null>(null);
  let expandedDetections = $state<Set<number>>(new Set());

  // BitLocker state
  let bitlockerKeys = $state<Array<{ id: string; client_id: string; device_id: string; mount: string; key_id: string; escrowed_at: string; rotation_due_at?: string; client_public_key: string }>>([]);
  let loadingBitlockerKeys = $state(false);
  let showBitlockerReveal = $state(false);
  let selectedBitlockerKey = $state<{ id: string; client_id: string; device_id: string; mount: string; key_id: string; escrowed_at: string; rotation_due_at?: string; client_public_key: string } | null>(null);

  // Ransomware restore state
  let shadowCopySchedules = $state<ApiShadowCopySchedule[]>([]);
  let shadowCopies = $state<ApiShadowCopy[]>([]);
  let ransomwareRestoreRequests = $state<ApiRansomwareRestoreRequest[]>([]);
  let loadingRansomwareData = $state(false);
  let ransomwareError = $state('');

  onMount(() => {
    void getPostureCatalogue()
      .then((catalogue) => {
        postureCatalogue = Object.fromEntries(catalogue.checks.map((check) => [check.id, check]));
      })
      .catch(() => {
        postureCatalogue = {};
      });
    void ruruApi.hasRemoteActionPasskey().then((ok) => {
      missingRemotePasskey = !ok;
    });
    void loadSoftwareCatalogue();
    void loadClientScriptLibrary();
    void loadScriptExecutions();
    void loadPendingCommands();
    void loadClientFeatureFlags();
  });

  async function loadClientFeatureFlags(): Promise<void> {
    try {
      const res = await ruruApi.getClientFeatures(clientId);
      const map = new Map(res.features.map((f) => [f.key, f.enabled]));
      remoteDesktopEnabled = Boolean(map.get('remote_desktop'));
      bitlockerControlEnabled = Boolean(map.get('bitlocker_control'));
    } catch {
      remoteDesktopEnabled = false;
      bitlockerControlEnabled = false;
    }
  }

  async function loadRemoteSessions(): Promise<void> {
    loadingRemoteSessions = true;
    remoteSessionErr = '';
    try {
      const sessRes = await ruruApi.listRemoteSessions(clientId, device.id);
      remoteSessions = sessRes.sessions ?? [];
    } catch (e) {
      remoteSessionErr = e instanceof Error ? e.message : 'Failed to load remote sessions';
    } finally {
      loadingRemoteSessions = false;
    }
  }

  function closeRemoteSocket(): void {
    if (remoteWs) {
      try {
        remoteWs.close(1000, 'session ended');
      } catch {
        // ignore close errors
      }
      remoteWs = null;
    }
  }

  function remotePointerCoords(e: PointerEvent): { x: number; y: number } | null {
    if (!remoteCanvas || remoteScreenWidth <= 0 || remoteScreenHeight <= 0) return null;
    const rect = remoteCanvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * remoteScreenWidth);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * remoteScreenHeight);
    return {
      x: Math.max(0, Math.min(remoteScreenWidth - 1, x)),
      y: Math.max(0, Math.min(remoteScreenHeight - 1, y)),
    };
  }

  function sendRemoteBinary(payload: Uint8Array<ArrayBuffer>): void {
    if (remoteWs && remoteWs.readyState === WebSocket.OPEN && remoteViewerStatus === 'connected') {
      remoteWs.send(payload);
    }
  }

  function handleRemotePointerMove(e: PointerEvent): void {
    const now = performance.now();
    if (now - lastPointerMoveAt < 33) return;
    lastPointerMoveAt = now;
    const pt = remotePointerCoords(e);
    if (pt) sendRemoteBinary(encodeMouseMove(pt.x, pt.y));
  }

  function handleRemotePointerDown(e: PointerEvent): void {
    remoteCanvas?.focus();
    const pt = remotePointerCoords(e);
    if (pt) sendRemoteBinary(encodeMouseButton(e.button, true, pt.x, pt.y));
  }

  function handleRemotePointerUp(e: PointerEvent): void {
    const pt = remotePointerCoords(e);
    if (pt) sendRemoteBinary(encodeMouseButton(e.button, false, pt.x, pt.y));
  }

  function handleRemoteWheel(e: WheelEvent): void {
    e.preventDefault();
    const dx = e.deltaX === 0 ? 0 : e.deltaX > 0 ? 1 : -1;
    const dy = e.deltaY === 0 ? 0 : e.deltaY < 0 ? 1 : -1;
    sendRemoteBinary(encodeMouseWheel(dx, dy));
  }

  function handleRemoteKeyDown(e: KeyboardEvent): void {
    if (remoteViewerStatus !== 'connected') return;
    const vk = domKeyToWindowsVK(e);
    if (vk > 0) {
      e.preventDefault();
      sendRemoteBinary(encodeKeyEvent(vk, true));
    }
  }

  function handleRemoteKeyUp(e: KeyboardEvent): void {
    if (remoteViewerStatus !== 'connected') return;
    const vk = domKeyToWindowsVK(e);
    if (vk > 0) {
      e.preventDefault();
      sendRemoteBinary(encodeKeyEvent(vk, false));
    }
  }

  async function drawRemoteTiles(buf: ArrayBuffer): Promise<void> {
    const frame = decodeRemoteFrame(buf);
    if (!frame || !remoteCanvas) return;
    if (remoteCanvas.width !== frame.width || remoteCanvas.height !== frame.height) {
      remoteCanvas.width = frame.width;
      remoteCanvas.height = frame.height;
      remoteScreenWidth = frame.width;
      remoteScreenHeight = frame.height;
    }
    const ctx2d = remoteCanvas.getContext('2d');
    if (!ctx2d) return;
    for (const tile of frame.tiles) {
      const blob = new Blob([new Uint8Array(tile.jpeg)], { type: 'image/jpeg' });
      const bmp = await createImageBitmap(blob);
      ctx2d.drawImage(bmp, tile.x, tile.y, tile.w, tile.h);
      bmp.close();
    }
  }

  function connectRemoteViewer(sessionId: string): void {
    closeRemoteSocket();
    remoteViewerStatus = 'connecting';
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/v1/clients/${encodeURIComponent(clientId)}/remote-sessions/${encodeURIComponent(sessionId)}/ws`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    remoteWs = ws;

    ws.onmessage = (ev: MessageEvent) => {
      if (!(ev.data instanceof ArrayBuffer) || ev.data.byteLength === 0) return;
      const msgType = new DataView(ev.data).getUint8(0);
      if (msgType === MSG_SESSION_STATUS) {
        const st = decodeRemoteStatus(ev.data);
        if (st === STATUS_AWAITING_CONSENT) {
          remoteViewerStatus = 'awaiting_consent';
          remoteSessionNotice = 'Waiting for the user at the device to accept the remote session.';
        } else if (st === STATUS_ACCEPTED) {
          remoteViewerStatus = 'connected';
          remoteSessionErr = '';
          remoteSessionNotice = 'Connected to remote desktop.';
        } else if (st === STATUS_DENIED) {
          remoteViewerStatus = 'denied';
          remoteSessionNotice = '';
          remoteSessionErr = 'The user at the device denied the remote desktop request.';
          closeRemoteSocket();
        } else if (st === STATUS_NO_USER_SESSION) {
          remoteViewerStatus = 'unavailable';
          remoteSessionNotice = '';
          remoteSessionErr = 'No user is currently signed in on this computer. Sign in to Windows before starting a remote desktop session.';
          closeRemoteSocket();
        } else if (st === STATUS_TRAY_UNAVAILABLE) {
          remoteViewerStatus = 'unavailable';
          remoteSessionNotice = '';
          remoteSessionErr = 'The Ruru tray app is not running in the signed in user session, so the desktop cannot be captured.';
          closeRemoteSocket();
        } else if (st === STATUS_ENDED) {
          remoteViewerStatus = 'ended';
          remoteSessionNotice = 'Remote session ended.';
          closeRemoteSocket();
        }
        return;
      }
      if (msgType === MSG_FRAME) {
        remoteViewerStatus = 'connected';
        void drawRemoteTiles(ev.data);
      }
    };

    ws.onerror = () => {
      if (remoteViewerStatus !== 'denied' && remoteViewerStatus !== 'unavailable' && remoteViewerStatus !== 'ended') {
        remoteSessionErr = 'Remote desktop connection closed unexpectedly.';
      }
    };

    ws.onclose = () => {
      if (remoteWs === ws) {
        remoteWs = null;
      }
      if (remoteViewerStatus === 'connected' || remoteViewerStatus === 'connecting' || remoteViewerStatus === 'awaiting_consent') {
        remoteViewerStatus = 'ended';
      }
    };
  }

  async function startRemoteSession(): Promise<void> {
    remoteSessionErr = '';
    remoteSessionNotice = '';
    if (!device.online) {
      remoteSessionErr = 'This device is offline. Bring it online before starting a remote desktop session.';
      return;
    }
    startingRemoteSession = true;
    try {
      const created = await ruruApi.createRemoteSession(clientId, {
        device_id: device.id,
        mode: remoteSessionMode,
      });
      if (created.command_id && created.challenge_b64url && created.command_envelope) {
        await coSignPendingCommand(clientId, created.command_id, created.challenge_b64url, created.command_envelope);
      }
      activeRemoteSession = created;
      remoteSessionNotice = `Connecting to ${device.hostname}…`;
      connectRemoteViewer(created.id);
      await loadRemoteSessions();
    } catch (e) {
      remoteSessionErr = e instanceof Error ? e.message : 'Could not start remote session';
    } finally {
      startingRemoteSession = false;
    }
  }

  async function endRemoteSession(sessionId: string): Promise<void> {
    remoteSessionErr = '';
    endingRemoteSessionId = sessionId;
    closeRemoteSocket();
    remoteViewerStatus = 'ended';
    try {
      await ruruApi.endRemoteSession(clientId, sessionId, 'ended_by_admin');
      if (activeRemoteSession?.id === sessionId) {
        activeRemoteSession = null;
      }
      remoteSessionNotice = 'Remote session ended and audited.';
      await loadRemoteSessions();
    } catch (e) {
      remoteSessionErr = e instanceof Error ? e.message : 'Could not end remote session';
    } finally {
      endingRemoteSessionId = '';
    }
  }

  async function turnOnBitlockerDrive(mount: string): Promise<void> {
    const norm = mount.trim().replace(/[\\/]+$/, '').toUpperCase();
    bitlockerActionErr = '';
    bitlockerActionNotice = '';
    bitlockerActionBusy = `enable:${norm}`;
    try {
      const created = await ruruApi.createBitlockerEnableCommand(clientId, {
        targets: [device.id],
        mount: norm,
        encryption_method: 'XTS_AES_256',
        tpm_required: true,
        warning_days: 0,
        recovery_key_escrow: true,
      });
      await coSignPendingCommand(clientId, created.command.command_id, created.challenge_b64url, created.command.envelope);
      bitlockerActionNotice = `Turn on BitLocker for ${norm} is signed. The recovery key is saved encrypted on the server. The computer starts it the next time it checks in.`;
      await loadPendingCommands();
    } catch (e) {
      bitlockerActionErr = e instanceof Error ? e.message : `Could not turn on BitLocker for ${norm}`;
    } finally {
      bitlockerActionBusy = '';
    }
  }

  async function turnOffBitlockerDrive(mount: string): Promise<void> {
    const norm = mount.trim().replace(/[\\/]+$/, '').toUpperCase();
    bitlockerActionErr = '';
    bitlockerActionNotice = '';
    bitlockerActionBusy = `disable:${norm}`;
    try {
      const created = await ruruApi.createBitlockerDisableCommand(clientId, device.id, norm);
      await coSignPendingCommand(clientId, created.command.command_id, created.challenge_b64url, created.command.envelope);
      bitlockerActionNotice = `Turn off BitLocker for ${norm} is signed. The computer starts it the next time it checks in.`;
      await loadPendingCommands();
    } catch (e) {
      bitlockerActionErr = e instanceof Error ? e.message : `Could not turn off BitLocker for ${norm}`;
    } finally {
      bitlockerActionBusy = '';
    }
  }

  // Load BitLocker keys when tab becomes active
  $effect(() => {
    if (activeTab === 'bitlocker') {
      void loadBitlockerKeys();
    }
  });

  // Load remote sessions when Remote desktop tab becomes active, and close WS on teardown.
  $effect(() => {
    if (activeTab === 'remote-desktop' && remoteDesktopEnabled) {
      void loadRemoteSessions();
    }
    return () => {
      if (activeTab !== 'remote-desktop') {
        closeRemoteSocket();
      }
    };
  });

  // Load ransomware restore data when tab becomes active
  $effect(() => {
    if (activeTab === 'ransomware-restore') {
      void loadRansomwareRestoreData();
    }
  });

  // Load RMM command results when the tools tabs become active
  $effect(() => {
    if (activeTab === 'processes' || activeTab === 'services' || activeTab === 'eventlog' || activeTab === 'files') {
      void loadRMMResults();
    }
  });

  async function loadSoftwareCatalogue(): Promise<void> {
    loadingCatalogue = true;
    catalogueErr = '';
    try {
      const [catRes, clientCatRes] = await Promise.all([
        ruruApi.listSoftwareCatalogue(),
        ruruApi.listClientSoftwareCatalogue(clientId),
      ]);
      softwareCatalogue = catRes.entries.filter((e) => e.is_enabled);
      clientSoftwareCatalogue = clientCatRes.entries;
    } catch (e) {
      catalogueErr = e instanceof Error ? e.message : 'Failed to load software catalogue';
    } finally {
      loadingCatalogue = false;
    }
  }

  async function loadSoftwareResults(): Promise<void> {
    try {
      const res = await ruruApi.listSoftwareCommandResults(clientId, device.id);
      softwareResults = res.results;
    } catch {
      softwareResults = [];
    }
  }

  async function loadPendingCommands(): Promise<void> {
    loadingPending = true;
    pendingErr = '';
    try {
      const res = await ruruApi.listSignedCommands(clientId);
      pendingCommands = res.commands.filter(
        (c) =>
          (c.status === 'pending_signatures' || c.status === 'ready') &&
          Date.parse(c.expires_at) > Date.now()
      );
    } catch (e) {
      pendingErr = e instanceof Error ? e.message : 'Failed to load pending commands';
      pendingCommands = [];
    } finally {
      loadingPending = false;
    }
  }

  async function coSignCommand(cmd: ApiSignedCommand): Promise<void> {
    coSigningId = cmd.command_id;
    try {
      await coSignPendingCommand(clientId, cmd.command_id, cmd.challenge_b64url ?? '', cmd.envelope);
      pendingErr = '';
      await loadPendingCommands();
    } catch (e) {
      pendingErr = e instanceof Error ? e.message : 'Co-sign failed';
    } finally {
      coSigningId = '';
    }
  }

  async function cancelPendingCommand(cmd: ApiSignedCommand): Promise<void> {
    if (!window.confirm('Cancel this command? It will not run on any computer.')) return;
    cancellingId = cmd.command_id;
    try {
      await ruruApi.cancelSignedCommand(clientId, cmd.command_id);
      await loadPendingCommands();
    } catch (e) {
      pendingErr = e instanceof Error ? e.message : 'Cancel failed';
    } finally {
      cancellingId = '';
    }
  }

  async function loadRMMResults(): Promise<void> {
    try {
      const res = await ruruApi.rmmListResults(clientId, device.id, 20);
      rmmResults = res.results;
    } catch {
      rmmResults = [];
    }
  }

  // The agent picks the command up on its next poll, so check a few times.
  async function pollRMMResults(): Promise<void> {
    for (let i = 0; i < 8; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 4000));
      await loadRMMResults();
    }
  }

  async function triggerListProcesses(): Promise<void> {
    loadingProcesses = true;
    processesErr = '';
    try {
      await ruruApi.rmmListProcesses(clientId, {
        targets: [device.id],
        process_name_filter: processesFilter,
      });
      processesErr = '';
      void pollRMMResults();
    } catch (e) {
      processesErr = e instanceof Error ? e.message : 'Failed to list processes';
    } finally {
      loadingProcesses = false;
    }
  }

  async function triggerKillProcess(): Promise<void> {
    const name = killProcessName.trim();
    if (!name) return;
    killingProcess = true;
    killProcessErr = '';
    try {
      await ruruApi.rmmKillProcess(clientId, {
        targets: [device.id],
        process_name: name,
      });
      killProcessName = '';
      await loadRMMResults();
    } catch (e) {
      killProcessErr = e instanceof Error ? e.message : 'Failed to stop process';
    } finally {
      killingProcess = false;
    }
  }

  async function triggerListServices(): Promise<void> {
    loadingServices = true;
    servicesErr = '';
    try {
      await ruruApi.rmmListServices(clientId, {
        targets: [device.id],
        service_name_filter: servicesFilter,
      });
      servicesErr = '';
      void pollRMMResults();
    } catch (e) {
      servicesErr = e instanceof Error ? e.message : 'Failed to list services';
    } finally {
      loadingServices = false;
    }
  }

  async function triggerRestartService(): Promise<void> {
    const name = restartServiceName.trim();
    if (!name) return;
    restartingService = true;
    restartServiceErr = '';
    try {
      await ruruApi.rmmRestartService(clientId, {
        targets: [device.id],
        service_name: name,
      });
      restartServiceName = '';
      await loadRMMResults();
    } catch (e) {
      restartServiceErr = e instanceof Error ? e.message : 'Failed to restart service';
    } finally {
      restartingService = false;
    }
  }

  async function triggerReadEventLog(): Promise<void> {
    loadingEventLog = true;
    eventLogErr = '';
    try {
      await ruruApi.rmmReadEventLog(clientId, {
        targets: [device.id],
        log_name: eventLogName,
        max_entries: eventLogMax,
      });
      eventLogErr = '';
      void pollRMMResults();
    } catch (e) {
      eventLogErr = e instanceof Error ? e.message : 'Failed to read event log';
    } finally {
      loadingEventLog = false;
    }
  }

  async function triggerBrowseFiles(): Promise<void> {
    loadingFiles = true;
    fileErr = '';
    try {
      await ruruApi.rmmBrowseFiles(clientId, {
        targets: [device.id],
        path: filePath,
      });
      fileErr = '';
      void pollRMMResults();
    } catch (e) {
      fileErr = e instanceof Error ? e.message : 'Failed to browse files';
    } finally {
      loadingFiles = false;
    }
  }

  async function loadClientScriptLibrary(): Promise<void> {
    scriptLoadErr = '';
    try {
      const res = await ruruApi.listClientScriptLibrary(clientId);
      clientScriptLibrary = res.scripts;
    } catch (e) {
      scriptLoadErr = e instanceof Error ? e.message : 'Failed to load script library';
      clientScriptLibrary = [];
    }
  }

  async function loadScriptVersions(scriptId: string): Promise<void> {
    try {
      const res = await ruruApi.listScriptVersions(scriptId);
      scriptVersions = res.versions.map((v) => ({ version: v.version, id: v.id }));
      if (scriptVersions.length > 0) {
        selectedScriptVersion = scriptVersions[0]?.version ?? 1;
      }
    } catch {
      scriptVersions = [];
    }
  }

  async function loadScriptExecutions(): Promise<void> {
    try {
      const res = await ruruApi.listDeviceScriptExecutions(clientId, device.id, 20);
      scriptExecutionResults = res.executions;
    } catch {
      scriptExecutionResults = [];
    }
  }

  async function triggerScriptRun(): Promise<void> {
    if (!selectedScriptId) return;
    const script = clientScriptLibrary.find((s) => s.id === selectedScriptId);
    if (!script) return;
    scriptRunErr = '';
    try {
      await performPasskeyStepUp('script.run', {
        client_id: clientId.trim(),
        script_id: script.id.trim(),
        version: selectedScriptVersion,
        target_count: 1,
        target_ids: [device.id],
        params_sha256: await sha256Hex(stableStringify({})),
      });
      await ruruApi.createScriptRunCommand(clientId, {
        targets: [device.id],
        script_id: script.id,
        version: selectedScriptVersion,
        params: {},
        ttl_seconds: 600,
      });
      scriptRunErr = '';
      await loadScriptExecutions();
    } catch (e) {
      scriptRunErr = e instanceof Error ? e.message : 'Script run failed';
    }
  }

  async function triggerWindowsUpdate(kb: string): Promise<void> {
    scriptRunErr = '';
    try {
      await ruruApi.createWindowsUpdateCommand(clientId, {
        targets: [device.id],
        kb: kb.trim().toUpperCase(),
        reboot_policy: 'if_required',
      });
      await loadScriptExecutions();
    } catch (e) {
      scriptRunErr = e instanceof Error ? e.message : 'Windows update failed';
    }
  }

  async function loadBitlockerKeys(): Promise<void> {
    loadingBitlockerKeys = true;
    try {
      const res = await ruruApi.listBitlockerRecoveryKeys(clientId, device.id);
      bitlockerKeys = res.keys ?? [];
    } catch {
      bitlockerKeys = [];
    } finally {
      loadingBitlockerKeys = false;
    }
  }

  async function loadRansomwareRestoreData(): Promise<void> {
    loadingRansomwareData = true;
    ransomwareError = '';
    try {
      const [schedulesRes, copiesRes, requestsRes] = await Promise.all([
        ruruApi.listShadowCopySchedules(clientId),
        ruruApi.listShadowCopies(clientId, device.id),
        ruruApi.listRansomwareRestoreRequests(clientId),
      ]);
      shadowCopySchedules = schedulesRes.schedules ?? [];
      shadowCopies = copiesRes.shadow_copies ?? [];
      ransomwareRestoreRequests = requestsRes.requests ?? [];
    } catch (e) {
      ransomwareError = e instanceof Error ? e.message : 'Failed to load ransomware restore data';
    } finally {
      loadingRansomwareData = false;
    }
  }

  async function revealBitlockerKey(key: typeof bitlockerKeys[0]): Promise<void> {
    selectedBitlockerKey = key;
    showBitlockerReveal = true;
  }

  const allAdapters = $derived(device.network ?? []);
  const virtualAdapterCount = $derived(allAdapters.filter((n) => n.virtual).length);
  const visibleAdapters = $derived(
    showAllAdapters ? allAdapters : allAdapters.filter((n) => !n.virtual)
  );
  const primaryAddress = $derived.by(() => {
    if (device.primary_ip) return device.primary_ip;
    const primaryNic = allAdapters.find((n) => n.primary && !n.virtual && n.primary_ip);
    if (primaryNic?.primary_ip) return primaryNic.primary_ip;
    const firstPhys = allAdapters.find((n) => !n.virtual && n.primary_ip);
    return firstPhys?.primary_ip ?? '';
  });

  const deviceAlerts = $derived(alerts.filter((a) => a.device_id === device.id));
  const enabledCount = $derived(
    MODULE_CATALOG.filter((m) => device.modules?.[m.id] === true).length
  );
  const allEnabled = $derived(enabledCount === MODULE_CATALOG.length);

  const sortedChecks = $derived.by(() => {
    const list = [...(device.posture_checks ?? [])];
    list.sort((a, b) => {
      if (b.deduction !== a.deduction) return b.deduction - a.deduction;
      if (a.state !== b.state) return a.state === 'fail' ? -1 : b.state === 'fail' ? 1 : 0;
      return b.weight - a.weight;
    });
    return list;
  });

  const failedChecks = $derived(sortedChecks.filter((c) => c.state === 'fail'));
  const deviceDetections = $derived(device.detections ?? []);

  // A command whose not_before is after issued_at runs later, and can be cancelled until then.
  const delayedCommands = $derived(
    pendingCommands.filter((cmd) => {
      const nb = cmd.envelope.not_before;
      const iss = cmd.envelope.issued_at;
      return !!nb && !!iss && Date.parse(nb) > Date.parse(iss);
    })
  );
  const totalDeduction = $derived(sortedChecks.reduce((sum, c) => sum + (c.deduction ?? 0), 0));

  function catalogueCheckFor(id: string): ApiPostureCatalogueCheck | undefined {
    return postureCatalogue[id];
  }

  function formatRAM(mb?: number): string {
    if (!mb || mb <= 0) return 'Not reported yet';
    if (mb >= 1024) {
      return `${(mb / 1024).toFixed(1)} GB (${mb} MB)`;
    }
    return `${mb} MB`;
  }

  function formatUptime(seconds?: number): string {
    if (!seconds || seconds <= 0) return 'Not reported yet';
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    if (days > 0) return `${days}d ${hours}h ${mins}m`;
    if (hours > 0) return `${hours}h ${mins}m`;
    return `${mins}m`;
  }

  function formatDate(dateStr: string): string {
    const d = new Date(dateStr);
    return d.toLocaleString();
  }

  function getStatusBadgeClass(status: string): string {
    switch (status) {
      case 'pending_approval': return 'warning';
      case 'approved': return 'protected';
      case 'executing': return 'protected';
      case 'completed': return 'protected';
      case 'failed': return 'danger';
      case 'cancelled': return 'info';
      default: return 'info';
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  async function applyModulePatch(
    patch: Record<string, boolean>,
    successText: string
  ): Promise<void> {
    savingMod = true;
    modErr = '';
    modSavedMsg = '';
    try {
      await onUpdateModules(clientId, device.id, patch);
      modSavedMsg = successText;
    } catch (err) {
      modErr = err instanceof Error ? err.message : 'Failed to update module settings.';
    } finally {
      savingMod = false;
    }
  }

  async function openRestoreRequestDetail(_request: ApiRansomwareRestoreRequest): Promise<void> {
    // For now, just stay on the requests tab
    // In the future, this could show a detail drawer with restore results
    restoreTab = 'requests';
  }

  function setAllModules(enabled: boolean): Promise<void> {
    const patch: Record<string, boolean> = {};
    for (const mod of MODULE_CATALOG) {
      patch[mod.id] = enabled;
    }
    return applyModulePatch(
      patch,
      enabled
        ? `Enabled all ${MODULE_CATALOG.length} protection modules.`
        : 'Disabled all protection modules for this device.'
    );
  }

  function applyRecommendedModules(): Promise<void> {
    const patch: Record<string, boolean> = {};
    for (const mod of MODULE_CATALOG) {
      patch[mod.id] = mod.defaultOn;
    }
    return applyModulePatch(patch, 'Applied recommended protection modules.');
  }

  function openSignedCommandModal(action: string, label: string, targetIds: string[], targetNames: string[], params?: Record<string, unknown>): void {
    signedCommandAction = action;
    signedCommandLabel = label;
    signedCommandTargetIds = targetIds;
    signedCommandTargetNames = targetNames;
    signedCommandParams = params ?? {};
    showSignedCommandModal = true;
  }

  function triggerQuickScan(): void {
    openSignedCommandModal('defender.quick_scan', 'Quick scan', [device.id], [device.hostname]);
  }

  function triggerFullScan(): void {
    openSignedCommandModal('defender.full_scan', 'Full scan', [device.id], [device.hostname]);
  }

  function triggerQuarantine(detection: ApiDetectionSummary): void {
    openSignedCommandModal('defender.quarantine', 'Quarantine threat', [device.id], [`${device.hostname} - ${detection.threat_name}`]);
  }

  function triggerIsolate(): void {
    openSignedCommandModal('net.isolate', 'Isolate device', [device.id], [device.hostname]);
  }

  function triggerRelease(): void {
    openSignedCommandModal('net.release', 'Release isolation', [device.id], [device.hostname]);
  }

  // Used via data-action attributes in Table cell HTML
  async function triggerSoftwareInstall(catalogueEntry: ApiSoftwareCatalogueEntry): Promise<void> {
    softwareInstallErr = '';
    try {
      await ruruApi.createSoftwareInstallCommand(clientId, {
        targets: [device.id],
        package_id: catalogueEntry.package_id,
        source: catalogueEntry.source,
        version: catalogueEntry.version,
        installer_sha256: catalogueEntry.installer_sha256,
      });
      await loadSoftwareResults();
    } catch (e) {
      softwareInstallErr = e instanceof Error ? e.message : 'Software install failed';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void triggerSoftwareInstall;

  // Opens the confirmation dialog. The signed command is created only after the
  // operator confirms and completes the passkey step up.
  function triggerSoftwareUninstall(app: InstalledProgram): void {
    softwareUninstallErr = '';
    const reason = uninstallUnavailableReason(app, device.online);
    if (reason) {
      softwareUninstallErr = reason;
      return;
    }
    const source = app.install_source?.toLowerCase() === 'msi' ? 'msi' : 'winget';
    const packageId =
      source === 'winget' ? resolveWingetPackageId(app, softwareCatalogue, clientSoftwareCatalogue) : '';
    uninstallTarget = {
      deviceId: device.id,
      deviceName: device.hostname,
      programName: app.name,
      programVersion: app.version,
      publisher: app.publisher,
      source,
      msiProductCode: app.msi_product_code ?? '',
      packageId,
    };
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void triggerSoftwareUninstall;

  let signedCommandParams = $state<Record<string, unknown>>({});

  async function onSignedCommandComplete(): Promise<void> {
    showSignedCommandModal = false;
    signedCommandParams = {};
    // Reload software results to show the latest status
    await loadSoftwareResults();
  }
</script>

<div class="device-detail-top">
  <Button variant="secondary" onclick={onBack}>Back to Devices</Button>
</div>

<Card>
  <div class="device-header">
    <div>
      <h2>{device.hostname}</h2>
      <div class="meta-line">
        {#if primaryAddress}<code>{primaryAddress}</code> · {/if}
        {device.os_name || 'Endpoint'} {device.os_version}
        {#if device.hardware?.arch} · {device.hardware.arch}{/if}
        · {device.posture_measured ? `Security score ${device.posture_score}/100` : 'Not measured yet (Linux checks coming soon)'}
      </div>
    </div>
    <div class="header-actions">
      {#if device.status === 'active' && !ownerKeyApprovalPending && !missingRemotePasskey}
        <Button variant="secondary" disabled={requestingOwnerKey} onclick={() => void requestOwnerKeyApproval()}>
          {requestingOwnerKey ? 'Confirming…' : 'Approve owner key'}
        </Button>
      {/if}
      <Button variant="secondary" disabled={!device.posture_measured} onclick={() => {
        showScoreDrawer = true;
      }}>
        Why is my score {device.posture_score}?
      </Button>
      <StatusPill tone={device.online ? 'protected' : 'danger'}>{device.online ? 'Online' : device.status === 'active' ? 'Offline' : `Offline (${device.status})`}</StatusPill>
    </div>
  </div>

  {#if !device.online}
    <div class="notice notice--danger" role="alert">
      <strong>Device is offline:</strong>
      {#if device.last_seen}
        Last seen <time datetime={device.last_seen} title={device.last_seen}>{formatRelativeTime(device.last_seen)}</time>.
      {:else}
        Last check-in was unknown.
      {/if}
      Offline devices are never counted as healthy until the agent resumes reporting.
    </div>
  {/if}

  {#if missingRemotePasskey}
    <div class="notice notice--danger" role="alert" data-testid="missing-remote-passkey">
      <strong>One step first:</strong> remote actions such as List processes, Run script and Uninstall need a Remote action passkey.
      Register it once in My account, then enrol the computers again.
      {#if onOpenAccount}
        <Button variant="secondary" onclick={onOpenAccount}>Open My account</Button>
      {/if}
    </div>
  {/if}

  {#if ownerKeyApprovalPending}
    <div class="glass-notice glass-notice--warning" role="status" data-testid="owner-key-approval-pending">
      Waiting for the computer to take the owner key. This takes about a minute.
    </div>
  {/if}

  {#if ownerKeyErr}
    <div class="glass-notice glass-notice--warning" role="alert">{ownerKeyErr}</div>
  {/if}

  <div class="filter-bar" role="tablist" aria-label="Device detail tabs">
    {#each [
      { id: 'overview', label: 'Overview & Health' },
      { id: 'detections', label: `Detections (${deviceDetections.length})` },
      { id: 'disks', label: `Disks (${device.disks?.length ?? 0})` },
      { id: 'software', label: `Software (${device.software?.length ?? 0})` },
      { id: 'modules', label: `Modules (${enabledCount}/${MODULE_CATALOG.length})` },
      { id: 'alerts', label: `Alerts (${deviceAlerts.length})` },
    ] as tab (tab.id)}
      <button
        type="button"
        role="tab"
        class="glass-tabs__btn"
        aria-selected={activeTab === tab.id}
        tabindex={activeTab === tab.id ? 0 : -1}
        onclick={() => {
          activeTab = tab.id as TabId;
        }}
      >
        {tab.label}
      </button>
    {/each}
  </div>

  <div class="filter-bar" role="tablist" aria-label="RMM tabs">
    <span class="meta-line">RMM</span>
    {#each [
      { id: 'remote-desktop', label: 'Remote desktop' },
      { id: 'processes', label: 'Processes' },
      { id: 'services', label: 'Services' },
      { id: 'eventlog', label: 'Event log' },
      { id: 'files', label: 'Files' },
      { id: 'bitlocker', label: 'BitLocker' },
    ] as tab (tab.id)}
      <button
        type="button"
        role="tab"
        class="glass-tabs__btn"
        aria-selected={activeTab === tab.id}
        tabindex={activeTab === tab.id ? 0 : -1}
        onclick={() => {
          activeTab = tab.id as TabId;
        }}
      >
        {tab.label}
      </button>
    {/each}
  </div>
</Card>

{#if activeTab === 'overview'}
  <section class="overview-grid">
    <article class="card">
      <h3>Device &amp; hardware summary</h3>
      <dl class="kv-list">
        <dt>Hostname</dt>
        <dd>{device.hostname}</dd>
        <dt>Primary IP address</dt>
        <dd>
          {#if primaryAddress}
            <code>{primaryAddress}</code>
          {:else}
            Not reported yet
          {/if}
        </dd>
        <dt>Operating system</dt>
        <dd>
          {device.os_name || 'Endpoint'} {device.os_version}
          {#if device.hardware?.edition} ({device.hardware.edition}){/if}
        </dd>
        <dt>Architecture &amp; CPU</dt>
        <dd>
          {device.hardware?.arch || 'Not reported yet'}
          {#if device.hardware?.cpu_cores} · {device.hardware.cpu_cores} logical core(s){/if}
        </dd>
        <dt>Total RAM</dt>
        <dd>{formatRAM(device.hardware?.total_ram_mb)}</dd>
        <dt>System uptime</dt>
        <dd>{formatUptime(device.hardware?.uptime_seconds)}</dd>
        <dt>Security score</dt>
        <dd>
          <strong>{device.posture_measured ? `${device.posture_score} / 100` : 'Not measured yet'}</strong>
          <Button variant="ghost" size="sm" onclick={() => {
            showScoreDrawer = true;
          }}>
            See {failedChecks.length} deduction(s)
          </Button>
        </dd>
        {#if isLinux(device)}
          <dt>Pending OS updates</dt>
        {:else}
          <dt>Pending Windows Updates</dt>
        {/if}
        <dd>{device.pending_updates}</dd>
        <dt>Last seen</dt>
        <dd>
          {#if device.last_seen}
            <time datetime={device.last_seen} title={device.last_seen}>{formatRelativeTime(device.last_seen)}</time>
          {:else}
            Not reported yet
          {/if}
        </dd>
        {#if device.cert_serial}
          <dt>mTLS certificate serial</dt>
          <dd><code>{device.cert_serial}</code></dd>
        {/if}
      </dl>
    </article>

    <article class="card">
      {#if isLinux(device)}
        <h3>Agent health</h3>
        <dl class="kv-list">
          <dt>Agent version</dt>
          <dd>{device.agent_version || 'Not reported yet'}</dd>
          <dt>Last check in</dt>
          <dd>{device.last_seen || 'Not reported yet'}</dd>
        </dl>
        <p>Antivirus engine for Linux is coming soon. Ruru checks firewall, SSH and update settings on this device.</p>
      {:else}
      <h3>Microsoft Defender &amp; Agent Health</h3>
      <dl class="kv-list">
        <dt>Agent version</dt>
        <dd>{device.agent_version || 'Not reported yet'}</dd>
        <dt>Real time protection</dt>
        <dd>
          <StatusPill tone={device.defender.real_time_protection ? 'protected' : 'danger'}>
            {device.defender.real_time_protection ? 'On' : 'Off'}
          </StatusPill>
        </dd>
        <dt>Tamper Protection (read only)</dt>
        <dd>
          <StatusPill tone={device.defender.tamper_protected ? 'protected' : 'warning'}>
            {device.defender.tamper_protected ? 'Protected' : 'Off'}
          </StatusPill>
        </dd>
        <dt>Signature freshness</dt>
        <dd>
          {device.defender.signature_age_days === 0
            ? 'Up to date (0 days old)'
            : `${device.defender.signature_age_days} day(s) old`}
        </dd>
        <dt>Host memory load</dt>
        <dd>
          {device.health?.memory_load_pct !== undefined
            ? `${device.health.memory_load_pct}% used (${formatRAM(device.health.avail_ram_mb)} free)`
            : 'Waiting for next report'}
        </dd>
        <dt>Ruru Agent footprint</dt>
        <dd>
          {#if device.health}
            <span>{device.health.agent_heap_mb ?? 0} MB Go heap · {device.health.agent_goroutines ?? 0} goroutines</span>
            <StatusPill tone={device.health.within_budget ? 'protected' : 'warning'}>
              {device.health.within_budget ? 'Within budget' : 'Above budget'}
            </StatusPill>
          {:else}
            Waiting for next report
          {/if}
        </dd>
      </dl>
      {/if}
      <p class="meta-line">
        Signed remote fixes require pinned owner passkeys from enrollment. On older computers
        enrolled before signed commands were added, Signed fixes need a fresh install of the agent
        using RuruSetup or the Linux install command.
      </p>
      {#if !isLinux(device)}
      <div class="device-actions">
        <Button disabled={!device.online} onclick={triggerQuickScan}>
          Quick scan
        </Button>
        <Button variant="secondary" disabled={!device.online} onclick={triggerFullScan}>
          Full scan
        </Button>
        <Button variant="secondary" disabled={!device.online} onclick={triggerIsolate}>
          Isolate device
        </Button>
        {#if device.status === 'isolated'}
        <Button variant="danger" disabled={!device.online} onclick={triggerRelease}>
          Release isolation
        </Button>
        {/if}
      </div>
      {/if}

      {#if !isLinux(device)}
      <div class="device-actions mt-5">
        <h4>Run script</h4>
        {#if scriptLoadErr}
          <div class="glass-notice glass-notice--warning" role="alert">{scriptLoadErr}</div>
        {:else if clientScriptLibrary.length === 0}
          <div class="glass-text-secondary">No scripts available in the library for this client.</div>
        {:else}
          <select bind:value={selectedScriptId} class="glass-input" onchange={() => void loadScriptVersions(selectedScriptId)}>
            {#each clientScriptLibrary as s (s.id)}
              <option value={s.id}>{s.name} ({s.script_type})</option>
            {/each}
          </select>
          {#if selectedScriptId}
          <div style="margin-top: var(--glass-space-3)">
            <label for="script-version-select">Version</label>
            <select id="script-version-select" bind:value={selectedScriptVersion} class="glass-input">
              {#each scriptVersions as v (v.version)}
                <option value={v.version}>{v.version}</option>
              {/each}
            </select>
          </div>
          <Button disabled={!device.online} onclick={triggerScriptRun} style="margin-top: var(--glass-space-3)">
            Run script on {device.hostname}
          </Button>
          {/if}
        {/if}
        {#if scriptRunErr}
          <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{scriptRunErr}</div>
        {/if}
      </div>

      <div class="device-actions mt-5">
        <h4>Windows Update</h4>
        <input type="text" bind:value={windowsUpdateKB} placeholder="KB5048685" class="glass-input" />
        <Button disabled={!device.online || !windowsUpdateKB} onclick={() => void triggerWindowsUpdate(windowsUpdateKB)} style="margin-top: var(--glass-space-3)">
          Install update on {device.hostname}
        </Button>
      </div>
      {/if}

      {#if scriptExecutionResults.length > 0}
      <Card heading="Script execution results">
        <Table
          columns={[
            { key: 'script', label: 'Script', sortable: true },
            { key: 'version', label: 'Version', sortable: true },
            { key: 'status', label: 'Status', sortable: true, nowrap: true },
            { key: 'exitCode', label: 'Exit code', sortable: false },
            { key: 'stdout', label: 'Stdout', sortable: false },
            { key: 'stderr', label: 'Stderr', sortable: false },
          ]}
          rows={scriptExecutionResults.map((res) => ({
            id: res.command_id,
            script: res.script_id,
            version: res.script_version,
            status: res.status,
            exitCode: res.exit_code ?? 'N/A',
            stdout: res.stdout ?? '',
            stderr: res.stderr ?? '',
          }))}
          caption="Script execution results with script, version, status, exit code, stdout, and stderr"
        >
          {#snippet cell(row, col)}
            {#if col === 'status'}
              <StatusPill tone={row.status === 'executed' ? 'protected' : row.status === 'failed' ? 'danger' : 'warning'}>{row.status}</StatusPill>
            {:else if col === 'stdout' || col === 'stderr'}
              {#if row[col]}
                <pre style="white-space: pre-wrap; font-size: 0.85rem; max-height: 100px; overflow: auto;">{row[col]}</pre>
              {:else}
                -
              {/if}
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      </Card>
      {/if}
    </article>
  </section>

  <section class="card">
    <div class="section-header">
      <h3>Network adapters ({visibleAdapters.length} shown{virtualAdapterCount > 0 && !showAllAdapters ? `, ${virtualAdapterCount} virtual hidden` : ''})</h3>
      {#if virtualAdapterCount > 0}
        <Button variant="secondary" size="sm" onclick={() => {
          showAllAdapters = !showAllAdapters;
        }}>
          {showAllAdapters ? 'Hide virtual adapters' : `Show all (${allAdapters.length})`}
        </Button>
      {/if}
    </div>
    {#if visibleAdapters.length === 0}
      <div class="notice">
        Network interface addresses will appear on this device's next inventory sync.
      </div>
    {:else}
      <Table
        columns={[
          { key: 'adapter', label: 'Adapter' },
          { key: 'primary_ip', label: 'Primary IP' },
          { key: 'addresses', label: 'Addresses' },
          { key: 'status', label: 'Status', nowrap: true },
        ]}
        rows={visibleAdapters.map((nic) => ({
          id: `${nic.name}-${nic.mac ?? ''}`,
          adapter: nic.name,
          adapterPrimary: nic.primary,
          adapterVirtual: nic.virtual,
          adapterMac: nic.mac ?? '',
          primary_ip: nic.primary_ip ?? 'None',
          addresses: nic.addresses && nic.addresses.length > 0 ? nic.addresses.join(', ') : 'None',
          status: nic.up ? 'Up' : 'Down',
          statusTone: nic.up ? 'protected' : 'info',
        }))}
        caption="Network adapters with adapter name, primary IP, addresses, and status"
      >
        {#snippet cell(row, col)}
          {#if col === 'adapter'}
            <strong>{row.adapter}</strong>
            {#if row.adapterPrimary}
              <span class="chip chip--ok">Primary</span>
            {/if}
            {#if row.adapterVirtual}
              <span class="chip chip--muted">Virtual</span>
            {/if}
            {#if row.adapterMac}
              <div class="meta-line">MAC {row.adapterMac}</div>
            {/if}
          {:else if col === 'primary_ip'}
            {#if row.primary_ip === 'None'}
              <span class="meta-line">None</span>
            {:else}
              <code>{row.primary_ip}</code>
            {/if}
          {:else if col === 'addresses'}
            {#if row.addresses === 'None'}
              <span class="meta-line">None</span>
            {:else}
              <code>{row.addresses}</code>
            {/if}
          {:else if col === 'status'}
            <StatusPill tone={row.statusTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.status}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <section class="card">
    <div class="section-header">
      <h3>Pending command approvals</h3>
      {#if loadingPending}
        <Button variant="secondary" size="sm" disabled>Loading…</Button>
      {:else}
        <Button variant="secondary" size="sm" onclick={loadPendingCommands}>Refresh</Button>
      {/if}
    </div>
    {#if pendingErr}
      <div class="notice notice--danger" role="alert">{pendingErr}</div>
    {:else if pendingCommands.length === 0}
      <div class="notice">No commands waiting for a co-signature on this client.</div>
    {:else}
      {#if delayedCommands.length > 0}
        <div class="notice notice--warn" role="status">
          <strong>Scheduled commands:</strong>
          {#each delayedCommands as dc (dc.command_id)}
            <div>{dc.action} runs at {new Date(dc.envelope.not_before ?? '').toLocaleString()}. You can cancel it until then.</div>
          {/each}
        </div>
      {/if}
      <Table
        columns={[
          { key: 'action', label: 'Action' },
          { key: 'targets', label: 'Target computers' },
          { key: 'signed', label: 'Signed by' },
          { key: 'expires', label: 'Expires', nowrap: true },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={pendingCommands.map((cmd) => {
          const signedCount = (cmd.envelope.signatures ?? []).length;
          return {
            id: cmd.command_id,
            action: cmd.action,
            targets: `${cmd.targets.length}`,
            signed: signedCount > 0 ? `${signedCount} of ${cmd.required_signatures}` : `0 of ${cmd.required_signatures}`,
            expires: new Date(cmd.expires_at).toLocaleString(),
            status: cmd.status,
            command_id: cmd.command_id,
          };
        })}
        caption="Pending signed commands awaiting co-signature, with action, target count, signatures, expiry, and co-sign or cancel actions"
      >
        {#snippet cell(row, col)}
          {@const cmd = pendingCommands.find((c) => c.command_id === row.command_id)}
          {#if col === 'action'}
            <strong>{cmd?.action ?? ''}</strong>
          {:else if col === 'targets'}
            <details>
              <summary>{row.targets} computer(s), show details</summary>
              <div>Created by: <code>{cmd?.created_by ?? 'unknown'}</code></div>
              <div>Computers: <code>{(cmd?.targets ?? []).join(', ')}</code></div>
              <div>Runs not before: <code>{cmd?.envelope.not_before ?? 'now'}</code></div>
              <div>Parameters:</div>
              <pre class="command-params">{JSON.stringify(cmd?.envelope.params ?? {}, null, 2)}</pre>
            </details>
          {:else if col === 'signed'}
            <span>{row.signed}</span>
          {:else if col === 'expires'}
            <code>{row.expires}</code>
          {:else if col === 'actions'}
            <div class="device-actions">
              {#if cmd}
              <Button
                variant="secondary"
                size="sm"
                disabled={coSigningId === cmd.command_id || cmd.status !== 'pending_signatures' || !cmd.challenge_b64url}
                onclick={() => void coSignCommand(cmd)}
              >
                {coSigningId === cmd.command_id ? 'Signing…' : 'Co sign'}
              </Button>
              <Button
                variant="danger"
                size="sm"
                disabled={cancellingId === cmd.command_id}
                onclick={() => void cancelPendingCommand(cmd)}
              >
                {cancellingId === cmd.command_id ? 'Cancelling…' : 'Cancel'}
              </Button>
              {/if}
            </div>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <section class="card">
    <div class="section-header">
      <h3>Security posture controls ({sortedChecks.length} evaluated)</h3>
      <Button variant="secondary" size="sm" onclick={() => {
        showScoreDrawer = true;
      }}>
        Open score breakdown
      </Button>
    </div>
    {#if sortedChecks.length === 0}
      <div class="notice">
        Detailed per-control deductions will appear on this device's next 60 second telemetry sync.
      </div>
    {:else}
      <Table
        columns={[
          { key: 'control', label: 'Control & reason' },
          { key: 'group', label: 'Group' },
          { key: 'state', label: 'State' },
          { key: 'deduction', label: 'Score impact' },
          { key: 'fix', label: 'How to fix' },
        ]}
        rows={sortedChecks.map((chk) => {
          const catalogueCheck = catalogueCheckFor(chk.id);
          const stateLabel = postureCheckStateLabel(chk.state);
          return {
            id: chk.id,
            control: chk.title,
            controlReason: chk.reason ?? '',
            group: chk.group,
            state: stateLabel.label,
            stateTone: stateLabel.label === 'Passing' ? 'protected' : stateLabel.label === 'Needs attention' ? 'critical' : stateLabel.label === 'Not measured' ? 'info' : 'info',
            deduction: chk.deduction > 0 ? `-${chk.deduction} pts` : '0 pts',
            hasCatalogueCheck: catalogueCheck ? true : false,
            catalogueReason: catalogueCheck?.reason ?? '',
            hasManualSteps: (catalogueCheck?.fix.manual ?? []).length > 0,
            noFixSteps: !catalogueCheck || (catalogueCheck?.fix.manual ?? []).length === 0,
          };
        })}
        caption="Security posture controls with control name, group, state, score impact, and fix steps"
      >
        {#snippet cell(row, col)}
          {#if col === 'control'}
            <strong>{row.control}</strong>
            {#if row.controlReason}
              <div class="meta-line">{row.controlReason}</div>
            {/if}
          {:else if col === 'state'}
            <span data-state-code={postureCheckStateLabel(sortedChecks.find((c) => c.id === row.id)?.state ?? '').code}>
              {row.state}
            </span>
          {:else if col === 'deduction'}
            {#if row.deduction !== '0 pts'}
              <span class="deduction-points">{row.deduction}</span>
            {:else}
              <span class="deduction-pass">{row.deduction}</span>
            {/if}
          {:else if col === 'fix'}
            {@const cc = catalogueCheckFor(row.id as string)}
            {#if cc}
              <div>{cc.reason}</div>
              {#if cc.fix.manual.length > 0}
                <ol>
                  {#each cc.fix.manual as step, i (i)}
                    <li>{step}</li>
                  {/each}
                </ol>
              {:else}
                <span>Fix steps for this check are not available yet.</span>
              {/if}
              <div class="fix-action-hint" data-check-id={row.id as string}>
                {fixActionText(row.id as string, false)}
              </div>
            {:else}
              <span>Fix steps for this check are not available yet.</span>
            {/if}
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <DevicePerformancePanel deviceId={device.id} hostname={device.hostname} />
{:else if activeTab === 'detections'}
  <section class="card">
    <h3>Threat detections on {device.hostname}</h3>
    {#if deviceDetections.length === 0}
      <div class="notice notice--ok">
        {#if isLinux(device)}
          No threats reported on this device.
        {:else}
          No threats detected by Microsoft Defender on this device.
        {/if}
      </div>
    {:else}
      <Table
        columns={[
          { key: 'threat', label: 'Threat' },
          { key: 'severity', label: 'Severity' },
          { key: 'action_taken', label: 'Action taken' },
          { key: 'path', label: 'Path' },
          { key: 'detected', label: 'Detected', nowrap: true },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={deviceDetections.map((det, i) => ({
          id: `${det.detected_at}-${det.threat_name}-${i}`,
          threat: det.threat_name,
          severity: det.severity || 'Not reported',
          severityTone: det.severity ? 'danger' : 'info',
          action_taken: det.action_taken || 'Not reported',
          actionTone: det.action_taken ? 'protected' : 'info',
          path: det.resource_path ?? 'Not reported',
          pathExpanded: expandedDetections.has(i),
          detected: det.detected_at || 'Unknown',
          idx: i,
        }))}
        caption="Threat detections with threat name, severity, action taken, path, detected time, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'threat'}
            <strong>{row.threat}</strong>
          {:else if col === 'severity'}
            <StatusPill tone={row.severityTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.severity}</StatusPill>
          {:else if col === 'action_taken'}
            <StatusPill tone={row.actionTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.action_taken}</StatusPill>
          {:else if col === 'path'}
            <div class="detection-path-cell">
              <div class="detection-path">
                <code class:expanded={row.pathExpanded}>{row.path}</code>
                {#if row.path !== 'Not reported'}
                  <button
                    type="button"
                    class="detection-path-toggle"
                    aria-expanded={Boolean(row.pathExpanded)}
                    aria-label={row.pathExpanded ? 'Collapse path' : 'Expand path'}
                    onclick={() => {
                      const idx = Number(row.idx);
                      const next = new Set(expandedDetections);
                      if (next.has(idx)) next.delete(idx);
                      else next.add(idx);
                      expandedDetections = next;
                    }}
                  >
                    {row.pathExpanded ? '▲' : '▼'}
                  </button>
                {/if}
              </div>
            </div>
          {:else if col === 'detected'}
            {row.detected}
          {:else if col === 'actions'}
            <Button variant="secondary" size="sm" disabled={!device.online} onclick={() => {
              const det = deviceDetections[Number(row.idx)];
              if (det) void triggerQuarantine(det);
            }}>
              Quarantine
            </Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>
{:else if activeTab === 'disks'}
  <section class="card">
    <h3>Storage volumes</h3>
    {#if !device.disks || device.disks.length === 0}
      <div class="notice">Waiting for first inventory report from this device.</div>
    {:else}
      <Table
        columns={[
          { key: 'mount', label: 'Mount' },
          { key: 'file_system', label: 'File system' },
          { key: 'size_gb', label: 'Size' },
          { key: 'free_gb', label: 'Free' },
          { key: 'bitlocker', label: 'BitLocker' },
          { key: 'type', label: 'Type' },
        ]}
        rows={device.disks.map((disk) => ({
          id: disk.mount,
          mount: disk.mount,
          file_system: disk.file_system,
          size_gb: `${disk.size_gb} GB`,
          free_gb: `${disk.free_gb} GB (${disk.free_percent}%)`,
          bitlocker: disk.bitlocker_status ?? 'unknown',
          bitlockerTone: disk.bitlocker_status === 'on' ? 'protected' : disk.bitlocker_status === 'off' ? 'warning' : 'info',
          type: disk.bitlocker_type || 'fixed',
        }))}
        caption="Storage volumes with mount, file system, size, free space, BitLocker status, and type"
      >
        {#snippet cell(row, col)}
          {#if col === 'bitlocker'}
            <StatusPill tone={row.bitlockerTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.bitlocker}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>
{:else if activeTab === 'software'}
  <Card heading="Installed software">
    {#if softwareUninstallErr}
      <div class="glass-notice glass-notice--warning" role="alert">{softwareUninstallErr}</div>
    {/if}
    {#if loadingDetail}
      <div class="glass-text-secondary">Loading installed software inventory...</div>
    {:else if !device.software || device.software.length === 0}
      <div class="glass-text-secondary">{isLinux(device) ? 'No installed packages were reported from this Linux device yet.' : 'Waiting for first software inventory report from this device.'}</div>
    {:else}
      <Table
        columns={[
          { key: 'name', label: 'Name', sortable: true },
          { key: 'version', label: 'Version', sortable: true },
          { key: 'publisher', label: 'Publisher', sortable: true },
          { key: 'action', label: 'Actions', sortable: false },
        ]}
        rows={device.software.map((app, idx) => ({
          id: `${app.name}-${app.version}-${idx}`,
          name: app.name,
          version: app.version,
          publisher: app.publisher,
          registry_key: app.registry_key ?? '',
          msi_product_code: app.msi_product_code ?? '',
          install_source: app.install_source ?? '',
          system_component: Boolean(app.system_component),
          action: 'uninstall',
          online: device.online,
          reason: uninstallUnavailableReason(app, device.online),
          idx,
        }))}
        caption="Installed software with name, version, publisher, and uninstall action"
      >
        {#snippet cell(row, col)}
          {#if col === 'action'}
            {#if row.reason}
              <span class="glass-text-secondary" title={String(row.reason)}>{row.reason}</span>
            {:else}
              <Button variant="secondary" size="sm" onclick={() => void triggerSoftwareUninstall({ name: String(row.name), version: String(row.version), publisher: String(row.publisher), registry_key: String(row.registry_key ?? ''), msi_product_code: String(row.msi_product_code ?? ''), install_source: String(row.install_source ?? ''), system_component: Boolean(row.system_component) })} disabled={!row.online}>
                Uninstall
              </Button>
            {/if}
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  <Card heading="Available from catalogue">
    {#if softwareInstallErr}
      <div class="glass-notice glass-notice--warning" role="alert">{softwareInstallErr}</div>
    {/if}
    {#if loadingCatalogue}
      <Skeleton lines={5} label="Loading software catalogue" />
    {:else if catalogueErr}
      <div class="glass-notice glass-notice--warning">{catalogueErr}</div>
    {:else if softwareCatalogue.length === 0}
      <div class="glass-text-secondary">No vetted packages are available yet.</div>
    {:else}
      <Table
        columns={[
          { key: 'name', label: 'Name', sortable: true },
          { key: 'version', label: 'Version', sortable: true },
          { key: 'source', label: 'Source', sortable: true },
          { key: 'publisher', label: 'Publisher', sortable: true },
          { key: 'action', label: 'Actions', sortable: false },
        ]}
        rows={softwareCatalogue
          .filter((entry) => clientSoftwareCatalogue.some((c) => c.catalogue_id === entry.id))
          .map((entry) => ({
            id: entry.id,
            name: entry.display_name,
            version: entry.version,
            source: entry.source,
            publisher: entry.publisher || 'Unknown',
            action: 'install',
            online: device.online,
          }))}
        caption="Available software packages from catalogue with name, version, source, publisher, and install action"
      >
        {#snippet cell(row, col)}
          {#if col === 'name'}
            <strong>{row.name}</strong>
          {:else if col === 'source'}
            <Badge tone="info">{row.source}</Badge>
          {:else if col === 'action'}
            <Button variant="primary" size="sm" onclick={() => { const entry = softwareCatalogue.find((e) => e.id === String(row.id)); if (entry) void triggerSoftwareInstall(entry); }} disabled={!row.online}>
              Install
            </Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  {#if softwareResults.length > 0}
    <Card heading="Recent operations" class="mt-5">
      <Table
        columns={[
          { key: 'package', label: 'Package', sortable: true },
          { key: 'operation', label: 'Operation', sortable: true },
          { key: 'status', label: 'Status', sortable: true, nowrap: true },
          { key: 'exitCode', label: 'Exit code', sortable: false },
          { key: 'started', label: 'Started', sortable: true, nowrap: true },
        ]}
        rows={softwareResults.map((res) => {
          const progress = softwareResultProgress(res);
          return {
            id: `${res.command_id}-${res.device_id}`,
            package: `${res.package_id} (${res.version})`,
            operation: res.operation,
            status: uninstallStatusLabel(progress.status),
            statusTone: uninstallStatusTone(progress.status),
            exitCode: res.exit_code ?? 'N/A',
            started: new Date(res.started_at).toLocaleString(),
          };
        })}
        caption="Recent software operations with package, operation type, status, exit code, and start time"
      >
        {#snippet cell(row, col)}
          {#if col === 'operation'}
            <Badge tone="info">{row.operation}</Badge>
          {:else if col === 'status'}
            <StatusPill tone={row.statusTone === 'protected' ? 'protected' : row.statusTone === 'warning' ? 'warning' : row.statusTone === 'danger' ? 'danger' : 'info'}>{row.status}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    </Card>
  {/if}
{:else if activeTab === 'modules'}
  <section class="card">
    <div class="section-header">
      <div>
        <h3>Active protection modules (opt out per ADR-034)</h3>
        <div class="meta-line">
          {enabledCount} of {MODULE_CATALOG.length} modules enabled. Changes apply on the agent's next 60 second policy sync.
        </div>
      </div>
      <div class="module-actions">
        <Button disabled={savingMod || allEnabled} onclick={() => void setAllModules(true)}>
          Select all
        </Button>
        <Button variant="secondary" disabled={savingMod} onclick={() => void applyRecommendedModules()}>
          Recommended
        </Button>
        <Button variant="secondary" disabled={savingMod || enabledCount === 0} onclick={() => void setAllModules(false)}>
          Disable all
        </Button>
      </div>
    </div>

    {#if modErr}
      <div class="notice notice--warn" role="alert">{modErr}</div>
    {/if}
    {#if modSavedMsg}
      <div class="notice notice--ok" role="status">{modSavedMsg}</div>
    {/if}

    <Table
      columns={[
        { key: 'module', label: 'Module' },
        { key: 'description', label: 'Description' },
        { key: 'enabled', label: 'Enabled' },
      ]}
      rows={MODULE_CATALOG.map((mod) => {
        const on = device.modules?.[mod.id] === true;
        return {
          id: mod.id,
          module: mod.name,
          description: mod.description,
          enabled: on,
        };
      })}
      caption="Protection modules with module name, description, and enabled state"
    >
        {#snippet cell(row, col)}
          {#if col === 'module'}
            <strong>{row.module}</strong>
          {:else if col === 'enabled'}
            <input
              type="checkbox"
              checked={Boolean(row.enabled)}
              disabled={savingMod}
              aria-label={`Toggle ${row.module}`}
              onchange={(e) => {
                const target = e.currentTarget as HTMLInputElement;
                const mod = MODULE_CATALOG.find((m) => m.id === row.id);
                if (mod) void applyModulePatch(
                  { [mod.id]: target.checked },
                  `${mod.name} turned ${target.checked ? 'on' : 'off'}.`
                );
              }}
            />
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
    </Table>
  </section>
{:else if activeTab === 'alerts'}
  <section class="card">
    <h3>Alerts on {device.hostname}</h3>
    {#if deviceAlerts.length === 0}
      <div class="notice notice--ok">No alerts recorded for this device.</div>
    {:else}
      {#each deviceAlerts as alert (alert.id)}
        <div class="alert-card">
          <div class="alert-header">
            <strong>{alert.title}</strong>
            <StatusPill tone={alert.severity === 'critical' ? 'danger' : 'warning'}>
              {severityLabel(alert.severity)}
            </StatusPill>
          </div>
          <p>{alert.detail}</p>
        </div>
      {/each}
    {/if}
  </section>
{:else if activeTab === 'bitlocker'}
  <section class="card">
    <h3>BitLocker drives</h3>
    <div class="meta-line">Turn BitLocker on or off per fixed drive. Turning BitLocker on saves the recovery key encrypted on the server first before encryption starts.</div>
    {#if !bitlockerControlEnabled}
      <div class="glass-notice glass-notice--warning" style="margin-top: var(--glass-space-3)">BitLocker control is switched off for your Company. A Client owner can turn it on in Client features.</div>
    {/if}
    {#if bitlockerActionNotice}
      <div class="glass-notice" role="status" style="margin-top: var(--glass-space-3)">{bitlockerActionNotice}</div>
    {/if}
    {#if bitlockerActionErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{bitlockerActionErr}</div>
    {/if}
    {#if (device.disks ?? []).length > 0}
      <Table
        columns={[
          { key: 'mount', label: 'Drive' },
          { key: 'status', label: 'BitLocker status' },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={(device.disks ?? []).map((dk) => ({
          id: dk.mount,
          mount: dk.mount,
          status: dk.bitlocker_status || 'unknown',
        }))}
        caption="Fixed drives and BitLocker status with Turn on and Turn off actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'actions'}
            <div class="device-actions">
              <Button
                variant="secondary"
                size="sm"
                disabled={!device.online || !bitlockerControlEnabled || bitlockerActionBusy !== ''}
                onclick={() => void turnOnBitlockerDrive(String(row.mount))}
              >
                {bitlockerActionBusy === `enable:${String(row.mount).trim().replace(/[\\/]+$/, '').toUpperCase()}` ? 'Requesting…' : 'Turn on'}
              </Button>
              <Button
                variant="danger"
                size="sm"
                disabled={!device.online || !bitlockerControlEnabled || bitlockerActionBusy !== ''}
                onclick={() => void turnOffBitlockerDrive(String(row.mount))}
              >
                {bitlockerActionBusy === `disable:${String(row.mount).trim().replace(/[\\/]+$/, '').toUpperCase()}` ? 'Requesting…' : 'Turn off'}
              </Button>
            </div>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>
  <section class="card">
    <h3>BitLocker recovery keys</h3>
    <div class="meta-line">Recovery keys are escrowed encrypted (zero knowledge). Only Owner or MSP Admin can reveal them with a passkey step-up.</div>
    {#if loadingBitlockerKeys}
      <Skeleton lines={5} label="Loading recovery keys" />
    {:else if bitlockerKeys.length === 0}
      <div class="notice">No BitLocker recovery keys are stored for this device yet. Keys appear here only after they are escrowed. This screen does not turn BitLocker on; enable it on the computer or with your Windows policy first.</div>
    {:else}
      <Table
        columns={[
          { key: 'drive', label: 'Drive' },
          { key: 'key_id', label: 'Key ID' },
          { key: 'escrowed', label: 'Escrowed' },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={bitlockerKeys.map((key) => ({
          id: key.id,
          drive: key.mount,
          key_id: key.key_id,
          escrowed: formatDate(key.escrowed_at),
          online: device.online,
        }))}
        caption="BitLocker recovery keys with drive, key ID, escrowed date, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'key_id'}
            <code>{row.key_id}</code>
          {:else if col === 'actions'}
            <Button variant="secondary" size="sm" onclick={() => revealBitlockerKey(bitlockerKeys.find((k) => k.id === row.id)!)} disabled={!device.online}>
              Reveal key
            </Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}

    {#if showBitlockerReveal && selectedBitlockerKey}
      <Modal open={showBitlockerReveal} title={`BitLocker recovery key for ${selectedBitlockerKey.mount}`} onclose={() => { showBitlockerReveal = false; selectedBitlockerKey = null; }}>
        <div class="notice notice--warn">
          <strong>Security sensitive:</strong> This recovery key will be decrypted in your browser using your passkey.
          Access is audited and requires a valid reason.
        </div>
        <BitlockerKeyReveal
          key={selectedBitlockerKey}
          onClose={() => { showBitlockerReveal = false; selectedBitlockerKey = null; }}
        />
      </Modal>
    {/if}
  </section>
{:else if activeTab === 'ransomware-restore'}
  <section class="card">
    <h3>Ransomware file restore from shadow copies</h3>
    <div class="meta-line">
      <strong>Best effort only:</strong> This restores files from Windows Volume Shadow Copy Service (VSS) snapshots.
      It is not a full system rollback. Only files that exist in the shadow copy can be restored.
    </div>

    {#if loadingRansomwareData}
      <Skeleton lines={5} label="Loading ransomware restore data" />
    {:else if ransomwareError}
      <div class="notice notice--danger">
        <strong>Error:</strong> {ransomwareError}
        <Button variant="secondary" size="sm" onclick={loadRansomwareRestoreData}>Retry</Button>
      </div>
    {:else}
      <div class="ransomware-tabs">
        <div class="tab-buttons">
          <button
            type="button"
            role="tab"
            class="glass-tabs__btn"
            aria-selected={restoreTab === 'schedules'}
            tabindex={restoreTab === 'schedules' ? 0 : -1}
            onclick={() => restoreTab = 'schedules'}
          >
            Shadow copy schedules
          </button>
          <button
            type="button"
            role="tab"
            class="glass-tabs__btn"
            aria-selected={restoreTab === 'copies'}
            tabindex={restoreTab === 'copies' ? 0 : -1}
            onclick={() => restoreTab = 'copies'}
          >
            Shadow copies
          </button>
          <button
            type="button"
            role="tab"
            class="glass-tabs__btn"
            aria-selected={restoreTab === 'requests'}
            tabindex={restoreTab === 'requests' ? 0 : -1}
            onclick={() => restoreTab = 'requests'}
          >
            Restore requests
          </button>
        </div>

        {#if restoreTab === 'schedules'}
          <div class="tab-content">
            {#if shadowCopySchedules.length === 0}
              <div class="notice">No shadow copy schedules configured. Create one to protect this device's drives.</div>
            {:else}
              <Table
                columns={[
                  { key: 'volume', label: 'Drive' },
                  { key: 'schedule', label: 'Schedule' },
                  { key: 'max_storage', label: 'Max storage' },
                  { key: 'status', label: 'Status', nowrap: true },
                  { key: 'created', label: 'Created', nowrap: true },
                ]}
                rows={shadowCopySchedules.map((schedule) => ({
                  id: schedule.id,
                  volume: schedule.volume_path,
                  schedule: schedule.schedule_cron,
                  max_storage: `${schedule.max_storage_pct}%`,
                  status: schedule.enabled ? 'Enabled' : 'Disabled',
                  statusTone: schedule.enabled ? 'protected' : 'info',
                  created: formatDate(schedule.created_at),
                }))}
                caption="Shadow copy schedules with drive, schedule, max storage, status, and created date"
              >
                {#snippet cell(row, col)}
                  {#if col === 'status'}
                    <StatusPill tone={row.statusTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.status}</StatusPill>
                  {:else}
                    {row[col] ?? ''}
                  {/if}
                {/snippet}
              </Table>
            {/if}
          </div>
        {/if}

        {#if restoreTab === 'copies'}
          <div class="tab-content">
            {#if shadowCopies.length === 0}
              <div class="notice">No shadow copies found for this device.</div>
            {:else}
              <Table
                columns={[
                  { key: 'volume', label: 'Drive' },
                  { key: 'snapshot', label: 'Snapshot ID' },
                  { key: 'created', label: 'Created', nowrap: true },
          { key: 'expires', label: 'Expires', nowrap: true },
                  { key: 'size', label: 'Size' },
                ]}
                rows={shadowCopies.map((copy) => ({
                  id: copy.id,
                  volume: copy.volume_path,
                  snapshot: copy.vss_snapshot_id,
                  created: formatDate(copy.created_at),
                  expires: formatDate(copy.expires_at),
                  size: formatBytes(copy.size_bytes),
                }))}
                caption="Shadow copies with drive, snapshot ID, created, expires, and size"
              >
                {#snippet cell(row, col)}
                  {#if col === 'snapshot'}
                    <code>{row.snapshot}</code>
                  {:else}
                    {row[col] ?? ''}
                  {/if}
                {/snippet}
              </Table>
            {/if}
          </div>
        {/if}

        {#if restoreTab === 'requests'}
          <div class="tab-content">
            {#if ransomwareRestoreRequests.length === 0}
              <div class="notice">No ransomware restore requests.</div>
            {:else}
              <Table
                columns={[
                  { key: 'alert', label: 'Alert' },
                  { key: 'process', label: 'Process' },
                  { key: 'files', label: 'Files' },
                  { key: 'status', label: 'Status', nowrap: true },
                  { key: 'created', label: 'Created', nowrap: true },
                  { key: 'actions', label: 'Actions' },
                ]}
                rows={ransomwareRestoreRequests.map((request) => ({
                  id: request.id,
                  alert: request.alert_id.slice(0, 8) + '...',
                  processName: request.process_name,
                  processGuid: request.process_guid.slice(0, 8) + '...',
                  files: request.files_to_restore?.length ?? 0,
                  status: request.status,
                  statusTone: getStatusBadgeClass(request.status),
                  created: formatDate(request.created_at),
                }))}
                caption="Ransomware restore requests with alert, process, files, status, created, and actions"
              >
                {#snippet cell(row, col)}
                  {#if col === 'process'}
                    {row.processName} ({row.processGuid})
                  {:else if col === 'status'}
                    <span class={row.statusTone === 'danger' ? 'status-chip status--danger' : 'status-chip status--info'}>{row.status}</span>
                  {:else if col === 'actions'}
                    <Button variant="secondary" size="sm" onclick={() => openRestoreRequestDetail(ransomwareRestoreRequests.find((r) => r.id === row.id)!)} disabled={row.status !== 'pending_approval'}>
                      {row.status === 'pending_approval' ? 'Approve' : 'View'}
                    </Button>
                  {:else}
                    {row[col] ?? ''}
                  {/if}
                {/snippet}
              </Table>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </section>
{:else if activeTab === 'processes'}
  <section class="card">
    <h3>Running processes</h3>
    <div class="meta-line">List processes on {device.hostname}. Use the filter to narrow by name.</div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={processesFilter} placeholder="Filter by process name" class="glass-input" style="max-width: 320px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || loadingProcesses} onclick={triggerListProcesses} style="margin-top: var(--glass-space-3)">
        {loadingProcesses ? 'Listing...' : 'List processes'}
      </Button>
    </div>
    {#if processesErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{processesErr}</div>
    {:else if processes.length > 0}
      <Table
        columns={[
          { key: 'pid', label: 'PID', sortable: false },
          { key: 'name', label: 'Name', sortable: false },
        ]}
        rows={processes.filter((p) => processesFilter === '' || p.name.toLowerCase().includes(processesFilter.toLowerCase())).map((p) => ({
          id: String(p.pid),
          pid: p.pid,
          name: p.name,
        }))}
        caption="Running processes on the device, capped at 2000 entries"
      />
    {:else}
      <div class="glass-notice" style="margin-top: var(--glass-space-3)">No processes match the filter.</div>
    {/if}
    <div class="meta-line" style="margin-top: var(--glass-space-3)">Stop a process below. This requires passkey approval and cannot stop protected system processes.</div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={killProcessName} placeholder="Process name, e.g. notepad.exe" class="glass-input" style="max-width: 320px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || killingProcess || killProcessName.trim() === ''} onclick={triggerKillProcess} style="margin-top: var(--glass-space-3)">
        {killingProcess ? 'Stopping...' : 'Stop process'}
      </Button>
    </div>
    {#if killProcessErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{killProcessErr}</div>
    {/if}
    {#if resultsFor(['process.list', 'process.kill']).length > 0}
      <h4 style="margin-top: var(--glass-space-4)">Latest results from this device</h4>
      {#each resultsFor(['process.list', 'process.kill']).slice(0, 5) as r (r.command_id)}
        <div class="meta-line" style="margin-top: var(--glass-space-2)">{commandStatusLabel(r.status)} at {r.reported_at}</div>{#if commandRefusalHint(r.detail)}<div class="glass-notice glass-notice--warning" role="alert">{commandRefusalHint(r.detail)}</div>{/if}
        {#if r.detail}<pre style="max-height: 260px; overflow: auto; white-space: pre-wrap">{r.detail}</pre>{/if}
      {/each}
    {/if}
  </section>
{:else if activeTab === 'services'}
  <section class="card">
    <h3>Services</h3>
    <div class="meta-line">List services on {device.hostname}. Use the filter to narrow by name.</div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={servicesFilter} placeholder="Filter by service name" class="glass-input" style="max-width: 320px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || loadingServices} onclick={triggerListServices} style="margin-top: var(--glass-space-3)">
        {loadingServices ? 'Listing...' : 'List services'}
      </Button>
    </div>
    {#if servicesErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{servicesErr}</div>
    {:else if services.length > 0}
      <Table
        columns={[
          { key: 'name', label: 'Name', sortable: false },
          { key: 'display_name', label: 'Display name', sortable: false },
          { key: 'status', label: 'Status', sortable: false, nowrap: true },
        ]}
        rows={services.filter((s) => servicesFilter === '' || s.name.toLowerCase().includes(servicesFilter.toLowerCase())).map((s) => ({
          id: s.name,
          name: s.name,
          display_name: s.display_name,
          status: s.status,
        }))}
        caption="Services on the device, capped at 2000 entries"
      />
    {:else}
      <div class="glass-notice" style="margin-top: var(--glass-space-3)">No services match the filter.</div>
    {/if}
    <div class="meta-line" style="margin-top: var(--glass-space-3)">Restart a service below. This requires passkey approval.</div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={restartServiceName} placeholder="Service name, e.g. spooler" class="glass-input" style="max-width: 320px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || restartingService || restartServiceName.trim() === ''} onclick={triggerRestartService} style="margin-top: var(--glass-space-3)">
        {restartingService ? 'Restarting...' : 'Restart service'}
      </Button>
    </div>
    {#if restartServiceErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{restartServiceErr}</div>
    {/if}
    {#if resultsFor(['service.list', 'service.restart']).length > 0}
      <h4 style="margin-top: var(--glass-space-4)">Latest results from this device</h4>
      {#each resultsFor(['service.list', 'service.restart']).slice(0, 5) as r (r.command_id)}
        <div class="meta-line" style="margin-top: var(--glass-space-2)">{commandStatusLabel(r.status)} at {r.reported_at}</div>{#if commandRefusalHint(r.detail)}<div class="glass-notice glass-notice--warning" role="alert">{commandRefusalHint(r.detail)}</div>{/if}
        {#if r.detail}<pre style="max-height: 260px; overflow: auto; white-space: pre-wrap">{r.detail}</pre>{/if}
      {/each}
    {/if}
  </section>
{:else if activeTab === 'eventlog'}
  <section class="card">
    <h3>Event log</h3>
    <div class="meta-line">Read the newest events from a Windows event log on {device.hostname}.</div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={eventLogName} placeholder="Log name, e.g. System" class="glass-input" style="max-width: 320px; margin-bottom: var(--glass-space-3)" />
      <input type="number" bind:value={eventLogMax} min="1" max="1000" placeholder="Max events" class="glass-input" style="max-width: 160px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || loadingEventLog || eventLogName.trim() === ''} onclick={triggerReadEventLog} style="margin-top: var(--glass-space-3)">
        {loadingEventLog ? 'Reading...' : 'Read event log'}
      </Button>
    </div>
    {#if eventLogErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{eventLogErr}</div>
    {:else if eventLogEntries}
      <pre class="eventlog-output">{eventLogEntries}</pre>
    {/if}
    {#if resultsFor(['eventlog.read']).length > 0}
      <h4 style="margin-top: var(--glass-space-4)">Latest results from this device</h4>
      {#each resultsFor(['eventlog.read']).slice(0, 5) as r (r.command_id)}
        <div class="meta-line" style="margin-top: var(--glass-space-2)">{commandStatusLabel(r.status)} at {r.reported_at}</div>{#if commandRefusalHint(r.detail)}<div class="glass-notice glass-notice--warning" role="alert">{commandRefusalHint(r.detail)}</div>{/if}
        {#if r.detail}<pre style="max-height: 260px; overflow: auto; white-space: pre-wrap">{r.detail}</pre>{/if}
      {/each}
    {/if}
  </section>
{:else if activeTab === 'files'}
  <section class="card">
    <h3>Browse files</h3>
    <div class="meta-line">List the contents of a directory on {device.hostname}. Only allowed locations (user profile, Program Files, ProgramData, temp) can be browsed.</div>
    <div class="device-actions" style="margin-top: var(--glass-space-3)">
      <span class="meta-line">Fixed drives:</span>
      {#each fixedDrives as drv (drv)}
        <Button
          variant="secondary"
          size="sm"
          onclick={() => { filePath = `${drv}\\`; }}
        >
          {drv}
        </Button>
      {/each}
    </div>
    <div style="margin-top: var(--glass-space-3)">
      <input type="text" bind:value={filePath} placeholder="Directory path, e.g. C:\Windows\Temp" class="glass-input" style="max-width: 400px; margin-bottom: var(--glass-space-3)" />
      <Button disabled={!device.online || loadingFiles || filePath.trim() === ''} onclick={triggerBrowseFiles} style="margin-top: var(--glass-space-3)">
        {loadingFiles ? 'Browsing...' : 'Browse'}
      </Button>
    </div>
    {#if fileErr}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{fileErr}</div>
    {:else if fileEntries.length > 0}
      <Table
        columns={[
          { key: 'kind', label: 'Type', sortable: false },
          { key: 'size', label: 'Size', sortable: false },
          { key: 'name', label: 'Name', sortable: false },
        ]}
        rows={fileEntries.map((e) => ({
          id: e.name,
          kind: e.kind,
          size: e.size === 0 ? '-' : String(e.size),
          name: e.name,
        }))}
        caption="Directory contents, capped at 2000 entries"
      />
    {:else}
      <div class="notice" style="margin-top: var(--glass-space-3)">No entries or path is not a directory.</div>
    {/if}
    {#if resultsFor(['file.browse']).length > 0}
      <h4 style="margin-top: var(--glass-space-4)">Latest results from this device</h4>
      {#each resultsFor(['file.browse']).slice(0, 5) as r (r.command_id)}
        <div class="meta-line" style="margin-top: var(--glass-space-2)">{commandStatusLabel(r.status)} at {r.reported_at}</div>{#if commandRefusalHint(r.detail)}<div class="glass-notice glass-notice--warning" role="alert">{commandRefusalHint(r.detail)}</div>{/if}
        {#if r.detail}<pre style="max-height: 260px; overflow: auto; white-space: pre-wrap">{r.detail}</pre>{/if}
      {/each}
    {/if}
  </section>
{:else if activeTab === 'remote-desktop'}
  <section class="card">
    <h3>Remote desktop</h3>
    {#if !remoteDesktopEnabled}
      <div class="glass-notice glass-notice--warning" style="margin-top: var(--glass-space-3)">
        Remote desktop is switched off for your Company. A Client owner can turn it on in Client features.
      </div>
    {:else}
      {#if !device.online}
        <div class="glass-notice glass-notice--warning" role="status" style="margin-top: var(--glass-space-3)">
          This device is offline. Bring it online before starting a remote desktop session.
        </div>
      {/if}
      <div class="device-actions" style="margin-top: var(--glass-space-3)">
        <Button
          variant={remoteSessionMode === 'attended' ? 'primary' : 'secondary'}
          size="sm"
          onclick={() => { remoteSessionMode = 'attended'; }}
        >
          Attended
        </Button>
        <Button
          variant={remoteSessionMode === 'unattended' ? 'primary' : 'secondary'}
          size="sm"
          onclick={() => { remoteSessionMode = 'unattended'; }}
        >
          Unattended (passkey)
        </Button>
      </div>
      <div style="margin-top: var(--glass-space-3)">
        <Button
          disabled={!device.online || startingRemoteSession}
          onclick={() => void startRemoteSession()}
        >
          {startingRemoteSession ? 'Starting…' : 'Start session'}
        </Button>
        {#if activeRemoteSession && !activeRemoteSession.ended_at}
          <Button
            variant="secondary"
            disabled={endingRemoteSessionId === activeRemoteSession.id}
            onclick={() => activeRemoteSession && void endRemoteSession(activeRemoteSession.id)}
          >
            {endingRemoteSessionId === activeRemoteSession.id ? 'Ending…' : 'End session'}
          </Button>
        {/if}
      </div>
      {#if remoteSessionNotice}
        <div class="glass-notice" role="status" style="margin-top: var(--glass-space-3)">{remoteSessionNotice}</div>
      {/if}
      {#if remoteSessionErr}
        <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">{remoteSessionErr}</div>
      {/if}
      {#if activeRemoteSession && remoteViewerStatus !== 'idle'}
        <div class="remote-viewer-panel">
          <div class="remote-viewer-bar">
            <span class="meta-line">
              {#if remoteViewerStatus === 'connecting'}
                Connecting to {device.hostname}… waiting for the Ruru agent on that computer to join the session.
              {:else if remoteViewerStatus === 'awaiting_consent'}
                Waiting for user consent on device…
              {:else if remoteViewerStatus === 'connected'}
                Connected ({remoteScreenWidth > 0 ? `${remoteScreenWidth} × ${remoteScreenHeight}` : 'awaiting first frame'})
              {:else if remoteViewerStatus === 'denied'}
                Request denied by user
              {:else if remoteViewerStatus === 'unavailable'}
                Desktop unavailable
              {:else}
                Session ended
              {/if}
            </span>
          </div>
          {#if remoteViewerStatus !== 'unavailable' && remoteViewerStatus !== 'denied'}
            <canvas
              bind:this={remoteCanvas}
              class="remote-viewer-canvas"
              tabindex="0"
              aria-label="Remote desktop screen"
              onpointermove={handleRemotePointerMove}
              onpointerdown={handleRemotePointerDown}
              onpointerup={handleRemotePointerUp}
              onwheel={handleRemoteWheel}
              oncontextmenu={(e) => e.preventDefault()}
              onkeydown={handleRemoteKeyDown}
              onkeyup={handleRemoteKeyUp}
            ></canvas>
          {/if}
        </div>
      {/if}
      <h4 style="margin-top: var(--glass-space-4)">Past sessions</h4>
      {#if loadingRemoteSessions}
        <Skeleton lines={4} label="Loading remote sessions" />
      {:else if remoteSessions.length === 0}
        <div class="meta-line">No past remote desktop sessions recorded for this device.</div>
      {:else}
        <Table
          columns={[
            { key: 'started', label: 'Started' },
            { key: 'admin', label: 'Admin' },
            { key: 'mode', label: 'Mode' },
            { key: 'status', label: 'Status' },
          ]}
          rows={remoteSessions.map((s) => ({
            id: s.id,
            started: s.started_at,
            admin: s.admin_email || s.admin_id,
            mode: s.mode,
            status: s.ended_at ? `Ended (${s.end_reason || 'ended'})` : 'Active',
          }))}
          caption="Past remote desktop sessions for this device"
        />
      {/if}
    {/if}
  </section>
{/if}

{#if showScoreDrawer}
  <Drawer open={showScoreDrawer} title={`Why is {device.hostname} scored {device.posture_score}/100?`} onclose={() => {
    showScoreDrawer = false;
  }}>
    {#if !device.online}
      <div class="notice notice--danger">
        <strong>Offline warning:</strong> This device is currently offline. Offline endpoints are
        never treated as healthy regardless of their last cached score.
      </div>
    {/if}

    <div class="notice">
      {#if device.posture_measured}
        Deterministic formula: <strong>100</strong> starting points minus
        <strong>{totalDeduction}</strong> point(s) deducted across
        <strong>{failedChecks.length}</strong> failing control(s) =
        <strong>{device.posture_score}/100</strong>.
      {:else}
        Not measured yet. Linux checks coming soon.
      {/if}
    </div>

    {#if sortedChecks.length === 0}
      <div class="notice notice--warn">
        No per-control breakdown has been synced by this agent yet. Restart or wait 60 seconds for
        the updated agent to submit its posture checks.
      </div>
    {:else}
      <div class="deduction-list">
        {#each sortedChecks as chk (chk.id)}
          <div class="deduction-row">
            <div class="deduction-row-head">
              <strong>{chk.title}</strong>
              {#if chk.deduction > 0}
                <span class="deduction-points">-{chk.deduction} pts</span>
              {:else}
                <span class="deduction-pass">{chk.state === 'pass' ? 'Pass (+0)' : chk.state}</span>
              {/if}
            </div>
            <div class="meta-line">
              Control ID: <code>{chk.id}</code> · Category: {chk.group} · Weight: {chk.weight}
            </div>
            {#if chk.state === 'fail'}
              {@const catalogueCheck = catalogueCheckFor(chk.id)}
              {#if catalogueCheck}
                <div>{catalogueCheck.reason}</div>
                <div class="meta-line"><strong>Fix:</strong></div>
                {#if catalogueCheck.fix.manual.length > 0}
                  <ol>
                    {#each catalogueCheck.fix.manual as step, i (i)}
                      <li>{step}</li>
                    {/each}
                  </ol>
                {:else}
                  <div class="meta-line">Fix steps for this check are not available yet.</div>
                {/if}
              {:else}
                <div class="meta-line">Fix steps for this check are not available yet.</div>
              {/if}
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </Drawer>
{/if}

{#if showSignedCommandModal}
  <SignedCommandModal
    clientId={clientId}
    action={signedCommandAction}
    actionLabel={signedCommandLabel}
    targetIds={signedCommandTargetIds}
    targetNames={signedCommandTargetNames}
    params={signedCommandParams}
    onClose={() => { showSignedCommandModal = false; }}
    onCompleted={onSignedCommandComplete}
  />
{/if}

{#if uninstallTarget}
  <SoftwareUninstallDialog
    open={true}
    {clientId}
    deviceId={uninstallTarget.deviceId}
    deviceName={uninstallTarget.deviceName}
    programName={uninstallTarget.programName}
    programVersion={uninstallTarget.programVersion}
    publisher={uninstallTarget.publisher}
    source={uninstallTarget.source}
    msiProductCode={uninstallTarget.msiProductCode}
    packageId={uninstallTarget.packageId}
    onclose={() => {
      uninstallTarget = null;
      void loadSoftwareResults();
    }}
    onerror={(e) => {
      softwareUninstallErr = e instanceof Error ? e.message : 'Software uninstall failed';
    }}
  />
{/if}

<style>
  .device-detail-top { display: flex; gap: var(--glass-space-2); margin-bottom: var(--glass-space-4); }
  .device-header { display: flex; justify-content: space-between; align-items: flex-start; gap: var(--glass-space-4); flex-wrap: wrap; margin-bottom: var(--glass-space-4); }
  .device-header h2 { margin: 0 0 var(--glass-space-1); font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .meta-line { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }
  .header-actions { display: flex; gap: var(--glass-space-2); align-items: center; flex-wrap: wrap; }
  .notice { padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-sm); font-size: var(--glass-type-sm); line-height: 1.5; margin: var(--glass-space-3) 0; border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; background: var(--glass-surface-fill); }
  .notice--danger { border-color: var(--glass-status-danger-border); color: var(--glass-status-danger); background: var(--glass-status-danger-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow); }
  .notice--ok { border-color: var(--glass-status-protected-border); color: var(--glass-status-protected); background: var(--glass-status-protected-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow); }
  .notice--warn { border-color: var(--glass-status-warning-border); color: var(--glass-status-warning); background: var(--glass-status-warning-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow); }
  .filter-bar { display: flex; flex-wrap: wrap; gap: var(--glass-space-1); margin: var(--glass-space-4) 0; background: var(--glass-surface-fill); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; border-radius: var(--glass-radius-md); padding: var(--glass-space-1); }
  .overview-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: var(--glass-space-4); margin-top: var(--glass-space-4); }
  .card h3 { margin: 0 0 var(--glass-space-2); font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .kv-list { display: grid; grid-template-columns: max-content 1fr; gap: var(--glass-space-2) var(--glass-space-4); margin-top: var(--glass-space-3); }
  .kv-list dt { color: var(--glass-text-secondary); font-weight: var(--glass-weight-medium); font-size: var(--glass-type-sm); }
  .kv-list dd { margin: 0; color: var(--glass-text-primary); font-size: var(--glass-type-base); }
  .device-actions { display: flex; gap: var(--glass-space-2); flex-wrap: wrap; margin-top: var(--glass-space-3); }
  .section-header { display: flex; justify-content: space-between; align-items: center; gap: var(--glass-space-3); flex-wrap: wrap; margin-bottom: var(--glass-space-3); }
  .status-chip { display: inline-flex; align-items: center; gap: var(--glass-space-1); padding: var(--glass-space-1) var(--glass-space-3); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-bold); border-radius: var(--glass-radius-full); }
  .status--danger { color: var(--glass-status-danger); background: var(--glass-status-danger-bg); border: 1px solid var(--glass-status-danger-border); }
  .status--info { color: var(--glass-status-info); background: var(--glass-status-info-bg); border: 1px solid var(--glass-status-info-border); }
  .deduction-points { color: var(--glass-status-danger); font-weight: var(--glass-weight-semibold); }
  .deduction-pass { color: var(--glass-status-protected); font-weight: var(--glass-weight-semibold); }
  .deduction-list { display: grid; gap: var(--glass-space-3); }
  .deduction-row { padding: var(--glass-space-3); border-radius: var(--glass-radius-sm); background: var(--glass-surface-fill); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; }
  .deduction-row-head { display: flex; justify-content: space-between; align-items: baseline; gap: var(--glass-space-2); margin-bottom: var(--glass-space-1); }
  .alert-card { padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-sm); background: var(--glass-surface-fill); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; margin-bottom: var(--glass-space-2); }
  .alert-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--glass-space-1); }
  .ransomware-tabs { display: flex; flex-direction: column; gap: var(--glass-space-3); margin-top: var(--glass-space-3); }
  .tab-buttons { display: flex; gap: var(--glass-space-1); margin-bottom: var(--glass-space-3); }
  .tab-buttons button { padding: var(--glass-space-2) var(--glass-space-4); font-size: var(--glass-type-sm); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary); background: transparent; border: none; border-radius: var(--glass-radius-sm); cursor: pointer; }
  .tab-content { display: grid; gap: var(--glass-space-3); }
  .chip { display: inline-flex; align-items: center; gap: var(--glass-space-1); padding: 1px var(--glass-space-2); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-bold); border-radius: var(--glass-radius-full); }
  .chip--ok { color: var(--glass-status-protected); background: var(--glass-status-protected-bg); border: 1px solid var(--glass-status-protected-border); }
  .chip--muted { color: var(--glass-text-muted); background: var(--glass-surface-fill-dense); border: 1px solid var(--glass-border-subtle); }
  .detection-path-cell { max-width: 400px; }
  .detection-path { display: flex; align-items: center; gap: var(--glass-space-2); }
  .detection-path code { display: inline-block; max-width: 360px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; vertical-align: middle; transition: max-width 150ms ease; }
  .detection-path code.expanded { max-width: none; white-space: normal; word-break: break-all; }
  .detection-path-toggle { width: 20px; height: 20px; border: 1px solid var(--glass-border-subtle); border-radius: var(--glass-radius-sm); background: var(--glass-surface-fill); cursor: pointer; padding: 0; transition: background 150ms ease, color 150ms ease; }
  .detection-path-toggle:hover { background: var(--glass-surface-fill-hover); color: var(--glass-text-primary); border-color: var(--glass-border-subtle); }
  .detection-path-toggle:focus-visible { outline: none; box-shadow: var(--glass-focus-ring); }
  .fix-action-hint { font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-left: var(--glass-space-2); }
  .eventlog-output { white-space: pre-wrap; word-wrap: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: var(--glass-type-xs); background: var(--glass-surface-fill-dense); border: 1px solid var(--glass-border-subtle); border-radius: var(--glass-radius-sm); padding: var(--glass-space-3); max-height: 480px; overflow: auto; color: var(--glass-text-primary); }
  .module-actions { display: flex; gap: var(--glass-space-2); flex-wrap: wrap; margin-bottom: var(--glass-space-3); }
  .mt-5 {
    margin-top: var(--glass-space-2);
  }
  @media (max-width: 680px) { .device-header { flex-direction: column; align-items: stretch; }.overview-grid { grid-template-columns: 1fr; } }

  .command-params {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    margin: 0;
    max-height: 12rem;
    overflow: auto;
  }

  .remote-viewer-panel {
    margin-top: var(--glass-space-3);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-md);
    background: var(--glass-surface-fill-dense);
    overflow: hidden;
  }

  .remote-viewer-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: var(--glass-space-2) var(--glass-space-3);
    border-bottom: 1px solid var(--glass-border-subtle);
    background: var(--glass-surface-fill);
  }

  .remote-viewer-canvas {
    display: block;
    width: 100%;
    height: auto;
    min-height: 240px;
    background: var(--glass-bg-canvas);
    cursor: crosshair;
    outline: none;
  }

  .remote-viewer-canvas:focus-visible {
    box-shadow: var(--glass-focus-ring);
  }
</style>

<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    createBrowserPasskey,
    getBrowserPasskeyAssertion,
    ruruApi,
    setCsrfToken,
    type ApiAlert,
    type ApiClient,
    type ApiDevice,
    type ApiInstallationDashboard,
    type ApiPolicy,
    type ApiScoreHistoryPoint,
    type AuthMeResponse,
    type SetupStatusResponse,
  } from './lib/api';
  import { buildConsoleCATrustCommand, lanHostnameHint } from './lib/trust';
import type { PageId } from './lib/types';
import type { ApiHomeCustomer, ApiFeatureFlags } from './lib/api';
import DashboardPage from './pages/DashboardPage.svelte';
import SetupWizardPage from './pages/SetupWizardPage.svelte';
import ClientsPage from './pages/ClientsPage.svelte';
import ClientDetailPage from './pages/ClientDetailPage.svelte';
import DevicesPage from './pages/DevicesPage.svelte';
import MonitoringPage from './pages/MonitoringPage.svelte';
import HealthPage from './pages/HealthPage.svelte';
import DeviceDetailPage from './pages/DeviceDetailPage.svelte';
import AddDevicesPage from './pages/AddDevicesPage.svelte';
import ChooseProtectionPage from './pages/ChooseProtectionPage.svelte';
import PoliciesPage from './pages/PoliciesPage.svelte';
import AlertsPage from './pages/AlertsPage.svelte';
import PatchesPage from './pages/PatchesPage.svelte';
import VulnerabilitiesPage from './pages/VulnerabilitiesPage.svelte';
import AiPosturePage from './pages/AiPosturePage.svelte';
import EmailPage from './pages/EmailPage.svelte';
import ScriptLibraryPage from './pages/ScriptLibraryPage.svelte';
import ActivityPage from './pages/ActivityPage.svelte';
import UsagePage from './pages/UsagePage.svelte';
import TeamPage from './pages/TeamPage.svelte';
import AccountPage from './pages/AccountPage.svelte';
import SettingsPage from './pages/SettingsPage.svelte';
import ProtectionPage from './pages/ProtectionPage.svelte';
import ProtectionAntivirusPage from './pages/ProtectionAntivirusPage.svelte';
import ProtectionWebPage from './pages/ProtectionWebPage.svelte';
import ProtectionWebFilteringPage from './pages/ProtectionWebFilteringPage.svelte';
import ProtectionRansomwarePage from './pages/ProtectionRansomwarePage.svelte';
import ProtectionAsrPage from './pages/ProtectionAsrPage.svelte';
import ProtectionFirewallPage from './pages/ProtectionFirewallPage.svelte';
import ProtectionDeviceControlPage from './pages/ProtectionDeviceControlPage.svelte';
import ProtectionApplicationControlPage from './pages/ProtectionApplicationControlPage.svelte';
import ProtectionExclusionsPage from './pages/ProtectionExclusionsPage.svelte';
import ProtectionTemplatesPage from './pages/ProtectionTemplatesPage.svelte';
import VaultPage from './pages/VaultPage.svelte';
import HomePage from './pages/HomePage.svelte';
import HomeCustomerPage from './pages/HomeCustomerPage.svelte';
import HomeCustomerPortal from './components/HomeCustomerPortal.svelte';
  import SignInView from './components/SignInView.svelte';
import ClientPortalSignIn from './components/ClientPortalSignIn.svelte';
import HomeSignUpPage from './pages/HomeSignUpPage.svelte';
import PrivacySettingsPage from './pages/PrivacySettingsPage.svelte';
import KidsProfilesPage from './pages/KidsProfilesPage.svelte';
  import UiGallery from './lib/ui/UiGallery.svelte';
  import StyleguidePage from './pages/StyleguidePage.svelte';
  import { Button, Card, Skeleton, Sidebar, Topbar, Toast } from './lib/ui';
  import { showToast } from './lib/ui/toastStore.svelte';
  const showUiGallery = import.meta.env.DEV && window.location.hash === '#/ui-gallery';
  const showStyleguide = import.meta.env.DEV && window.location.pathname === '/styleguide';

  type NavPageId =
    | 'dashboard'
    | 'home'
    | 'clients'
    | 'health'
    | 'devices'
    | 'monitoring'
    | 'policies'
    | 'alerts'
    | 'patches'
    | 'vulnerabilities'
    | 'ai-posture'
    | 'email'
    | 'activity'
    | 'usage'
    | 'team'
    | 'account'
    | 'settings'
    | 'protection'
    | 'protection-antivirus'
    | 'protection-web'
    | 'protection-web-filtering'
    | 'protection-ransomware'
    | 'protection-asr'
    | 'protection-firewall'
    | 'protection-device-control'
    | 'protection-application-control'
    | 'protection-exclusions'
    | 'protection-templates'
    | 'vault'
    | 'script-library';

  interface NavItem {
    readonly key: string;
    readonly id: NavPageId;
    readonly simpleLabel: string;
    readonly expertLabel: string;
    readonly iconPath: string;
    readonly anchor?: string;
    readonly featureFlag?: keyof ApiFeatureFlags;
    readonly badge?: 'Preview' | 'Beta';
  }

  const mainNavItems: readonly NavItem[] = [
    {
      key: 'dashboard',
      id: 'dashboard',
      simpleLabel: 'Dashboard',
      expertLabel: 'Dashboard',
      iconPath: 'M3 12l9-8 9 8M5 10v10h14V10',
    },
    {
      key: 'home',
      id: 'home',
      simpleLabel: 'Home',
      expertLabel: 'Home customers',
      iconPath: 'M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2zM9 22V12h6v10',
    },
    {
      key: 'script-library',
      id: 'script-library',
      simpleLabel: 'Script library',
      expertLabel: 'Script library',
      iconPath: 'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M16 13H8M16 17H8M10 9H8',
    },
    {
      key: 'protection',
      id: 'protection',
      simpleLabel: 'Protection',
      expertLabel: 'Protection',
      iconPath: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
    },
    {
      key: 'health',
      id: 'health',
      simpleLabel: 'Health',
      expertLabel: 'Health',
      iconPath: 'M12 21s-7-4.5-7-10V6l7-3 7 3v5c0 5.5-7 10-7 10z',
    },
    {
      key: 'clients',
      id: 'clients',
      simpleLabel: 'Clients',
      expertLabel: 'Clients',
      iconPath: 'M4 20h16M6 20V7l6-3 6 3v13M10 11h4M10 15h4',
    },
    {
      key: 'devices',
      id: 'devices',
      simpleLabel: 'Devices',
      expertLabel: 'Devices',
      iconPath: 'M4 5h16v11H4zM8 20h8M12 16v4',
    },
    {
      key: 'monitoring',
      id: 'monitoring',
      simpleLabel: 'Monitoring',
      expertLabel: 'Monitoring',
      iconPath: 'M3 12h4l3-7 4 14 3-7h4',
    },
    {
      key: 'alerts',
      id: 'alerts',
      simpleLabel: 'Alerts',
      expertLabel: 'Alerts',
      iconPath: 'M12 3l9 16H3L12 3zM12 9v4M12 16h.01',
    },
    {
      key: 'vault',
      id: 'vault',
      simpleLabel: 'Vault',
      expertLabel: 'Password vault',
      iconPath: 'M12 1 3 5v10c0 5.5 7 10 9 11v3M12 22v-3c0-1 1-2 2-2h6M12 1 21 5v10c0 5.5-7 10-9 11M21 12v3c0 1-1 2-2 2h-6',
      featureFlag: 'vault',
    },
    {
      key: 'activity',
      id: 'activity',
      simpleLabel: 'Activity',
      expertLabel: 'Activity',
      iconPath: 'M4 6h16M4 12h16M4 18h10',
    },
    {
      key: 'usage',
      id: 'usage',
      simpleLabel: 'Usage',
      expertLabel: 'Usage export',
      iconPath: 'M12 3v18M19 12H5M5 12h14M12 5l4 4 4-4',
    },
  ];

  const protectionNavItems: readonly NavItem[] = [
    {
      key: 'protection-overview',
      id: 'protection',
      simpleLabel: 'Overview',
      expertLabel: 'Overview',
      iconPath: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
    },
    {
      key: 'protection-antivirus',
      id: 'protection-antivirus',
      simpleLabel: 'Antivirus',
      expertLabel: 'Antivirus',
      iconPath: 'M12 3v18M19 12H5',
    },
    {
      key: 'protection-web',
      id: 'protection-web',
      simpleLabel: 'Web protection',
      expertLabel: 'Web protection',
      iconPath: 'M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z',
    },
    {
      key: 'protection-web-filtering',
      id: 'protection-web-filtering',
      simpleLabel: 'Web filtering',
      expertLabel: 'Web filtering',
      iconPath: 'M12 5v14M19 12H5M12 5a2 2 0 012 2a2 2 0 01-2 2a2 2 0 01-2-2a2 2 0 012-2z',
    },
    {
      key: 'protection-ransomware',
      id: 'protection-ransomware',
      simpleLabel: 'Ransomware protection',
      expertLabel: 'Ransomware protection',
      iconPath: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4',
      featureFlag: 'ransomware_restore',
      badge: 'Preview',
    },
    {
      key: 'protection-asr',
      id: 'protection-asr',
      simpleLabel: 'Attack surface reduction',
      expertLabel: 'Attack surface reduction',
      iconPath: 'M12 5v14M19 12H5',
    },
    {
      key: 'protection-firewall',
      id: 'protection-firewall',
      simpleLabel: 'Firewall',
      expertLabel: 'Firewall',
      iconPath: 'M12 3v18M19 12H5',
    },
    {
      key: 'protection-device-control',
      id: 'protection-device-control',
      simpleLabel: 'Device control',
      expertLabel: 'Device control',
      iconPath: 'M12 3v18M19 12H5',
    },
    {
      key: 'protection-application-control',
      id: 'protection-application-control',
      simpleLabel: 'Application control',
      expertLabel: 'Application control',
      iconPath: 'M12 3v18M19 12H5',
      featureFlag: 'application_control',
      badge: 'Preview',
    },
    {
      key: 'protection-exclusions',
      id: 'protection-exclusions',
      simpleLabel: 'Exclusions',
      expertLabel: 'Exclusions',
      iconPath: 'M12 3v18M19 12H5',
    },
    {
      key: 'protection-templates',
      id: 'protection-templates',
      simpleLabel: 'Policy templates',
      expertLabel: 'Policy templates',
      iconPath: 'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M16 13H8M16 17H8M10 9H8',
    },
  ];

  const settingsNavItems: readonly NavItem[] = [
    {
      key: 'policies',
      id: 'policies',
      simpleLabel: 'Rules',
      expertLabel: 'Rules',
      iconPath: 'M5 7h14M5 12h14M5 17h14M9 5v4M15 10v4M11 15v4',
    },
    {
      key: 'patches',
      id: 'patches',
      simpleLabel: 'Updates',
      expertLabel: 'Updates',
      iconPath: 'M12 4v10M8 10l4 4 4-4M5 19h14',
    },
    {
      key: 'vulnerabilities',
      id: 'vulnerabilities',
      simpleLabel: 'Vulnerabilities',
      expertLabel: 'Vulnerabilities',
      iconPath: 'M10 3v6M14 3v6M6 9h12M6 15h12M9 21a3 3 0 01-3-3V5a3 3 0 013-3h6a3 3 0 013 3v13a3 3 0 01-3 3H9a3 3 0 01-3-3z',
    },
    {
      key: 'ai-posture',
      id: 'ai-posture',
      simpleLabel: 'AI posture',
      expertLabel: 'AI posture',
      iconPath: 'M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5',
    },
    {
      key: 'email',
      id: 'email',
      simpleLabel: 'Email',
      expertLabel: 'Email',
      iconPath: 'M4 6h16v12H4zM4 7l8 6 8-6',
    },
    {
      key: 'team',
      id: 'team',
      simpleLabel: 'Team',
      expertLabel: 'Team',
      iconPath: 'M9 11a3 3 0 100-6 3 3 0 000 6zM3 20a6 6 0 0112 0M16 11a2.5 2.5 0 100-5M17 20a4 4 0 00-2-3.5',
    },
    {
      key: 'server-addresses',
      id: 'settings',
      simpleLabel: 'Server addresses',
      expertLabel: 'Server addresses',
      iconPath: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18',
      anchor: 'server-addresses-heading',
    },
    {
      key: 'agent-updates',
      id: 'settings',
      simpleLabel: 'Agent updates',
      expertLabel: 'Agent updates',
      iconPath: 'M20 12a8 8 0 11-2.3-5.6M20 4v5h-5',
      anchor: 'agent-updates-heading',
    },
  ];

  let activeNavKey = $state('dashboard');
  let lastUpdatedAt = $state<Date | null>(null);
  let userMenuOpen = $state(false);

  let loading = $state(true);
  let apiUnreachableBanner = $state(false);
  let loadError = $state('');
  let setupStatus = $state<SetupStatusResponse | null>(null);
  let sessionInstallMode = $state<'single_company' | 'provider' | null>(null);
  const installMode = $derived<'single_company' | 'provider'>(
    sessionInstallMode ?? setupStatus?.install_mode ?? 'single_company'
  );
  const isSingleCompany = $derived(installMode === 'single_company');
  let currentUser = $state<AuthMeResponse['admin'] | null>(null);

  let loginEmail = $state('');
  let loginPassword = $state('');
  let loginTOTPCode = $state('');
  let loginRecoveryCode = $state('');
  let loginError = $state('');
  let passkeyTrustHint = $state(false);
  let trustCmdCopied = $state(false);
  let loginBusy = $state(false);

  let inviteMode = $state(false);
  let inviteToken = $state('');
  let inviteDisplayName = $state('');
  let invitePassword = $state('');
  let inviteNotice = $state('');
  let inviteBusy = $state(false);
  let resetMode = $state(false);
  let resetToken = $state('');

  // Client portal sign-in state
  let clientPortalMode = $state(false);
  let clientPortalClientId = $state('');
  let clientPortalClientName = $state('');
  let clientPortalShortName = $state('');
  let clientPortalProviders = $state<Array<{ id: string; name: string; preset?: string; issuer: string; client_app_id: string; authorization_endpoint?: string }>>([]);

  // Home customer portal state
  let homePortalMode = $state(false);
  let homePortalCustomerName = $state('');

  // Home sign-up page state (public, pre-auth)
  let homeSignupMode = $state(false);
  let homeSignupAvailable = $state(false);

  // Privacy settings page state
  let privacySettingsMode = $state(false);
  let privacySettingsTenantId = $state('');
  let privacySettingsTenantName = $state('');

  // Web filtering profiles page state
  let profilesMode = $state(false);
  let profilesTenantId = $state('');
  let profilesTenantName = $state('');

  let activePage = $state<PageId>('dashboard');
  let dashboard = $state<ApiInstallationDashboard | null>(null);
  let scoreTrends = $state<ApiScoreHistoryPoint[]>([]);
  let clients = $state<ApiClient[]>([]);
  let selectedClientId = $state('');
  let selectedHomeCustomer = $state<ApiHomeCustomer | null>(null);
  let devices = $state<ApiDevice[]>([]);
  let selectedDeviceId = $state('');
  let detailedDevice = $state<ApiDevice | null>(null);
  let loadingDeviceDetail = $state(false);
  let refreshing = $state(false);
  let alerts = $state<ApiAlert[]>([]);
  let policy = $state<ApiPolicy | null>(null);
  let featureFlags = $state<ApiFeatureFlags | null>(null);

  const selectedClient = $derived(
    clients.find((c) => c.id === selectedClientId) ?? clients[0] ?? null
  );
  const isHomeEdition = $derived(selectedClient?.edition === 'home');
  const selectedDevice = $derived.by(() => {
    const base = devices.find((d) => d.id === selectedDeviceId) ?? devices[0] ?? null;
    if (!base) return null;
    if (detailedDevice && detailedDevice.id === base.id) {
      return detailedDevice;
    }
    return base;
  });

  async function refreshAllData(): Promise<void> {
    if (!currentUser) return;
    loadError = '';
    refreshing = true;
    try {
      const clientRes = await ruruApi.listClients();
      clients = clientRes.clients ?? [];
      if (!isSingleCompany && (currentUser.role === 'owner' || currentUser.role === 'msp_admin')) {
        dashboard = await ruruApi.installationDashboard();
        if (dashboard.clients && dashboard.clients.length > 0) {
          clients = dashboard.clients;
        }
      } else {
        dashboard = null;
      }
      if (!selectedClientId && clients[0]) {
        selectedClientId = clients[0].id;
      }
      if (selectedClientId) {
        await refreshClientData(selectedClientId);
      }
      try {
        const trendRes = await ruruApi.dashboardTrends(
          currentUser.role === 'owner' || currentUser.role === 'msp_admin'
            ? undefined
            : selectedClientId || undefined
        );
        scoreTrends = trendRes.points ?? [];
      } catch {
        scoreTrends = [];
      }
      lastUpdatedAt = new Date();
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to reach Ruru Server API.';
    } finally {
      refreshing = false;
    }
  }

  async function refreshClientData(clientId: string): Promise<void> {
    if (!clientId) return;
    const [devRes, alertRes] = await Promise.all([
      ruruApi.listDevices(clientId),
      ruruApi.listAlerts(clientId),
    ]);
    devices = devRes.devices ?? [];
    alerts = alertRes.alerts ?? [];
    try {
      policy = await ruruApi.getPolicy(clientId);
    } catch {
      policy = null;
    }
  }

  let featureFlagsTried = false;
  // Flags are loaded after login as well as on page load, so the sidebar never
  // says a feature is off just because the flags were not fetched yet.
  async function ensureFeatureFlags(): Promise<void> {
    if (featureFlags || !currentUser) return;
    if (currentUser.role !== 'owner' && currentUser.role !== 'msp_admin') return;
    try {
      featureFlags = await ruruApi.getFeatureFlags();
    } catch {
      featureFlags = null;
    }
  }

  $effect(() => {
    if (currentUser && !featureFlags && !featureFlagsTried) {
      featureFlagsTried = true;
      void ensureFeatureFlags();
    }
  });

  function isFeatureEnabled(flag: keyof ApiFeatureFlags | undefined): boolean {
    if (!flag) return true;
    if (!featureFlags) return false;
    const flags = featureFlags as unknown as Record<string, boolean>;
    return flags[flag] ?? false;
  }

  async function bootstrap(): Promise<void> {
    loading = true;
    loadError = '';
    apiUnreachableBanner = false;
    const slowTimer = window.setTimeout(() => {
      if (loading) {
        apiUnreachableBanner = true;
      }
    }, 3000);
    try {
      setupStatus = await ruruApi.setupStatus();
      apiUnreachableBanner = false;
      if (!setupStatus.setup_done) {
        activePage = 'setup-wizard';
        loading = false;
        return;
      }

      // In single_company mode, provider-only routes redirect to the dashboard.
      const singleCompany = (setupStatus.install_mode ?? 'single_company') === 'single_company';
      const path = window.location.pathname;
      if (singleCompany && /^\/(?:h\/|signup(?:\/|$)|home(?:\/|$)|privacy(?:\/|$)|kids(?:\/|$))/.test(path)) {
        window.history.replaceState({}, '', '/');
        homePortalMode = false;
        homeSignupMode = false;
        homeSignupAvailable = false;
        privacySettingsMode = false;
        profilesMode = false;
        activePage = 'dashboard';
        activeNavKey = 'dashboard';
      }

      // Check for Client portal route /c/{shortName}
      const clientPortalMatch = path.match(/^\/c\/([^/]+)(?:\/|$)/);
      if (clientPortalMatch && clientPortalMatch[1]) {
        const shortName: string = clientPortalMatch[1];
        try {
          const res = await fetch(`/c/${encodeURIComponent(shortName)}`, {
            credentials: 'omit',
            headers: { Accept: 'application/json' },
          });
          if (res.ok) {
            const data = await res.json();
            clientPortalMode = true;
            clientPortalClientId = data.client_id;
            clientPortalClientName = data.client_name;
            clientPortalShortName = data.short_name ?? shortName;
            clientPortalProviders = data.providers ?? [];
          } else {
            clientPortalMode = true;
            clientPortalClientName = shortName;
            clientPortalShortName = shortName;
            clientPortalProviders = [];
          }
        } catch {
          clientPortalMode = true;
          clientPortalClientName = shortName;
          clientPortalShortName = shortName;
          clientPortalProviders = [];
        }
        loading = false;
        return;
      }

      // Check for Home customer portal route /h/{shortName}
      const homePortalMatch = !singleCompany ? path.match(/^\/h\/([^/]+)(?:\/|$)/) : null;
      if (homePortalMatch && homePortalMatch[1]) {
        const shortName: string = homePortalMatch[1];
        try {
          const res = await fetch(`/h/${encodeURIComponent(shortName)}`, {
            credentials: 'include', // Include cookies for Home customer session
            headers: { Accept: 'application/json' },
          });
          if (res.ok) {
            const data = await res.json();
            homePortalMode = true;
            homePortalCustomerName = data.customer_name;
          } else {
            // Not authenticated, show sign-in page
            homePortalMode = true;
            homePortalCustomerName = shortName;
          }
        } catch {
          homePortalMode = true;
          homePortalCustomerName = shortName;
        }
        loading = false;
        return;
      }

      // Check for Home sign-up route /signup
      const signupMatch = !singleCompany ? path.match(/^\/signup(?:\/|$)/) : null;
      if (signupMatch) {
        homeSignupMode = true;
        homeSignupAvailable = Boolean(setupStatus.home_signup_enabled);
        loading = false;
        return;
      }
      // Reset homeSignupMode when navigating away from /signup
      homeSignupMode = false;
      homeSignupAvailable = false;

      if (!singleCompany) {
        if (/^\/home(?:\/|$)/.test(path)) {
          activePage = 'home';
          activeNavKey = 'home';
        }
      }

      try {
        const me = await ruruApi.me();
        currentUser = me.admin;
        sessionInstallMode = me.install_mode ?? null;
        setCsrfToken(me.csrf_token);
        if (singleCompany || !/^\/home(?:\/|$)/.test(path)) {
          restoreRememberedPage();
        }
        await refreshAllData();
        // Load feature flags for Owner/MSP Admin
        if (currentUser && (currentUser.role === 'owner' || currentUser.role === 'msp_admin')) {
          try {
            featureFlags = await ruruApi.getFeatureFlags();
          } catch {
            featureFlags = null;
          }
        }
      } catch {
        currentUser = null;
      }
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to reach Ruru Server.';
      apiUnreachableBanner = true;
    } finally {
      window.clearTimeout(slowTimer);
      loading = false;
    }
  }

  onMount(() => {
    const hash = window.location.hash;
    if (hash.startsWith('#invite=')) {
      inviteToken = decodeURIComponent(hash.slice('#invite='.length));
      inviteMode = true;
    } else if (hash.startsWith('#reset=')) {
      resetToken = decodeURIComponent(hash.slice('#reset='.length));
      resetMode = true;
    }
    void bootstrap();
    const timer = window.setInterval(() => {
      if (currentUser && !loading && !refreshing) {
        void refreshAllData();
      }
    }, 60000);
    const onFocus = (): void => {
      if (currentUser && !loading && !refreshing) {
        void refreshAllData();
      }
    };
    window.addEventListener('focus', onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  });

  function isIPv4OrIPv6Host(host: string): boolean {
    return /^[0-9.]+$/.test(host) || host.includes(':');
  }

  function trustCertCommand(): string {
    return buildConsoleCATrustCommand(window.location.origin);
  }

  const lanLocalURL = $derived(lanHostnameHint(setupStatus?.console_rp_id, window.location.port));

  async function copyTrustCommand(): Promise<void> {
    try {
      await navigator.clipboard.writeText(trustCertCommand());
      trustCmdCopied = true;
      window.setTimeout(() => {
        trustCmdCopied = false;
      }, 2500);
    } catch {
      trustCmdCopied = false;
    }
  }

  async function handlePasskeySignIn(e: Event): Promise<void> {
    e.preventDefault();
    loginError = '';
    passkeyTrustHint = false;
    loginBusy = true;
    try {
      const begin = await ruruApi.loginBegin(loginEmail.trim());
      const assertion = await getBrowserPasskeyAssertion(begin.challenge);
      const done = await ruruApi.loginComplete({
        challenge_id: begin.challenge_id,
        email: loginEmail.trim(),
        password: loginPassword || undefined,
        assertion,
      });
      setCsrfToken(done.csrf_token);
      const me = await ruruApi.me();
      currentUser = me.admin;
      loginPassword = '';
      activePage = 'dashboard';
      rememberPage('dashboard', 'dashboard');
      await refreshAllData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passkey sign in failed.';
      const errName = err instanceof Error ? err.name : '';
      if (
        errName === 'SecurityError' ||
        /securityerror|invalid domain|certificate|not allowed|secure context/i.test(msg) ||
        isIPv4OrIPv6Host(window.location.hostname)
      ) {
        passkeyTrustHint = true;
      }
      loginError = msg;
    } finally {
      loginBusy = false;
    }
  }

  async function handlePasswordTOTPSignIn(e: Event): Promise<void> {
    e.preventDefault();
    loginError = '';
    loginBusy = true;
    try {
      const done = await ruruApi.loginPasswordTOTP(
        loginEmail.trim(),
        loginPassword,
        loginTOTPCode.trim()
      );
      setCsrfToken(done.csrf_token);
      const me = await ruruApi.me();
      currentUser = me.admin;
      loginPassword = '';
      loginTOTPCode = '';
      activePage = 'dashboard';
      rememberPage('dashboard', 'dashboard');
      await refreshAllData();
    } catch (err) {
      loginError = err instanceof Error ? err.message : 'Password and authenticator sign in failed.';
    } finally {
      loginBusy = false;
    }
  }

  async function handleOwnerRecoverySignIn(e: Event): Promise<void> {
    e.preventDefault();
    loginError = '';
    inviteNotice = '';
    loginBusy = true;
    try {
      const begin = await ruruApi.recoveryBegin(loginEmail.trim());
      const reg = await createBrowserPasskey(
        begin.challenge,
        loginEmail.trim(),
        loginEmail.trim()
      );
      await ruruApi.recoveryComplete({
        challenge_id: begin.challenge_id,
        email: loginEmail.trim(),
        recovery_code: loginRecoveryCode.trim(),
        registration: reg,
      });
      loginRecoveryCode = '';
      inviteNotice = `Recovery code accepted and new passkey registered for ${loginEmail.trim()}. Sign in below with your new passkey.`;
    } catch (err) {
      loginError =
        err instanceof Error
          ? err.message
          : 'Recovery code verification or passkey registration failed.';
    } finally {
      loginBusy = false;
    }
  }

  async function handleAcceptInvite(e: Event): Promise<void> {
    e.preventDefault();
    loginError = '';
    inviteNotice = '';
    inviteBusy = true;
    try {
      const begin = await ruruApi.inviteBegin(inviteToken.trim());
      const reg = await createBrowserPasskey(
        begin.challenge,
        begin.email,
        inviteDisplayName.trim() || begin.email
      );
      await ruruApi.inviteAccept({
        challenge_id: begin.challenge_id,
        invite_token: inviteToken.trim(),
        display_name: inviteDisplayName.trim(),
        password: invitePassword || undefined,
        registration: reg,
      });
      loginEmail = begin.email;
      inviteToken = '';
      invitePassword = '';
      inviteMode = false;
      window.location.hash = '';
      inviteNotice = `Account activated for ${begin.email} (${begin.role}). Sign in below with your new passkey.`;
    } catch (err) {
      loginError = err instanceof Error ? err.message : 'Invite activation failed.';
    } finally {
      inviteBusy = false;
    }
  }

  async function handleRequestPasswordReset(email: string): Promise<string> {
    loginError = '';
    try {
      const res = await ruruApi.requestPasswordReset(email);
      return res.message;
    } catch (err) {
      loginError = err instanceof Error ? err.message : 'Could not send reset link.';
      return '';
    }
  }

  async function handleCompletePasswordReset(token: string, newPassword: string): Promise<void> {
    loginError = '';
    try {
      const res = await ruruApi.completePasswordReset(token, newPassword);
      window.location.hash = '';
      inviteNotice = res.message;
    } catch (err) {
      loginError = err instanceof Error ? err.message : 'Could not update password.';
      throw err;
    }
  }

  async function handleLogout(): Promise<void> {
    try {
      await ruruApi.logout();
    } finally {
      setCsrfToken(null);
      rememberPage('dashboard', 'dashboard');
      currentUser = null;
      clients = [];
      devices = [];
      alerts = [];
      dashboard = null;
    }
  }

  async function openClient(clientId: string): Promise<void> {
    selectedClientId = clientId;
    activePage = 'client-detail';
    await refreshAllData();
  }

  async function openHomeCustomer(customer: ApiHomeCustomer): Promise<void> {
    selectedHomeCustomer = customer;
    activePage = 'home-customer';
  }

  async function openDevice(deviceId: string): Promise<void> {
    selectedDeviceId = deviceId;
    detailedDevice = null;
    activePage = 'device-detail';
    const cid = selectedClientId || clients[0]?.id || '';
    if (!cid) return;
    loadingDeviceDetail = true;
    try {
      const full = await ruruApi.getDevice(cid, deviceId);
      detailedDevice = full;
      devices = devices.map((d) => (d.id === full.id ? full : d));
    } catch {
      // Keep list summary if detail call fails transiently.
    } finally {
      loadingDeviceDetail = false;
    }
  }

  // Pages that need a selected Client, computer or customer cannot be restored
  // after a browser refresh, so only the other pages are remembered.
  const NON_RESTORABLE_PAGES: PageId[] = [
    'home-customer',
    'setup-wizard',
    'client-detail',
    'device-detail',
    'add-devices',
    'choose-protection',
  ];
  const LAST_PAGE_KEY = 'ruru.lastPage';

  function rememberPage(page: PageId, navKey: string): void {
    try {
      if (NON_RESTORABLE_PAGES.includes(page)) {
        window.sessionStorage.removeItem(LAST_PAGE_KEY);
        return;
      }
      window.sessionStorage.setItem(LAST_PAGE_KEY, JSON.stringify({ page, navKey }));
    } catch {
      // Storage can be unavailable; the page then resets to the dashboard on refresh.
    }
  }

  function restoreRememberedPage(): void {
    try {
      const raw = window.sessionStorage.getItem(LAST_PAGE_KEY);
      if (!raw) return;
      const saved = JSON.parse(raw) as { page?: PageId; navKey?: string };
      if (!saved.page || NON_RESTORABLE_PAGES.includes(saved.page)) return;
      if (isSingleCompany && (saved.page === 'home' || saved.page === 'home-customer' || saved.page === 'usage')) {
        return;
      }
      activePage = saved.page;
      activeNavKey = saved.navKey ?? saved.page;
    } catch {
      // A damaged value is ignored and the dashboard stays.
    }
  }

  function navigateTo(page: PageId, navKey?: string, anchor?: string): void {
    if (isSingleCompany && (page === 'home' || page === 'home-customer' || page === 'usage')) {
      page = 'dashboard';
      navKey = 'dashboard';
    }
    activePage = page;
    activeNavKey = navKey ?? page;
    rememberPage(page, navKey ?? page);
    userMenuOpen = false;
    if (
      page === 'dashboard' ||
      page === 'clients' ||
      page === 'devices' ||
      page === 'alerts' ||
      page === 'patches' ||
      page === 'vulnerabilities'
    ) {
      void refreshAllData();
    }
    if (anchor) {
      window.setTimeout(() => {
        document.getElementById(anchor)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 60);
    }
  }

  function openAddDevices(clientId?: string): void {
    if (clientId) {
      selectedClientId = clientId;
    }
    activePage = 'add-devices';
  }

  async function handleUpdateDeviceModules(
    clientId: string,
    deviceId: string,
    modules: Record<string, boolean>
  ): Promise<void> {
    const updated = await ruruApi.updateDeviceModules(clientId, deviceId, modules);
    devices = devices.map((d) => (d.id === updated.id ? updated : d));
    if (detailedDevice && detailedDevice.id === updated.id) {
      detailedDevice = updated;
    }
  }

  async function handleAckAlert(clientId: string, alertId: string): Promise<void> {
    const updated = await ruruApi.ackAlert(clientId, alertId);
    alerts = alerts.map((a) => (a.id === updated.id ? updated : a));
  }

  const pageTitle = $derived.by(() => {
    switch (activePage) {
      case 'dashboard':
        return 'Security overview';
      case 'home':
        return 'Home customers';
      case 'home-customer':
        return selectedHomeCustomer ? selectedHomeCustomer.name : 'Home customer';
      case 'setup-wizard':
        return 'First start setup';
      case 'clients':
        return isSingleCompany ? 'Sites' : 'Clients';
      case 'health':
        return 'Health';
      case 'client-detail':
        return isSingleCompany
          ? (selectedClient ? `Site: ${selectedClient.name}` : 'Site overview')
          : (selectedClient ? `Client: ${selectedClient.name}` : 'Client overview');
      case 'devices':
        return 'Managed devices';
      case 'monitoring':
        return 'Monitoring';
      case 'device-detail':
        return selectedDevice ? `Device: ${selectedDevice.hostname}` : 'Device details';
      case 'add-devices':
        return 'Add devices';
      case 'choose-protection':
        return 'Choose protection';
      case 'policies':
        return 'Protection rules';
      case 'alerts':
        return 'Security alerts';
      case 'patches':
        return 'Software updates';
      case 'vulnerabilities':
        return 'Vulnerabilities';
      case 'ai-posture':
        return 'AI posture';
      case 'email':
        return 'Email protection';
      case 'activity':
        return 'Admin activity';
      case 'usage':
        return 'Usage export';
      case 'team':
        return 'Team and access';
      case 'account':
        return 'My account';
      case 'vault':
        return 'Password vault';
      case 'settings':
        return 'Server and email settings';
      case 'protection':
        return 'Protection overview';
      case 'protection-antivirus':
        return 'Antivirus';
      case 'protection-web':
        return 'Web protection';
      case 'protection-web-filtering':
        return 'Web filtering';
      case 'protection-ransomware':
        return 'Ransomware protection';
      case 'protection-asr':
        return 'Attack surface reduction';
      case 'protection-firewall':
        return 'Firewall';
      case 'protection-device-control':
        return 'Device control';
      case 'protection-application-control':
        return 'Application control';
      case 'protection-exclusions':
        return 'Exclusions';
      case 'protection-templates':
        return 'Policy templates';
      case 'script-library':
        return 'Script library';
      default:
        return 'Dashboard';
    }
  });

  const lastUpdatedLabel = $derived.by(() => {
    if (!lastUpdatedAt) return '';
    return `Last updated ${lastUpdatedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  });
</script>

{#if showUiGallery}
  <UiGallery />
{:else if showStyleguide && currentUser}
  <StyleguidePage />
{:else if !loading && setupStatus && !setupStatus.setup_done}
  <div class="glass-aurora" aria-hidden="true">
    <div class="blob-1"></div>
    <div class="blob-2"></div>
    <div class="blob-3"></div>
    <div class="blob-4"></div>
  </div>
  <main class="glass-content" style="padding: var(--glass-space-6); max-width: 520px; margin: 0 auto;">
    <SetupWizardPage
      serverAddresses={setupStatus.server_addresses}
      detectedAgentAddresses={setupStatus.detected_agent_addresses ?? []}
      installMode={installMode}
      onFinish={async () => {
        await bootstrap();
      }}
    />
  </main>
{:else if !loading && clientPortalMode}
  <ClientPortalSignIn
    clientName={clientPortalClientName}
    clientId={clientPortalClientId}
    shortName={clientPortalShortName}
    providers={clientPortalProviders}
    consoleRpId={setupStatus?.console_rp_id ?? ''}
    consoleCaSha256={setupStatus?.console_ca_sha256 ?? ''}
    lanLocalURL={lanLocalURL ?? ''}
    trustCommand={trustCertCommand()}
    {trustCmdCopied}
    bind:loginEmail
    bind:loginPassword
    bind:loginTOTPCode
    bind:loginRecoveryCode
    {loginError}
    {passkeyTrustHint}
    isRawIPHost={isIPv4OrIPv6Host(window.location.hostname)}
    {loginBusy}
    onCopyTrustCommand={() => void copyTrustCommand()}
    onPasskeySignIn={handlePasskeySignIn}
    onPasswordTOTPSignIn={handlePasswordTOTPSignIn}
    onOwnerRecoverySignIn={handleOwnerRecoverySignIn}
    onClearError={() => {
      loginError = '';
    }}
  />
{:else if !loading && !isSingleCompany && homePortalMode}
  <HomeCustomerPortal
    customerName={homePortalCustomerName}
    onSignOut={() => {
      homePortalMode = false;
      window.location.pathname = '/';
    }}
  />
{:else if !loading && !isSingleCompany && homeSignupMode}
  {#if homeSignupAvailable}
    <HomeSignUpPage
      installationName={setupStatus?.installation_name ?? ''}
    />
  {:else}
    <main class="glass-content" style="padding: var(--glass-space-6); max-width: 480px; margin: 0 auto;">
      <Card>
        <h1 style="margin: 0 0 var(--glass-space-3); font-size: var(--glass-type-xl); color: var(--glass-text-primary);">Sign up unavailable</h1>
        <p class="glass-text-secondary">Public sign up is turned off on this server. Contact your administrator if you need an account.</p>
        <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
          <Button variant="primary" onclick={() => { window.location.href = '/'; }}>Go to sign in</Button>
        </div>
      </Card>
    </main>
  {/if}
{:else if !loading && !isSingleCompany && privacySettingsMode}
  <PrivacySettingsPage
    tenantId={privacySettingsTenantId}
    tenantName={privacySettingsTenantName}
    onBack={() => {
      privacySettingsMode = false;
      activePage = 'client-detail';
    }}
  />
{:else if !loading && !isSingleCompany && profilesMode}
  <KidsProfilesPage
    tenantId={profilesTenantId}
    tenantName={profilesTenantName}
    onBack={() => {
      profilesMode = false;
      activePage = 'client-detail';
    }}
  />
{:else if !loading && !currentUser}
  <SignInView
    installationName={setupStatus?.installation_name ?? ''}
    consoleRpId={setupStatus?.console_rp_id ?? ''}
    consoleCaSha256={setupStatus?.console_ca_sha256 ?? ''}
    smtpConfigured={setupStatus?.smtp_configured ?? false}
    lanLocalURL={lanLocalURL ?? ''}
    trustCommand={trustCertCommand()}
    {trustCmdCopied}
    bind:inviteMode
    bind:inviteToken
    bind:inviteDisplayName
    bind:invitePassword
    {inviteNotice}
    {inviteBusy}
    bind:resetMode
    bind:resetToken
    bind:loginEmail
    bind:loginPassword
    bind:loginTOTPCode
    bind:loginRecoveryCode
    {loginError}
    {passkeyTrustHint}
    isRawIPHost={isIPv4OrIPv6Host(window.location.hostname)}
    {loginBusy}
    onCopyTrustCommand={() => void copyTrustCommand()}
    onPasskeySignIn={handlePasskeySignIn}
    onPasswordTOTPSignIn={handlePasswordTOTPSignIn}
    onOwnerRecoverySignIn={handleOwnerRecoverySignIn}
    onAcceptInvite={handleAcceptInvite}
    onRequestPasswordReset={handleRequestPasswordReset}
    onCompletePasswordReset={handleCompletePasswordReset}
    onClearError={() => {
      loginError = '';
    }}
  />
{:else}
  <div class="glass-aurora" aria-hidden="true">
    <div class="blob-1"></div>
    <div class="blob-2"></div>
    <div class="blob-3"></div>
    <div class="blob-4"></div>
  </div>
  <div class="glass-layout">
    <Sidebar
      items={mainNavItems.map((item) => ({
        key: item.key,
        id: item.id,
        label: isSingleCompany && item.id === 'clients' ? 'Sites' : item.expertLabel,
        iconPath: item.iconPath,
        badge: item.badge,
        active: activePage === item.id || (activePage === 'device-detail' && item.id === 'devices') || (activePage === 'client-detail' && item.id === 'clients'),
        disabled: isHomeEdition && (item.id === 'clients' || item.id === 'activity'),
        onclick: async () => {
          if (item.featureFlag && !featureFlags) await ensureFeatureFlags();
          if (!isFeatureEnabled(item.featureFlag)) {
            showToast('This is a preview feature. The Owner can turn it on in Settings, Feature flags.', 'warning');
            navigateTo('settings', 'settings');
            return;
          }
          navigateTo(item.id, item.key);
        },
      })).filter((item) => !isSingleCompany || (item.id !== 'home' && item.id !== 'usage'))}
      protectedItems={protectionNavItems
        .filter((item) => isFeatureEnabled(item.featureFlag) && (!isHomeEdition || (item.id !== 'protection-templates' && item.id !== 'protection-application-control')))
        .map((item) => ({
          key: item.key,
          id: item.id,
        label: item.expertLabel,
        iconPath: item.iconPath,
          badge: item.badge,
          active: activeNavKey === item.key,
          onclick: () => navigateTo(item.id, item.key),
        }))}
      settingsItems={settingsNavItems
        .filter((item) => !isHomeEdition || (item.id !== 'policies' && item.id !== 'email' && item.anchor !== 'server-addresses-heading' && item.anchor !== 'agent-updates-heading'))
        .map((item) => ({
          key: item.key,
          id: item.id,
        label: item.expertLabel,
        iconPath: item.iconPath,
          active: activeNavKey === item.key,
          onclick: () => navigateTo(item.id, item.key, item.anchor),
        }))}
      brandTitle="Ruru Security"
      brandSubtitle={setupStatus?.installation_name && setupStatus.installation_name !== 'Ruru' ? setupStatus.installation_name : selectedClient?.name}
      version={setupStatus?.version ?? '0.1.0'}
    />

    <div class="glass-main">
      <Topbar
        title={pageTitle}
        updatedLabel={lastUpdatedLabel}
        userEmail={currentUser?.email}
        userMenuOpen={userMenuOpen}
        onUserMenuToggle={() => (userMenuOpen = !userMenuOpen)}
        onAccountClick={() => navigateTo('account', 'account')}
        onSignOut={handleLogout}
      />

      <main class="glass-content">
        {#if apiUnreachableBanner}
          <div class="glass-card glass-card--dense glass-status--warning" role="alert" style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-4); flex-wrap: wrap;">
            <span>
              Ruru Server is taking longer than usual to respond{loadError ? `: ${loadError}` : '.'}
            </span>
            <Button variant="secondary" onclick={() => void bootstrap()}>Retry</Button>
          </div>
        {:else if loadError}
          <div class="glass-card glass-card--dense glass-status--danger" role="alert">{loadError}</div>
        {/if}

        {#if loading}
          <div class="glass-grid-2" aria-busy="true" aria-label="Loading console data">
            <Card heading="Protection summary">
              <Skeleton lines={3} label="Loading overview" />
            </Card>
            <Card heading="Managed computers">
              <Skeleton lines={4} label="Loading computers" />
            </Card>
          </div>
        {:else if activePage === 'dashboard' || (isSingleCompany && (activePage === 'home' || activePage === 'home-customer' || activePage === 'usage'))}
          <DashboardPage
            {dashboard}
            {scoreTrends}
            {clients}
            {devices}
            {alerts}
            onOpenClient={openClient}
            onOpenDevice={openDevice}
            onNavigate={navigateTo}
            isHomeEdition={isHomeEdition}
            installMode={installMode}
            setupStatus={setupStatus}
            currentUserEmail={currentUser?.email ?? ''}
          />
        {:else if activePage === 'home' && !isSingleCompany}
          <HomePage
            onOpenCustomer={openHomeCustomer}
          />
        {:else if activePage === 'home-customer' && !isSingleCompany && selectedHomeCustomer}
          <HomeCustomerPage
            customer={selectedHomeCustomer}
            onBack={() => navigateTo('home')}
          />
        {:else if activePage === 'clients' && !isHomeEdition}
          <ClientsPage
            {clients}
            loading={loading || refreshing}
            error={loadError}
            installMode={installMode}
            currentAdmin={currentUser}
            onOpenClient={openClient}
            onAddDevices={openAddDevices}
            onClientCreated={refreshAllData}
          />
        {:else if activePage === 'health'}
          <HealthPage
            {devices}
            {clients}
            {selectedClientId}
            currentAdmin={currentUser}
            onAddDevices={() => openAddDevices(selectedClientId)}
          />
        {:else if activePage === 'client-detail' && selectedClient}
          <ClientDetailPage
            client={selectedClient}
            {devices}
            {alerts}
            currentAdmin={currentUser}
            installMode={installMode}
            onBack={() => navigateTo(isHomeEdition ? 'dashboard' : 'clients')}
            onOpenDevice={openDevice}
            onAddDevices={openAddDevices}
            onClientUpdated={refreshAllData}
          />
        {:else if activePage === 'devices'}
          <DevicesPage
            clientId={selectedClientId}
            {devices}
            loading={loading || refreshing}
            error={loadError}
            onOpenDevice={openDevice}
            onAddDevices={() => openAddDevices(selectedClientId)}
            onRefresh={refreshAllData}
          />
        {:else if activePage === 'monitoring'}
          <MonitoringPage onOpenDevice={openDevice} />
        {:else if activePage === 'device-detail' && selectedDevice && selectedClient}
          <DeviceDetailPage
            clientId={selectedClient.id}
            device={selectedDevice}
            {alerts}
            loadingDetail={loadingDeviceDetail}
            onBack={() => navigateTo('devices')}
            onOpenAccount={() => navigateTo('account', 'account')}
            onUpdateModules={handleUpdateDeviceModules}
          />
        {:else if activePage === 'add-devices'}
          <AddDevicesPage
            {clients}
            initialClientId={selectedClientId}
            detectedAgentAddresses={setupStatus?.detected_agent_addresses ?? []}
            storedServerAddresses={setupStatus?.server_addresses ?? []}
            onBack={() => navigateTo('devices')}
          />
        {:else if activePage === 'choose-protection' && selectedClient}
          <ChooseProtectionPage
            client={selectedClient}
            {policy}
            onBack={() => (activePage = isHomeEdition ? 'dashboard' : 'clients')}
            onSaved={async () => {
              await refreshClientData(selectedClient.id);
              activePage = 'client-detail';
            }}
          />
        {:else if activePage === 'policies' && selectedClient && !isHomeEdition}
          <PoliciesPage
            client={selectedClient}
            {policy}
            onSaved={async () => {
              await refreshClientData(selectedClient.id);
            }}
          />
        {:else if activePage === 'protection' && selectedClient}
          <ProtectionPage client={selectedClient} onNavigate={navigateTo} />
        {:else if activePage === 'protection-antivirus' && selectedClient}
          <ProtectionAntivirusPage client={selectedClient} />
        {:else if activePage === 'protection-web' && selectedClient}
          <ProtectionWebPage client={selectedClient} />
        {:else if activePage === 'protection-web-filtering' && selectedClient}
          <ProtectionWebFilteringPage client={selectedClient} />
        {:else if activePage === 'protection-ransomware' && selectedClient}
          <ProtectionRansomwarePage client={selectedClient} />
        {:else if activePage === 'protection-asr' && selectedClient}
          <ProtectionAsrPage client={selectedClient} />
        {:else if activePage === 'protection-firewall' && selectedClient}
          <ProtectionFirewallPage client={selectedClient} />
        {:else if activePage === 'protection-device-control' && selectedClient}
          <ProtectionDeviceControlPage client={selectedClient} />
        {:else if activePage === 'protection-application-control' && selectedClient}
          <ProtectionApplicationControlPage client={selectedClient} />
        {:else if activePage === 'protection-exclusions' && selectedClient}
          <ProtectionExclusionsPage client={selectedClient} />
        {:else if activePage === 'protection-templates' && selectedClient && !isHomeEdition}
          <ProtectionTemplatesPage client={selectedClient} onNavigate={navigateTo} onSaved={async () => { await refreshClientData(selectedClient.id); }} />
        {:else if activePage === 'alerts' && selectedClient}
          <AlertsPage
            clientId={selectedClient.id}
            {alerts}
            {devices}
            loading={loading || refreshing}
            error={loadError}
            smtpConfigured={setupStatus?.smtp_configured ?? false}
            onOpenSettings={() => navigateTo('settings', 'settings')}
            onOpenDevice={openDevice}
            onAck={handleAckAlert}
            onRefresh={refreshAllData}
          />
        {:else if activePage === 'patches'}
          <PatchesPage
            {devices}
            clientId={selectedClient?.id ?? ''}
            isMSP={!isHomeEdition && (currentUser?.role === 'owner' || currentUser?.role === 'msp_admin')}
            onOpenDevice={openDevice}
          />
        {:else if activePage === 'vulnerabilities'}
          <VulnerabilitiesPage
            {devices}
            clientId={selectedClient?.id ?? ''}
            isMSP={!isHomeEdition && (currentUser?.role === 'owner' || currentUser?.role === 'msp_admin')}
            onOpenDevice={openDevice}
          />
        {:else if activePage === 'ai-posture' && selectedClient}
          <AiPosturePage
            {devices}
            {clients}
            {selectedClientId}
          />
        {:else if activePage === 'script-library' && !isHomeEdition}
          <ScriptLibraryPage />
        {:else if activePage === 'email' && !isHomeEdition}
          <EmailPage onOpenSettings={() => navigateTo('settings')} />
        {:else if activePage === 'activity' && !isHomeEdition}
          <ActivityPage />
        {:else if activePage === 'usage' && !isHomeEdition}
          <UsagePage
            {clients}
            currentAdmin={currentUser!}
          />
        {:else if activePage === 'team' && !isHomeEdition}
          <TeamPage
            currentAdmin={currentUser!}
            {clients}
            smtpConfigured={setupStatus?.smtp_configured ?? false}
            onOpenSettings={() => navigateTo('settings', 'settings')}
          />
        {:else if activePage === 'account'}
          <AccountPage currentAdmin={currentUser!} />
        {:else if activePage === 'vault'}
          <VaultPage currentAdmin={currentUser!} {clients} {selectedClientId} onClientChange={openClient} />
        {:else}
          <SettingsPage {setupStatus} currentAdmin={currentUser!} {clients} isHomeEdition={isHomeEdition} onFeatureFlagsChanged={(flags) => { featureFlags = flags; }} />
        {/if}
      </main>
    </div>
  </div>
  <Toast />
{/if}

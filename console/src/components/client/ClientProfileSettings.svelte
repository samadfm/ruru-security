<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  function bytesToHex(buf: ArrayBuffer): string {
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  import { ruruApi, type ApiClient, type ApiClientEmailSettings, type ApiMSPBranding, type ApiClientBranding } from '../../lib/api';
  import { Button, Card, Input, Textarea } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';
  import { performPasskeyStepUp } from '../../lib/api';

  interface Props {
    client: ApiClient;
    currentAdmin: AuthMeResponse['admin'] | null;
    installMode?: 'single_company' | 'provider';
    onSaved: () => Promise<void>;
    clientEmailSettings?: ApiClientEmailSettings;
  }

  let { client, currentAdmin, installMode = 'single_company', onSaved }: Props = $props();
  const isSingleCompany = $derived(installMode === 'single_company');

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin'
  );

  let editName = $state('');
  let editLegalName = $state('');
  let editCountry = $state('');
  let editNZBN = $state('');
  let editIndustry = $state('');
  let editWebsite = $state('');
  let editAddress = $state('');
  let editPhone = $state('');
  let editTimezone = $state('');
  let editPlan = $state('');
  let editEdition = $state('');
  let editDeviceLimit = $state('0');
  let editStartDate = $state('');
  let editTags = $state('');

  let editPrimaryName = $state('');
  let editPrimaryRole = $state('');
  let editPrimaryEmail = $state('');
  let editPrimaryPhone = $state('');

  let editTechnicalName = $state('');
  let editTechnicalRole = $state('');
  let editTechnicalEmail = $state('');
  let editTechnicalPhone = $state('');

  let editBillingName = $state('');
  let editBillingRole = $state('');
  let editBillingEmail = $state('');
  let editBillingPhone = $state('');

  let editSupportEmail = $state('');
  let editAlertEmail = $state('');

  let saving = $state(false);
  let notice = $state('');
  let err = $state('');

  let showMSPNotes = $state(false);
  let mspNotes = $state('');
  let mspNotesSaving = $state(false);
  let mspNotesErr = $state('');

  // Branding state
  let mspBranding = $state<ApiMSPBranding | null>(null);
  let clientBranding = $state<ApiClientBranding | null>(null);
  let mspBrandingSaving = $state(false);
  let mspBrandingErr = $state('');
  let mspLogoUploading = $state(false);
  let mspLogoErr = $state('');
  let clientLogoUploading = $state(false);
  let clientLogoErr = $state('');

  async function loadMSPBranding(): Promise<void> {
    if (!canManage) return;
    try {
      mspBranding = await ruruApi.getMSPBranding();
    } catch {
      mspBranding = null;
    }
  }

  async function loadClientBranding(): Promise<void> {
    if (!canManage) return;
    try {
      clientBranding = await ruruApi.getClientBranding(client.id);
    } catch {
      clientBranding = null;
    }
  }

  async function saveMSPBranding(): Promise<void> {
    if (!canManage || !mspBranding) return;
    mspBrandingSaving = true;
    mspBrandingErr = '';
    try {
      const stepup = await performPasskeyStepUp('branding.msp.update', {
        name: mspBranding.name,
        colour: mspBranding.colour,
      });
      const updated = await ruruApi.saveMSPBranding({ name: mspBranding.name, colour: mspBranding.colour }, stepup);
      mspBranding = updated;
      notice = 'MSP branding saved.';
      await onSaved();
    } catch (e) {
      mspBrandingErr = e instanceof Error ? e.message : 'Could not save MSP branding.';
    } finally {
      mspBrandingSaving = false;
    }
  }

  async function computeSHA256(file: File): Promise<string> {
    const buffer = await file.arrayBuffer();
    const hash = await crypto.subtle.digest('SHA-256', buffer);
    return bytesToHex(hash);
  }

  async function uploadMSPLogo(file: File): Promise<void> {
    if (!canManage) return;
    mspLogoUploading = true;
    mspLogoErr = '';
    try {
      const logoSHA256 = await computeSHA256(file);
      const stepup = await performPasskeyStepUp('branding.msp.logo_upload', { logo_sha256: logoSHA256 });
      const result = await ruruApi.uploadMSPLogo(file, stepup, logoSHA256);
      if (mspBranding) {
        mspBranding.has_logo = result.has_logo;
      }
      notice = 'MSP logo uploaded.';
      await onSaved();
    } catch (e) {
      mspLogoErr = e instanceof Error ? e.message : 'Could not upload MSP logo.';
    } finally {
      mspLogoUploading = false;
    }
  }

  async function deleteMSPLogo(): Promise<void> {
    if (!canManage) return;
    try {
      const stepup = await performPasskeyStepUp('branding.msp.logo_delete', {});
      await ruruApi.deleteMSPLogo(stepup);
      if (mspBranding) {
        mspBranding.has_logo = false;
      }
      notice = 'MSP logo deleted.';
      await onSaved();
    } catch (e) {
      mspLogoErr = e instanceof Error ? e.message : 'Could not delete MSP logo.';
    }
  }

  async function uploadClientLogo(file: File): Promise<void> {
    if (!canManage) return;
    clientLogoUploading = true;
    clientLogoErr = '';
    try {
      const logoSHA256 = await computeSHA256(file);
      const stepup = await performPasskeyStepUp('branding.client.logo_upload', { client_id: client.id, logo_sha256: logoSHA256 });
      const result = await ruruApi.uploadClientLogo(client.id, file, stepup, logoSHA256);
      if (clientBranding) {
        clientBranding.has_logo = result.has_logo;
      }
      notice = 'Client logo uploaded.';
      await onSaved();
    } catch (e) {
      clientLogoErr = e instanceof Error ? e.message : 'Could not upload client logo.';
    } finally {
      clientLogoUploading = false;
    }
  }

  async function deleteClientLogo(): Promise<void> {
    if (!canManage) return;
    try {
      const stepup = await performPasskeyStepUp('branding.client.logo_delete', { client_id: client.id });
      await ruruApi.deleteClientLogo(client.id, stepup);
      if (clientBranding) {
        clientBranding.has_logo = false;
      }
      notice = 'Client logo deleted.';
      await onSaved();
    } catch (e) {
      clientLogoErr = e instanceof Error ? e.message : 'Could not delete client logo.';
    }
  }

  function handleLogoFile(input: HTMLInputElement, isMSP: boolean): void {
    const file = input.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) {
      if (isMSP) mspLogoErr = 'Logo must be at most 256 KB.';
      else clientLogoErr = 'Logo must be at most 256 KB.';
      input.value = '';
      return;
    }
    if (file.type !== 'image/png' && file.type !== 'image/webp') {
      if (isMSP) mspLogoErr = 'Only PNG or WebP images are allowed.';
      else clientLogoErr = 'Only PNG or WebP images are allowed.';
      input.value = '';
      return;
    }
    if (isMSP) uploadMSPLogo(file);
    else uploadClientLogo(file);
    input.value = '';
  }

  $effect(() => {
    editName = client.name || '';
    editLegalName = client.legal_name || '';
    editCountry = client.country || '';
    editNZBN = client.nzbn || '';
    editIndustry = client.industry || '';
    editWebsite = client.website || '';
    editAddress = client.address || '';
    editPhone = client.phone || '';
    editTimezone = client.timezone || 'Pacific/Auckland';
    editPlan = client.plan || 'Community';
    editEdition = client.edition || 'standard';
    editDeviceLimit = String(client.device_limit ?? 0);
    editStartDate = client.start_date || '';
    editTags = (client.tags ?? []).join(', ');

    editPrimaryName = client.contacts?.primary?.name || client.contact_person || '';
    editPrimaryRole = client.contacts?.primary?.role || 'Primary';
    editPrimaryEmail = client.contacts?.primary?.email || client.contact_email || '';
    editPrimaryPhone = client.contacts?.primary?.phone || '';

    editTechnicalName = client.contacts?.technical?.name || '';
    editTechnicalRole = client.contacts?.technical?.role || 'Technical';
    editTechnicalEmail = client.contacts?.technical?.email || '';
    editTechnicalPhone = client.contacts?.technical?.phone || '';

    editBillingName = client.contacts?.billing?.name || '';
    editBillingRole = client.contacts?.billing?.role || 'Billing';
    editBillingEmail = client.contacts?.billing?.email || '';
    editBillingPhone = client.contacts?.billing?.phone || '';

    editSupportEmail = client.support_email || '';
    editAlertEmail = client.alert_email || '';

    notice = '';
    err = '';

    // Load branding
    if (client.is_self && !isSingleCompany) {
      loadMSPBranding();
    }
    loadClientBranding();
  });

  async function loadMSPNotes(): Promise<void> {
    if (!canManage) return;
    try {
      const data = await ruruApi.getClientMSPNotes(client.id);
      mspNotes = data.notes || '';
      showMSPNotes = true;
    } catch (e) {
      const msg = e instanceof Error ? e.message : '';
      if (msg.includes('403') || msg.includes('404') || msg.includes('Forbidden') || msg.includes('Not Found') || msg.includes('MSP scope required')) {
        showMSPNotes = false;
      }
    }
  }

  async function saveMSPNotes(): Promise<void> {
    if (!canManage) return;
    if (mspNotes.length > 10000) {
      mspNotesErr = 'MSP notes must be at most 10000 characters.';
      return;
    }
    mspNotesSaving = true;
    mspNotesErr = '';
    try {
      await ruruApi.saveClientMSPNotes(client.id, mspNotes);
      notice = 'MSP notes saved.';
      await onSaved();
    } catch (e) {
      mspNotesErr = e instanceof Error ? e.message : 'Could not save MSP notes.';
    } finally {
      mspNotesSaving = false;
    }
  }

  function validateEmail(email: string): boolean {
    if (!email) return true;
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
  }

  function validatePhone(phone: string): boolean {
    if (!phone) return true;
    const re = /^[\d\s+\-().xX]+$/;
    return re.test(phone);
  }

  function validateNZBN(nzbn: string): boolean {
    if (!nzbn) return true;
    const compact = nzbn.replace(/[\s-]/g, '');
    return /^\d{13}$/.test(compact);
  }

  function validateWebsite(url: string): boolean {
    if (!url) return true;
    try {
      const u = new URL(url);
      return u.protocol === 'http:' || u.protocol === 'https:';
    } catch {
      return false;
    }
  }

  function validateTimezone(tz: string): boolean {
    if (!tz) return true;
    try {
      Intl.DateTimeFormat(undefined, { timeZone: tz });
      return true;
    } catch {
      return false;
    }
  }

  function validateDate(date: string): boolean {
    if (!date) return true;
    return /^\d{4}-\d{2}-\d{2}$/.test(date);
  }

  async function handleSave(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!canManage) return;

    const errors: string[] = [];

    if (!editName.trim()) errors.push('Company name is required.');
    if (editName.length > 128) errors.push('Company name must be at most 128 characters.');
    if (editLegalName.length > 128) errors.push('Legal name must be at most 128 characters.');
    if (editCountry.length > 64) errors.push('Country must be at most 64 characters.');
    if (editIndustry.length > 128) errors.push('Industry must be at most 128 characters.');
    if (editWebsite.length > 254) errors.push('Website must be at most 254 characters.');
    if (editAddress.length > 500) errors.push('Address must be at most 500 characters.');
    if (editPhone.length > 40) errors.push('Phone must be at most 40 characters.');
    if (editTimezone.length > 64) errors.push('Time zone must be at most 64 characters.');
    if (editPlan.length > 64) errors.push('Plan must be at most 64 characters.');
    if (editStartDate.length > 10) errors.push('Start date must be at most 10 characters (YYYY-MM-DD).');
    if (editTags.length > 1312) errors.push('Tags must be at most 1312 characters (32 tags × 40 chars + commas).');
    if (editPrimaryName.length > 128) errors.push('Primary contact name must be at most 128 characters.');
    if (editPrimaryRole.length > 128) errors.push('Primary contact role must be at most 128 characters.');
    if (editPrimaryEmail.length > 254) errors.push('Primary contact email must be at most 254 characters.');
    if (editPrimaryPhone.length > 40) errors.push('Primary contact phone must be at most 40 characters.');
    if (editTechnicalName.length > 128) errors.push('Technical contact name must be at most 128 characters.');
    if (editTechnicalRole.length > 128) errors.push('Technical contact role must be at most 128 characters.');
    if (editTechnicalEmail.length > 254) errors.push('Technical contact email must be at most 254 characters.');
    if (editTechnicalPhone.length > 40) errors.push('Technical contact phone must be at most 40 characters.');
    if (editBillingName.length > 128) errors.push('Billing contact name must be at most 128 characters.');
    if (editBillingRole.length > 128) errors.push('Billing contact role must be at most 128 characters.');
    if (editBillingEmail.length > 254) errors.push('Billing contact email must be at most 254 characters.');
    if (editBillingPhone.length > 40) errors.push('Billing contact phone must be at most 40 characters.');
    if (editSupportEmail.length > 254) errors.push('Support email must be at most 254 characters.');
    if (editAlertEmail.length > 254) errors.push('Alert email must be at most 254 characters.');

    if (editPrimaryEmail && !validateEmail(editPrimaryEmail)) errors.push('Primary contact email is invalid.');
    if (editTechnicalEmail && !validateEmail(editTechnicalEmail)) errors.push('Technical contact email is invalid.');
    if (editBillingEmail && !validateEmail(editBillingEmail)) errors.push('Billing contact email is invalid.');
    if (editSupportEmail && !validateEmail(editSupportEmail)) errors.push('Support email is invalid.');
    if (editAlertEmail && !validateEmail(editAlertEmail)) errors.push('Alert email is invalid.');
    if (editPrimaryPhone && !validatePhone(editPrimaryPhone)) errors.push('Primary contact phone contains invalid characters.');
    if (editTechnicalPhone && !validatePhone(editTechnicalPhone)) errors.push('Technical contact phone contains invalid characters.');
    if (editBillingPhone && !validatePhone(editBillingPhone)) errors.push('Billing contact phone contains invalid characters.')
    if (editNZBN && !validateNZBN(editNZBN)) errors.push('NZBN must be 13 digits.')
    if (editWebsite && !validateWebsite(editWebsite)) errors.push('Website must be a valid http or https URL.')
    if (editTimezone && !validateTimezone(editTimezone)) errors.push('Timezone must be a valid IANA time zone.')
    if (editStartDate && !validateDate(editStartDate)) errors.push('Start date must be YYYY-MM-DD.')
    if (Number(editDeviceLimit) < 0 || Number(editDeviceLimit) > 100000) errors.push('Device limit must be between 0 and 100000.')

    if (errors.length > 0) {
      err = errors.join(' ');
      return;
    }

    saving = true;
    err = '';
    notice = '';

    try {
      const payload: Record<string, unknown> = {
        name: editName.trim(),
        legal_name: editLegalName.trim() || undefined,
        country: editCountry.trim() || undefined,
        nzbn: editNZBN.trim() || undefined,
        industry: editIndustry.trim() || undefined,
        website: editWebsite.trim() || undefined,
        address: editAddress.trim() || undefined,
        phone: editPhone.trim() || undefined,
        timezone: editTimezone.trim() || undefined,
        plan: editPlan.trim() || undefined,
        edition: editEdition.trim() || undefined,
        device_limit: Number(editDeviceLimit),
        start_date: editStartDate.trim() || undefined,
        tags: editTags.split(',').map(s => s.trim()).filter(Boolean),
        contacts: {
          primary: {
            name: editPrimaryName.trim(),
            role: editPrimaryRole.trim(),
            email: editPrimaryEmail.trim(),
            phone: editPrimaryPhone.trim(),
          },
          technical: {
            name: editTechnicalName.trim(),
            role: editTechnicalRole.trim(),
            email: editTechnicalEmail.trim(),
            phone: editTechnicalPhone.trim(),
          },
          billing: {
            name: editBillingName.trim(),
            role: editBillingRole.trim(),
            email: editBillingEmail.trim(),
            phone: editBillingPhone.trim(),
          },
        },
        support_email: editSupportEmail.trim() || undefined,
        alert_email: editAlertEmail.trim() || undefined,
      };

      await ruruApi.updateClient(client.id, payload);
      notice = 'Saved Client profile.';
      await onSaved();
    } catch (e) {
      err = e instanceof Error ? e.message : 'Could not save Client profile.';
    } finally {
      saving = false;
    }
  }
</script>

<Card heading="Client details">
  <p class="card-desc">Trading and legal identity for your Company. Used in reports, the agent tray, and the install wizard.</p>
  <form onsubmit={handleSave}>
    <div class="glass-form">
      <Input
        id="profile-name"
        label="Company name"
        tip="Registered or trading name of your Company organisation."
        required
        bind:value={editName}
        disabled={!canManage || saving}
        maxlength={128}
      />
      <Input
        id="profile-legal-name"
        label="Legal name"
        tip="Full legal entity name if different from the trading name."
        bind:value={editLegalName}
        disabled={!canManage || saving}
        maxlength={128}
      />
      <Input
        id="profile-country"
        label="Country"
        tip="Country or 2 letter country code where your Company operates, such as NZ."
        bind:value={editCountry}
        disabled={!canManage || saving}
        maxlength={64}
      />
      <Input
        id="profile-nzbn"
        label="NZBN"
        tip="New Zealand Business Number, 13 digits. Optional."
        bind:value={editNZBN}
        disabled={!canManage || saving}
        maxlength={20}
        placeholder="1234567890123"
      />
      <Input
        id="profile-industry"
        label="Industry"
        tip="Industry sector for your Company, for example Construction or Health care."
        bind:value={editIndustry}
        disabled={!canManage || saving}
        maxlength={128}
      />
      <Input
        id="profile-website"
        label="Website"
        type="url"
        tip="Public website URL, must start with http:// or https://."
        bind:value={editWebsite}
        disabled={!canManage || saving}
        maxlength={254}
      />
      <Input
        id="profile-address"
        label="Address"
        tip="Physical or postal address for your Company."
        bind:value={editAddress}
        disabled={!canManage || saving}
        maxlength={500}
      />
      <Input
        id="profile-phone"
        label="Phone"
        type="tel"
        tip="Main phone number for your Company organisation."
        bind:value={editPhone}
        disabled={!canManage || saving}
        maxlength={40}
      />
      <Input
        id="profile-timezone"
        label="Time zone"
        tip="IANA time zone used for scheduled reports and alert timestamps, for example Pacific/Auckland."
        bind:value={editTimezone}
        disabled={!canManage || saving}
        maxlength={64}
      />
      <Input
        id="profile-support-email"
        label="Support email"
        type="email"
        tip="Email address for support enquiries from your Company."
        bind:value={editSupportEmail}
        disabled={!canManage || saving}
        maxlength={254}
      />
      <Input
        id="profile-alert-email"
        label="Alert email"
        type="email"
        tip="Email address for urgent alerts for your Company."
        bind:value={editAlertEmail}
        disabled={!canManage || saving}
        maxlength={254}
      />
    </div>
    {#if canManage}
      <div class="glass-action-row">
        <Button type="submit" loading={saving}>{saving ? 'Saving...' : 'Save Client details'}</Button>
      </div>
    {/if}
  </form>
  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}
</Card>

<Card heading="Contacts">
  <p class="card-desc">People at your Company who receive reports, approvals, and urgent alerts. The primary contact is required.</p>
  <form onsubmit={handleSave}>
    <div class="form-section">
      <h4>Primary contact</h4>
      <p class="muted mb-8">Main point of contact for your Company. Receives health reports and approval requests.</p>
      <div class="glass-form">
        <Input
          id="contact-primary-name"
          label="Contact person"
          tip="Full name of the primary contact person."
          required
          bind:value={editPrimaryName}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-primary-role"
          label="Role"
          tip="Job title or role of the primary contact."
          bind:value={editPrimaryRole}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-primary-email"
          label="Contact email"
          type="email"
          tip="Email address for the primary contact. Used for health reports and approval requests."
          required
          bind:value={editPrimaryEmail}
          disabled={!canManage || saving}
          maxlength={254}
        />
        <Input
          id="contact-primary-phone"
          label="Phone"
          type="tel"
          tip="Phone number for the primary contact."
          bind:value={editPrimaryPhone}
          disabled={!canManage || saving}
          maxlength={40}
        />
      </div>
    </div>

    <div class="form-section">
      <h4>Technical contact</h4>
      <p class="muted mb-8">Receives technical alerts and enrollment notifications. Optional.</p>
      <div class="glass-form">
        <Input
          id="contact-technical-name"
          label="Name"
          tip="Full name of the technical contact person."
          bind:value={editTechnicalName}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-technical-role"
          label="Role"
          tip="Job title or role of the technical contact."
          bind:value={editTechnicalRole}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-technical-email"
          label="Email"
          type="email"
          tip="Email address for the technical contact."
          bind:value={editTechnicalEmail}
          disabled={!canManage || saving}
          maxlength={254}
        />
        <Input
          id="contact-technical-phone"
          label="Phone"
          type="tel"
          tip="Phone number for the technical contact."
          bind:value={editTechnicalPhone}
          disabled={!canManage || saving}
          maxlength={40}
        />
      </div>
    </div>

    <div class="form-section">
      <h4>Billing contact</h4>
      <p class="muted mb-8">Receives invoices and billing notices. Optional.</p>
      <div class="glass-form">
        <Input
          id="contact-billing-name"
          label="Name"
          tip="Full name of the billing contact person."
          bind:value={editBillingName}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-billing-role"
          label="Role"
          tip="Job title or role of the billing contact."
          bind:value={editBillingRole}
          disabled={!canManage || saving}
          maxlength={128}
        />
        <Input
          id="contact-billing-email"
          label="Email"
          type="email"
          tip="Email address for the billing contact."
          bind:value={editBillingEmail}
          disabled={!canManage || saving}
          maxlength={254}
        />
        <Input
          id="contact-billing-phone"
          label="Phone"
          type="tel"
          tip="Phone number for the billing contact."
          bind:value={editBillingPhone}
          disabled={!canManage || saving}
          maxlength={40}
        />
      </div>
    </div>

    {#if canManage}
      <div class="glass-action-row">
        <Button type="submit" loading={saving}>{saving ? 'Saving...' : 'Save Contacts'}</Button>
      </div>
    {/if}
  </form>
  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}
</Card>

<Card heading="Service">
  <p class="card-desc">Plan, limits and tags for your Company.</p>
  <form onsubmit={handleSave}>
    <div class="glass-form">
      <Input
        id="service-plan"
        label="Plan"
        tip="Service plan name for your Company, for example Community, Professional, or Enterprise."
        bind:value={editPlan}
        disabled={!canManage || saving}
        maxlength={64}
      />
      <Input
        id="service-edition"
        label="Edition"
        tip="Edition determines available features. Home: simple family protection. Standard: full SMB features. Pro: advanced features (future)."
        bind:value={editEdition}
        disabled={!canManage || saving}
        maxlength={16}
      />
      <Input
        id="service-device-limit"
        label="Device limit"
        type="number"
        tip="Maximum devices allowed for your Company. Zero means no limit. Enrolment past the limit goes to Pending approval."
        bind:value={editDeviceLimit}
        disabled={!canManage || saving}
      />
      <Input
        id="service-start-date"
        label="Start date"
        tip="Service start date in YYYY-MM-DD format. Used for reporting."
        bind:value={editStartDate}
        disabled={!canManage || saving}
        maxlength={10}
        placeholder="YYYY-MM-DD"
      />
      <Input
        id="service-tags"
        label="Tags"
        tip="Comma separated tags for filtering Clients, for example vip, auckland, healthcare. Max 32 tags, each up to 40 characters."
        bind:value={editTags}
        disabled={!canManage || saving}
        maxlength={1312}
      />
    </div>
    {#if canManage}
      <div class="glass-action-row">
        <Button type="submit" loading={saving}>{saving ? 'Saving...' : 'Save Service details'}</Button>
      </div>
    {/if}
  </form>
  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}
</Card>

{#if client.is_self && !isSingleCompany}
  <Card heading="MSP branding">
    <p class="card-desc">Your company identity shown in the console, emails, reports, and the desktop app.</p>
    {#if mspBranding}
      <div class="branding-preview">
        {#if mspBranding.has_logo}
          <img src="/api/v1/branding/msp/logo" alt="MSP logo" class="branding-logo" />
        {:else}
          <div class="branding-logo-placeholder">No logo</div>
        {/if}
        <div class="branding-colour-preview" style="background-color: {mspBranding.colour || '#2ea6b5'}"></div>
      </div>
      <div class="glass-form-grid">
        <Input
          id="msp-branding-name"
          label="MSP name"
          tip="Display name for your MSP, shown in emails, reports, and the tray app."
          bind:value={mspBranding.name}
          disabled={!canManage || mspBrandingSaving}
          maxlength={128}
        />
        <Input
          id="msp-branding-colour"
          label="Brand colour"
          tip="Hex colour code (e.g. #2ea6b5) used for accents in emails and reports."
          type="color"
          bind:value={mspBranding.colour}
          disabled={!canManage || mspBrandingSaving}
        />
      </div>
      {#if canManage}
        <div class="glass-action-row">
          <Button type="button" loading={mspBrandingSaving} onclick={saveMSPBranding}>
            {mspBrandingSaving ? 'Saving...' : 'Save MSP name and colour'}
          </Button>
        </div>
      {/if}
      {#if mspBrandingErr}
        <div class="glass-notice glass-notice--warning" role="alert">{mspBrandingErr}</div>
      {/if}
      <hr class="glass-hr" />
      <div class="form-section">
        <h4>MSP logo</h4>
        <p class="muted mb-8">PNG or WebP, maximum 256 KB. The image is re-encoded on the server to strip metadata.</p>
        <label class="file-upload">
          <input type="file" accept="image/png,image/webp" onchange={e => handleLogoFile(e.currentTarget, true)} disabled={!canManage || mspLogoUploading} />
          <span class="file-upload-text">{mspLogoUploading ? 'Uploading...' : 'Choose logo file'}</span>
        </label>
        {#if mspBranding.has_logo}
          <div class="glass-action-row">
            <Button variant="secondary" type="button" onclick={deleteMSPLogo} disabled={mspLogoUploading}>Delete logo</Button>
          </div>
        {/if}
        {#if mspLogoErr}
          <div class="glass-notice glass-notice--warning" role="alert">{mspLogoErr}</div>
        {/if}
      </div>
    {:else}
      <div class="glass-notice glass-notice--warning">Could not load MSP branding.</div>
    {/if}
  </Card>
{/if}

<!-- Company / Client branding (shown in reports) -->
<Card heading={isSingleCompany ? 'Company branding' : 'Client branding'}>
  <p class="card-desc">{isSingleCompany ? 'Company logo shown in generated reports.' : 'Client logo shown in reports generated for the Client.'}</p>
  {#if clientBranding}
    <div class="branding-preview">
      {#if clientBranding.has_logo}
        <img src="/api/v1/clients/{client.id}/branding/logo" alt={isSingleCompany ? 'Company logo' : 'Client logo'} class="branding-logo" />
      {:else}
        <div class="branding-logo-placeholder">No logo</div>
      {/if}
    </div>
    <div class="form-section">
      <label class="file-upload">
        <input type="file" accept="image/png,image/webp" onchange={e => handleLogoFile(e.currentTarget, false)} disabled={!canManage || clientLogoUploading} />
        <span class="file-upload-text">{clientLogoUploading ? 'Uploading...' : 'Choose logo file'}</span>
      </label>
      {#if clientBranding.has_logo}
        <div class="glass-action-row">
          <Button variant="secondary" type="button" onclick={deleteClientLogo} disabled={clientLogoUploading}>Delete logo</Button>
        </div>
      {/if}
      {#if clientLogoErr}
        <div class="glass-notice glass-notice--warning" role="alert">{clientLogoErr}</div>
      {/if}
    </div>
  {:else}
    <div class="glass-notice glass-notice--warning">{isSingleCompany ? 'Could not load company branding.' : 'Could not load client branding.'}</div>
  {/if}
</Card>

{#if canManage && !isSingleCompany}
  <Card heading="MSP notes">
    <p class="card-desc">Internal notes for MSP staff. Not visible to your Company.</p>
    <Button type="button" variant="secondary" onclick={() => { showMSPNotes = !showMSPNotes; if (showMSPNotes && !mspNotes) loadMSPNotes(); }}>
      {showMSPNotes ? 'Hide MSP notes' : 'Show MSP notes'}
    </Button>
    {#if showMSPNotes}
      <Textarea
        id="msp-notes"
        bind:value={mspNotes}
        placeholder="Internal notes for your Company..."
        rows={6}
        maxlength={10000}
      />
      <div class="glass-action-row">
        <Button type="button" loading={mspNotesSaving} onclick={saveMSPNotes}>
          {mspNotesSaving ? 'Saving...' : 'Save MSP notes'}
        </Button>
      </div>
      {#if mspNotesErr}
        <div class="glass-notice glass-notice--warning" role="alert">{mspNotesErr}</div>
      {/if}
    {/if}
  </Card>
{/if}

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
  .glass-form {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-4);
  }
  .form-section {
    margin-bottom: var(--glass-space-6);
  }
  .form-section h4 {
    margin: 0 0 var(--glass-space-1);
    font-size: var(--glass-type-md);
    color: var(--glass-text-primary);
  }
  .form-section .muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
    margin: 0 0 var(--glass-space-3);
  }
  .mb-8 {
    margin-bottom: var(--glass-space-2);
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
  }
  .glass-notice--success {
    background: var(--glass-status-protected-bg);
    border: 1px solid var(--glass-status-protected-border);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .branding-preview {
    display: flex;
    align-items: center;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill-dense);
    border-radius: var(--glass-radius-sm);
  }
  .branding-logo {
    width: 64px;
    height: 64px;
    object-fit: contain;
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
  }
  .branding-logo-placeholder {
    width: 64px;
    height: 64px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
    background: var(--glass-surface-fill);
    border-radius: var(--glass-radius-sm);
  }
  .branding-colour-preview {
    width: 48px;
    height: 48px;
    border-radius: var(--glass-radius-sm);
    border: 2px solid var(--glass-border-subtle);
  }
  .file-upload {
    display: inline-flex;
    align-items: center;
    cursor: pointer;
  }
  .file-upload input {
    position: absolute;
    width: 0.1px;
    height: 0.1px;
    opacity: 0;
    overflow: hidden;
    z-index: -1;
  }
  .file-upload-text {
    display: inline-flex;
    align-items: center;
    padding: var(--glass-space-2) var(--glass-space-4);
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
    cursor: pointer;
  }
  .file-upload:hover .file-upload-text {
    background: var(--glass-surface-fill-hover);
    border-color: var(--glass-border-subtle);
  }
  .file-upload input:disabled + .file-upload-text {
    opacity: var(--glass-disabled-opacity);
    cursor: not-allowed;
  }
  .glass-hr {
    border: none;
    border-top: 1px solid var(--glass-border-subtle);
    margin: var(--glass-space-4) 0;
  }
</style>

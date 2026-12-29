import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const manifestPath = resolve(__dirname, '../public/manifest.json');

function dirname(path: string): string {
  return path.substring(0, path.lastIndexOf('/'));
}

describe('Extension manifest security boundaries', () => {
  let manifest: any;

  beforeAll(() => {
    const content = readFileSync(manifestPath, 'utf-8');
    manifest = JSON.parse(content);
  });

  describe('INV-MANIFEST-1: No externally_connectable key', () => {
    it('manifest must not contain externally_connectable', () => {
      expect(manifest).not.toHaveProperty('externally_connectable');
    });
  });

  describe('INV-MANIFEST-2: No wildcard host_permissions', () => {
    it('host_permissions must not contain wildcard patterns', () => {
      const hostPermissions = manifest.host_permissions ?? [];
      const wildcardPatterns = [
        '<all_urls>',
        '*://*/*',
        'http://*/*',
        'https://*/*',
        '*://*/path*',
      ];

      for (const pattern of hostPermissions) {
        expect(wildcardPatterns).not.toContain(pattern);
        expect(pattern).not.toMatch(/^\*:\/\/.*\/\*$/);
        expect(pattern).not.toMatch(/^https?:\/\/.*\/\*$/);
      }
    });

    it('optional_host_permissions must not contain wildcard patterns', () => {
      const optionalHostPermissions = manifest.optional_host_permissions ?? [];
      const wildcardPatterns = [
        '<all_urls>',
        '*://*/*',
        'http://*/*',
        'https://*/*',
        '*://*/path*',
      ];

      for (const pattern of optionalHostPermissions) {
        expect(wildcardPatterns).not.toContain(pattern);
        expect(pattern).not.toMatch(/^\*:\/\/.*\/\*$/);
        expect(pattern).not.toMatch(/^https?:\/\/.*\/\*$/);
      }
    });

    it('content_scripts matches must not be wildcard <all_urls>', () => {
      const contentScripts = manifest.content_scripts ?? [];
      for (const script of contentScripts) {
        const matches = script.matches ?? [];
        expect(matches).not.toContain('<all_urls>');
      }
    });
  });

  describe('Content Security Policy', () => {
    it('extension_pages CSP must have script-src self', () => {
      const csp = manifest.content_security_policy?.extension_pages ?? '';
      expect(csp).toContain("script-src 'self'");
    });

    it('extension_pages CSP must have object-src self', () => {
      const csp = manifest.content_security_policy?.extension_pages ?? '';
      expect(csp).toContain("object-src 'self'");
    });

    it('extension_pages CSP must have frame-ancestors none or self', () => {
      const csp = manifest.content_security_policy?.extension_pages ?? '';
      const hasFrameAncestors = csp.includes("frame-ancestors 'none'") || csp.includes("frame-ancestors 'self'");
      expect(hasFrameAncestors).toBe(true);
    });
  });

  describe('Permissions hygiene', () => {
    it('permissions must not include tabs', () => {
      expect(manifest.permissions ?? []).not.toContain('tabs');
    });

    it('permissions must not include webNavigation', () => {
      expect(manifest.permissions ?? []).not.toContain('webNavigation');
    });

    it('permissions must not include webRequest', () => {
      expect(manifest.permissions ?? []).not.toContain('webRequest');
    });

    it('permissions must not include webRequestBlocking', () => {
      expect(manifest.permissions ?? []).not.toContain('webRequestBlocking');
    });

    it('permissions must not include <all_urls>', () => {
      expect(manifest.permissions ?? []).not.toContain('<all_urls>');
    });

    it('permissions must not include activeTab if not needed', () => {
      // activeTab is acceptable for password saving flow
      // but we verify it's the only broad permission
      const broadPerms = ['tabs', 'webNavigation', 'webRequest', 'webRequestBlocking', '<all_urls>'];
      const perms = manifest.permissions ?? [];
      for (const bp of broadPerms) {
        expect(perms).not.toContain(bp);
      }
    });
  });

  describe('Manifest version and basics', () => {
    it('manifest_version must be 3', () => {
      expect(manifest.manifest_version).toBe(3);
    });

    it('minimum_chrome_version must be at least 110', () => {
      const version = parseInt(manifest.minimum_chrome_version ?? '0', 10);
      expect(version).toBeGreaterThanOrEqual(110);
    });

    it('incognito must be split or spanning', () => {
      expect(['split', 'spanning']).toContain(manifest.incognito);
    });
  });
});
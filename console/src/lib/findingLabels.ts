// SPDX-License-Identifier: AGPL-3.0-only

// postureCheckStateLabel returns a plain English label for a posture check state.
// The raw state code is kept in a data attribute for support reference.
export function postureCheckStateLabel(state: string): { label: string; code: string } {
  switch (state) {
    case 'pass':
      return { label: 'Passing', code: state };
    case 'fail':
      return { label: 'Needs attention', code: state };
    case 'unknown':
      return { label: 'Not measured', code: state };
    case 'not_applicable':
      return { label: 'Not applicable', code: state };
    default:
      return { label: state, code: state };
  }
}

// healthRuleStateLabel returns a plain English label for a health rule status.
// The raw status code is kept in a data attribute for support reference.
export function healthRuleStateLabel(status: string): { label: string; code: string } {
  switch (status) {
    case 'passing':
      return { label: 'Good', code: status };
    case 'failing':
      return { label: 'Needs attention', code: status };
    case 'warning':
      return { label: 'Review needed', code: status };
    case 'not_measured':
      return { label: 'Not measured', code: status };
    case 'planned':
      return { label: 'Coming soon', code: status };
    default:
      return { label: status, code: status };
  }
}

// healthRuleStateTone returns the tone for a health rule status.
export function healthRuleStateTone(status: string): 'good' | 'warning' | 'critical' | 'info' {
  switch (status) {
    case 'passing':
      return 'good';
    case 'failing':
      return 'critical';
    case 'warning':
      return 'warning';
    case 'planned':
      return 'info';
    default:
      return 'info';
  }
}

// fixActionText returns plain English explanation of what happens when Fix is clicked.
export function fixActionText(_checkId: string, hasAutomaticFix: boolean): string {
  if (hasAutomaticFix) {
    return 'Click Fix to send a signed command that applies the setting on the device. The change is logged and can be reverted.';
  }
  return 'Click Fix to see manual steps. No automatic fix is available for this check.';
}

// exemptActionText returns plain English explanation of what happens when Exempt/Approve is clicked.
export function exemptActionText(): string {
  return 'Click Approve to record a temporary risk acceptance (max 90 days). The health score still counts this gap until fixed. Requires passkey confirmation.';
}

// complianceControlStateLabel returns a plain English label for a compliance control result.
export function complianceControlStateLabel(pass: boolean): { label: string; code: string } {
  return pass
    ? { label: 'Pass', code: 'pass' }
    : { label: 'Fail', code: 'fail' };
}

// desktopProtectionStateLabel returns a plain English label for the desktop app protection state.
export function desktopProtectionStateLabel(state: string): { label: string; code: string } {
  switch (state) {
    case 'protected':
      return { label: 'You are protected', code: state };
    case 'scanning':
      return { label: 'Scan in progress', code: state };
    case 'action_needed':
      return { label: 'Action needed', code: state };
    case 'attention':
      return { label: 'Attention required', code: state };
    case 'at_risk':
      return { label: 'At risk', code: state };
    case 'unreachable':
      return { label: 'Agent unreachable', code: state };
    default:
      return { label: state, code: state };
  }
}
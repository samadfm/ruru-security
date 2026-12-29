// SPDX-License-Identifier: AGPL-3.0-only
// Shared ASR rules definition. Keep in sync with Microsoft ASR reference.

export interface AsrRule {
  guid: string;
  name: string;
  description: string;
  defaultRec: 'off' | 'audit' | 'block';
  defaultStrict: 'off' | 'audit' | 'block';
}

export const asrRules: AsrRule[] = [
  {
    guid: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',
    name: 'Block credential stealing from LSASS',
    description: 'Prevents credential theft from LSASS memory.',
    defaultRec: 'block',
    defaultStrict: 'block',
  },
  {
    guid: '56a863a9-875e-4185-98a7-b882c64b5ce5',
    name: 'Block abuse of exploited vulnerable signed drivers',
    description: 'Blocks known vulnerable signed drivers from being exploited.',
    defaultRec: 'block',
    defaultStrict: 'block',
  },
  {
    guid: 'e6db77e5-3df2-4cf1-b95a-636979351e5b',
    name: 'Block persistence through WMI event subscription',
    description: 'Prevents malware from using WMI for persistence.',
    defaultRec: 'block',
    defaultStrict: 'block',
  },
  {
    guid: 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',
    name: 'Block executable content from email client and webmail',
    description: 'Blocks executable content launched from email clients.',
    defaultRec: 'audit',
    defaultStrict: 'block',
  },
  {
    guid: 'd4f940ab-401b-4efc-aadc-ad5f3c50688a',
    name: 'Block Office apps creating child processes',
    description: 'Blocks Office apps from spawning child processes like cmd.exe or powershell.exe.',
    defaultRec: 'audit',
    defaultStrict: 'block',
  },
];

export function getDefaultAsrSettings(template: 'recommended' | 'strict' = 'recommended'): Record<string, 'off' | 'audit' | 'block'> {
  const settings: Record<string, 'off' | 'audit' | 'block'> = {};
  for (const rule of asrRules) {
    settings[rule.guid] = template === 'strict' ? rule.defaultStrict : rule.defaultRec;
  }
  return settings;
}

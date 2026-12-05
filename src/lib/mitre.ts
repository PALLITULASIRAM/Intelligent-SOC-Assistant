export interface MitreMapping {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
}

/**
 * Keyword-based MITRE ATT&CK mapping for detected event clusters.
 * Returns the best-fit technique for the given signal set.
 */
export function mapToMitre(signal: {
  eventTypes: string[];
  processNames: string[];
  commands: string[];
  targetPorts: number[];
  isWindows: boolean;
}): MitreMapping | null {
  const text = [...signal.commands, ...signal.processNames].join(' ').toLowerCase();
  const types = new Set(signal.eventTypes);

  if (types.has('auth_failure') && (types.has('auth_success') || types.has('logon_success'))) {
    return { tactic: 'Credential Access', techniqueId: 'T1110', techniqueName: 'Brute Force' };
  }
  if (/lsass|comsvcs\.dll|minidump|mimikatz/.test(text)) {
    return { tactic: 'Credential Access', techniqueId: 'T1003.001', techniqueName: 'LSASS Memory Dump' };
  }
  if (/usermod|addgroup|net user \/add|-aG sudo|net localgroup/.test(text)) {
    return { tactic: 'Persistence', techniqueId: 'T1098', techniqueName: 'Account Manipulation' };
  }
  if (/-enc|frombase64string|iex|invocation of hidden powershell|-w hidden/.test(text)) {
    return { tactic: 'Execution', techniqueId: 'T1059.001', techniqueName: 'PowerShell Command and Scripting Interpreter' };
  }
  if (/curl .*\| *bash|wget .*\| *sh|curl .*\| *sh/.test(text)) {
    return { tactic: 'Execution', techniqueId: 'T1059.004', techniqueName: 'Unix Shell' };
  }
  if (types.has('exfil_transfer') || signal.targetPorts.some((p) => ![80, 443, 53].includes(p) && p >= 8000)) {
    return { tactic: 'Exfiltration', techniqueId: 'T1041', techniqueName: 'Exfiltration Over C2 Channel' };
  }
  if (/rundll32|regsvr32|mshta/.test(text)) {
    return { tactic: 'Defense Evasion', techniqueId: 'T1218.011', techniqueName: 'Rundll32' };
  }
  if (types.has('auth_failure') || types.has('logon_failure')) {
    return { tactic: 'Credential Access', techniqueId: 'T1110.001', techniqueName: 'Password Guessing' };
  }
  return null;
}

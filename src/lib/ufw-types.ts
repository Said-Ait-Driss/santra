export type UfwRuleAction = 'allow' | 'deny' | 'reject' | 'limit';

export type UfwRuleDirection = 'in' | 'out' | 'fwd';

export type UfwRuleDirectionInput = 'in' | 'out' | 'route';

export type UfwPolicy = 'allow' | 'deny' | 'reject';

export type UfwPolicyDirection = 'incoming' | 'outgoing' | 'routed';

export type UfwLogLevel = 'off' | 'low' | 'medium' | 'high' | 'full';

export type UfwRuleLogMode = 'none' | 'log' | 'log-all';

export type UfwRuleBuilderMode = 'port' | 'custom' | 'app';

export type UfwInsertMode = 'append' | 'prepend' | 'insert';

export type UfwPrivilegeMode =
  | 'root'
  | 'sudo-nopasswd'
  | 'sudo-session'
  | 'unprivileged'
  | 'unavailable';

export interface UfwRuleEntry {
  /** Stable key for React rendering and multi-select */
  id: string;
  /** 1-indexed UFW rule number from `ufw status numbered`, or null when firewall is inactive */
  number: number | null;
  to: string;
  action: UfwRuleAction;
  direction: UfwRuleDirection;
  from: string;
  v6: boolean;
  logMode: 'log' | 'log-all' | null;
  comment: string | null;
  appProfile: string | null;
  interfaceIn: string | null;
  interfaceOut: string | null;
  /** Canonical `ufw ...` command form when matched or read from `ufw show added` */
  command: string | null;
  /** Raw rule spec tokens (without leading `ufw`) for `ufw --force delete ...` when inactive */
  ruleArgs: string[] | null;
  raw: string;
}

export interface UfwAppProfile {
  name: string;
  title: string;
  description: string;
  ports: string;
  sourceFile: string;
}

export interface UfwSnapshot {
  installed: boolean;
  ufwPath: string | null;
  ufwVersion: string | null;
  privilegeMode: UfwPrivilegeMode;
  privilegeMessage: string | null;
  sessionExpiresAt: string | null;
  /** Active runtime state from `ufw status`, or null when unprivileged */
  active: boolean | null;
  /** Configured boot state from `/etc/ufw/ufw.conf` */
  configuredEnabled: boolean | null;
  ipv6Enabled: boolean | null;
  logging: {
    enabled: boolean | null;
    level: UfwLogLevel | 'unknown';
  };
  defaults: {
    incoming: UfwPolicy | null;
    outgoing: UfwPolicy | null;
    routed: UfwPolicy | null;
    routedForwardingDisabled: boolean;
    application: string | null;
  };
  rules: UfwRuleEntry[];
  rulesSource: 'status-numbered' | 'show-added' | 'none';
  appProfiles: UfwAppProfile[];
  rawStatusVerbose: string | null;
  rawStatusNumbered: string | null;
  rawShowAdded: string | null;
  collectedAt: string;
  hostname: string;
  currentUser: string;
  counts: {
    total: number;
    allow: number;
    deny: number;
    reject: number;
    limit: number;
    v4: number;
    v6: number;
  };
}

export interface AddUfwRuleInput {
  mode: UfwRuleBuilderMode;
  action: UfwRuleAction;
  direction?: UfwRuleDirectionInput;
  insertMode?: UfwInsertMode;
  insertPosition?: number;
  logMode?: UfwRuleLogMode;
  protocol?: 'any' | 'tcp' | 'udp';
  /** Port, comma list (`80,443`), range (`3000:3010` or `3000-3010`), or service name (`ssh`) */
  port?: string;
  fromAddress?: string;
  fromPort?: string;
  toAddress?: string;
  toPort?: string;
  interfaceIn?: string;
  interfaceOut?: string;
  appProfile?: string;
  comment?: string;
}

export interface DeleteUfwRulesInput {
  /** 1-indexed UFW rule numbers (sorted descending server-side before deletion) */
  numbers?: number[];
  /** Canonical rule commands (without leading `ufw`), used when firewall is inactive */
  commands?: string[];
}

export interface UfwConfigPatchInput {
  enabled?: boolean;
  action?: 'reload' | 'reset';
  logging?: UfwLogLevel;
  defaults?: Partial<Record<UfwPolicyDirection, UfwPolicy>>;
}

export interface UfwDeleteAttemptResult {
  target: string;
  ok: boolean;
  message: string;
}

export interface UfwMutationResponse {
  ok: boolean;
  message: string;
  cliCommand?: string;
  results?: UfwDeleteAttemptResult[];
  snapshot?: UfwSnapshot;
  error?: string;
}

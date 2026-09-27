/* Per-user settings (copy trading, admin controls) stored in users.settings_json */

const VALID_COPY_MODES = [
  'disabled',
  'scalping',
  'mean_reversion',
  'momentum',
  'breakout',
  'multi',
  'aggressive',
];

/** One-time activation fee per copy strategy (USD) */
const ACTIVATION_FEES_BY_MODE = {
  scalping:       560,
  mean_reversion: 980,
  momentum:       1680,
  breakout:       2850,
  multi:          4200,
  aggressive:     6000,
};

/** Fallback when no strategy is selected */
const ACTIVATION_FEES_BY_TIER = {
  bronze:   560,
  silver:   980,
  gold:     1680,
  platinum: 2850,
  diamond:  6000,
};

/** Position size (% of wallet) increases with each allocation node */
const DEPLOYMENT_WEIGHT_BY_TIER = {
  bronze:   10,
  silver:   18,
  gold:     28,
  platinum: 40,
  diamond:  55,
};

const MODE_MIN_TIER = {
  scalping:       'bronze',
  mean_reversion: 'silver',
  momentum:       'gold',
  breakout:       'platinum',
  multi:          'gold',
  aggressive:     'platinum',
};

const TIER_RANK = { bronze: 0, silver: 1, gold: 2, platinum: 3, diamond: 4 };

function defaultModeForTier(tier = 'gold') {
  const map = {
    bronze: 'scalping',
    silver: 'mean_reversion',
    gold: 'momentum',
    platinum: 'breakout',
    diamond: 'multi',
  };
  return map[tier] || 'scalping';
}

function isModeAllowedForTier(mode, tier = 'gold') {
  if (!mode || mode === 'disabled' || !VALID_COPY_MODES.includes(mode)) return false;
  const min = MODE_MIN_TIER[mode];
  if (!min) return false;
  return (TIER_RANK[tier] ?? 0) >= (TIER_RANK[min] ?? 0);
}

const DEFAULT_COPY_TRADE = {
  enabled: false,
  mode: 'disabled',
  percent: 15,
  activated: false,
  activationFee: null,
  feePaid: false,
  feePaidAt: null,
  activationRequestedAt: null,
};

function parseSettingsJson(raw) {
  if (!raw) return {};
  try {
    return typeof raw === 'string' ? JSON.parse(raw) : { ...raw };
  } catch {
    return {};
  }
}

function normalizeCopyTrade(input, existing = {}) {
  const out = {
    ...DEFAULT_COPY_TRADE,
    ...existing,
    ...(input && typeof input === 'object' ? input : {}),
  };

  if (!VALID_COPY_MODES.includes(out.mode)) {
    out.mode = 'disabled';
  }

  out.percent = Math.max(0, Math.min(100, parseFloat(out.percent) || 0));

  if (out.mode === 'disabled') {
    out.enabled = false;
  } else if (typeof input?.enabled === 'boolean') {
    out.enabled = input.enabled;
  } else if (input?.mode && input.mode !== 'disabled') {
    out.enabled = true;
  }

  if (out.enabled && out.percent < 1) {
    out.percent = DEFAULT_COPY_TRADE.percent;
  }

  out.activated = !!out.activated;
  out.feePaid = !!out.feePaid;
  const fee = parseFloat(out.activationFee);
  out.activationFee = Number.isFinite(fee) && fee > 0 ? fee : null;

  return out;
}

function resolveActivationFee(copyTrade, tier = 'gold') {
  const ct = normalizeCopyTrade(copyTrade);
  if (ct.mode && ct.mode !== 'disabled' && ACTIVATION_FEES_BY_MODE[ct.mode]) {
    return ACTIVATION_FEES_BY_MODE[ct.mode];
  }
  const stored = parseFloat(ct.activationFee);
  if (Number.isFinite(stored) && stored >= 560 && stored <= 6000) return stored;
  return ACTIVATION_FEES_BY_TIER[tier] || ACTIVATION_FEES_BY_TIER.gold;
}

function resolveDeploymentPercent(copyTrade, tier = 'gold') {
  const nodeWeight = DEPLOYMENT_WEIGHT_BY_TIER[tier] || DEPLOYMENT_WEIGHT_BY_TIER.gold;
  const admin = parseFloat(copyTrade && copyTrade.percent);
  if (Number.isFinite(admin) && admin > 0 && admin !== 15) {
    return Math.max(nodeWeight, Math.min(80, admin));
  }
  return nodeWeight;
}

function isCopyEngineActive(copyTrade) {
  const ct = normalizeCopyTrade(copyTrade);
  return ct.activated === true
    && ct.feePaid === true
    && ct.mode !== 'disabled'
    && ct.percent > 0;
}

function mergeSettings(existingRaw, patch = {}) {
  const base = parseSettingsJson(existingRaw);
  const next = { ...base };

  if (patch.copyTrade != null) {
    next.copyTrade = normalizeCopyTrade(patch.copyTrade, base.copyTrade);
  }

  if (typeof patch.tradingPaused === 'boolean') {
    next.tradingPaused = patch.tradingPaused;
  }
  if (typeof patch.profitPaused === 'boolean') {
    next.profitPaused = patch.profitPaused;
  }

  return next;
}

function attachSettingsToUser(row) {
  if (!row) return row;
  const settings = parseSettingsJson(row.settings_json);
  return {
    ...row,
    settings,
    copyTrade: normalizeCopyTrade(null, settings.copyTrade),
    tradingPaused: !!settings.tradingPaused,
    profitPaused: !!settings.profitPaused,
  };
}

module.exports = {
  VALID_COPY_MODES,
  ACTIVATION_FEES_BY_TIER,
  ACTIVATION_FEES_BY_MODE,
  DEPLOYMENT_WEIGHT_BY_TIER,
  MODE_MIN_TIER,
  DEFAULT_COPY_TRADE,
  parseSettingsJson,
  normalizeCopyTrade,
  mergeSettings,
  attachSettingsToUser,
  resolveActivationFee,
  resolveDeploymentPercent,
  isCopyEngineActive,
  defaultModeForTier,
  isModeAllowedForTier,
};

/* Public plan names. Copy trade and earnings still use the five engine tiers. */

const PLANS = [
  { id: 'gold-access', name: 'Access', durationMonths: 1, exampleTarget: 25000, customModel: false, tier: 'gold' },
  { id: 'starter-gold', name: 'Starter', durationMonths: 2, exampleTarget: 50000, customModel: false, tier: 'gold' },
  { id: 'gold-growth', name: 'Growth', durationMonths: 4, exampleTarget: 200000, customModel: false, tier: 'gold' },
  { id: 'gold-elite', name: 'Elite', durationMonths: 6, exampleTarget: 560000, customModel: false, tier: 'gold' },
  { id: 'gold-reserve', name: 'Reserve', durationMonths: null, exampleTarget: null, targetMin: 1000000, targetMax: 5000000, customModel: false, tier: 'gold' },
  { id: 'gold-prestige', name: 'Prestige', durationMonths: 8, exampleTarget: null, customModel: true, tier: 'gold' },
  { id: 'gold-legacy', name: 'Legacy', durationMonths: 12, exampleTarget: null, customModel: true, tier: 'gold' },
];

const LEGACY = [
  { id: 'beginner', name: 'Beginner Plan', tier: 'bronze' },
  { id: 'stock-starter', name: 'Stock Starter Plan', tier: 'bronze' },
  { id: 'stock-elite', name: 'Stock Elite Plan', tier: 'bronze' },
  { id: 'business', name: 'Business Plan', tier: 'gold' },
  { id: 'crypto-premium', name: 'Crypto Premium Plan', tier: 'bronze' },
  { id: 'stock-premium', name: 'Stock Premium Plan', tier: 'bronze' },
  { id: 'standard', name: 'Standard Plan', tier: 'silver' },
  { id: 'crypto-growth', name: 'Crypto Growth Plan', tier: 'bronze' },
  { id: 'basic', name: 'Basic Plan', tier: 'bronze' },
  { id: 'crypto-starter', name: 'Crypto Starter Plan', tier: 'bronze' },
  { id: 'test', name: 'Test', tier: 'bronze' },
  { id: 'stock-growth', name: 'Stock Growth Plan', tier: 'bronze' },
];

const BY_ID = Object.fromEntries(PLANS.concat(LEGACY).map((plan) => [plan.id, plan]));

function resolvePlan(planId) {
  if (!planId) return null;
  const key = String(planId).trim().toLowerCase().replace(/^zen-/, '');
  return BY_ID[key] || null;
}

module.exports = { PLANS, resolvePlan };

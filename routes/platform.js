const express = require('express');
const router = express.Router();
const { authenticate, requireAdmin } = require('../middleware/auth');
const store = require('../services/tenant-store');

function brokerFor(req) {
  const slug = (req.query.broker || req.body && req.body.broker || 'zen-assets');
  return store.findBrokerBySlug(slug);
}

function requireBrokerAdmin(req, res, next) {
  if (!req.user || (req.user.role !== 'admin' && req.user.role !== 'superadmin')) {
    return res.status(403).json({ error: 'Broker administration required.' });
  }
  next();
}

function requireSuper(req, res, next) {
  if (!req.user || (req.user.role !== 'superadmin' && req.user.role !== 'admin')) {
    return res.status(403).json({ error: 'Platform administration required.' });
  }
  next();
}

router.get('/public/broker', (req, res) => {
  const preview = req.query.preview === '1';
  const data = store.publicBroker(req.query.broker || 'zen-assets', preview);
  if (!data) return res.status(404).json({ error: 'Broker is not available.' });
  res.json({
    ok: true,
    demo: !!data.broker.is_demo,
    broker: {
      id: data.broker.id,
      slug: data.broker.slug,
      name: data.broker.name,
      currency: data.broker.currency,
      supportEmail: data.broker.support_email,
      terms: data.broker.terms_html,
      privacy: data.broker.privacy_html,
    },
    brand: data.brand,
    plans: data.plans,
  });
});

router.post('/public/calculate', (req, res) => {
  const plan = store.getPlan(req.body && req.body.planId);
  const broker = brokerFor(req);
  if (!plan || !broker || plan.broker_id !== broker.id) {
    return res.status(404).json({ error: 'Plan not found for this broker.' });
  }
  const result = store.quote(plan, req.body.amount);
  if (!result.ok) return res.status(400).json(result);
  res.json(result);
});

router.get('/investments', authenticate, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  res.json({ ok: true, ...store.overview(brokerId, req.user.id), ledger: store.listLedger(brokerId, req.user.id) });
});

router.post('/investments', authenticate, (req, res) => {
  const plan = store.getPlan(req.body && req.body.planId);
  const result = store.createInvestment(req.user, plan, req.body && req.body.amount);
  if (!result.ok) return res.status(400).json(result);
  store.audit({
    brokerId: req.user.broker_id,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'investment.requested',
    reason: 'Customer opened an investment',
    detail: { investmentId: result.investment.id, amount: result.investment.amount },
  });
  res.status(201).json(result);
});

router.get('/broker/overview', authenticate, requireBrokerAdmin, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  const broker = store.findBrokerById(brokerId);
  res.json({
    ok: true,
    broker,
    customers: store.customers(brokerId),
    investments: store.listInvestments(brokerId),
    plans: store.listPlans(brokerId),
    ledger: store.listLedger(brokerId),
    audit: store.listAudit(brokerId),
  });
});

router.put('/broker/branding', authenticate, requireBrokerAdmin, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  store.saveDraft(brokerId, req.body.brand || {});
  store.audit({
    brokerId,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'branding.draft',
    reason: req.body.reason || 'Saved brand draft',
  });
  res.json({ ok: true });
});

router.post('/broker/branding/publish', authenticate, requireBrokerAdmin, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  const brand = store.publishBrand(brokerId);
  store.audit({
    brokerId,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'branding.publish',
    reason: req.body.reason || 'Published brand',
  });
  res.json({ ok: true, brand });
});

router.post('/broker/plans', authenticate, requireBrokerAdmin, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  const result = store.upsertPlan(brokerId, req.body || {});
  if (!result.ok) return res.status(400).json(result);
  store.audit({
    brokerId,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'plan.saved',
    reason: req.body.reason || 'Saved investment plan',
    detail: { planId: result.plan.id },
  });
  res.json(result);
});

router.post('/broker/investments/:id/status', authenticate, requireBrokerAdmin, (req, res) => {
  const brokerId = req.user.broker_id || store.ZEN_ID;
  const allowed = ['pending', 'active', 'matured', 'under_review', 'withdrawal_processing', 'completed'];
  const status = req.body && req.body.status;
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Unknown status.' });
  if (!req.body.reason) return res.status(400).json({ error: 'A reason is required for a financial status change.' });
  const investment = store.setInvestmentStatus(req.params.id, brokerId, status);
  if (!investment) return res.status(404).json({ error: 'Investment not found for this broker.' });
  store.audit({
    brokerId,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'investment.status',
    reason: req.body.reason,
    detail: { investmentId: investment.id, status },
  });
  res.json({ ok: true, investment });
});

router.get('/super/brokers', authenticate, requireSuper, (req, res) => {
  res.json({ ok: true, brokers: store.listBrokers(), audit: store.listAudit() });
});

router.post('/super/brokers', authenticate, requireSuper, (req, res) => {
  const result = store.createBroker(req.body || {});
  if (!result.ok) return res.status(400).json(result);
  store.audit({
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'broker.registered',
    reason: req.body.reason || 'Registered broker',
    detail: { brokerId: result.broker.id },
  });
  res.status(201).json(result);
});

router.post('/super/brokers/:id/status', authenticate, requireSuper, (req, res) => {
  const status = req.body && req.body.status;
  if (!['approved', 'suspended', 'pending'].includes(status)) {
    return res.status(400).json({ error: 'Status must be approved, suspended, or pending.' });
  }
  if (!req.body.reason) return res.status(400).json({ error: 'A reason is required.' });
  const broker = store.setBrokerStatus(req.params.id, status);
  if (!broker) return res.status(404).json({ error: 'Broker not found.' });
  store.audit({
    brokerId: broker.id,
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'broker.status',
    reason: req.body.reason,
    detail: { status },
  });
  res.json({ ok: true, broker });
});

module.exports = router;

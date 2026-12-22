/* Tenant store. Every customer, plan, investment, and ledger row belongs to one broker. */

const crypto = require('crypto');
const db = require('../db/database');

const ZEN_ID = 'broker-zen-assets';
const DEMO_ID = 'broker-aurum-demo';

function raw() {
  return db.raw();
}

function now() {
  return new Date().toISOString();
}

function init() {
  const sql = raw();
  sql.exec(`
    CREATE TABLE IF NOT EXISTS brokers (
      id TEXT PRIMARY KEY,
      slug TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      is_demo INTEGER NOT NULL DEFAULT 0,
      currency TEXT NOT NULL DEFAULT 'USD',
      host TEXT,
      support_email TEXT,
      support_phone TEXT,
      terms_html TEXT,
      privacy_html TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS broker_branding (
      broker_id TEXT PRIMARY KEY,
      draft_json TEXT NOT NULL DEFAULT '{}',
      published_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL,
      FOREIGN KEY (broker_id) REFERENCES brokers(id)
    );
    CREATE TABLE IF NOT EXISTS investment_plans (
      id TEXT PRIMARY KEY,
      broker_id TEXT NOT NULL,
      name TEXT NOT NULL,
      min_amount REAL NOT NULL,
      max_amount REAL NOT NULL,
      duration_months INTEGER,
      currency TEXT NOT NULL DEFAULT 'USD',
      profit_method TEXT,
      profit_rate REAL,
      fee_rate REAL NOT NULL DEFAULT 0,
      payment_frequency TEXT,
      withdrawal_terms TEXT,
      risk_level TEXT,
      documentation TEXT,
      model_approved INTEGER NOT NULL DEFAULT 0,
      featured INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'draft',
      created_at TEXT NOT NULL,
      FOREIGN KEY (broker_id) REFERENCES brokers(id)
    );
    CREATE TABLE IF NOT EXISTS investments (
      id TEXT PRIMARY KEY,
      broker_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      plan_id TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL,
      projected_profit REAL,
      fees REAL NOT NULL DEFAULT 0,
      maturity_value REAL,
      status TEXT NOT NULL DEFAULT 'pending',
      start_at TEXT,
      maturity_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (broker_id) REFERENCES brokers(id),
      FOREIGN KEY (plan_id) REFERENCES investment_plans(id)
    );
    CREATE TABLE IF NOT EXISTS ledger_entries (
      id TEXT PRIMARY KEY,
      broker_id TEXT NOT NULL,
      user_id TEXT,
      investment_id TEXT,
      kind TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL,
      status TEXT NOT NULL,
      reference TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (broker_id) REFERENCES brokers(id)
    );
    CREATE TABLE IF NOT EXISTS tenant_audit (
      id TEXT PRIMARY KEY,
      broker_id TEXT,
      actor_id TEXT,
      actor_email TEXT,
      action TEXT NOT NULL,
      reason TEXT,
      detail_json TEXT,
      created_at TEXT NOT NULL
    );
  `);

  const cols = sql.prepare('PRAGMA table_info(users)').all();
  if (!cols.some((c) => c.name === 'broker_id')) {
    sql.exec('ALTER TABLE users ADD COLUMN broker_id TEXT');
    console.log('[DB] Added users.broker_id column');
  }

  const planCols = sql.prepare('PRAGMA table_info(investment_plans)').all();
  if (!planCols.some((c) => c.name === 'example_target')) {
    sql.exec('ALTER TABLE investment_plans ADD COLUMN example_target REAL');
  }
  if (!planCols.some((c) => c.name === 'limits_set')) {
    sql.exec('ALTER TABLE investment_plans ADD COLUMN limits_set INTEGER NOT NULL DEFAULT 0');
  }

  seed();
  ensureGoldPlans();
  ensureBrandCopy();
  sql.prepare(`UPDATE users SET broker_id = ? WHERE broker_id IS NULL OR broker_id = ''`).run(ZEN_ID);
}

function defaultBrand(name) {
  return {
    name,
    logoText: name.slice(0, 1),
    primary: '#3d7eff',
    secondary: '#0b1422',
    ivory: '#e8eef8',
    emerald: '#2ebd85',
    font: 'Inter',
    heroHeadline: 'Put Your Financial Goals in Motion.',
    heroSupport: 'Pay, track the duration, and earn the plan return from one account.',
    primaryCta: 'Explore investments',
    secondaryCta: 'Create account',
    layout: 'private-bank',
    nav: ['Investments', 'Calculator', 'Account'],
  };
}

function seed() {
  const sql = raw();
  const existing = sql.prepare('SELECT id FROM brokers WHERE id = ?').get(ZEN_ID);
  if (!existing) {
    insertBroker({
      id: ZEN_ID,
      slug: 'zen-assets',
      name: 'ZEN ASSETS',
      status: 'approved',
      isDemo: 0,
      host: 'zenassets.tech',
      supportEmail: 'thezenassets@gmail.com',
    });
  }

  const demo = sql.prepare('SELECT id FROM brokers WHERE id = ?').get(DEMO_ID);
  if (!demo) {
    insertBroker({
      id: DEMO_ID,
      slug: 'aurum-demo',
      name: 'AURUM CAPITAL',
      status: 'approved',
      isDemo: 1,
      host: '',
      supportEmail: 'thezenassets@gmail.com',
    });
    const demoPlans = [
      ['starter-gold', 'Starter', 1000, 10000, 2, 0.08, 1],
      ['gold-growth', 'Growth', 10000, 50000, 4, 0.12, 1],
      ['gold-elite', 'Elite', 50000, 150000, 6, 0.16, 1],
      ['gold-prestige', 'Prestige', 150000, 400000, 8, 0.18, 0],
      ['gold-legacy', 'Legacy', 400000, 1000000, 12, 0.2, 0],
    ];
    demoPlans.forEach(([id, name, min, max, months, rate, featured]) => {
      sql.prepare(`
        INSERT INTO investment_plans (
          id, broker_id, name, min_amount, max_amount, duration_months, currency,
          profit_method, profit_rate, fee_rate, payment_frequency, withdrawal_terms,
          risk_level, documentation, model_approved, featured, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'USD', 'percent_of_capital', ?, 0.01, 'At maturity', ?, 'medium', ?, 1, ?, 'published', ?)
      `).run(
        `demo-${id}`,
        DEMO_ID,
        name,
        min,
        max,
        months,
        rate,
        'Capital and any approved profit are released after maturity review.',
        'Demo rule only. Not a live offer and not a guaranteed return.',
        featured,
        now()
      );
    });
    sql.prepare(`UPDATE investment_plans SET limits_set = 1 WHERE broker_id = ?`).run(DEMO_ID);
  }
}

const GOLD_PLANS = [
  ['gold-access', 'Access', 1, 25000, 1, 'Target profit 25,000.'],
  ['starter-gold', 'Starter', 2, 50000, 1, 'Target profit 50,000.'],
  ['gold-growth', 'Growth', 4, 200000, 1, 'Target profit 200,000.'],
  ['gold-elite', 'Elite', 6, 560000, 1, 'Target profit 560,000.'],
  ['gold-reserve', 'Reserve', null, null, 1, 'Target profit from 1,000,000 to 5,000,000.'],
  ['gold-prestige', 'Prestige', 8, null, 0, 'Custom profit model.'],
  ['gold-legacy', 'Legacy', 12, null, 0, 'Custom profit model.'],
];

function ensureGoldPlans() {
  const sql = raw();
  const zen = sql.prepare('SELECT id FROM brokers WHERE id = ?').get(ZEN_ID);
  if (!zen) return;
  sql.prepare(`
    UPDATE investment_plans SET status = 'draft'
    WHERE broker_id = ? AND id NOT IN ('zen-gold-access', 'zen-starter-gold', 'zen-gold-growth', 'zen-gold-elite', 'zen-gold-reserve', 'zen-gold-prestige', 'zen-gold-legacy')
  `).run(ZEN_ID);
  GOLD_PLANS.forEach(([id, name, months, example, featured, documentation]) => {
    const planId = `zen-${id}`;
    const existing = sql.prepare('SELECT id FROM investment_plans WHERE id = ?').get(planId);
    if (existing) {
      sql.prepare(`
        UPDATE investment_plans SET
          name = ?, min_amount = 0, max_amount = 0, duration_months = ?, currency = 'USD',
          profit_method = NULL, profit_rate = NULL, fee_rate = 0, payment_frequency = 'At maturity',
          withdrawal_terms = ?, risk_level = 'medium', documentation = ?, example_target = ?,
          limits_set = 0, model_approved = 0, featured = ?, status = 'published'
        WHERE id = ? AND broker_id = ?
      `).run(
        name,
        months,
        'Capital and any approved profit are released after maturity review.',
        documentation,
        example,
        featured,
        planId,
        ZEN_ID
      );
      return;
    }
    sql.prepare(`
      INSERT INTO investment_plans (
        id, broker_id, name, min_amount, max_amount, duration_months, currency,
        profit_method, profit_rate, fee_rate, payment_frequency, withdrawal_terms,
        risk_level, documentation, example_target, limits_set, model_approved, featured, status, created_at
      ) VALUES (?, ?, ?, 0, 0, ?, 'USD', NULL, NULL, 0, 'At maturity', ?, 'medium', ?, ?, 0, 0, ?, 'published', ?)
    `).run(
      planId,
      ZEN_ID,
      name,
      months,
      'Capital and any approved profit are released after maturity review.',
      documentation,
      example,
      featured,
      now()
    );
  });
}

function ensureBrandCopy() {
  const sql = raw();
  const row = sql.prepare('SELECT draft_json, published_json FROM broker_branding WHERE broker_id = ?').get(ZEN_ID);
  if (!row) return;
  const next = {
    primary: '#3d7eff',
    secondary: '#0b1422',
    ivory: '#e8eef8',
    font: 'Inter',
    heroHeadline: 'Put Your Financial Goals in Motion.',
    heroSupport: 'Pay, track the duration, and earn the plan return from one account.',
    primaryCta: 'Explore investments',
  };
  ['draft_json', 'published_json'].forEach((key) => {
    const brand = JSON.parse(row[key] || '{}');
    const same = Object.keys(next).every((field) => brand[field] === next[field]);
    if (same) return;
    Object.assign(brand, next);
    sql.prepare(`UPDATE broker_branding SET ${key} = ?, updated_at = ? WHERE broker_id = ?`).run(JSON.stringify(brand), now(), ZEN_ID);
  });
}

function insertBroker(input) {
  const sql = raw();
  sql.prepare(`
    INSERT INTO brokers (id, slug, name, status, is_demo, currency, host, support_email, support_phone, terms_html, privacy_html, created_at)
    VALUES (?, ?, ?, ?, ?, 'USD', ?, ?, '', ?, ?, ?)
  `).run(
    input.id,
    input.slug,
    input.name,
    input.status,
    input.isDemo ? 1 : 0,
    input.host || '',
    input.supportEmail || '',
    'Investment services stay inactive until the required licences and approvals are on file.',
    'Account data is kept for the broker that opened the account.',
    now()
  );
  const brand = JSON.stringify(defaultBrand(input.name));
  sql.prepare(`
    INSERT INTO broker_branding (broker_id, draft_json, published_json, updated_at)
    VALUES (?, ?, ?, ?)
  `).run(input.id, brand, brand, now());
}

function findBrokerBySlug(slug) {
  return raw().prepare('SELECT * FROM brokers WHERE slug = ?').get(String(slug || 'zen-assets').trim().toLowerCase());
}

function findBrokerById(id) {
  return raw().prepare('SELECT * FROM brokers WHERE id = ?').get(id);
}

function listBrokers() {
  return raw().prepare('SELECT id, slug, name, status, is_demo, currency, host, support_email, created_at FROM brokers ORDER BY created_at').all();
}

function publicBroker(slug, preview) {
  const broker = findBrokerBySlug(slug);
  if (!broker || broker.status !== 'approved') return null;
  const brandRow = raw().prepare('SELECT draft_json, published_json FROM broker_branding WHERE broker_id = ?').get(broker.id);
  const brand = JSON.parse((preview ? brandRow.draft_json : brandRow.published_json) || '{}');
  const plans = raw().prepare(`
    SELECT id, name, min_amount, max_amount, duration_months, currency, profit_method, profit_rate, fee_rate,
           payment_frequency, withdrawal_terms, risk_level, documentation, model_approved, featured,
           example_target, limits_set
    FROM investment_plans
    WHERE broker_id = ? AND status = 'published'
    ORDER BY duration_months ASC, name ASC
  `).all(broker.id);
  return { broker, brand, plans };
}

function saveDraft(brokerId, brand) {
  raw().prepare(`
    UPDATE broker_branding SET draft_json = ?, updated_at = ? WHERE broker_id = ?
  `).run(JSON.stringify(brand), now(), brokerId);
}

function publishBrand(brokerId) {
  const row = raw().prepare('SELECT draft_json FROM broker_branding WHERE broker_id = ?').get(brokerId);
  raw().prepare(`
    UPDATE broker_branding SET published_json = draft_json, updated_at = ? WHERE broker_id = ?
  `).run(now(), brokerId);
  return JSON.parse(row.draft_json || '{}');
}

function getPlan(planId) {
  return raw().prepare('SELECT * FROM investment_plans WHERE id = ?').get(planId);
}

function listPlans(brokerId) {
  return raw().prepare('SELECT * FROM investment_plans WHERE broker_id = ? ORDER BY min_amount').all(brokerId);
}

function quote(plan, amount) {
  const capital = Number(amount);
  if (!plan || plan.status !== 'published') return { ok: false, error: 'Plan is not available.' };
  if (!Number.isFinite(capital) || capital <= 0) return { ok: false, error: 'Enter an investment amount.' };
  if (plan.limits_set && (capital < plan.min_amount || capital > plan.max_amount)) {
    return { ok: false, error: `Amount must be between ${plan.min_amount} and ${plan.max_amount} ${plan.currency}.` };
  }
  const fees = roundMoney(capital * Number(plan.fee_rate || 0));
  if (plan.example_target != null && plan.example_target !== '') {
    const projectedProfit = roundMoney(Number(plan.example_target));
    return {
      ok: true,
      quoted: true,
      capital,
      currency: plan.currency,
      durationMonths: plan.duration_months,
      exampleTarget: projectedProfit,
      projectedProfit,
      fees,
      maturityValue: roundMoney(capital + projectedProfit - fees),
      potentialLoss: capital,
      message: plan.name + ' earns a target profit of $' + projectedProfit.toLocaleString('en-US') + ' over ' + plan.duration_months + ' months.',
    };
  }
  if (plan.model_approved && plan.profit_method === 'percent_of_capital' && plan.profit_rate != null) {
    const projectedProfit = roundMoney(capital * Number(plan.profit_rate));
    return {
      ok: true,
      quoted: true,
      capital,
      currency: plan.currency,
      durationMonths: plan.duration_months,
      exampleTarget: null,
      projectedProfit,
      fees,
      maturityValue: roundMoney(capital + projectedProfit - fees),
      potentialLoss: capital,
      message: plan.name + ' earns the plan return over ' + plan.duration_months + ' months.',
    };
  }
  return {
    ok: true,
    quoted: false,
    capital,
    currency: plan.currency,
    durationMonths: plan.duration_months,
    exampleTarget: null,
    projectedProfit: null,
    fees,
    maturityValue: null,
    potentialLoss: capital,
    message: 'Custom profit model.',
  };
}

function roundMoney(n) {
  return Math.round(Number(n) * 100) / 100;
}

function createInvestment(user, plan, amount) {
  const priced = quote(plan, amount);
  if (!priced.ok) return priced;
  if (plan.broker_id !== user.broker_id) return { ok: false, error: 'This plan belongs to another broker.' };
  const id = crypto.randomUUID();
  const created = now();
  raw().prepare(`
    INSERT INTO investments (
      id, broker_id, user_id, plan_id, amount, currency, projected_profit, fees, maturity_value, status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
  `).run(
    id,
    user.broker_id,
    user.id,
    plan.id,
    priced.capital,
    plan.currency,
    priced.projectedProfit,
    priced.fees || 0,
    priced.maturityValue,
    created
  );
  ledger({
    brokerId: user.broker_id,
    userId: user.id,
    investmentId: id,
    kind: 'investment_request',
    amount: priced.capital,
    currency: plan.currency,
    status: 'pending',
    reference: plan.id,
  });
  return { ok: true, investment: getInvestment(id), quote: priced };
}

function getInvestment(id) {
  return raw().prepare(`
    SELECT i.*, p.name AS plan_name, p.duration_months, p.risk_level
    FROM investments i JOIN investment_plans p ON p.id = i.plan_id
    WHERE i.id = ?
  `).get(id);
}

function listInvestments(brokerId, userId) {
  if (userId) {
    return raw().prepare(`
      SELECT i.*, p.name AS plan_name, p.duration_months
      FROM investments i JOIN investment_plans p ON p.id = i.plan_id
      WHERE i.broker_id = ? AND i.user_id = ?
      ORDER BY i.created_at DESC
    `).all(brokerId, userId);
  }
  return raw().prepare(`
    SELECT i.*, p.name AS plan_name, u.email AS customer_email
    FROM investments i
    JOIN investment_plans p ON p.id = i.plan_id
    JOIN users u ON u.id = i.user_id
    WHERE i.broker_id = ?
    ORDER BY i.created_at DESC
  `).all(brokerId);
}

function setInvestmentStatus(id, brokerId, status) {
  const row = raw().prepare('SELECT * FROM investments WHERE id = ? AND broker_id = ?').get(id, brokerId);
  if (!row) return null;
  const start = status === 'active' ? now() : row.start_at;
  let maturity = row.maturity_at;
  if (status === 'active' && row.plan_id) {
    const plan = getPlan(row.plan_id);
    if (plan && plan.duration_months) {
      const d = new Date();
      d.setMonth(d.getMonth() + Number(plan.duration_months));
      maturity = d.toISOString();
    }
  }
  raw().prepare(`
    UPDATE investments SET status = ?, start_at = ?, maturity_at = ? WHERE id = ? AND broker_id = ?
  `).run(status, start, maturity, id, brokerId);
  return getInvestment(id);
}

function ledger(entry) {
  raw().prepare(`
    INSERT INTO ledger_entries (id, broker_id, user_id, investment_id, kind, amount, currency, status, reference, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    crypto.randomUUID(),
    entry.brokerId,
    entry.userId || null,
    entry.investmentId || null,
    entry.kind,
    entry.amount,
    entry.currency,
    entry.status,
    entry.reference || '',
    now()
  );
}

function listLedger(brokerId, userId) {
  if (userId) {
    return raw().prepare('SELECT * FROM ledger_entries WHERE broker_id = ? AND user_id = ? ORDER BY created_at DESC').all(brokerId, userId);
  }
  return raw().prepare('SELECT * FROM ledger_entries WHERE broker_id = ? ORDER BY created_at DESC').all(brokerId);
}

function audit(entry) {
  raw().prepare(`
    INSERT INTO tenant_audit (id, broker_id, actor_id, actor_email, action, reason, detail_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    crypto.randomUUID(),
    entry.brokerId || null,
    entry.actorId || null,
    entry.actorEmail || null,
    entry.action,
    entry.reason || '',
    JSON.stringify(entry.detail || {}),
    now()
  );
}

function listAudit(brokerId) {
  if (brokerId) {
    return raw().prepare('SELECT * FROM tenant_audit WHERE broker_id = ? ORDER BY created_at DESC LIMIT 200').all(brokerId);
  }
  return raw().prepare('SELECT * FROM tenant_audit ORDER BY created_at DESC LIMIT 200').all();
}

function createBroker(input) {
  const slug = String(input.slug || '').trim().toLowerCase().replace(/[^a-z0-9-]/g, '');
  const name = String(input.name || '').trim();
  if (!slug || !name) return { ok: false, error: 'Broker name and slug are required.' };
  if (findBrokerBySlug(slug)) return { ok: false, error: 'That broker address is already taken.' };
  const id = crypto.randomUUID();
  insertBroker({ id, slug, name, status: 'pending', isDemo: 0, host: input.host || '', supportEmail: input.supportEmail || '' });
  return { ok: true, broker: findBrokerById(id) };
}

function setBrokerStatus(id, status) {
  raw().prepare('UPDATE brokers SET status = ? WHERE id = ?').run(status, id);
  return findBrokerById(id);
}

function upsertPlan(brokerId, input) {
  const id = input.id || crypto.randomUUID();
  const existing = input.id ? getPlan(input.id) : null;
  if (existing && existing.broker_id !== brokerId) return { ok: false, error: 'Plan belongs to another broker.' };
  const approved = input.modelApproved ? 1 : 0;
  if (existing) {
    raw().prepare(`
      UPDATE investment_plans SET
        name = ?, min_amount = ?, max_amount = ?, duration_months = ?, currency = ?,
        profit_method = ?, profit_rate = ?, fee_rate = ?, payment_frequency = ?,
        withdrawal_terms = ?, risk_level = ?, documentation = ?, model_approved = ?,
        featured = ?, status = ?
      WHERE id = ? AND broker_id = ?
    `).run(
      input.name, input.minAmount, input.maxAmount, input.durationMonths || null, input.currency || 'USD',
      input.profitMethod || null, input.profitRate == null ? null : Number(input.profitRate), Number(input.feeRate || 0),
      input.paymentFrequency || null, input.withdrawalTerms || '', input.riskLevel || 'medium', input.documentation || '',
      approved, input.featured ? 1 : 0, input.status || 'draft', id, brokerId
    );
  } else {
    raw().prepare(`
      INSERT INTO investment_plans (
        id, broker_id, name, min_amount, max_amount, duration_months, currency, profit_method, profit_rate, fee_rate,
        payment_frequency, withdrawal_terms, risk_level, documentation, model_approved, featured, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id, brokerId, input.name, input.minAmount, input.maxAmount, input.durationMonths || null, input.currency || 'USD',
      input.profitMethod || null, input.profitRate == null ? null : Number(input.profitRate), Number(input.feeRate || 0),
      input.paymentFrequency || null, input.withdrawalTerms || '', input.riskLevel || 'medium', input.documentation || '',
      approved, input.featured ? 1 : 0, input.status || 'draft', now()
    );
  }
  return { ok: true, plan: getPlan(id) };
}

function customers(brokerId) {
  return raw().prepare(`
    SELECT id, email, full_name, status, kyc_status, created_at
    FROM users WHERE broker_id = ? AND role = 'user'
    ORDER BY created_at DESC
  `).all(brokerId);
}

function confirmedStatus(status) {
  return ['active', 'matured', 'under_review', 'withdrawal_processing', 'completed'].indexOf(status) !== -1;
}

function overview(brokerId, userId) {
  const rows = listInvestments(brokerId, userId);
  const confirmed = rows.filter((r) => confirmedStatus(r.status));
  const pending = rows.filter((r) => r.status === 'pending');
  const sum = (list, key) => list.reduce((n, r) => n + Number(r[key] || 0), 0);
  return {
    investedCapital: sum(confirmed, 'amount'),
    pendingInvested: sum(pending, 'amount'),
    projectedProfits: confirmed.filter((r) => r.projected_profit != null && r.status !== 'completed').reduce((n, r) => n + Number(r.projected_profit), 0),
    pendingProfits: pending.filter((r) => r.projected_profit != null).reduce((n, r) => n + Number(r.projected_profit), 0),
    realizedProfits: rows.filter((r) => r.status === 'completed' && r.projected_profit != null).reduce((n, r) => n + Number(r.projected_profit), 0),
    active: rows.filter((r) => r.status === 'active').length,
    pending: pending.length,
    matured: rows.filter((r) => r.status === 'matured').length,
    investments: rows,
  };
}

function activateFundedInvestments(userId) {
  const user = raw().prepare('SELECT id, broker_id FROM users WHERE id = ?').get(userId);
  if (!user) return [];
  const brokerId = user.broker_id || ZEN_ID;
  const pending = listInvestments(brokerId, userId)
    .filter((row) => row.status === 'pending')
    .sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
  const activated = [];
  pending.forEach((row) => {
    const wallet = db.wallets.findByUser(userId);
    const amount = Number(row.amount) || 0;
    if (!wallet || amount <= 0 || Number(wallet.balance) < amount) return;
    db.wallets.debitBalance(userId, amount);
    const investment = setInvestmentStatus(row.id, brokerId, 'active');
    ledger({
      brokerId,
      userId,
      investmentId: row.id,
      kind: 'investment_activate',
      amount,
      currency: row.currency || 'USD',
      status: 'completed',
      reference: row.plan_id,
    });
    if (investment) activated.push(investment);
  });
  return activated;
}

module.exports = {
  ZEN_ID,
  init,
  findBrokerBySlug,
  findBrokerById,
  listBrokers,
  publicBroker,
  saveDraft,
  publishBrand,
  getPlan,
  listPlans,
  quote,
  createInvestment,
  listInvestments,
  setInvestmentStatus,
  listLedger,
  audit,
  listAudit,
  createBroker,
  setBrokerStatus,
  upsertPlan,
  customers,
  overview,
  activateFundedInvestments,
};

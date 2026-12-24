/* ════════════════════════════════════════════════════════════
   routes/admin.js — Admin Management Routes
   ZEN ASSETS Backend

   All routes require admin role.

   GET    /api/admin/users          — List users (paginated, searchable)
   POST   /api/admin/users          — Create user (admin-created, skips OTP)
   GET    /api/admin/users/:id      — Get user details
   PATCH  /api/admin/users/:id      — Update user (status, tier, KYC, balance)
   DELETE /api/admin/users/:id      — Delete user
   POST   /api/admin/users/:id/credit   — Credit balance
   POST   /api/admin/users/:id/debit    — Debit balance
   GET    /api/admin/withdrawals    — Pending withdrawals
   POST   /api/admin/withdrawals/:id/approve  — Approve withdrawal
   POST   /api/admin/withdrawals/:id/reject   — Reject withdrawal
   GET    /api/admin/stats          — Platform statistics
   GET    /api/admin/audit          — Audit log
════════════════════════════════════════════════════════════ */

const express = require('express');
const router  = express.Router();
const bcrypt  = require('bcryptjs');
const db      = require('../db/database');
const { authenticate, requireAdmin } = require('../middleware/auth');
const email   = require('../services/email');
const store   = require('../services/tenant-store');
const {
  VALID_TIERS, VALID_STATUSES, VALID_KYC,
  isValidEmail, validatePassword,
} = require('../utils/validators');
const {
  mergeSettings, normalizeCopyTrade, attachSettingsToUser,
} = require('../utils/user-settings');

// All admin routes require authentication + admin role
router.use(authenticate, requireAdmin);

// ── List Users ──────────────────────────────────────────────
router.get('/users', (req, res) => {
  const { page = 1, limit = 20, search = '', status = '', tier = '' } = req.query;
  const result = db.users.list({
    page: parseInt(page), limit: parseInt(limit), search, status, tier,
  });
  result.users = result.users.map(attachSettingsToUser);
  res.json(result);
});

// ── Get User Details ────────────────────────────────────────
router.get('/users/:id', (req, res) => {
  const user = db.users.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const wallet = db.wallets.findByUser(req.params.id);
  const tradeStats = db.trades.stats(req.params.id);
  const recentTx = db.transactions.listByUser(req.params.id, { limit: 10 });
  const recentTrades = db.trades.listByUser(req.params.id, { limit: 10 });

  res.json({
    user: attachSettingsToUser(user),
    wallet: wallet || {},
    trading: tradeStats || {},
    recentTransactions: recentTx.transactions,
    recentTrades: recentTrades.trades,
  });
});

// ── Admin Create User ───────────────────────────────────────
router.post('/users', async (req, res) => {
  try {
    const {
      email: rawEmail,
      fullName,
      password,
      pin,
      tier = 'gold',
      status = 'active',
      kycStatus = 'none',
      depositAmount = 0,
      copyTrade,
    } = req.body;

    if (!rawEmail || !fullName || !password) {
      return res.status(400).json({ error: 'Email, full name, and password are required' });
    }
    if (!pin || !/^\d{4}$/.test(String(pin))) {
      return res.status(400).json({ error: 'A 4-digit PIN is required (same as public registration)' });
    }

    const userEmail = rawEmail.toLowerCase().trim();
    if (!isValidEmail(userEmail)) {
      return res.status(400).json({ error: 'Please enter a valid email address' });
    }

    const pwdCheck = validatePassword(password);
    if (!pwdCheck.ok) {
      return res.status(400).json({ error: pwdCheck.error });
    }

    const tierNorm = String(tier).toLowerCase();
    if (!VALID_TIERS.includes(tierNorm)) {
      return res.status(400).json({ error: `Invalid tier. Use: ${VALID_TIERS.join(', ')}` });
    }

    const statusNorm = String(status).toLowerCase();
    if (!VALID_STATUSES.includes(statusNorm)) {
      return res.status(400).json({ error: `Invalid status. Use: ${VALID_STATUSES.join(', ')}` });
    }

    const kycNorm = String(kycStatus).toLowerCase();
    if (!VALID_KYC.includes(kycNorm)) {
      return res.status(400).json({ error: `Invalid KYC status. Use: ${VALID_KYC.join(', ')}` });
    }

    const existing = await Promise.resolve(db.users.findByEmail(userEmail));
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    let userId;
    try {
      userId = await Promise.resolve(db.users.create({
        email: userEmail,
        passwordHash,
        fullName: String(fullName).trim(),
        tier: tierNorm,
      }));
    } catch (createErr) {
      const msg = String((createErr && createErr.message) || '');
      if (createErr && (createErr.code === '23505' || createErr.code === 'SQLITE_CONSTRAINT_UNIQUE' || /UNIQUE/i.test(msg))) {
        return res.status(409).json({ error: 'An account with this email already exists' });
      }
      throw createErr;
    }

    const pinHash = await bcrypt.hash(String(pin), 10);
    await Promise.resolve(db.users.setPin(userId, pinHash));

    await Promise.resolve(db.users.updateStatus(userId, statusNorm));
    if (kycNorm !== 'none') {
      await Promise.resolve(db.users.updateKYC(userId, kycNorm));
    }
    await Promise.resolve(db.users.markVerified(userId));

    const initialSettings = mergeSettings('{}', { copyTrade });
    await Promise.resolve(db.users.updateSettings(userId, initialSettings));

    // Create wallet with initial deposit
    const dep = parseFloat(depositAmount) || 0;
    await Promise.resolve(db.wallets.create(userId, dep));

    if (dep > 0) {
      db.transactions.create({
        userId, type: 'admin_credit', amount: dep, status: 'completed',
        method: 'admin', balanceBefore: 0, balanceAfter: dep,
        notes: `Admin-created account funded by ${req.user.email}`,
      });
    }

    db.audit.log(req.user.id, 'admin.user_created', {
      targetUser: userId, email: userEmail, tier: tierNorm, status: statusNorm,
      kycStatus: kycNorm, depositAmount: dep,
    }, 'info', req.ip);

    const created = await Promise.resolve(db.users.findById(userId));
    const wallet = await Promise.resolve(db.wallets.findByUser(userId));

    if (created) {
      email.sendWelcome(created).catch(err => console.error('[ADMIN] Welcome email failed:', err.message));
    }

    const userOut = attachSettingsToUser(created);
    res.status(201).json({
      success: true,
      user: {
        id: userOut.id,
        email: userOut.email,
        fullName: userOut.full_name,
        role: userOut.role,
        tier: userOut.tier,
        status: userOut.status,
        kycStatus: userOut.kyc_status,
        createdAt: userOut.created_at,
        copyTrade: userOut.copyTrade,
      },
      wallet,
    });
  } catch (err) {
    const msg = String((err && err.message) || '');
    if (err && (err.code === '23505' || err.code === 'SQLITE_CONSTRAINT_UNIQUE' || /UNIQUE/i.test(msg))) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    console.error('Admin create user error:', err);
    res.status(500).json({ error: 'Failed to create user' });
  }
});

// ── Update User (status, tier, KYC, balance) ────────────────
router.patch('/users/:id', (req, res) => {
  const user = db.users.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const {
    status, tier, kycStatus, balance, depositAmount, fullName,
    copyTrade, tradingPaused, profitPaused,
  } = req.body;
  const changes = [];

  if (copyTrade != null || tradingPaused != null || profitPaused != null) {
    const merged = mergeSettings(user.settings_json, {
      copyTrade,
      tradingPaused,
      profitPaused,
    });
    db.users.updateSettings(req.params.id, merged);
    if (copyTrade != null) {
      const ct = normalizeCopyTrade(copyTrade);
      const state = ct.activated && ct.feePaid ? 'LIVE' : ct.feePaid ? 'pending' : 'assigned';
      changes.push(`copy → ${ct.mode} @ ${ct.percent}% [${state}]`);
    }
    if (tradingPaused != null) changes.push(`tradingPaused → ${!!tradingPaused}`);
    if (profitPaused != null) changes.push(`profitPaused → ${!!profitPaused}`);
  }

  if (fullName && String(fullName).trim()) {
    db.users.updateFullName(req.params.id, fullName);
    changes.push(`name → ${String(fullName).trim()}`);
  }

  if (status && VALID_STATUSES.includes(status)) {
    db.users.updateStatus(req.params.id, status);
    changes.push(`status → ${status}`);
  }
  if (tier && VALID_TIERS.includes(tier)) {
    db.users.updateTier(req.params.id, tier);
    changes.push(`tier → ${tier}`);
  }
  if (kycStatus && VALID_KYC.includes(kycStatus) && kycStatus !== 'none') {
    db.users.updateKYC(req.params.id, kycStatus);
    changes.push(`KYC → ${kycStatus}`);
  }

  // Handle balance/deposit updates from admin funding
  const fundAmount = parseFloat(balance) || parseFloat(depositAmount) || 0;
  if (fundAmount > 0) {
    try {
      let wallet = db.wallets.findByUser(req.params.id);
      if (!wallet) {
        db.wallets.create(req.params.id, fundAmount);
        changes.push(`wallet created: $${fundAmount}`);
      } else if (wallet.balance !== fundAmount) {
        db.wallets.setBalance(req.params.id, fundAmount);
        changes.push(`balance → $${fundAmount}`);
      }
    } catch (e) {
      console.warn('Wallet update:', e.message);
    }
  }

  if (changes.length > 0) {
    db.audit.log(req.user.id, 'admin.user_updated', {
      targetUser: req.params.id,
      changes: changes.join(', '),
    }, 'info', req.ip);
  }

  const updated = attachSettingsToUser(db.users.findById(req.params.id));
  const wallet = db.wallets.findByUser(req.params.id);
  res.json({
    success: true,
    user: updated,
    wallet,
    changes,
    copyTrade: updated?.copyTrade,
  });
});

// ── Delete User ─────────────────────────────────────────────
router.delete('/users/:id', (req, res) => {
  const user = db.users.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  db.audit.log(req.user.id, 'admin.user_deleted', {
    targetUser: req.params.id,
    email: user.email,
  }, 'critical', req.ip);

  db.users.delete(req.params.id);
  res.json({ success: true, message: `User ${user.email} deleted` });
});

// ── Credit Balance ──────────────────────────────────────────
router.post('/users/:id/credit', (req, res) => {
  try {
    const { amount, notes = '' } = req.body;
    if (!amount || amount <= 0) {
      return res.status(400).json({ error: 'Amount must be greater than 0' });
    }

    const user = db.users.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { before, after } = db.wallets.addDeposit(req.params.id, amount);

    db.transactions.create({
      userId: req.params.id,
      type: 'admin_credit',
      amount,
      status: 'completed',
      method: 'admin',
      balanceBefore: before,
      balanceAfter: after,
      notes: notes || `Admin credit by ${req.user.email}`,
    });

    db.audit.log(req.user.id, 'admin.balance_credit', {
      targetUser: req.params.id,
      amount,
      before,
      after,
      notes,
    }, 'warn', req.ip);

    res.json({ success: true, balance: after, credited: amount });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ── Debit Balance ───────────────────────────────────────────
router.post('/users/:id/debit', (req, res) => {
  try {
    const { amount, notes = '' } = req.body;
    if (!amount || amount <= 0) {
      return res.status(400).json({ error: 'Amount must be greater than 0' });
    }

    const user = db.users.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { before, after } = db.wallets.debitBalance(req.params.id, amount);

    db.transactions.create({
      userId: req.params.id,
      type: 'admin_debit',
      amount: -amount,
      status: 'completed',
      method: 'admin',
      balanceBefore: before,
      balanceAfter: after,
      notes: notes || `Admin debit by ${req.user.email}`,
    });

    db.audit.log(req.user.id, 'admin.balance_debit', {
      targetUser: req.params.id,
      amount,
      before,
      after,
      notes,
    }, 'warn', req.ip);

    res.json({ success: true, balance: after, debited: amount });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ── Pending Deposits ────────────────────────────────────────
router.get('/deposits', (req, res) => {
  const pending = db.transactions.listPending('deposit');
  res.json({ deposits: pending });
});

router.post('/deposits/:id/approve', (req, res) => {
  try {
    const tx = db.transactions.findById(req.params.id);
    if (!tx) return res.status(404).json({ error: 'Transaction not found' });
    if (tx.type !== 'deposit') return res.status(400).json({ error: 'Not a deposit' });
    if (tx.status !== 'pending') return res.status(400).json({ error: `Cannot approve: status is ${tx.status}` });

    const amount = Math.abs(parseFloat(tx.amount) || 0);
    const { before, after } = db.wallets.addDeposit(tx.user_id, amount);

    db.transactions.updateStatus(req.params.id, 'completed', req.user.id);
    db.raw().prepare('UPDATE transactions SET balance_before = ?, balance_after = ? WHERE id = ?')
      .run(before, after, req.params.id);

    let activated = [];
    try {
      activated = store.activateFundedInvestments(tx.user_id) || [];
    } catch (activateErr) {
      console.error('[ADMIN] Investment activation after deposit failed:', activateErr.message);
    }
    const wallet = db.wallets.findByUser(tx.user_id);

    db.audit.log(req.user.id, 'admin.deposit_approved', {
      txId: req.params.id, userId: tx.user_id, amount, activated: activated.map((row) => row.id),
    }, 'info', req.ip);

    const user = db.users.findById(tx.user_id);
    if (user) email.sendDepositConfirm(user, amount, tx.method || 'manual').catch(() => {});

    res.json({
      success: true,
      message: activated.length
        ? 'Deposit approved. The matching investment is active and earning has started.'
        : 'Deposit approved and credited',
      balance: wallet ? wallet.balance : after,
      activated: activated.length,
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/deposits/:id/reject', (req, res) => {
  const { reason = '' } = req.body;
  const tx = db.transactions.findById(req.params.id);
  if (!tx) return res.status(404).json({ error: 'Transaction not found' });
  if (tx.type !== 'deposit') return res.status(400).json({ error: 'Not a deposit' });
  if (tx.status !== 'pending') return res.status(400).json({ error: `Cannot reject: status is ${tx.status}` });

  db.transactions.updateStatus(req.params.id, 'rejected', req.user.id);
  db.raw().prepare('UPDATE transactions SET notes = COALESCE(notes, \'\') || ? WHERE id = ?')
    .run(` | Rejected: ${reason}`, req.params.id);

  db.audit.log(req.user.id, 'admin.deposit_rejected', {
    txId: req.params.id, userId: tx.user_id, reason,
  }, 'warn', req.ip);

  res.json({ success: true, message: 'Deposit rejected' });
});

// ── Pending Withdrawals ─────────────────────────────────────
router.get('/withdrawals', (req, res) => {
  const pending = db.transactions.listPending('withdrawal');
  res.json({ withdrawals: pending });
});

// ── Approve Withdrawal ──────────────────────────────────────
router.post('/withdrawals/:id/approve', (req, res) => {
  try {
    const tx = db.transactions.findById(req.params.id);
    if (!tx) return res.status(404).json({ error: 'Transaction not found' });
    if (tx.type !== 'withdrawal') return res.status(400).json({ error: 'Not a withdrawal' });
    if (tx.status !== 'pending') return res.status(400).json({ error: `Cannot approve: status is ${tx.status}` });

    // Funds were reserved when user submitted withdrawal — finalize only
    const wallet = db.wallets.findByUser(tx.user_id);
    const amount = Math.abs(tx.amount);

    db.transactions.updateStatus(req.params.id, 'completed', req.user.id);
    db.wallets.recordWithdrawalCompleted(tx.user_id, amount);

    if (wallet) {
      db.raw().prepare('UPDATE transactions SET balance_before = ?, balance_after = ? WHERE id = ?')
        .run(wallet.balance + amount, wallet.balance, req.params.id);
    }

    db.audit.log(req.user.id, 'admin.withdrawal_approved', {
      txId: req.params.id,
      userId: tx.user_id,
      amount: tx.amount,
    }, 'warn', req.ip);

    // Notify user
    const user = db.users.findById(tx.user_id);
    if (user) email.sendWithdrawalUpdate(user, Math.abs(tx.amount), 'completed').catch(() => {});

    res.json({ success: true, message: 'Withdrawal approved and processed' });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ── Reject Withdrawal ───────────────────────────────────────
router.post('/withdrawals/:id/reject', (req, res) => {
  const { reason = '' } = req.body;
  const tx = db.transactions.findById(req.params.id);
  if (!tx) return res.status(404).json({ error: 'Transaction not found' });
  if (tx.type !== 'withdrawal') return res.status(400).json({ error: 'Not a withdrawal' });
  if (tx.status !== 'pending') return res.status(400).json({ error: `Cannot reject: status is ${tx.status}` });

  db.transactions.updateStatus(req.params.id, 'rejected', req.user.id);

  // Refund reserved funds
  try {
    const refund = Math.abs(tx.amount);
    const { before, after } = db.wallets.creditBalance(tx.user_id, refund);
    db.raw().prepare('UPDATE transactions SET balance_after = ?, notes = COALESCE(notes, \'\') || ? WHERE id = ?')
      .run(after, ` | Rejected: ${reason}`, req.params.id);
    console.log(`[ADMIN] Withdrawal rejected — refunded $${refund} to ${tx.user_id} (${before} → ${after})`);
  } catch (e) {
    console.error('[ADMIN] Withdrawal refund failed:', e.message);
  }

  db.audit.log(req.user.id, 'admin.withdrawal_rejected', {
    txId: req.params.id,
    userId: tx.user_id,
    amount: tx.amount,
    reason,
  }, 'warn', req.ip);

  // Notify user
  const rejUser = db.users.findById(tx.user_id);
  if (rejUser) email.sendWithdrawalUpdate(rejUser, Math.abs(tx.amount), 'rejected', reason).catch(() => {});

  res.json({ success: true, message: 'Withdrawal rejected' });
});

// ── Platform config ─────────────────────────────────────────
router.get('/config', (req, res) => {
  res.json({ config: db.platformSettings.get() });
});

router.patch('/config', (req, res) => {
  const allowed = ['registration', 'trading', 'autoTrader', 'withdrawals', 'maintenance'];
  const patch = {};
  allowed.forEach((k) => {
    if (typeof req.body[k] === 'boolean') patch[k] = req.body[k];
  });
  const config = db.platformSettings.set(patch);
  db.audit.log(req.user.id, 'admin.config_updated', { patch }, 'info', req.ip);
  res.json({ success: true, config });
});

// ── Broadcasts ──────────────────────────────────────────────
router.get('/broadcasts', (req, res) => {
  res.json(db.broadcasts.list({ page: parseInt(req.query.page, 10) || 1, limit: 20 }));
});

router.post('/broadcasts', (req, res) => {
  const { subject, message, recipients = [] } = req.body;
  if (!subject || !message) return res.status(400).json({ error: 'subject and message required' });
  db.broadcasts.create(req.user.id, subject, message, recipients);
  db.audit.log(req.user.id, 'admin.broadcast_sent', { subject, count: recipients.length }, 'info', req.ip);
  res.json({ success: true, message: 'Broadcast queued' });
});

// ── Platform Statistics ─────────────────────────────────────
router.get('/stats', (req, res) => {
  const userCount = db.users.count();
  const txStats = db.transactions.stats();

  // Total platform balance
  const totalBalance = db.raw().prepare(
    'SELECT SUM(balance) as total FROM wallets'
  ).get();

  // Users by tier
  const tierBreakdown = db.raw().prepare(`
    SELECT tier, COUNT(*) as count FROM users WHERE role != 'admin' GROUP BY tier
  `).all();

  // Users by status
  const statusBreakdown = db.raw().prepare(`
    SELECT status, COUNT(*) as count FROM users WHERE role != 'admin' GROUP BY status
  `).all();

  // Recent signups (last 7 days)
  const recentSignups = db.raw().prepare(`
    SELECT COUNT(*) as count FROM users
    WHERE created_at >= datetime('now', '-7 days') AND role != 'admin'
  `).get();

  res.json({
    users: {
      total: userCount,
      recentSignups: recentSignups.count,
      byTier: tierBreakdown,
      byStatus: statusBreakdown,
    },
    financial: {
      totalPlatformBalance: totalBalance.total || 0,
      ...txStats,
    },
  });
});

// ── Admin resend email verification ─────────────────────────
router.post('/users/:id/resend-verification', async (req, res) => {
  try {
    const otpService = require('../services/otp');
    const user = db.users.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.email_verified) return res.status(400).json({ error: 'Email already verified' });

    const code = otpService.generate();
    db.otpCodes.create(user.id, code, 'email_verify', 15);
    const result = await email.sendEmailVerification(user, code);
    if (!result.ok) {
      return res.status(503).json({ error: result.error || 'Failed to send verification email' });
    }

    db.audit.log(req.user.id, 'admin.verification_resent', {
      targetUser: user.id, email: user.email, messageId: result.id,
    }, 'info', req.ip);

    res.json({ success: true, message: `Verification email sent to ${user.email}` });
  } catch (err) {
    console.error('Admin resend verification error:', err);
    res.status(500).json({ error: 'Failed to resend verification email' });
  }
});

// ── Admin manually verify email ─────────────────────────────
router.post('/users/:id/verify-email', async (req, res) => {
  try {
    const user = await Promise.resolve(db.users.findById(req.params.id));
    if (!user) return res.status(404).json({ error: 'User not found' });

    await Promise.resolve(db.users.markVerified(user.id));
    db.audit.log(req.user.id, 'admin.email_verified', { targetUser: user.id, email: user.email }, 'info', req.ip);
    res.json({ success: true, message: `Email marked verified for ${user.email}` });
  } catch (err) {
    console.error('Admin verify email error:', err);
    res.status(500).json({ error: 'Failed to verify email' });
  }
});

// ── Admin Set/Reset User PIN ────────────────────────────────
router.post('/users/:id/set-pin', async (req, res) => {
  try {
    const { pin } = req.body;
    if (!pin || !/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'PIN must be exactly 4 digits' });

    const user = db.users.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const pinHash = await bcrypt.hash(pin, 10);
    db.users.setPin(req.params.id, pinHash);

    db.audit.log(req.user.id, 'admin.user_pin_set', {
      targetUser: req.params.id,
      email: user.email,
    }, 'info', req.ip);

    res.json({ success: true, message: `PIN set for ${user.email}` });
  } catch (err) {
    console.error('Admin set PIN error:', err);
    res.status(500).json({ error: 'Failed to set PIN' });
  }
});

// ── Admin Reset Password ────────────────────────────────────
router.post('/users/:id/reset-password', async (req, res) => {
  try {
    const { password } = req.body;
    if (!password || password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }

    const user = await Promise.resolve(db.users.findById(req.params.id));
    if (!user) return res.status(404).json({ error: 'User not found' });

    const passwordHash = await bcrypt.hash(password, 12);
    await Promise.resolve(db.users.setPasswordHash(req.params.id, passwordHash));

    db.audit.log(req.user.id, 'admin.user_password_reset', {
      targetUser: req.params.id,
      email: user.email,
    }, 'warn', req.ip);

    res.json({ success: true, message: `Password reset for ${user.email}` });
  } catch (err) {
    console.error('Admin password reset error:', err);
    res.status(500).json({ error: 'Failed to reset password' });
  }
});

// ── Send transactional email (server-side only — no Vercel secret in browser) ──
router.post('/notify-email', async (req, res) => {
  try {
    const { type, email: rawEmail, amount, method, status, reason, earnings } = req.body;
    const email = (rawEmail || '').toLowerCase();
    const user = await Promise.resolve(db.users.findByEmail(email));
    if (!user) return res.status(404).json({ error: 'User not found' });

    switch (type) {
      case 'deposit':
        await email.sendDepositConfirm(user, parseFloat(amount) || 0, method || 'Admin credit');
        break;
      case 'withdrawal':
        await email.sendWithdrawalUpdate(user, parseFloat(amount) || 0, status || 'pending', reason || method || '');
        break;
      case 'welcome':
        await email.sendWelcome(user);
        break;
      case 'weekly-report':
        await email.sendEarningsCredit(user, parseFloat(earnings) || 0);
        break;
      default:
        return res.status(400).json({ error: 'Unknown notification type' });
    }

    db.audit.log(req.user.id, 'admin.email_sent', { type, email }, 'info', req.ip);
    res.json({ success: true });
  } catch (err) {
    console.error('Admin notify-email error:', err);
    res.status(500).json({ error: 'Failed to send email' });
  }
});

// ── Audit Log ───────────────────────────────────────────────
router.get('/audit', (req, res) => {
  const { page = 1, limit = 50, userId = '', severity = '' } = req.query;
  const result = db.audit.list({
    page: parseInt(page), limit: parseInt(limit), userId, severity,
  });
  res.json(result);
});

module.exports = router;

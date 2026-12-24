 /* ════════════════════════════════════════════════════════════
   routes/auth.js — Authentication Routes
   ZEN ASSETS Backend

   POST /api/auth/register   — Create account
   POST /api/auth/login      — Login
   GET  /api/auth/me         — Current user + wallet
   POST /api/auth/logout     — Revoke session
   POST /api/auth/change-password — Change password
════════════════════════════════════════════════════════════ */

const express    = require('express');
const bcrypt     = require('bcryptjs');
const router     = express.Router();
const db         = require('../db/database');
const { authenticate, issueAuthCredentials } = require('../middleware/auth');
const emailService = require('../services/email');
const otpService = require('../services/otp');
const { emailsDisabled } = require('../config/email-config');
const { attachSettingsToUser } = require('../utils/user-settings');
const { resolvePlan } = require('../utils/plan-catalog');

function wantsRemember(value) {
  return value === true || value === 'true' || value === 1 || value === '1';
}

async function sendLoginChallenge(user, req) {
  const code = otpService.generate();
  await Promise.resolve(db.otpCodes.create(user.id, code, 'login_otp', 10));
  const device = String((req.body && req.body.deviceName) || req.get('user-agent') || 'This browser').slice(0, 180);
  const sent = await emailService.sendLoginOTP(user, code, req.ip || 'Unavailable', device);
  return sent;
}

async function notifyKeptSession(user, req) {
  if (!wantsRemember(req.body && req.body.rememberMe)) return;
  const device = String((req.body && req.body.deviceName) || req.get('user-agent') || 'This browser').slice(0, 180);
  try {
    const result = await emailService.sendSessionSignIn(user, {
      ip: req.ip || 'Unavailable',
      device,
      time: new Date().toUTCString(),
      remembered: true,
    });
    if (!result.ok) {
      console.warn(`[AUTH/LOGIN] Sign-in notice not delivered for ${user.email}: ${result.error || result.driver}`);
    }
  } catch (err) {
    console.warn(`[AUTH/LOGIN] Sign-in notice failed for ${user.email}: ${err.message}`);
  }
}

function isUniqueConflict(err) {
  const msg = String((err && err.message) || '');
  return !!(err && (err.code === '23505' || err.code === 'SQLITE_CONSTRAINT_UNIQUE' || /UNIQUE/i.test(msg)));
}

async function findUserByEmail(email) {
  return Promise.resolve(db.users.findByEmail(email));
}

function clientUser(row) {
  const u = attachSettingsToUser(row);
  const plan = resolvePlan(u.settings && u.settings.planId);
  return {
    id: u.id,
    email: u.email,
    fullName: u.full_name,
    role: u.role,
    tier: u.tier,
    planId: plan ? plan.id : null,
    planName: plan ? plan.name : null,
    status: u.status,
    kycStatus: u.kyc_status,
    copyTrade: u.copyTrade,
    tradingPaused: u.tradingPaused,
    profitPaused: u.profitPaused,
  };
}

// ── Email Format Validator (real-world domains only) ────────
function isValidEmail(addr) {
  if (!addr || typeof addr !== 'string') return false;
  const trimmed = addr.trim().toLowerCase();
  // Must have local@domain.tld, domain at least 2 parts, TLD at least 2 chars
  if (!/^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/.test(trimmed)) return false;
  // Block obviously fake domains
  const domain = trimmed.split('@')[1];
  if (['test.com','example.com','localhost','temp.com','fake.com'].includes(domain)) return false;
  return true;
}

// ── Password Strength Validator ─────────────────────────────
function validatePassword(pwd) {
  const minLength = parseInt(process.env.MIN_PASSWORD_LENGTH || 8, 10);
  const requireUpper = process.env.REQUIRE_UPPERCASE === 'true';
  const requireLower = process.env.REQUIRE_LOWERCASE === 'true';
  const requireNum = process.env.REQUIRE_NUMBERS === 'true';
  const requireSpecial = process.env.REQUIRE_SPECIAL_CHARS === 'true';

  if (pwd.length < minLength) {
    return { ok: false, error: `Password must be at least ${minLength} characters` };
  }
  if (requireUpper && !/[A-Z]/.test(pwd)) {
    return { ok: false, error: 'Password must contain uppercase letters (A-Z)' };
  }
  if (requireLower && !/[a-z]/.test(pwd)) {
    return { ok: false, error: 'Password must contain lowercase letters (a-z)' };
  }
  if (requireNum && !/[0-9]/.test(pwd)) {
    return { ok: false, error: 'Password must contain numbers (0-9)' };
  }
  if (requireSpecial && !/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(pwd)) {
    return { ok: false, error: 'Password must contain special characters (!@#$%^&*)' };
  }
  return { ok: true };
}


const { assertRegistrationAllowed } = require('../utils/user-controls');

// ── Register ────────────────────────────────────────────────
router.post('/register', async (req, res) => {
  try {
    assertRegistrationAllowed();
    const { email: rawEmail, password, fullName, tier = 'gold', pin } = req.body;
    const depositAmount = 0; // Public registration cannot self-fund — use deposits or admin
    const email = (rawEmail || '').trim().toLowerCase();

    // Validation
    if (!email || !password || !fullName) {
      return res.status(400).json({ error: 'Email, password, and full name are required' });
    }

    // PIN validation (required, exactly 4 digits)
    if (!pin || !/^\d{4}$/.test(pin)) {
      return res.status(400).json({ error: 'A 4-digit PIN is required for quick login' });
    }

    // Strict password validation
    const pwdCheck = validatePassword(password);
    if (!pwdCheck.ok) {
      return res.status(400).json({ error: pwdCheck.error });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Please enter a valid, real email address (e.g. name@gmail.com)' });
    }

    const { VALID_TIERS } = require('../utils/validators');
    const chosen = resolvePlan(req.body.planId);
    const tierNorm = chosen ? chosen.tier : String(tier).toLowerCase();
    if (!VALID_TIERS.includes(tierNorm)) {
      return res.status(400).json({ error: `Invalid tier. Choose: ${VALID_TIERS.join(', ')}` });
    }

    const existing = await findUserByEmail(email);
    if (existing && existing.email_verified) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const pinHash = await bcrypt.hash(pin, 10);
    let userId;
    let createdNow = false;

    if (existing && !existing.email_verified) {
      userId = existing.id;
      await Promise.resolve(db.users.updateCredentials(userId, {
        passwordHash,
        fullName,
        tier: tierNorm,
      }));
      await Promise.resolve(db.users.setPin(userId, pinHash));
      const tenant = require('../services/tenant-store');
      const broker = tenant.findBrokerBySlug((req.body && req.body.broker) || 'zen-assets') || tenant.findBrokerById(tenant.ZEN_ID);
      if (broker) await Promise.resolve(db.users.setBroker(userId, broker.id));
      if (chosen) {
        const settings = await Promise.resolve(db.users.getSettings(userId));
        settings.planId = chosen.id;
        await Promise.resolve(db.users.updateSettings(userId, settings));
      }
      if (!(await Promise.resolve(db.wallets.findByUser(userId)))) {
        await Promise.resolve(db.wallets.create(userId, 0));
      }
    } else {
      try {
        userId = await Promise.resolve(db.users.create({ email, passwordHash, fullName, tier: tierNorm, emailVerified: 0 }));
        createdNow = true;
      } catch (createErr) {
        if (isUniqueConflict(createErr)) {
          return res.status(409).json({ error: 'An account with this email already exists' });
        }
        throw createErr;
      }
      const tenant = require('../services/tenant-store');
      const broker = tenant.findBrokerBySlug((req.body && req.body.broker) || 'zen-assets') || tenant.findBrokerById(tenant.ZEN_ID);
      if (broker) await Promise.resolve(db.users.setBroker(userId, broker.id));
      if (chosen) {
        const settings = await Promise.resolve(db.users.getSettings(userId));
        settings.planId = chosen.id;
        await Promise.resolve(db.users.updateSettings(userId, settings));
      }
      await Promise.resolve(db.users.setPin(userId, pinHash));
      await Promise.resolve(db.wallets.create(userId, depositAmount));
    }

    // If there's an initial deposit, log the transaction
    if (depositAmount > 0) {
      await Promise.resolve(db.transactions.create({
        userId,
        type: 'deposit',
        amount: depositAmount,
        status: 'completed',
        method: 'initial_deposit',
        balanceBefore: 0,
        balanceAfter: depositAmount,
        notes: 'Initial registration deposit',
      }));
    }

    await Promise.resolve(db.audit.log(userId, 'user.registered', { email, tier: tierNorm, planId: chosen ? chosen.id : null, depositAmount }, 'info', req.ip));

    const code = otpService.generate();
    await Promise.resolve(db.otpCodes.create(userId, code, 'email_verify', 15));
    const user = await Promise.resolve(db.users.findById(userId));
    const sent = await emailService.sendEmailVerification(user, code);
    if (!sent.ok) {
      if (createdNow) {
        await Promise.resolve(db.wallets.deleteForUser(userId));
        await Promise.resolve(db.otpCodes.deleteForUser(userId));
        await Promise.resolve(db.users.delete(userId));
      }
      console.error('[AUTH] Verification email failed:', sent.error || 'unknown');
      return res.status(503).json({ error: 'Could not send the verification code. Please try again shortly.' });
    }

    const payload = {
      success: true,
      needsVerification: true,
      userId,
      email: user.email,
    };
    if (process.env.NODE_ENV !== 'production') payload.devCode = code;

    res.status(201).json(payload);
  } catch (err) {
    if (err.status === 503) return res.status(503).json({ error: err.message, code: err.code });
    if (isUniqueConflict(err)) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

// ── Login ───────────────────────────────────────────────────
router.post('/login', async (req, res) => {
  try {
    const { email: rawEmail, password } = req.body;
    const email = (rawEmail || '').trim().toLowerCase();

    // Validate input
    if (!email || !password) {
      console.warn(`[AUTH/LOGIN] Missing credentials from IP: ${req.ip}`);
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Basic email format validation
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      console.warn(`[AUTH/LOGIN] Invalid email format: ${email} from IP: ${req.ip}`);
      return res.status(400).json({ error: 'Invalid email format' });
    }

    // Find user
    const user = await findUserByEmail(email);
    if (!user) {
      console.warn(`[AUTH/LOGIN] User not found from IP: ${req.ip}`);
      // Don't reveal if email exists - return same message
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Check account status
    if (user.status === 'suspended') {
      console.warn(`[AUTH/LOGIN] Suspended account login attempt: ${email} from IP: ${req.ip}`);
      return res.status(403).json({ error: 'Account suspended. Contact support.' });
    }
    if (user.status === 'banned') {
      console.warn(`[AUTH/LOGIN] Banned account login attempt: ${email} from IP: ${req.ip}`);
      return res.status(403).json({ error: 'Account banned.' });
    }

    // Verify password with timing-safe comparison
    let valid = false;
    try {
      valid = await bcrypt.compare(password, user.password_hash);
    } catch (bcryptErr) {
      console.error(`[AUTH/LOGIN] Password verification error for ${email}:`, bcryptErr.message);
      return res.status(500).json({ error: 'Authentication service temporarily unavailable' });
    }

    if (!valid) {
      console.warn(`[AUTH/LOGIN] Invalid password for ${email} from IP: ${req.ip}`);
      db.audit.log(user.id, 'auth.login_failed', { email }, 'warn', req.ip);
      // Add small delay to prevent brute force (100-300ms)
      await new Promise(resolve => setTimeout(resolve, Math.random() * 200 + 100));
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (!user.email_verified) {
      return res.status(403).json({
        error: 'Please verify your email before signing in.',
        code: 'EMAIL_NOT_VERIFIED',
        userId: user.id,
        needsVerification: true,
      });
    }

    if (!wantsRemember(req.body && req.body.rememberMe)) {
      const sent = await sendLoginChallenge(user, req);
      if (!sent.ok) {
        console.error(`[AUTH/LOGIN] Code email failed for ${email}:`, sent.error || sent.driver);
        return res.status(503).json({ error: 'Could not send the sign-in code. Please try again shortly.' });
      }
      console.log(`[AUTH/LOGIN] Sign-in code sent to ${email}`);
      return res.json({ success: true, needsLoginCode: true, userId: user.id, email: user.email });
    }

    const creds = await issueAuthCredentials(user.id, user.role, req);
    await Promise.resolve(db.users.updateLogin(user.id));

    const wallet = await Promise.resolve(db.wallets.findByUser(user.id));
    await Promise.resolve(db.audit.log(user.id, 'auth.login', { ip: req.ip }, 'info', req.ip));

    console.log(`[AUTH/LOGIN] ✓ Success: ${email} from IP: ${req.ip}`);
    await notifyKeptSession(user, req);

    res.json({
      success: true,
      token: creds.token,
      refreshToken: creds.refreshToken,
      expiresIn: creds.expiresIn,
      user: clientUser(user),
      wallet: wallet ? { balance: wallet.balance, initialDeposit: wallet.initial_deposit, totalDeposited: wallet.total_deposited, totalWithdrawn: wallet.total_withdrawn, totalEarned: wallet.total_earned } : null,
    });
  } catch (err) {
    console.error('[AUTH/LOGIN] Unexpected error:', err);
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

// ── Refresh access token ────────────────────────────────────
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ error: 'refreshToken is required', code: 'NO_REFRESH_TOKEN' });
    }

    const row = await Promise.resolve(db.refreshTokens.findByRawToken(refreshToken));
    if (!row) {
      return res.status(401).json({ error: 'Invalid or expired refresh token', code: 'REFRESH_INVALID' });
    }

    const user = await Promise.resolve(db.users.findById(row.user_id));
    if (!user || user.status !== 'active') {
      await Promise.resolve(db.refreshTokens.revoke(refreshToken));
      return res.status(403).json({ error: 'Account not active', code: 'ACCOUNT_DISABLED' });
    }

    await Promise.resolve(db.refreshTokens.revoke(refreshToken));
    const creds = await issueAuthCredentials(user.id, user.role, req);

    res.json({
      success: true,
      token: creds.token,
      refreshToken: creds.refreshToken,
      expiresIn: creds.expiresIn,
    });
  } catch (err) {
    console.error('[AUTH/REFRESH] error:', err);
    res.status(500).json({ error: 'Token refresh failed' });
  }
});

// ── List active sessions ──────────────────────────────────────
router.get('/sessions', authenticate, async (req, res) => {
  const rows = await Promise.resolve(db.sessions.listByUser(req.user.id));
  const list = (rows || []).map(s => ({
    id: s.id,
    jti: s.token_jti,
    ipAddress: s.ip_address,
    userAgent: s.user_agent,
    createdAt: s.created_at,
    expiresAt: s.expires_at,
    current: s.token_jti === req.tokenJti,
  }));
  res.json({ sessions: list });
});

// ── Get Current User ────────────────────────────────────────
router.get('/me', authenticate, async (req, res) => {
  const wallet = await Promise.resolve(db.wallets.findByUser(req.user.id));
  let tradeStats = {};
  try {
    tradeStats = await Promise.resolve(db.trades.stats(req.user.id)) || {};
  } catch (_) { /* trades optional */ }

  const userWithSettings = attachSettingsToUser(req.user);
  const plan = resolvePlan(userWithSettings.settings && userWithSettings.settings.planId);
  res.json({
    user: {
      id: userWithSettings.id,
      email: userWithSettings.email,
      fullName: userWithSettings.full_name,
      role: userWithSettings.role,
      tier: userWithSettings.tier,
      planId: plan ? plan.id : null,
      planName: plan ? plan.name : null,
      status: userWithSettings.status,
      kycStatus: userWithSettings.kyc_status,
      createdAt: userWithSettings.created_at,
      lastLogin: userWithSettings.last_login,
      copyTrade: userWithSettings.copyTrade,
      tradingPaused: userWithSettings.tradingPaused,
      profitPaused: userWithSettings.profitPaused,
    },
    wallet: wallet ? {
      balance: wallet.balance,
      initialDeposit: wallet.initial_deposit,
      totalDeposited: wallet.total_deposited,
      totalWithdrawn: wallet.total_withdrawn,
      totalEarned: wallet.total_earned,
      totalClaimed: wallet.total_claimed,
      pendingEarnings: wallet.pending_earnings,
    } : null,
    trading: tradeStats || {},
  });
});

// ── Logout ──────────────────────────────────────────────────
router.post('/logout', authenticate, async (req, res) => {
  await Promise.resolve(db.sessions.revoke(req.tokenJti));
  const { refreshToken } = req.body;
  if (refreshToken) await Promise.resolve(db.refreshTokens.revoke(refreshToken));
  await Promise.resolve(db.audit.log(req.user.id, 'auth.logout', null, 'info', req.ip));
  res.json({ success: true, message: 'Logged out successfully' });
});

// ── Logout all other devices (re-issues token for this device) ─
router.post('/logout-all', authenticate, async (req, res) => {
  await Promise.resolve(db.sessions.revokeAllForUser(req.user.id));
  await Promise.resolve(db.refreshTokens.revokeAllForUser(req.user.id));
  const creds = await issueAuthCredentials(req.user.id, req.user.role, req);
  await Promise.resolve(db.audit.log(req.user.id, 'auth.logout_all', { keptCurrent: true }, 'info', req.ip));
  res.json({
    success: true,
    message: 'All other sessions revoked',
    token: creds.token,
    refreshToken: creds.refreshToken,
    expiresIn: creds.expiresIn,
  });
});

// ── Change Password ─────────────────────────────────────────
router.post('/change-password', authenticate, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current and new password are required' });
    }
    const pwdCheck = validatePassword(newPassword);
    if (!pwdCheck.ok) {
      return res.status(400).json({ error: pwdCheck.error });
    }

    // Get full user (with hash)
    const user = await findUserByEmail(req.user.email);
    const valid = await bcrypt.compare(currentPassword, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    // Hash new password
    const newHash = await bcrypt.hash(newPassword, 12);
    await Promise.resolve(db.users.setPasswordHash(req.user.id, newHash));

    await Promise.resolve(db.sessions.revokeAllForUser(req.user.id));
    await Promise.resolve(db.refreshTokens.revokeAllForUser(req.user.id));

    const creds = issueAuthCredentials(req.user.id, req.user.role, req);

    db.audit.log(req.user.id, 'auth.password_changed', null, 'info', req.ip);

  res.json({
    success: true,
    message: 'Password changed. All other sessions revoked.',
    token: creds.token,
    refreshToken: creds.refreshToken,
    expiresIn: creds.expiresIn,
  });
  } catch (err) {
    console.error('Change password error:', err);
    res.status(500).json({ error: 'Failed to change password' });
  }
});

// ── Verify Email OTP (after registration) ───────────────────────────
router.post('/verify-email', async (req, res) => {
  try {
    const { userId, code } = req.body;
    if (!userId || !code) return res.status(400).json({ error: 'userId and code are required' });

    const check = await Promise.resolve(db.otpCodes.verify(userId, String(code).trim(), 'email_verify'));
    if (!check.ok) return res.status(400).json({ error: check.error });

    await Promise.resolve(db.users.markVerified(userId));

    const user = await Promise.resolve(db.users.findById(userId));
    if (!user) return res.status(404).json({ error: 'User not found' });

    const creds = await issueAuthCredentials(user.id, user.role, req);
    await Promise.resolve(db.users.updateLogin(user.id));

    const wallet = await Promise.resolve(db.wallets.findByUser(user.id));
    await Promise.resolve(db.audit.log(user.id, 'auth.email_verified', null, 'info', req.ip));

    const welcomeResult = await emailService.sendWelcome(user);
    if (!welcomeResult.ok) {
      console.error('[AUTH] Welcome email failed after verify:', user.email, welcomeResult.error || 'unknown');
    }

    res.json({
      success: true,
      token: creds.token,
      refreshToken: creds.refreshToken,
      expiresIn: creds.expiresIn,
      user: clientUser(user),
      wallet: wallet ? { balance: wallet.balance, initialDeposit: wallet.initial_deposit, totalDeposited: wallet.total_deposited, totalWithdrawn: wallet.total_withdrawn, totalEarned: wallet.total_earned } : null,
    });
  } catch (err) {
    console.error('Verify email error:', err);
    res.status(500).json({ error: 'Verification failed. Please try again.' });
  }
});

// ── Verify Login OTP (after password validated) ─────────────────────
router.post('/verify-login-otp', async (req, res) => {
  try {
    const { userId, code } = req.body;
    if (!userId || !code) return res.status(400).json({ error: 'userId and code are required' });

    const check = await Promise.resolve(db.otpCodes.verify(userId, String(code).trim(), 'login_otp'));
    if (!check.ok) return res.status(400).json({ error: check.error });

    const user = await Promise.resolve(db.users.findById(userId));
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.status === 'suspended') return res.status(403).json({ error: 'Account suspended. Contact support.' });

    const creds = await issueAuthCredentials(user.id, user.role, req);
    await Promise.resolve(db.users.updateLogin(user.id));

    const wallet = await Promise.resolve(db.wallets.findByUser(user.id));
    await Promise.resolve(db.audit.log(user.id, 'auth.login', { ip: req.ip }, 'info', req.ip));

    res.json({
      success: true,
      token: creds.token,
      refreshToken: creds.refreshToken,
      expiresIn: creds.expiresIn,
      user: clientUser(user),
      wallet: wallet ? { balance: wallet.balance, initialDeposit: wallet.initial_deposit, totalDeposited: wallet.total_deposited, totalWithdrawn: wallet.total_withdrawn, totalEarned: wallet.total_earned } : null,
    });
  } catch (err) {
    console.error('Verify login OTP error:', err);
    res.status(500).json({ error: 'Verification failed. Please try again.' });
  }
});

// ── Resend OTP (rate-limited: one per 60 seconds) ────────────────────
router.post('/resend-otp', async (req, res) => {
  try {
    const { userId, type } = req.body;
    if (!userId || !type) return res.status(400).json({ error: 'userId and type are required' });
    if (!['email_verify', 'login_otp', 'password_reset'].includes(type)) {
      return res.status(400).json({ error: 'Invalid OTP type' });
    }

    // Rate limit: one resend per 60 seconds
    if (await Promise.resolve(db.otpCodes.recentlySent(userId, type))) {
      return res.status(429).json({ error: 'Please wait 60 seconds before requesting a new code.' });
    }

    const user = await Promise.resolve(db.users.findById(userId));
    if (!user) return res.status(404).json({ error: 'User not found' });

    const newCode = otpService.generate();
    const ttl = type === 'email_verify' ? 15 : type === 'password_reset' ? 30 : 10;
    await Promise.resolve(db.otpCodes.create(userId, newCode, type, ttl));

    let emailResult = { ok: true };
    if (type === 'email_verify') {
      emailResult = await emailService.sendEmailVerification(user, newCode);
    } else if (type === 'login_otp') {
      emailResult = await emailService.sendLoginOTP(user, newCode, req.ip);
    } else if (type === 'password_reset') {
      emailResult = await emailService.sendPasswordReset(user, newCode, req.ip);
    }

    if (!emailResult.ok) {
      console.error(`[AUTH] Resend OTP (${type}) failed:`, user.email, emailResult.error || 'unknown');
      if (process.env.NODE_ENV === 'production') {
        return res.status(503).json({ error: 'Could not send email. Please try again shortly.' });
      }
    }

    db.audit.log(userId, `auth.otp_resent.${type}`, null, 'info', req.ip);
    const payload = { success: true, message: 'A new verification code has been sent to your email.' };
    if (process.env.NODE_ENV !== 'production') payload.devCode = newCode;
    res.json(payload);
  } catch (err) {
    console.error('Resend OTP error:', err);
    res.status(500).json({ error: 'Failed to resend code. Please try again.' });
  }
});

// ── Forgot Password (sends OTP code via email) ──────────────
router.post('/forgot-password', async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    if (!email || !isValidEmail(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address' });
    }

    const user = await findUserByEmail(email);
    if (user && user.status !== 'banned') {
      if (await Promise.resolve(db.otpCodes.recentlySent(user.id, 'password_reset'))) {
        return res.status(429).json({ error: 'Please wait 60 seconds before requesting another code.' });
      }
      const code = otpService.generate();
      await Promise.resolve(db.otpCodes.create(user.id, code, 'password_reset', 30));
      const resetResult = await emailService.sendPasswordReset(user, code, req.ip);
      if (!resetResult.ok) {
        console.error('[AUTH] Password reset email failed:', user.email, resetResult.error || 'unknown');
      }
      db.audit.log(user.id, 'auth.password_reset_requested', { ip: req.ip }, 'info', req.ip);
    }

    res.json({
      success: true,
      message: 'If that email is registered, a reset code has been sent. Check your inbox.',
    });
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ error: 'Could not process request. Try again later.' });
  }
});

// ── Reset Password (email + OTP code + new password) ────────
router.post('/reset-password', async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const { code, newPassword } = req.body;
    if (!email || !code || !newPassword) {
      return res.status(400).json({ error: 'Email, reset code, and new password are required' });
    }

    const pwdCheck = validatePassword(newPassword);
    if (!pwdCheck.ok) {
      return res.status(400).json({ error: pwdCheck.error });
    }

    const user = await findUserByEmail(email);
    if (!user) {
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    const check = await Promise.resolve(db.otpCodes.verify(user.id, String(code).trim(), 'password_reset'));
    if (!check.ok) {
      return res.status(400).json({ error: check.error || 'Invalid or expired reset code' });
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await Promise.resolve(db.users.setPasswordHash(user.id, newHash));
    await Promise.resolve(db.sessions.revokeAllForUser(user.id));
    await Promise.resolve(db.refreshTokens.revokeAllForUser(user.id));
    db.audit.log(user.id, 'auth.password_reset_completed', { ip: req.ip }, 'info', req.ip);

    res.json({ success: true, message: 'Password updated. You can sign in with your new password.' });
  } catch (err) {
    console.error('Reset password error:', err);
    res.status(500).json({ error: 'Failed to reset password. Please try again.' });
  }
});

// ── Login with PIN (quick auth — email + 4-digit PIN) ───────
router.post('/pin-login', async (req, res) => {
  try {
    const { email: rawEmail, pin } = req.body;
    const email = (rawEmail || '').trim().toLowerCase();
    if (!email || !pin) return res.status(400).json({ error: 'Email and PIN are required' });
    if (!/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'PIN must be exactly 4 digits' });

    const user = await findUserByEmail(email);
    if (!user) return res.status(401).json({ error: 'Invalid email or PIN' });
    if (user.status === 'suspended') return res.status(403).json({ error: 'Account suspended. Contact support.' });
    if (user.status === 'banned') return res.status(403).json({ error: 'Account banned.' });
    if (!user.pin_hash) return res.status(400).json({ error: 'No PIN set for this account. Use password login.' });

    const valid = await bcrypt.compare(pin, user.pin_hash);
    if (!valid) {
      db.audit.log(user.id, 'auth.pin_login_failed', { email }, 'warn', req.ip);
      return res.status(401).json({ error: 'Invalid email or PIN' });
    }

    if (!user.email_verified) {
      return res.status(403).json({
        error: 'Please verify your email before signing in.',
        code: 'EMAIL_NOT_VERIFIED',
        userId: user.id,
        needsVerification: true,
      });
    }

    if (!wantsRemember(req.body && req.body.rememberMe)) {
      const sent = await sendLoginChallenge(user, req);
      if (!sent.ok) {
        return res.status(503).json({ error: 'Could not send the sign-in code. Please try again shortly.' });
      }
      return res.json({ success: true, needsLoginCode: true, userId: user.id, email: user.email });
    }

    const creds = await issueAuthCredentials(user.id, user.role, req);
    await Promise.resolve(db.users.updateLogin(user.id));

    const wallet = await Promise.resolve(db.wallets.findByUser(user.id));
    await Promise.resolve(db.audit.log(user.id, 'auth.pin_login', { ip: req.ip }, 'info', req.ip));
    await notifyKeptSession(user, req);

    res.json({
      success: true,
      token: creds.token,
      refreshToken: creds.refreshToken,
      expiresIn: creds.expiresIn,
      user: clientUser(user),
      wallet: wallet ? { balance: wallet.balance, initialDeposit: wallet.initial_deposit, totalDeposited: wallet.total_deposited, totalWithdrawn: wallet.total_withdrawn, totalEarned: wallet.total_earned } : null,
    });
  } catch (err) {
    console.error('PIN login error:', err);
    res.status(500).json({ error: 'PIN login failed. Please try again.' });
  }
});

// ── Set/Change PIN (authenticated) ──────────────────────────
router.post('/set-pin', authenticate, async (req, res) => {
  try {
    const { pin } = req.body;
    if (!pin || !/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'PIN must be exactly 4 digits' });

    const pinHash = await bcrypt.hash(pin, 10);
    await Promise.resolve(db.users.setPin(req.user.id, pinHash));
    db.audit.log(req.user.id, 'auth.pin_set', null, 'info', req.ip);

    res.json({ success: true, message: 'PIN updated successfully' });
  } catch (err) {
    console.error('Set PIN error:', err);
    res.status(500).json({ error: 'Failed to set PIN' });
  }
});

module.exports = router;

/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
   services/email.js â€” Transactional Email
   ZEN ASSETS Backend

   Driver priority:
     1. Resend API  (set RESEND_API_KEY  â†’ https://resend.com)
     2. SMTP/Gmail  (set SMTP_HOST/USER/PASS â€” works free)
     3. Console log (fallback â€” no config needed)
â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

const nodemailer = require('nodemailer');
const { emailsDisabled } = require('../config/email-config');

const FROM_NAME  = process.env.EMAIL_FROM_NAME || 'ZEN ASSETS';
const FROM_EMAIL = process.env.EMAIL_FROM_ADDR || process.env.SMTP_USER || 'noreply@zenassets.tech';
const REPLY_TO   = process.env.EMAIL_REPLY_TO || 'support@zenassets.tech';
const IS_PROD    = process.env.NODE_ENV === 'production';
const BRAND      = '#0052FF';

function formatFrom() {
  return `${FROM_NAME} <${FROM_EMAIL}>`;
}

function normalizeRecipients(to) {
  if (Array.isArray(to)) return to.map((e) => String(e).trim().toLowerCase()).filter(Boolean);
  return [String(to).trim().toLowerCase()].filter(Boolean);
}

// ─ Validate email configuration on startup ────────────────
function hasBrevo() {
  const key = process.env.BREVO_API_KEY;
  return !!(key && key !== 'your_brevo_api_key' && !key.startsWith('xkeysib-placeholder'));
}

function validateEmailConfig() {
  const hasResend = process.env.RESEND_API_KEY && !process.env.RESEND_API_KEY.startsWith('re_placeholder');
  const hasSmtp = process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS;

  if (hasBrevo()) {
    console.log(`[EMAIL CONFIG] ✓ Brevo API enabled → FROM: ${FROM_EMAIL}`);
  } else if (hasResend) {
    console.log(`[EMAIL CONFIG] ✓ Resend API enabled → FROM: ${FROM_EMAIL}`);
  } else if (hasSmtp) {
    console.log(`[EMAIL CONFIG] ✓ SMTP enabled (${process.env.SMTP_USER}) → FROM: ${FROM_EMAIL}`);
  } else {
    console.warn('\n⚠ [EMAIL CONFIG] WARNING: No email driver configured!');
    console.warn('  → Set BREVO_API_KEY for Brevo (https://app.brevo.com)');
    console.warn('  → Or set RESEND_API_KEY / SMTP_HOST, SMTP_USER, SMTP_PASS\n');
  }
}
validateEmailConfig();

// â”€â”€ Build SMTP transporter (lazy, cached) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
let _transport = null;
function getTransport() {
  if (_transport) return _transport;
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) return null;
  _transport = nodemailer.createTransport({
    host,
    port:   parseInt(process.env.SMTP_PORT || '465', 10),
    secure: process.env.SMTP_SECURE !== 'false',
    auth:   { user, pass },
    tls:    { rejectUnauthorized: false },
  });
  return _transport;
}

// â”€â”€ Shared HTML wrapper â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function codeBlock(label, code) {
  const spaced = escapeHtml(String(code)).split('').join('&nbsp;');
  return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:28px 0">
    <tr><td align="center" style="background:#E7F0FF;border:1px solid #C5D7FF;border-radius:22px;padding:28px 16px">
      <div style="font-family:Inter,Arial,Helvetica,sans-serif;font-size:12px;letter-spacing:0.04em;color:#0052FF;margin-bottom:14px;font-weight:600">${escapeHtml(label)}</div>
      <div style="font-family:Consolas,Courier New,monospace;font-size:34px;font-weight:700;letter-spacing:0.22em;color:#0A0B0D">${spaced}</div>
    </td></tr>
  </table>`;
}

function wrap(title, body) {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
  .alert{background:#E7F0FF;border:1px solid #C5D7FF;border-radius:18px;padding:18px 20px;margin:20px 0}
  .amount{font-size:32px;font-weight:600;color:#0A0B0D;text-align:center;padding:18px 0;font-family:Inter,Arial,Helvetica,sans-serif}
  .stat{padding:10px 0;border-bottom:1px solid #C5D7FF;font-size:14px}
  .stat .label{color:#5B616E}
  .stat .value{color:#0A0B0D;font-weight:600;float:right}
  .btn{display:inline-block;background:#0052FF;color:#FFFFFF;text-decoration:none;padding:12px 22px;font-weight:600;font-family:Inter,Arial,Helvetica,sans-serif;margin:18px 0;border-radius:100px}
  .status-approved{color:#0A0B0D;font-weight:700}
  .status-rejected{color:#0A0B0D;font-weight:700;text-decoration:underline;text-decoration-style:dashed}
  .status-pending{color:#0052FF;font-weight:700}
</style>
</head>
<body style="margin:0;padding:0;background:#F7F7F7;font-family:Inter,Arial,Helvetica,sans-serif;color:#0A0B0D">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F7F7F7;padding:32px 12px">
  <tr><td align="center">
    <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#FFFFFF;border:1px solid #C5D7FF;border-radius:22px;overflow:hidden">
      <tr><td style="padding:28px 32px 22px;background:linear-gradient(165deg,#071433,#0052FF 46%,#02102C)">
        <div style="font-family:Inter,Arial,Helvetica,sans-serif;font-size:12px;letter-spacing:0.08em;text-transform:uppercase;color:#D6E4FF;font-weight:600">ZEN ASSETS</div>
        <h1 style="margin:10px 0 0;font-size:26px;font-weight:500;letter-spacing:-0.02em;color:#FFFFFF">${title}</h1>
      </td></tr>
      <tr><td style="padding:28px 32px 8px;font-family:Inter,Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#0A0B0D">${body}</td></tr>
      <tr><td style="padding:18px 32px 28px;border-top:1px solid #C5D7FF;font-family:Inter,Arial,Helvetica,sans-serif;font-size:12px;line-height:1.5;color:#5B616E">
        This notice was sent for one account only. ZEN ASSETS will never ask for your password by email.<br>
        <a href="https://zenassets.tech" style="color:#0052FF;text-decoration:none">zenassets.tech</a>
      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>`;
}

function hasRealEmailDriver() {
  const resendKey = process.env.RESEND_API_KEY;
  const hasResend = resendKey && !resendKey.startsWith('re_placeholder');
  const hasSmtp = !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
  return hasBrevo() || hasResend || hasSmtp;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function sendViaBrevo({ subject, html, text }, recipients) {
  const response = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      accept: 'application/json',
      'content-type': 'application/json',
      'api-key': process.env.BREVO_API_KEY,
    },
    body: JSON.stringify({
      sender: { name: FROM_NAME, email: FROM_EMAIL },
      to: recipients.map((email) => ({ email })),
      replyTo: { email: REPLY_TO },
      subject,
      htmlContent: html,
      textContent: text || undefined,
    }),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || response.statusText || 'Brevo request failed');
  }
  return data.messageId || 'sent';
}

// Safe send wrapper — tries Resend → SMTP → console (dev only)
async function send({ to, subject, html, text }) {
  const recipients = normalizeRecipients(to);
  if (!recipients.length) {
    return { ok: false, driver: 'none', error: 'No recipient address' };
  }

  if (emailsDisabled()) {
    console.warn(`[EMAIL] Skipped (DISABLE_EMAILS=true): "${subject}" -> ${recipients.join(', ')}`);
    return { ok: false, driver: 'disabled', error: 'Email sending is disabled' };
  }

  const mailPayload = {
    from: formatFrom(),
    to: recipients,
    replyTo: REPLY_TO,
    subject,
    html,
    text: text || undefined,
  };

  // Path 1: Brevo transactional API
  if (hasBrevo()) {
    try {
      const id = await sendViaBrevo(mailPayload, recipients);
      console.log(`[EMAIL/Brevo] OK "${subject}" -> ${recipients.join(', ')} (id: ${id})`);
      return { ok: true, driver: 'brevo', id };
    } catch (err) {
      console.error(`[EMAIL/Brevo] FAIL "${subject}" -> ${recipients.join(', ')}:`, err.message);
    }
  }

  // Path 2: Resend API
  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey && !resendKey.startsWith('re_placeholder')) {
    try {
      const { Resend } = require('resend');
      const resend = new Resend(resendKey);
      const result = await resend.emails.send(mailPayload);
      if (result?.error) {
        const msg = result.error.message || JSON.stringify(result.error);
        console.error(`[EMAIL/Resend] API error "${subject}" -> ${recipients.join(', ')}:`, msg);
        // Fall through to SMTP if configured
      } else if (result?.data?.id) {
        console.log(`[EMAIL/Resend] OK "${subject}" -> ${recipients.join(', ')} (id: ${result.data.id})`);
        return { ok: true, driver: 'resend', id: result.data.id };
      } else {
        console.error(`[EMAIL/Resend] Missing message id "${subject}" -> ${recipients.join(', ')}`);
      }
    } catch (err) {
      console.error(`[EMAIL/Resend] FAIL "${subject}" -> ${recipients.join(', ')}:`, err.message);
    }
  }

  // Path 2: SMTP (Nodemailer / Gmail)
  const transport = getTransport();
  if (transport) {
    try {
      const info = await transport.sendMail({
        from: formatFrom(),
        to: recipients.join(', '),
        replyTo: REPLY_TO,
        subject,
        html,
        text: text || undefined,
      });
      console.log(`[EMAIL/SMTP] OK "${subject}" -> ${recipients.join(', ')} (${info.messageId || 'sent'})`);
      return { ok: true, driver: 'smtp', id: info.messageId };
    } catch (err) {
      console.error(`[EMAIL/SMTP] FAIL "${subject}" -> ${recipients.join(', ')}:`, err.message);
    }
  }

  // Path 3: Console fallback (development only)
  console.warn(`\n[EMAIL/LOG] No real driver delivered — logged to console only`);
  console.warn(`  Subject: ${subject}`);
  console.warn(`  To: ${to}`);
  console.warn(`  From: ${FROM_NAME} <${FROM_EMAIL}>\n`);
  if (IS_PROD) {
    return { ok: false, driver: 'none', error: 'No email driver configured or delivery failed' };
  }
  return { ok: true, driver: 'log' };
}

// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
//  EMAIL TEMPLATES
// â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•

// Welcome email after registration
async function sendWelcome(user) {
  return send({
    to: user.email,
    subject: 'Welcome to ZEN ASSETS — Your Account Is Active',
    html: wrap('Welcome to ZEN ASSETS', `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <div class="alert">
        Your email is verified and your ZEN ASSETS account is now active. You have secure access to
        institutional-grade portfolio tools, live market data, and managed deployment corridors.
      </div>
      <p>Recommended next steps:</p>
      <ul style="line-height:1.8;color:#3D4A63">
        <li><strong style="color:#0A0B0D">Fund your wallet</strong> — Deposit capital to begin allocation</li>
        <li><strong style="color:#0A0B0D">Activate copy engine</strong> — Enable managed trading when ready</li>
        <li><strong style="color:#0A0B0D">Complete KYC</strong> — Unlock higher limits and full withdrawals</li>
        <li><strong style="color:#0A0B0D">Review Fund Manager</strong> — Track balance, accruing yields, and claims</li>
      </ul>
      <div style="text-align:center">
        <a href="https://zenassets.tech" class="btn">Open Dashboard</a>
      </div>
    `),
  });
}

function money(amount) {
  const num = Number(amount);
  if (!Number.isFinite(num)) return '$0.00';
  return num.toLocaleString('en-US', { style: 'currency', currency: 'USD' });
}

function deskAddress() {
  return process.env.OPS_EMAIL || 'thezenassets@gmail.com';
}

// Deposit request received — sent when the client reports a transfer, before it is credited
async function sendDepositRequest(user, details = {}) {
  const amount = money(details.amount);
  const method = escapeHtml(details.methodLabel || details.method || 'Crypto');
  const reference = details.reference ? escapeHtml(details.reference) : '';
  const address = details.address ? escapeHtml(details.address) : '';
  const name = escapeHtml(user.full_name || user.email);
  return send({
    to: user.email,
    subject: `Deposit request received — ${amount}`,
    text: [
      `Deposit request received for ${user.email}`,
      `Amount: ${amount}`,
      `Method: ${details.methodLabel || details.method || 'Crypto'}`,
      reference ? `Reference: ${details.reference}` : '',
      address ? `Address: ${details.address}` : '',
      'This request is pending. The balance is credited only after the transfer is confirmed.',
    ].filter(Boolean).join('\n'),
    html: wrap('Deposit request received', `
      <p>Hi <strong>${name}</strong>,</p>
      <p>We have your deposit request. The amount stays pending until the transfer is confirmed on the desk. Nothing is credited before that.</p>
      <div class="amount">${amount}</div>
      <div class="alert">
        <div class="stat"><span class="label">Status</span><span class="value status-pending">Pending confirmation</span></div>
        <div class="stat"><span class="label">Method</span><span class="value">${method}</span></div>
        ${address ? `<div class="stat"><span class="label">Address</span><span class="value">${address}</span></div>` : ''}
        ${reference ? `<div class="stat"><span class="label">Reference</span><span class="value">${reference}</span></div>` : ''}
        <div class="stat"><span class="label">Date</span><span class="value">${escapeHtml(new Date().toUTCString())}</span></div>
      </div>
      <p style="color:#5B616E;font-size:13px">You will get a second email when the deposit is credited.</p>
    `),
  });
}

async function notifyDesk(kind, user, details = {}) {
  const amount = money(details.amount);
  const who = escapeHtml(user.full_name || user.email);
  const account = escapeHtml(user.email);
  const method = escapeHtml(details.methodLabel || details.method || '');
  const reference = details.reference ? escapeHtml(details.reference) : '';
  const title = kind === 'withdrawal' ? 'Withdrawal request' : 'Deposit request';
  return send({
    to: deskAddress(),
    subject: `${title} — ${amount} — ${user.email}`,
    text: `${title}\nAccount: ${user.email}\nAmount: ${amount}\nMethod: ${details.methodLabel || details.method || ''}\nReference: ${details.reference || ''}`,
    html: wrap(title, `
      <p>A client just submitted a ${kind === 'withdrawal' ? 'withdrawal' : 'deposit'} request.</p>
      <div class="amount">${amount}</div>
      <div class="alert">
        <div class="stat"><span class="label">Account</span><span class="value">${account}</span></div>
        <div class="stat"><span class="label">Name</span><span class="value">${who}</span></div>
        <div class="stat"><span class="label">Method</span><span class="value">${method}</span></div>
        ${reference ? `<div class="stat"><span class="label">Reference</span><span class="value">${reference}</span></div>` : ''}
        <div class="stat"><span class="label">Date</span><span class="value">${escapeHtml(new Date().toUTCString())}</span></div>
      </div>
    `),
  });
}

// Deposit confirmed (after admin approval / credit)
async function sendDepositConfirm(user, amount, method = 'Card') {
  return send({
    to: user.email,
    subject: `Deposit Confirmed â€” $${amount.toLocaleString('en-US', { minimumFractionDigits: 2 })}`,
    html: wrap('Deposit Confirmed', `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <p>Your deposit has been processed and added to your trading wallet.</p>
      <div class="amount">+$${Number(amount).toLocaleString('en-US', { minimumFractionDigits: 2 })}</div>
      <div class="alert">
        <div class="stat"><span class="label">Method</span><span class="value">${method}</span></div>
        <div class="stat"><span class="label">Status</span><span class="value status-approved">Completed</span></div>
        <div class="stat"><span class="label">Date</span><span class="value">${new Date().toUTCString()}</span></div>
      </div>
      <div style="text-align:center">
        <a href="https://zenassets.tech" class="btn">View Wallet â†’</a>
      </div>
    `),
  });
}

// Withdrawal status update
async function sendWithdrawalUpdate(user, amount, status, notes = '') {
  const statusMap = {
    pending:   { label: 'Request received', cls: 'status-pending', msg: 'Your withdrawal request is in. The amount stays reserved until the desk approves it or returns it. You will get another email when that decision is made.' },
    completed: { label: 'Approved', cls: 'status-approved', msg: 'Your withdrawal has been approved and will arrive within 1-3 business days.' },
    rejected:  { label: 'Rejected', cls: 'status-rejected', msg: 'Your withdrawal request has been declined. Please contact support if you have questions.' },
    processing:{ label: 'Processing', cls: 'status-pending', msg: 'Your withdrawal is currently being processed.' },
  };
  const info = statusMap[status] || statusMap.processing;
  const safeName = escapeHtml(user.full_name || user.email);
  const safeNotes = notes ? escapeHtml(notes) : '';
  return send({
    to: user.email,
    subject: `Withdrawal ${info.label} — ${money(amount)}`,
    text: [
      `Withdrawal ${info.label} for ${user.email}`,
      `Amount: ${money(amount)}`,
      info.msg,
      notes ? `Note: ${notes}` : '',
    ].filter(Boolean).join('\n'),
    html: wrap(`Withdrawal ${info.label}`, `
      <p>Hi <strong>${safeName}</strong>,</p>
      <p>${info.msg}</p>
      <div class="amount" style="color:#0A0B0D">
        ${info.label}: $${Number(amount).toLocaleString('en-US', { minimumFractionDigits: 2 })}
      </div>
      <div class="alert">
        <div class="stat"><span class="label">Status</span><span class="value ${info.cls}">${info.label}</span></div>
        <div class="stat"><span class="label">Date</span><span class="value">${new Date().toUTCString()}</span></div>
        ${safeNotes ? `<div class="stat"><span class="label">Note</span><span class="value">${safeNotes}</span></div>` : ''}
      </div>
      <div style="text-align:center">
        <a href="https://zenassets.tech" class="btn">View Account â†’</a>
      </div>
    `),
  });
}

// KYC status update
async function sendKYCUpdate(user, status) {
  const statusMap = {
    verified: { label: 'Verified', color: '#0A0B0D', msg: 'Congratulations! Your identity has been verified. You now have full access to all platform features including higher withdrawal limits.' },
    rejected: { label: 'Rejected', color: '#0A0B0D', msg: 'Unfortunately your KYC documents could not be verified. Please resubmit with clear, valid government-issued ID documents.' },
    submitted:{ label: 'Under Review', color: '#0052FF', msg: 'Your KYC documents have been received and are currently under review. This typically takes 1-2 business days.' },
  };
  const info = statusMap[status] || statusMap.submitted;
  return send({
    to: user.email,
    subject: `KYC Status: ${info.label}`,
    html: wrap('Identity Verification Update', `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <div class="alert">
        <p style="margin:0;color:${info.color};font-weight:700;font-size:16px">Status: ${info.label}</p>
        <p style="margin:8px 0 0">${info.msg}</p>
      </div>
      <div style="text-align:center">
        <a href="https://zenassets.tech" class="btn">View Account â†’</a>
      </div>
    `),
  });
}

// Daily/weekly earnings credited
async function sendEarningsCredit(user, amount, type = 'daily', newBalance = null) {
  const label = type === 'weekly' ? 'Weekly Bonus' : 'Daily Earnings';
  return send({
    to: user.email,
    subject: `${label} Credited â€” $${Number(amount).toLocaleString('en-US', { minimumFractionDigits: 2 })}`,
    html: wrap(`${label} Credited`, `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <p>Your ${type} earnings have been automatically applied to your trading wallet.</p>
      <div class="amount">+$${Number(amount).toLocaleString('en-US', { minimumFractionDigits: 2 })}</div>
      <div class="alert">
        <div class="stat"><span class="label">Type</span><span class="value">${label}</span></div>
        <div class="stat"><span class="label">Credited</span><span class="value status-approved">Completed</span></div>
        ${newBalance !== null ? `<div class="stat"><span class="label">New Balance</span><span class="value">$${Number(newBalance).toLocaleString('en-US', { minimumFractionDigits: 2 })}</span></div>` : ''}
        <div class="stat"><span class="label">Date</span><span class="value">${new Date().toUTCString()}</span></div>
      </div>
      <p style="color:#5B616E;font-size:13px">Earnings are calculated based on your account tier and current balance. Log in to view your full earnings history.</p>
      <div style="text-align:center">
        <a href="https://zenassets.tech" class="btn">View Wallet â†’</a>
      </div>
    `),
  });
}

async function getResendDomainStatus() {
  const resendKey = process.env.RESEND_API_KEY;
  if (!resendKey || resendKey.startsWith('re_placeholder')) {
    return { ok: false, error: 'No Resend API key' };
  }
  try {
    const { Resend } = require('resend');
    const resend = new Resend(resendKey);
    const { data, error } = await resend.domains.list();
    if (error) return { ok: false, error: error.message || 'Failed to list domains' };
    const domains = (data?.data || []).map((d) => ({
      name: d.name,
      status: d.status,
      region: d.region,
    }));
    const zenDomain = domains.find((d) => d.name === 'zenassets.tech' || d.name?.endsWith('zenassets.tech'));
    return { ok: true, domains, zenassetsVerified: zenDomain?.status === 'verified' };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// Email Verification OTP (sent on signup — user must verify before account activates)
async function sendEmailVerification(user, code) {
  const plainText = [
    'ZEN ASSETS — Verify Your Email',
    '',
    `Hi ${user.full_name || user.email},`,
    '',
    `Your verification code is: ${code}`,
    '',
    'Enter this code on zenassets.tech to activate your account.',
    'This code expires in 15 minutes.',
    '',
    'If you did not create an account, ignore this email.',
  ].join('\n');

  return send({
    to: user.email,
    subject: `Your ZEN ASSETS verification code is ${code}`,
    text: plainText,
    html: wrap('Verify Your Email', `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <p>Thanks for joining ZEN ASSETS. Enter the code below to verify your email address and activate your account.</p>
      <div style="text-align:center;margin:32px 0">
        <div style="display:inline-block;background:#E7F0FF;border:1px solid #C5D7FF;border-radius:22px;padding:28px 56px">
          <div style="font-size:12px;color:#0052FF;letter-spacing:0.04em;margin-bottom:12px;font-weight:600">Email Verification Code</div>
          <div style="font-size:48px;font-weight:700;letter-spacing:12px;color:#0A0B0D;font-family:'Courier New',monospace">${code}</div>
        </div>
      </div>
      <div class="alert">
        <div class="stat"><span class="label">Expires in</span><span class="value">15 minutes</span></div>
        <div class="stat"><span class="label">One-time use</span><span class="value">Yes \u2014 do not share</span></div>
        <div class="stat"><span class="label">Requested</span><span class="value">${new Date().toUTCString()}</span></div>
      </div>
      <p style="color:#5B616E;font-size:13px;margin-top:20px">If you did not create a ZEN ASSETS account, you can safely ignore this email.</p>
    `),
  });
}

// Login OTP (sent on every sign-in attempt after password is validated)
async function sendLoginOTP(user, code, ip = 'Unknown', device = 'This browser') {
  const account = user.email;
  const name = user.full_name || 'Client';
  const when = new Date().toUTCString();
  const text = [
    `Sign-in code for ${account}`,
    `Code: ${code}`,
    'This code expires in 10 minutes.',
    `Device: ${device}`,
    `Network: ${ip}`,
    `Time: ${when}`,
    'If you did not try to sign in, ignore this email.',
  ].join('\n');
  return send({
    to: account,
    subject: `Your ZEN ASSETS sign-in code`,
    text,
    html: wrap('Sign-in code', `
      <p style="margin:0 0 8px">Hello ${escapeHtml(name)},</p>
      <p style="margin:0">Enter this code to finish signing in to <strong>${escapeHtml(account)}</strong>. It works once and expires in 10 minutes.</p>
      ${codeBlock('Account sign-in code', code)}
      <div class="alert">
        <div class="stat"><span class="label">Account</span><span class="value">${escapeHtml(account)}</span></div>
        <div class="stat"><span class="label">Device</span><span class="value">${escapeHtml(device)}</span></div>
        <div class="stat"><span class="label">Network</span><span class="value">${escapeHtml(ip)}</span></div>
        <div class="stat"><span class="label">Time</span><span class="value">${escapeHtml(when)}</span></div>
      </div>
      <p style="color:#5B616E;font-size:13px">If you did not try to sign in, do not enter this code. The session will not open.</p>
    `),
  });
}

// Password reset code
async function sendPasswordReset(user, code, ip = 'Unknown') {
  const frontend = process.env.FRONTEND_URL || 'https://zenassets.tech';
  return send({
    to: user.email,
    subject: `[${code}] ZEN ASSETS — Password Reset Code`,
    html: wrap('Password Reset', `
      <p>Hi <strong>${user.full_name || user.email}</strong>,</p>
      <p>We received a request to reset your password. Enter this code on the reset screen:</p>
      <div style="text-align:center;margin:32px 0">
        <div style="display:inline-block;background:#E7F0FF;border:1px solid #C5D7FF;border-radius:22px;padding:28px 56px">
          <div style="font-size:12px;color:#0052FF;letter-spacing:0.04em;margin-bottom:12px;font-weight:600">Reset Code</div>
          <div style="font-size:48px;font-weight:700;letter-spacing:12px;color:#0A0B0D;font-family:'Courier New',monospace">${code}</div>
        </div>
      </div>
      <div class="alert">
        <div class="stat"><span class="label">Expires in</span><span class="value">30 minutes</span></div>
        <div class="stat"><span class="label">IP Address</span><span class="value">${ip}</span></div>
      </div>
      <p style="color:#5B616E;font-size:13px">If you did not request this, ignore this email. Your password will not change.</p>
      <div style="text-align:center">
        <a href="${frontend}" class="btn">Open ZEN ASSETS</a>
      </div>
    `),
  });
}

async function sendSessionSignIn(user, details = {}) {
  const account = user.email;
  const name = user.full_name || 'Client';
  const when = details.time || new Date().toUTCString();
  const device = details.device || 'This browser';
  const ip = details.ip || 'Unavailable';
  const text = [
    `Sign-in notice for ${name}`,
    `Account: ${account}`,
    `Time: ${when}`,
    `Device: ${device}`,
    `Network: ${ip}`,
    '',
    details.remembered
      ? 'This device was kept signed in. The session stays on this device until you sign out.'
      : 'This session ends when the browser closes.',
    'If you did not sign in, change your password.',
  ].join('\n');

  return send({
    to: account,
    subject: `Sign-in notice — ${account}`,
    text,
    html: wrap('Sign-in notice', `
      <p>Hello <strong>${escapeHtml(name)}</strong>,</p>
      <p>A sign-in just opened a session for this account only.</p>
      <div class="alert">
        <div class="stat"><span class="label">Account</span><span class="value">${escapeHtml(account)}</span></div>
        <div class="stat"><span class="label">Time</span><span class="value">${escapeHtml(when)}</span></div>
        <div class="stat"><span class="label">Device</span><span class="value">${escapeHtml(device)}</span></div>
        <div class="stat"><span class="label">Network</span><span class="value">${escapeHtml(ip)}</span></div>
        <div class="stat"><span class="label">Session</span><span class="value">This browser only</span></div>
      </div>
      <p>${details.remembered
        ? 'This device was kept signed in. The session stays on this device until you sign out.'
        : 'This session ends when the browser closes. It is not saved on the device.'}</p>
      <p style="color:#5B616E;font-size:13px">If you did not sign in to this account, change the password before the next visit.</p>
    `),
  });
}

module.exports = {
  send,
  hasBrevo,
  hasRealEmailDriver,
  getResendDomainStatus,
  sendWelcome,
  sendDepositRequest,
  notifyDesk,
  sendDepositConfirm,
  sendWithdrawalUpdate,
  sendKYCUpdate,
  sendEarningsCredit,
  sendEmailVerification,
  sendLoginOTP,
  sendPasswordReset,
  sendSessionSignIn,
};

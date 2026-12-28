/* User-facing notifications. Each request is scoped to the signed-in user. */

const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/auth');
const db = require('../db/database');

router.get('/', authenticate, async (req, res) => {
  try {
    const personal = await Promise.resolve(db.notices.listForUser(req.user.id));
    const shared = await Promise.resolve(db.broadcasts.listForUser(req.user.email));
    const notifications = [
      ...personal.map((n) => ({
        id: 'n' + n.id,
        kind: n.kind,
        subject: n.title,
        message: n.body,
        createdAt: n.created_at,
        scope: 'user',
      })),
      ...shared.map((n) => ({
        id: 'b' + n.id,
        kind: 'broadcast',
        subject: n.subject,
        message: n.message,
        createdAt: n.created_at,
        scope: 'broadcast',
      })),
    ];
    res.json({ notifications });
  } catch (err) {
    console.error('GET /api/notifications error:', err);
    res.status(500).json({ error: 'Failed to load notifications' });
  }
});

module.exports = router;

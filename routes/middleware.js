import { create } from '../services/logging.js';
import { verify } from '../services/jwt.js';
import { getAuthById } from '../services/users.js';

export function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader?.startsWith('Bearer ')) {
    create('Unknown', 0, `Missing access token from IP ${req.ip}`);
    return res.status(401).json({ error: 'Unauthorized: No access token provided' });
  }

  const token = authHeader.slice(7);
  const payload = verify(token);

  if (!payload || payload.type !== 'access') {
    create('Unknown', 0, `Invalid or expired access token from IP ${req.ip}`);
    return res.status(401).json({ error: 'Unauthorized: Invalid or expired access token' });
  }

  const user = getAuthById(payload.sub);

  if (!user) {
    create('Unknown', 0, `Access token for deleted user from IP ${req.ip}`);
    return res.status(401).json({ error: 'Unauthorized: User no longer exists' });
  }

  // Logout, refresh rotation and email/password changes bump the version,
  // which retires access tokens issued before them.
  if (payload.ver !== user.token_version) {
    return res.status(401).json({ error: 'Unauthorized: Access token has been revoked' });
  }

  req.user = { id: user.id, email: user.email, isAdmin: user.is_admin === 1, created: user.created };
  next();
}

export function requireAdmin(req, res, next) {
  if (!req.user?.isAdmin) {
    return res.status(403).json({ error: 'Forbidden: admin access required.' });
  }

  next();
}

// Callers are expected to have already validated `id` (e.g. with
// isValidId) so it's safe to coerce directly rather than parseInt-ing.
export function isOwner(req, id) {
  return req.user.id === Number(id);
}

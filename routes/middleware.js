import { verify } from '../services/jwt.js';
import { getAuthById } from '../services/users.js';

// Rejections here are deliberately not written to the audit log: anyone
// can trigger them anonymously, so logging each one would let a client
// grow logs.db without limit.
const BEARER_PREFIX = 'Bearer ';

export function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader?.startsWith(BEARER_PREFIX)) {
    return res.status(401).json({ error: 'Unauthorized: No access token provided' });
  }

  const token = authHeader.slice(BEARER_PREFIX.length);
  const payload = verify(token);

  if (!payload || payload.type !== 'access') {
    return res.status(401).json({ error: 'Unauthorized: Invalid or expired access token' });
  }

  const user = getAuthById(payload.sub);

  if (!user) {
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

// The access rule for /users/:id routes: your own account, or any as admin.
export function canAccessUser(req, id) {
  return isOwner(req, id) || req.user.isAdmin;
}

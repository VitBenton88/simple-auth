import express from 'express';
import { LOG_FAILURE, LOG_SUCCESS, create as createLog } from '../services/logging.js';
import {
  canAccessUser, isOwner, requireAdmin, requireAuth,
} from './middleware.js';
import { createLimiter } from './limiter.js';
import {
  count, deleteById, getAll, getById, isAdminEmail, register, updateEmailById,
} from '../services/users.js';
import { login } from '../services/auth.js';
import { ConflictError, NotFoundError } from '../services/errors.js';
import {
  MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, isValidEmail, isValidId, isValidPassword, normalizeEmail,
} from '../validation.js';
import { parsePagination } from './pagination.js';

const router = express.Router();

const registerLimiter = createLimiter({
  limit: 20,
  message: 'Too many registration attempts. Please try again later.',
});

export function listUsersHandler(req, res) {
  try {
    const { limit, offset } = parsePagination(req.query);
    const data = getAll(limit, offset);
    const total = count();
    return res.json({ data, total, limit, offset });
  } catch (err) {
    createLog(req.user.email, LOG_FAILURE, `Failed to fetch users: ${err.message}`);
    return res.status(500).json({ error: 'Failed to fetch users.' });
  }
}

export function getUserHandler(req, res) {
  const { id } = req.params;

  if (!isValidId(id)) {
    return res.status(400).json({ error: 'Invalid user id.' });
  }

  if (!canAccessUser(req, id)) {
    return res.status(403).json({ error: 'Forbidden: cannot view another user.' });
  }

  try {
    const user = getById(id);

    if (!user) {
      return res.status(404).json({ error: 'User not found.' });
    }

    return res.json(user);
  } catch (err) {
    createLog(req.user.email, LOG_FAILURE, `Failed to fetch user: ${err.message}`);
    return res.status(500).json({ error: 'Failed to fetch user.' });
  }
}

export async function registerHandler(req, res) {
  const { password } = req.body;
  const email = normalizeEmail(req.body.email);

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  if (!isValidPassword(password)) {
    return res.status(400).json({
      error: `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
    });
  }

  // Registration is unauthenticated, so nobody registering here is an
  // admin: a listed address can't be claimed through the API. Operators
  // register the account first, then add it to ADMIN_EMAILS.
  if (isAdminEmail(email)) {
    createLog(email, LOG_FAILURE, 'Registration refused: address is reserved for an admin');
    return res.status(403).json({ error: 'That email address is reserved.' });
  }

  try {
    const user = await register(email, password);
    createLog(email, LOG_SUCCESS, 'Registration successful');
    return res.status(201).location(`/users/${user.id}`).json({ message: `User "${email}" registered successfully.`, user });
  } catch (err) {
    createLog(email, LOG_FAILURE, `Registration failed: ${err.message}`);

    if (err instanceof ConflictError) {
      return res.status(409).json({ error: err.message });
    }

    return res.status(500).json({ error: 'Registration failed.' });
  }
}

export async function updateUserHandler(req, res) {
  const { id } = req.params;
  const { email, currentPassword } = req.body;

  if (!isValidId(id)) {
    return res.status(400).json({ error: 'Invalid user id.' });
  }

  if (!canAccessUser(req, id)) {
    return res.status(403).json({ error: 'Forbidden: cannot modify another user.' });
  }

  if (!email) {
    return res.status(400).json({ error: 'New email is required.' });
  }

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  // Only an existing admin may move an account onto a listed admin
  // address; otherwise a user could claim it and be promoted at the next
  // startup sync.
  if (isAdminEmail(email) && !req.user.isAdmin) {
    createLog(req.user.email, LOG_FAILURE, `Refused email change to a reserved address for user ID: ${id}`);
    return res.status(403).json({ error: 'That email address is reserved.' });
  }

  // Changing your own email re-authenticates you, so a stolen access token
  // alone can't take over the account. Admins editing someone else don't
  // know (and don't need) that user's password.
  if (isOwner(req, id)) {
    if (typeof currentPassword !== 'string') {
      return res.status(400).json({ error: 'Current password is required.' });
    }

    if (!(await login(req.user.email, currentPassword))) {
      createLog(req.user.email, LOG_FAILURE, `Email change refused: wrong password for user ID: ${id}`);
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
  }

  try {
    const updatedUser = updateEmailById(id, email);
    createLog(req.user.email, LOG_SUCCESS, `Updated for user ID: ${id}`);
    return res.json({ message: 'User updated successfully.', user: updatedUser });
  } catch (err) {
    createLog(req.user.email, LOG_FAILURE, `Failed to update for user ID: ${id}`);

    if (err instanceof NotFoundError) {
      return res.status(404).json({ error: err.message });
    }

    if (err instanceof ConflictError) {
      return res.status(409).json({ error: err.message });
    }

    return res.status(500).json({ error: 'Update failed.' });
  }
}

export function deleteUserHandler(req, res) {
  const { id } = req.params;

  if (!isValidId(id)) {
    return res.status(400).json({ error: 'Invalid user id.' });
  }

  if (!canAccessUser(req, id)) {
    return res.status(403).json({ error: 'Forbidden: cannot delete another user.' });
  }

  try {
    deleteById(id);
    createLog(req.user.email, LOG_SUCCESS, `Deleted user ID: ${id}`);
    return res.status(204).end();
  } catch (err) {
    createLog(req.user.email, LOG_FAILURE, `Failed to delete user ID: ${id}`);

    if (err instanceof NotFoundError) {
      return res.status(404).json({ error: err.message });
    }

    return res.status(500).json({ error: 'Deletion failed.' });
  }
}

router.get('/', requireAuth, requireAdmin, listUsersHandler);
router.post('/', registerLimiter, registerHandler);
router.get('/:id', requireAuth, getUserHandler);
router.patch('/:id', requireAuth, updateUserHandler);
router.delete('/:id', requireAuth, deleteUserHandler);

// Deprecated verb-in-path aliases, kept so existing clients keep working.
// They flag themselves with a Deprecation header (RFC 9745), whose value
// is the date they were deprecated (2026-12-14) as @<unix seconds>.
const DEPRECATED_SINCE = '@1797206400';

function deprecated(req, res, next) {
  res.set('Deprecation', DEPRECATED_SINCE);
  next();
}

router.post('/create', deprecated, registerLimiter, registerHandler);
router.put('/update/:id', deprecated, requireAuth, updateUserHandler);
router.delete('/delete/:id', deprecated, requireAuth, deleteUserHandler);

export default router;

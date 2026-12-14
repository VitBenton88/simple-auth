const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// RFC 5321's limit on a forward path, the practical maximum for an address.
const MAX_EMAIL_LENGTH = 254;

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128;

// Checks the type as well as the shape: RegExp#test coerces its argument,
// so without the typeof check a JSON array like ["a@b.co"] would pass.
export function isValidEmail(email) {
  return typeof email === 'string' && email.length <= MAX_EMAIL_LENGTH && EMAIL_PATTERN.test(email);
}

// Lowercases string input so lookups, storage and audit logs all agree on
// casing; anything else is passed through for isValidEmail to reject.
export function normalizeEmail(email) {
  return typeof email === 'string' ? email.toLowerCase() : email;
}

export function isValidPassword(password) {
  return typeof password === 'string'
    && password.length >= MIN_PASSWORD_LENGTH
    && password.length <= MAX_PASSWORD_LENGTH;
}

export function isValidId(id) {
  return typeof id === 'string' && /^\d+$/.test(id);
}

import rateLimit from 'express-rate-limit';

const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;

// Every limiter in this service counts per client IP over a 15-minute
// window and answers 429 with the usual { error } JSON body.
export function createLimiter({ limit, message, ...options }) {
  return rateLimit({
    windowMs: FIFTEEN_MINUTES_MS,
    limit,
    message: { error: message },
    standardHeaders: true,
    legacyHeaders: false,
    ...options,
  });
}

/*
 * Omingle matchmaking score (pure functions, no I/O — unit-testable).
 *
 * Strict gender preference: a pair is only eligible when BOTH users' "Interested in"
 * choice explicitly accepts the other's gender ("everyone" accepts all genders).
 * Waiting never widens or overrides that choice — a user is never connected to a
 * gender they did not choose. Waiting only improves ranking among eligible pairs
 * (starvation bonus) alongside shared-interest overlap.
 */
'use strict';

function acceptsSeeking(seeking, gender) {
  switch (seeking) {
    case 'everyone': return true;
    case 'men': return gender === 'man';
    case 'women': return gender === 'woman';
    case 'couples': return gender === 'couple';
    case 'other': return gender === 'other';
    default: return false;
  }
}

function interestOverlap(a, b) {
  const A = a.interests || [];
  const B = b.interests || [];
  if (!A.length && !B.length) return 0.5;  // neutral: neither tagged
  if (!A.length || !B.length) return 0.25; // slight penalty for mismatched effort
  let shared = 0;
  for (const i of A) if (B.includes(i)) shared++;
  return shared / Math.min(A.length, B.length);
}

/**
 * Match quality score; -1 means "do not match".
 *  - Both sides must accept each other's gender (weight 3). One-way or mutual
 *    non-acceptance is always -1, no matter how long either side has waited.
 *  - Shared interests add up to +1.5.
 *  - Wait time adds a small starvation bonus (up to +1.2) so among eligible
 *    pairs nobody keeps losing to newcomers forever.
 */
function scoreMatch(a, b, now) {
  if (!acceptsSeeking(a.seeking, b.gender)) return -1;
  if (!acceptsSeeking(b.seeking, a.gender)) return -1;

  const waitA = Math.max(0, (now - (a.joinedAt || now)) / 1000);
  const waitB = Math.max(0, (now - (b.joinedAt || now)) / 1000);
  const overlap = interestOverlap(a, b);
  const starvation = 0.02 * Math.min(Math.max(waitA, waitB), 60);
  return 3 + 1.5 * overlap + starvation;
}

module.exports = { acceptsSeeking, interestOverlap, scoreMatch };

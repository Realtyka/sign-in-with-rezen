// Protocol module for the public client. Plain browser ES module — no
// Node imports — so it runs unmodified both in the page and under the
// Node test (Node's Web Crypto API is the same interface).

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlToBytes(value) {
  const padded = value + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded.replaceAll('-', '+').replaceAll('_', '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function base64UrlToJson(value) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(value)));
}

// Reads the endpoint list from the issuer's discovery document — nothing
// below hardcodes an endpoint path.
export async function discover(issuer) {
  const res = await fetch(`${issuer}/.well-known/openid-configuration`);
  if (!res.ok) throw new Error(`discovery failed: HTTP ${res.status}`);
  const doc = await res.json();
  // OIDC Discovery 4.3 (MUST): the issuer in the document must exactly
  // match the issuer this was requested from.
  if (doc.issuer !== issuer) throw new Error('discovery issuer mismatch');
  return doc;
}

// A random URL-safe token — used for state and nonce.
export function randomToken(byteLength = 16) {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

// PKCE (S256): a random verifier, and the challenge that goes on the wire.
export async function pkce() {
  const verifier = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = bytesToBase64Url(new Uint8Array(digest));
  return { verifier, challenge };
}

export function authorizeUrl(discovery, { clientId, redirectUri, scopes, state, nonce, challenge }) {
  const url = new URL(discovery.authorization_endpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('scope', scopes.join(' '));
  url.searchParams.set('state', state);
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.href;
}

// Public client: client_id travels in the body, never a secret, never an
// Authorization header. PKCE and the single-use code carry the security.
export async function exchangeCode(discovery, { clientId, code, redirectUri, verifier }) {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  const res = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  // A non-JSON body (an HTML error page, say) becomes {} — callers decide on the status code.
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body };
}

// The signature algorithms an id_token may use, and the hash each one
// verifies with. A Map, not an object literal, so a header alg such as
// "toString" cannot match something inherited from Object.prototype.
const ID_TOKEN_ALGS = new Map([
  ['RS256', 'SHA-256'],
  ['RS384', 'SHA-384'],
]);
const MIN_RSA_MODULUS_BITS = 2048;

// Verifies signature (RS256 or RS384, bound to the published key — the
// header never chooses the algorithm on its own), issuer, audience, expiry,
// and nonce. Throws a descriptive error on any failure; returns the claims
// only once everything checks out.
//
// The server-side sample has the same function written against Node's crypto
// module — confidential-client/src/oidc.js. The two are deliberately
// identical in what they accept, what they reject, and what they say when
// they reject; ../../test-vectors/id-token.json is the shared vector both
// test suites run through their own copy. Change one and you must change the
// other, or that vector fails in the suite you didn't touch.
export async function verifyIdToken(idToken, { jwks, issuer, clientId, nonce }) {
  const parts = String(idToken).split('.');
  if (parts.length !== 3) throw new Error('id_token is not a JWT');
  const [h, p, s] = parts;
  const header = base64UrlToJson(h);
  if (!ID_TOKEN_ALGS.has(header.alg)) throw new Error(`id_token alg must be RS256 or RS384, got ${header.alg}`);

  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error(`no signing key found for kid ${header.kid}`);
  // The published key decides the algorithm; the header only has to agree
  // with it. A key that declares no alg is rejected rather than guessed at
  // (the issuer publishes one on every signing key).
  if (!ID_TOKEN_ALGS.has(jwk.alg)) {
    throw new Error(`signing key ${header.kid} must declare alg RS256 or RS384, got ${jwk.alg}`);
  }
  if (header.alg !== jwk.alg) {
    throw new Error(`id_token alg ${header.alg} does not match the signing key's alg ${jwk.alg}`);
  }
  if (jwk.kty !== 'RSA') throw new Error(`signing key ${header.kid} must be RSA, got ${jwk.kty}`);
  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: ID_TOKEN_ALGS.get(jwk.alg) },
    false,
    ['verify'],
  );
  const bits = key.algorithm.modulusLength;
  if (!(bits >= MIN_RSA_MODULUS_BITS)) {
    throw new Error(`signing key ${header.kid} must be at least ${MIN_RSA_MODULUS_BITS} bits, got ${bits}`);
  }
  const signedData = new TextEncoder().encode(`${h}.${p}`);
  const signatureOk = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, base64UrlToBytes(s), signedData);
  if (!signatureOk) throw new Error('id_token signature is invalid');

  const claims = base64UrlToJson(p);
  if (claims.iss !== issuer) throw new Error(`id_token iss mismatch: ${claims.iss}`);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId)) throw new Error('id_token aud does not include this client');
  // OIDC Core 3.1.3.7: with more than one aud value, azp must name this client.
  if (aud.length > 1 && claims.azp !== clientId) {
    throw new Error('id_token azp must equal this client when aud has more than one value');
  }
  // Whenever azp is present at all, it must equal this client.
  if (claims.azp !== undefined && claims.azp !== clientId) {
    throw new Error('id_token azp must equal this client when present');
  }

  const now = Math.floor(Date.now() / 1000);
  const CLOCK_SKEW_LEEWAY_SECONDS = 60;
  if (typeof claims.exp !== 'number' || claims.exp <= now - CLOCK_SKEW_LEEWAY_SECONDS) {
    throw new Error('id_token has expired');
  }
  if (typeof claims.iat !== 'number' || claims.iat > now + CLOCK_SKEW_LEEWAY_SECONDS) {
    throw new Error('id_token iat is missing or in the future');
  }
  if (claims.nonce !== nonce) throw new Error('id_token nonce does not match');

  return claims;
}

// The one place a Bearer token is used — /userinfo is the OIDC exception.
export async function userinfo(discovery, accessToken) {
  const res = await fetch(discovery.userinfo_endpoint, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  // A non-JSON body (an HTML error page, say) becomes {} — callers decide on the status code.
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body };
}

// Revocation (RFC 7009) — what "disconnect this app" means on the wire.
// Revoking a refresh token revokes its whole family AND the API keys minted
// under it; revoking an access token revokes that key alone. The user's
// stored consent survives either way, so a later sign-in reconnects without
// a new consent screen.
//
// The endpoint comes from discovery like every other one. The token goes in
// the form body — never in the URL, never in a log line. A public client
// authenticates here exactly as it does at the token endpoint: client_id in
// the body, no secret, no Authorization header.
//
// RFC 7009 §2.2: the endpoint answers 200 for an unknown, expired, or
// foreign token as readily as for a live one — revocation is idempotent and
// must not become an oracle for whether a token is valid. So 200 means
// "revocation was accepted", not "that token existed".
export async function revoke(discovery, { clientId, token, tokenTypeHint }) {
  if (!discovery.revocation_endpoint) {
    throw new Error('the issuer does not publish a revocation_endpoint');
  }
  const form = new URLSearchParams({ token, client_id: clientId });
  if (tokenTypeHint) form.set('token_type_hint', tokenTypeHint);
  const res = await fetch(discovery.revocation_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  return { status: res.status };
}

// Whether a whitespace-separated granted scope string carries the exact
// scope token `name` — not a substring or prefix match, so `ACCOUNT_READ_ALL`
// does not satisfy a check for `ACCOUNT_READ`.
export function hasScope(scope, name) {
  return (scope || '').split(/\s+/).includes(name);
}

// Real resource APIs take the access token as an API key, never Bearer.
export async function apiCall(apiBase, path, accessToken) {
  const res = await fetch(`${apiBase}${path}`, {
    headers: { 'x-api-key': accessToken, Accept: 'application/json' },
  });
  // A non-JSON body (an HTML error page, say) becomes {} — callers decide on the status code.
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body };
}

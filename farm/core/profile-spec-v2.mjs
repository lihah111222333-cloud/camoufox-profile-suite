// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin re-export shim forwarding to L0 canonical source in fingerprint/src/camoufox/profile-spec-v2.mjs.
// Preserves 100% export compatibility for farm/ and existing tests.

export * from '../../fingerprint/src/camoufox/profile-spec-v2.mjs';
export { default } from '../../fingerprint/src/camoufox/profile-spec-v2.mjs';

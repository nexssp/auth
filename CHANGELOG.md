# Changelog

## 0.10.1 — opt-in email second factor

- Added durable, provider-keyed per-account second-factor preferences; email-code verification is disabled by default and can be enabled only for a verified email address.
- Added six-digit email-code login challenges, one-time verification, challenge revocation when disabled, and protected NFlow account-settings routes.
- Kept the short-lived challenge token in a path-scoped HttpOnly cookie instead of Flow JSON; added email-code templates and documented that generic NFlow template rendering does not deliver email.

## 0.8.2 — unpublished

- Added `ErrAccountAlreadyExists` as the stable host-policy result for atomic email/username uniqueness conflicts.
- Preserved the typed result through password and provider registration; direct HTTP and Flow handlers return a generic conflict response without exposing submitted identity or storage details.
- Added regression coverage for service error wrapping and Flow conflict mapping.

# Changelog

## 0.8.2 — unpublished

- Added `ErrAccountAlreadyExists` as the stable host-policy result for atomic email/username uniqueness conflicts.
- Preserved the typed result through password and provider registration; direct HTTP and Flow handlers return a generic conflict response without exposing submitted identity or storage details.
- Added regression coverage for service error wrapping and Flow conflict mapping.

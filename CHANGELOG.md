# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-19

### Added

- `constant_time_equals`: UTF-8-safe constant-time text comparison.
- `CsrfCodec`: signed `nonce.expiry.mac` CSRF tokens with length-prefixed MAC
  material, canonical expiry parsing, MAC-before-expiry validation and
  `valid_values` double-submit checking; `session_binding` and
  `DEFAULT_MAX_TOKEN_LEN`.
- Cookie attribute helpers: `cookie_secure_for`, `cookie_args`,
  `clear_cookie_args`.
- Session helpers: `new_session_token`, `hash_session_token`.
- Setup-token primitives: `SetupTokenPolicy`, `InMemorySetupToken`,
  `SetupTokenState`, `mint_setup_token`, `hash_setup_token`,
  `MAX_SETUP_ATTEMPTS` and `SETUP_TOKEN_BYTES`.

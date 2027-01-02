# Aouwal IP Blocker 1.0.0 — Code Audit

**Audit branch:** `audit/hardening-1.0.1`  
**Target:** `main`  
**Status:** Draft review; do not treat as production certification.

## Scope reviewed

- `aouwal-ip-blocker.php` — plugin bootstrap, hook timing, emergency bypass.
- `includes/class-aouwal-ip-validator.php` — IPv4/IPv6 and CIDR validation.
- `includes/class-aouwal-cidr-matcher.php` — packed-address network matching.
- `includes/class-aouwal-ip-resolver.php` — remote address and optional trusted proxy handling.
- `includes/class-aouwal-rules-repository.php` — option storage, validation, rule mutations.
- `includes/class-aouwal-request-handler.php` — request matching and 403 response.
- `includes/class-aouwal-admin.php` — admin actions, capabilities, nonces and output escaping.
- `uninstall.php` — opt-in settings deletion.
- `tests/bootstrap.php`, `tests/IPValidatorTest.php`, `tests/CIDRMatcherTest.php`.
- `composer.json`, `phpunit.xml.dist`, `.github/workflows/tests.yml`, `readme.txt`.

## Findings and changes in this branch

| Severity | Finding | Action |
|---|---|---|
| Medium | Malformed or tampered option data could reach rule iteration and produce unexpected runtime behavior. | Repository now filters invalid entries and canonicalizes stored rule values; request handler also skips malformed entries defensively. |
| Medium | Adding a rule could display success even when WordPress failed to persist the option. | Add operation now returns a save error; admin shows an error notice. |
| Medium | Delete and toggle operations did not distinguish persistence failures from successful changes/not-found states. | Repository reports persistence errors and admin surfaces a save-failure notice. |
| Low | Automated tests did not cover option storage or IP resolver defaults. | Added repository and resolver unit tests with isolated WordPress function stubs. |

## Existing safeguards confirmed by source review

- IP values are validated with PHP's IP validation and packed-address functions.
- CIDR matching compares packed binary addresses and rejects mixed IPv4/IPv6 families.
- Forwarded client-IP headers are not trusted by default.
- Cloudflare's connecting-IP header is only considered when the immediate peer matches an explicitly configured trusted proxy.
- Admin mutation handlers check `manage_options` and verify action nonces.
- Admin output is escaped.
- Uninstall preserves settings unless the explicit deletion constant is enabled.
- Emergency bypass constant is available.

## Remaining validation — required before release

- [ ] Confirm GitHub Actions runs and all PHP matrix jobs pass.
- [ ] Run tests on PHP 7.4, 8.0, 8.1, 8.2 and 8.3.
- [ ] Test on real WordPress 6.x installations.
- [ ] Verify frontend, wp-admin, wp-login, REST API and admin-ajax blocking behavior.
- [ ] Verify a blocked administrator can recover using the documented bypass or plugin deactivation.
- [ ] Test trusted proxy configuration with a controlled proxy; unit coverage now checks trusted proxy IP/CIDR matching and rejection of untrusted/invalid headers, but a real proxy integration test remains required.
- [ ] Test activation, deactivation, upgrade and uninstall with both data-preservation modes.
- [ ] Test multisite behavior or explicitly document whether multisite is unsupported.
- [ ] Run WordPress Coding Standards / Plugin Check before public distribution.

## Important scope limitation

The plugin runs after WordPress has loaded its active plugins and only sees requests that bootstrap WordPress. It cannot block static files served directly by Nginx, Apache or a CDN. A server-level firewall or web-server rule is required for that traffic.

## Release decision

**Not yet approved for a production release.** This branch addresses the code-level findings above, but CI and real WordPress integration tests must pass before merging or publishing a release.

## Phase 3 addendum — 2026-12-27 / 2027-01-02

### Completed since the 1.0.0 audit

- **Plugin Check:** the official WordPress Plugin Check workflow (`.github/workflows/plugin-check.yml`) scans a production-only staged package. Latest runs on `main` completed with `Checks complete. No errors found.` (Tests run `52138921191`, Plugin Check run `52138921177`, artifact `plugin-check-results` inspected).
- **WordPress Coding Standards:** Composer dev dependencies (`squizlabs/php_codesniffer`, `wp-coding-standards/wpcs`, `dealerdirect/phpcodesniffer-composer-installer`), `phpcs.xml.dist`, and the GitHub Actions workflow `.github/workflows/coding-standards.yml` were added. `composer lint` (WordPress standard) passes with no errors or warnings on production files (`aouwal-ip-blocker.php`, `uninstall.php`, `includes/*.php`). The ruleset documents narrow, justified `phpcs:ignore` annotations for direct filesystem primitives required by the atomic/locked backup workflow and for `@` error suppression that is checked through return values.
- **Class-name collision fixed:** all plugin classes now use the unique `Aouwal_IP_Blocker_*` prefix. This resolves the fatal `Aouwal_Admin` / `AOUWAL_Admin` (case-insensitive) collision with the `aouwal-static-site-export` plugin found during local WordPress integration testing.
- **Multisite decision:** multisite is not supported network-wide. Settings, rules, fail-safe states, and server integration state use per-site WordPress options; network activation does not provide network-wide protection and each site must be configured separately. This is documented in `readme.txt`.
- **Proxy model clarified:** only Cloudflare's `CF-Connecting-IP` header is consumed, and only when `REMOTE_ADDR` matches an explicitly configured `AOUWAL_IP_BLOCKER_TRUSTED_PROXIES` entry. `X-Forwarded-For` and `X-Real-IP` are never read or trusted. Documented in `readme.txt`.
- **Uninstall cleanup:** when `AOUWAL_IP_BLOCKER_DELETE_DATA` is enabled, uninstall now removes both `aouwal_ip_blocker_settings` and the server integration state option `aouwal_ip_blocker_server_sync`. Backup files remain on disk and are documented as not deleted automatically. Per-site cleanup on multisite is documented.

### Feature additions reviewed in this phase

- IP allowlist (IPv4, IPv6, CIDR) with precedence over block rules in PHP request handling.
- Read-only server detection and capability inspection (Apache, LiteSpeed, Nginx, unknown).
- Pure Apache 2.4 managed-section generator and strict marker parser (no raw directives accepted; unrelated content preserved).
- Safe `.htaccess` manager: mandatory verified backups (size + SHA-256), exclusive lock, atomic replacement, rollback from verified backup, bounded retention.
- Opt-in server integration synchronization with explicit confirmation, automatic triggers after successful rule/global changes, proxy/Cloudflare safety gate, protected backup directory, manual synchronize and disable/remove actions.
- Unit suite: 121 tests, 662 assertions on PHP 8.0.30 locally (3 environment-skipped symlink/chmod tests run on Linux CI). GitHub Actions matrix runs PHP 7.4, 8.0, 8.1, 8.2, and 8.3.

### Corrected validation checklist (still open before release)

- [x] GitHub Actions PHPUnit matrix passes on PHP 7.4, 8.0, 8.1, 8.2 and 8.3.
- [x] Official Plugin Check is configured and reports no errors.
- [x] PHPCS with WordPress Coding Standards is configured and passes locally; workflow added.
- [x] Multisite support decision documented (per-site only, no network-wide protection).
- [x] Proxy model documented accurately (`CF-Connecting-IP` only, trusted proxies only).
- [x] Local WordPress 7.2 integration checks on XAMPP/Apache covered admin flows, 403 blocking, allowlist precedence, global disable, and server integration enable/sync/disable with `.htaccess` restored byte-for-byte.
- [ ] Complete the manual WordPress integration test pass tracked in issue #2.
- [ ] Verify `.htaccess` enforcement on a real LiteSpeed-compatible environment (Apache 2.4 syntax was validated locally; LiteSpeed is not yet verified).
- [ ] Verify trusted-proxy configuration with a controlled reverse proxy in front of WordPress.
- [ ] Test on real WordPress 6.x installations (local testing used WordPress 7.2).
- [ ] Verify activation, deactivation, upgrade, and uninstall for both data-preservation modes on a clean WordPress install (including the exact release ZIP in Phase 4).
- [ ] Backup restore admin action and Nginx manual-guidance UI remain tracked in issue #7.


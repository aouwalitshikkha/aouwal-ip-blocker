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

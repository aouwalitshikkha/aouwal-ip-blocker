=== Aouwal IP Blocker ===
Contributors: aouwalitshikkha
Tags: ip blocker, block ip, cidr, access control, security
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Block individual IPv4/IPv6 addresses and CIDR networks from accessing WordPress.

== Description ==

Aouwal IP Blocker is a lightweight WordPress plugin for manually blocking individual IP addresses and CIDR networks.

Source code: https://github.com/aouwalitshikkha/aouwal-ip-blocker

Features:
* Block a single IPv4 or IPv6 address.
* Block IPv4 or IPv6 CIDR networks.
* Enable or disable individual rules.
* Enable or disable blocking globally.
* Allowlist individual IPv4/IPv6 addresses and CIDR networks.
* Optional opt-in Apache/LiteSpeed .htaccess synchronization with verified backups (disabled by default).
* Return HTTP 403 Forbidden for matching requests.
* Server integration status summary with explicit opt-in synchronization controls.
* No custom database tables.
* No external API requests.

The plugin checks requests handled by WordPress. Static assets served directly by Nginx, Apache, or a CDN are outside its scope.

== Installation ==

1. Upload the plugin folder to /wp-content/plugins/.
2. Activate Aouwal IP Blocker from the Plugins screen.
3. Open Settings > IP Blocker.
4. Add a single IP address or CIDR network.

== Usage ==

Single IPv4 example:
203.0.113.25

Single IPv6 example:
2001:db8::1

IPv4 CIDR example:
203.0.113.0/24

IPv6 CIDR example:
2001:db8::/32

These examples use documentation-only address ranges. Replace them with the addresses you intend to manage.

A matching request receives an HTTP 403 Forbidden response unless its IP matches an enabled allowlist entry. Allowlist entries always take precedence over block rules.

To allow a trusted address, add it under the Allowlisted IP addresses and networks section in Settings > IP Blocker. Allowlist entries support individual IPv4/IPv6 addresses and CIDR networks and can be enabled, disabled, or deleted.

== Server integration (optional) ==

Server integration is disabled by default. PHP blocking always remains active as the compatibility and failure fallback.

On Apache or LiteSpeed, when the WordPress root .htaccess file is a safe filesystem candidate, an administrator can explicitly opt in under Settings > IP Blocker > Server integration. When enabled, the plugin synchronizes a plugin-owned section between these markers:

# BEGIN AOUWAL IP BLOCKER
<RequireAll>
    Require all granted
    Require not ip 203.0.113.25
</RequireAll>
# END AOUWAL IP BLOCKER

Blocking-rule and global-setting changes trigger synchronization while server integration is enabled. Disabling server integration, disabling global blocking, or having no enabled rules removes only the plugin-owned section. Unrelated .htaccess content is preserved.

Before every file modification a timestamped backup is created and verified (size and SHA-256). Backups are stored in the directory defined by AOUWAL_IP_BLOCKER_BACKUP_DIR (default: a sibling aouwal-ip-blocker-backups directory outside the WordPress root), protected with deny rules, and bounded to the 10 most recent backups.

The Server integration section lists verified backups with their creation time and size. Restoring a verified backup overwrites the current .htaccess file with the selected backup and first creates a new verified safety backup of the current state. Unverified backups cannot be restored. Backups are never deleted as part of a failed operation.

PHP cannot verify Apache AllowOverride or authorization module support. Enabling server integration may cause HTTP 500 errors on hosts that reject these directives. Recovery: using a file manager or FTP, remove everything from the line "# BEGIN AOUWAL IP BLOCKER" through the line "# END AOUWAL IP BLOCKER" in the WordPress root .htaccess file, restore a verified backup from the Server integration section, or restore a backup copy manually.

Nginx, unknown servers, and sites with AOUWAL_IP_BLOCKER_TRUSTED_PROXIES configured are never modified; PHP blocking remains active. Automatic server-level rules stay disabled behind trusted proxies or Cloudflare until real client IP handling at the origin is verified manually. When the detected server is Nginx, the Server integration section shows manual deny directives generated from the current enabled rules; add them to your Nginx server or http block yourself, run nginx -t, and reload Nginx. The plugin never writes Nginx configuration.

A file write is not proof of enforcement. The admin status always reports "Enforcement verified: No".

== Proxy and Cloudflare configuration ==

By default, the plugin uses REMOTE_ADDR and does not trust forwarded headers.

If your site is behind a reverse proxy, define AOUWAL_IP_BLOCKER_TRUSTED_PROXIES in wp-config.php as an array of the proxy IP addresses or CIDR networks that you control. The plugin will only read CF-Connecting-IP when REMOTE_ADDR matches one of those trusted proxies.

Only Cloudflare's CF-Connecting-IP header is supported, and only from explicitly trusted proxies. Generic X-Forwarded-For and X-Real-IP headers are never read or trusted.

Example (replace the documentation address with your actual trusted proxy address/network):

define( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES', array( '192.0.2.10', '2001:db8:ffff::/48' ) );

Do not add arbitrary visitor addresses to this list. Only add infrastructure you control and trust.

== Emergency bypass ==

If you accidentally block your own access, add this to wp-config.php:

define( 'AOUWAL_IP_BLOCKER_DISABLE', true );

This disables the blocking engine without deleting saved rules. You can also deactivate the plugin by renaming its directory through your hosting file manager or FTP.

== Multisite ==

Aouwal IP Blocker settings, rules, and server integration state are stored per site. Network-wide protection is not supported: network activation does not create network-wide rules, and each site must be configured separately by its administrators. Uninstall cleanup applies to the current site only; define AOUWAL_IP_BLOCKER_DELETE_DATA on each site whose data should be removed.

== Data removal ==

Rules are preserved when the plugin is deactivated and, by default, when it is uninstalled.

To delete plugin settings and server integration state during uninstall, add this to wp-config.php before uninstalling:

define( 'AOUWAL_IP_BLOCKER_DELETE_DATA', true );

Files in the server integration backup directory are not deleted automatically.

== Privacy ==

The plugin does not send data to external services and does not maintain visitor traffic logs. IP rules entered by the site administrator are stored in the WordPress options table.

== Changelog ==

= 1.0.0 =
* Initial release.
* Single IPv4 and IPv6 blocking.
* IPv4 and IPv6 CIDR blocking.
* IPv4, IPv6, and CIDR allowlist.
* WordPress admin interface and HTTP 403 response.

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

Features:
* Block a single IPv4 or IPv6 address.
* Block IPv4 or IPv6 CIDR networks.
* Enable or disable individual rules.
* Enable or disable blocking globally.
* Allowlist individual IPv4/IPv6 addresses and CIDR networks.
* Return HTTP 403 Forbidden for matching requests.
* Show a read-only server integration status summary in the admin.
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

== Proxy and Cloudflare configuration ==

By default, the plugin uses REMOTE_ADDR and does not trust forwarded headers.

If your site is behind a reverse proxy, define AOUWAL_IP_BLOCKER_TRUSTED_PROXIES in wp-config.php as an array of the proxy IP addresses or CIDR networks that you control. The plugin will only read CF-Connecting-IP when REMOTE_ADDR matches one of those trusted proxies.

Example (replace the documentation address with your actual trusted proxy address/network):

define( 'AOUWAL_IP_BLOCKER_TRUSTED_PROXIES', array( '192.0.2.10', '2001:db8:ffff::/48' ) );

Do not add arbitrary visitor addresses to this list. Only add infrastructure you control and trust.

== Emergency bypass ==

If you accidentally block your own access, add this to wp-config.php:

define( 'AOUWAL_IP_BLOCKER_DISABLE', true );

This disables the blocking engine without deleting saved rules. You can also deactivate the plugin by renaming its directory through your hosting file manager or FTP.

== Data removal ==

Rules are preserved when the plugin is deactivated and, by default, when it is uninstalled.

To delete plugin settings during uninstall, add this to wp-config.php before uninstalling:

define( 'AOUWAL_IP_BLOCKER_DELETE_DATA', true );

== Privacy ==

The plugin does not send data to external services and does not maintain visitor traffic logs. IP rules entered by the site administrator are stored in the WordPress options table.

== Changelog ==

= 1.0.0 =
* Initial release.
* Single IPv4 and IPv6 blocking.
* IPv4 and IPv6 CIDR blocking.
* IPv4, IPv6, and CIDR allowlist.
* WordPress admin interface and HTTP 403 response.

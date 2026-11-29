# PremiumLoginForce 9.0.0-hybrid.beta2 (source patch based on v8.0.4)

**WARNING: SOURCE-LEVEL PROTOTYPE, NOT PRODUCTION CERTIFIED.**  The original 60 classes and resource bundle are preserved. Two standalone auth classes were added; the main plugin and PremiumLogin hook were updated. Test all functions on a staging Paper server before public deployment.

## Startup mode

- PremiumLogin absent: standalone auth activates with `/register <password> <repeat>`, `/login <password>`, `/logout`, `/changepassword <old> <new>` and `/2fa setup`, `/2fa confirm <code>`, `/2fa <code>`, `/2fa disable <code>`, `/2fa status`.
- PremiumLogin present: the plugin's `softdepend` starts it *after* PremiumLogin, and it attempts to install its original hardened `/login` security bridge; PremiumLogin owns registration/password auth. PLF standalone handlers are not installed.
- PremiumLogin present but broken/incompatible: PLF disables itself **fail-closed** rather than silently switching and risking existing credentials.
- Changing mode requires a **full restart**, not `/plf reload`.
- Separate account stores: no automatic import from PremiumLogin or from older 9.x-beta accounts. Use a controlled migration before switching.

## Standalone configuration

`standalone-auth.require-2fa-for-staff: true` means OPs and players with `premiumloginforce.protected` need TOTP enrollment. `standalone-auth.require-2fa-for-all: true` requires it for everyone. To bypass ONLY TOTP, set:

```yaml
standalone-auth:
  two-factor:
    enabled: true
    bypass:
      enabled: true
      uuids:
        - '11111111-1111-1111-1111-111111111111'
```

UUIDs are used to avoid bypassing someone else's account via name changes. Bypass entries **never** skip `/login` or password verification. This list is config-only.

## Security implementation

- UUID-based 2FA bypass is checked in both standalone and PremiumLogin modes, without bypassing the password step.
- Key rotation refuses to run in standalone mode until standalone-secret migration is implemented.
- UUID-keyed account files under `standalone-accounts/`; AES-GCM encryption of stored TOTP secrets with existing `master.key`.
- PBKDF2-HMAC-SHA256 (600000 iterations, random salt); hashes run asynchronously; only Bukkit state and storage updates run on main thread.
- Auth states reset on join/disconnect; in-flight auth callbacks bind to a per-connection token.
- Rate limiting per UUID persists across reconnections *within one server process*; expiry time resets after server restart (remaining risk).
- TOTP counters are persisted and rejected if reused; encrypted backups include standalone account records.
- `PremiumLoginHook.forceLogin()` is disabled in standalone mode to avoid administrative primary-auth bypass.

## Remaining production blockers

1. Compile with Maven + official Paper 1.21.11 API and Bouncy Castle, and test on live Paper; not possible in current offline execution environment.
2. Audit all retained v8 managers in standalone mode. In particular, legacy security/profile/admin functions were built against PremiumLogin and are NOT all validated against independent auth.
3. Add transactional SQL account storage for multiple Paper backends behind Velocity (standalone currently uses LOCAL YAML).
4. Add persistent lockout/rate limits through process restarts and shared-IP throttling; test attacks, failure modes and database/backups.
5. Test plugin.yml command registration priority, third-party authentication conflicts, key rotation and account restore end-to-end.
6. Verify compatibility with existing account data before migration. Keep old files and keys in backups.
7. Security review of password command log exposure, reload permissions, API, console, web panel and all legacy management commands.

## Standard build (network required)

```sh
mvn -U clean package
```

Do not add Maven to the live server. Build on a developer machine with Java 21, then install the shaded JAR from `target/` onto a staging Paper server. This package is the source patch, not a production release.

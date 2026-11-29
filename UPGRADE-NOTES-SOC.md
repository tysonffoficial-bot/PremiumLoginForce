# PremiumLoginForce 9.0.0-hybrid.beta2 — SOC update

## Included changes
- New SOC administrator sign-in. Username: `root`; email identifier: `contacto@axelity.net`.
- Passwords are stored as Argon2id hashes in `plugins/PremiumLoginForce/web-auth.yml`; plaintext passwords are never persisted.
- First initialization generates a random one-time password and prints it once to the server console. Save it securely.
- To rotate/recover the administrator password, run `/plf web admin password` from the server console or an authorized administrator. The new random password is shown once; previous SOC sessions are invalidated.
- Successful web sessions expire after 8 hours and are held in memory. Restarting the server invalidates them.
- The existing bearer-token authentication remains available as a recovery path; rotate it with `/plf web token rotate` if needed.
- Incident rows now open a detail dialog with actor, summary, timestamps, occurrence count, acknowledgement/closure fields and metadata.
- Incident acknowledgement/closure endpoints are implemented but disabled by default. To enable them deliberately, set `web.soc.incident-actions.enabled: true` in `web.yml` and restart/reload the plugin.
- Refined responsive visual styling, transitions, focus states, and reduced-motion support.

## Existing data and configuration
- Existing `web.yml`, `config.yml`, incident records, and storage files are not migrated or overwritten by this source update.
- The new `web.soc.incident-actions.enabled` option defaults to `false` in the bundled default `web.yml`. Existing user configuration files are not overwritten automatically; absent key also means `false`.
- Keep HTTPS enabled when exposing the panel remotely. A self-signed certificate still causes browser trust warnings; use a trusted TLS reverse proxy/domain certificate for a clean production origin.

## Deployment caution
Back up the plugin folder before replacing the JAR. Stop the server, replace only the PremiumLoginForce JAR, then start the server and capture the one-time root password from the console if the admin account has not been initialized yet. Do not upload this source ZIP as a plugin JAR.

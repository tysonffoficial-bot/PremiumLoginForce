<p align="center">
  <img src="assets/banner.png" alt="Premium Login Force Banner" width="100%">
</p>

# 🛡️ PremiumLoginForce (v9.0.0-hybrid.beta2)

> **Zero Trust Identity & Enterprise Security Suite for Minecraft Networks**

---

### 📖 Documentación Completa
Para ver todas las guías de instalación, permisos, configuración de Redis y la Web Console:  
👉 **[Visita la Wiki Oficial aquí](https://github.com/tysonffoficial-bot/PremiumLoginForce/wiki)**

<div>

[![Release](https://img.shields.io/badge/Release-v9.0.0--hybrid.beta2-blue?style=for-the-badge&logo=github&color=00b8d4)](https://github.com/tysonffoficial-bot/PremiumLoginForce)
[![Platform](https://img.shields.io/badge/Paper-1.21.x-cyan?style=for-the-badge&logo=papermc&color=1e293b)](https://papermc.io)
[![Java](https://img.shields.io/badge/Java-21-orange?style=for-the-badge&logo=openjdk&color=ea580c)](https://www.oracle.com/java/)
[![Security](https://img.shields.io/badge/Architecture-Zero%20Trust-emerald?style=for-the-badge&color=10b981)](https://github.com/tysonffoficial-bot/PremiumLoginForce)
[![BuiltByBit](https://img.shields.io/badge/Get_It_On-BuiltByBit-0066FF?style=for-the-badge&logo=builtbybit&logoColor=white&color=0066FF[)](https://builtbybit.com/resources/premiumloginforce.142191/)

</div>
---
## 8.0.4 command-registration hotfix

- `/2fa` is now the primary Bukkit command.
- `/twofactor` and `/plf2fa` are aliases.
- Tab completion works on all three labels.
- Step-Up and locked-auth command filters canonicalize all aliases/namespaces to `/2fa`.

## 8.0.4 command-registration hotfix

`/2fa` is the primary command; `/twofactor` and `/plf2fa` are aliases.
All aliases are accepted by the security lock and Step-Up filters.

## 8.0.3 self-service 2FA hotfix

- Adds `/2fa setup` so protected Staff/Owner/Developer accounts can enroll their own Google Authenticator without an administrator seeing the TOTP secret.
- Self-enrollment requires the PremiumLogin password step first during a new-IP/critical-session challenge, preventing username-only enrollment abuse.
- Adds `/2fa cancel`, `/2fa status`, and step-up protected `/2fa recovery`.
- Re-running `/2fa setup` during a pending enrollment reuses the same unexpired secret instead of silently rotating it.
- Existing administrative `/plf 2fa enroll|reset|cancel|backup <player>` remains available and hierarchy-protected.


## 8.0.2 authentication hotfix

- Fixes PremiumLogin 1.1 cancelling `/2fa` while PLF intentionally keeps a protected account logged out during a challenge.
- Wraps PremiumLogin's `/login` executor so challenge passwords are verified without opening the PremiumLogin session or overwriting the saved IP before 2FA.
- Prevents double execution caused by PremiumLogin's own CommandFilterListener.
- Real PremiumLogin authentication now happens only after the required second factor / approval completes.

# PremiumLoginForce 8.0.4 — Zero Trust Network Edition

Paper 1.21.x / Java 21 security add-on for PremiumLogin 1.1 by oscarinusz.

V8 works in both **standalone** and **network** deployments. `deployment.mode: AUTO` uses standalone mode when Redis/network sync is disabled and network mode when it is enabled.

## V8 security layers

- PremiumLogin password bridge with fail-closed protection.
- Google Authenticator / TOTP, recovery codes and anti-replay.
- Per-session 2FA for critical profiles.
- **Step-Up authentication for sensitive commands** such as `/op`, `/lp`, `/stop` and security administration commands.
- Optional standards-based **WebAuthn / Passkeys** through the HTTPS console (ES256/P-256, origin/rpId/challenge/counter validation).
- Trusted IP engine with HMAC fingerprints and expiry.
- Trusted-device risk signals.
- Signed short-lived session assertions.
- Session manager and single-session duplicate-account lock.
- Anti-Reconnect and local/distributed rate limiting.
- LuckPerms security profiles and hierarchy guards.
- Password Admin Shield + Argon2id password-history protection (no plaintext recovery).
- Dual-control / four-eyes approval for configured critical operations.
- Account Freeze and Break-Glass emergency recovery.
- Emergency approval for critical/new-IP access.
- Risk Engine, optional impossible-travel signal and adaptive response.
- Honey/canary accounts and configurable response playbooks.
- Security Timeline and SOC incident management.
- YAML / SQLite / MySQL / MariaDB storage with encrypted secrets and local mirror.
- Redis synchronization with HMAC, timestamps, nonces and replay rejection.
- Encrypted Backup Vault, Key Rotation, audit chain and optional off-host audit anchor.
- Discord webhook + Gmail/SMTP alerts for critical accounts.
- Config-integrity HMAC verification for critical YAML files.
- PlaceholderAPI expansion and public Bukkit API/events.
- Configurable Security Center GUI and HTTPS admin/passkey console.
- Industrial startup diagnostics, posture analysis and cryptographic self-tests.

## Standalone / Network

```yaml
deployment:
  mode: "AUTO" # AUTO, STANDALONE, NETWORK

network-sync:
  enabled: false
```

For a single Paper server, leave Redis disabled. For a Velocity/Bungee-style network, enable Redis on every backend, use the same channel/shared secret, and give every backend a unique `server-name`.

V8 network channel default:

```yaml
network-sync:
  channel: "premiumloginforce:v8:security"
```

## Sensitive-command Step-Up

```yaml
zero-trust:
  step-up:
    enabled: true
    scope: "PROTECTED"
    grace-seconds: 120
    protected-commands:
      - "/op"
      - "/deop"
      - "/stop"
      - "/lp"
      - "/luckperms"
      - "/plf lockdown"
      - "/plf keys rotate"
      - "/plf 2fa reset"
```

When a protected user runs one of these commands, the command is held until a fresh factor is completed:

```text
/2fa <Google-Authenticator-code>
```

or, if Passkeys are enabled:

```text
/plf passkey auth
```

## Dual-control

Critical actions can require a second distinct administrator:

```text
/plf operation list
/plf operation show <id>
/plf operation approve <id>
/plf operation deny <id>
```

## Account freeze / break-glass

```text
/plf freeze <player> [reason]
/plf unfreeze <player>
/plf breakglass generate <player>
/plf breakglass use <code>
/plf breakglass revoke <player>
```

Break-glass codes are one-time HMAC-protected recovery credentials and every use creates critical audit/SOC telemetry.

## Passkeys / WebAuthn

Disabled by default. Configure an HTTPS origin and rpId first:

```yaml
zero-trust:
  passkeys:
    enabled: true
    rp-id: "auth.example.net"
    origin: "https://auth.example.net"
    public-url: "https://auth.example.net"
    require-user-verification: true
```

Then:

```text
/plf passkey enroll
/plf passkey auth
```

Do not expose the built-in web console directly to the public Internet without proper TLS/reverse-proxy/network controls.

## Useful V8 commands

```text
/plf deployment
/plf stepup status
/plf elevate
/plf freeze <player>
/plf operation list
/plf breakglass status
/plf passkey status
/plf timeline <player> [limit]
/plf playbook run <name> <player>
/plf configintegrity verify
/plf recovery status
/plf token status <player>
```

All V7 commands remain available.

## Recommended validation after upgrade

```text
/plf doctor
/plf posture
/plf selftest
/plf deployment
/plf network status
/plf configintegrity verify
```

`config-integrity` is disabled by default so normal configuration edits do not lock the server. Enable it only after the files are ready, then run `/plf configintegrity sign`.

## Security note

No software can guarantee that there will never be bugs or compromises. Keep Paper, Java, PremiumLogin, LuckPerms and the host patched; isolate backend ports behind the proxy; use verified TLS for remote databases/Redis; keep recovery keys off-host; and test V8 on staging before production deployment.

## 8.0.2 Paper 1.21.11 ABI hotfix
- Recompiled Bukkit/Paper calls with the correct runtime method descriptors.
- Fixed scheduler `runTask`, `runTaskLater`, and `runTaskTimer` return types (`BukkitTask`).
- Fixed GUI inventory owner/open-inventory descriptors.
- Fixed Bukkit event entity/human-entity getter descriptors and `PluginManager#callEvent(Event)`.
- This addresses the Paper 1.21.11 startup `NoSuchMethodError` seen in 8.0.0.

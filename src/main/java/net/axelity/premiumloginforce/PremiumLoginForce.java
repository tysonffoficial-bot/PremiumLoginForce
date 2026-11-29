package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.plugin.java.JavaPlugin;
import net.axelity.premiumloginforce.api.PremiumLoginForceAPI;
import net.axelity.premiumloginforce.api.events.SecureAuthenticationEvent;
import net.axelity.premiumloginforce.api.events.CriticalAccountLoginEvent;
import net.axelity.premiumloginforce.api.events.SecurityLockdownEvent;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.util.*;

public final class PremiumLoginForce extends JavaPlugin implements Listener, TabExecutor {
    private PremiumLoginHook hook;
    private StandaloneAuthManager standaloneAuth;
    private boolean standaloneMode;
    private PremiumLoginLoginInterceptor loginInterceptor;
    private LanguageManager lang;
    private AuditLogger audit;
    private OpSecurityManager security;
    private CryptoUtil crypto;
    private StorageManager storage;
    private GuiManager gui;
    private RiskEngine risk;
    private BackupManager backups;
    private SecurityMetrics metrics;
    private WebPanelManager web;
    private WebhookNotifier notifier;
    private AuditAnchorManager auditAnchors;
    private SecurityPostureManager posture;
    private SecuritySelfTest selfTest;
    private ReconnectGuard reconnect;
    private PasswordAdminManager passwords;
    private SecurityProfileManager profiles;
    private TrustedDeviceManager devices;
    private SessionManager sessions;
    private ApprovalManager approvals;
    private NetworkSyncManager network;
    private KeyRotationManager keys;
    private CriticalAlertManager criticalAlerts;
    private IncidentResponseManager incidents;
    private MaintenanceWindowManager maintenance;
    private AdaptiveDefenseManager adaptiveDefense;
    private SecurityReportManager reports;
    private SecurityAdminGuard adminGuard;
    private DeploymentModeManager deployment;
    private StepUpAuthManager stepUp;
    private AccountFreezeManager accountFreeze;
    private DualControlManager dualControl;
    private BreakGlassManager breakGlass;
    private SecurityTimelineManager timeline;
    private SecurityPlaybookManager playbooks;
    private SignedSessionTokenManager signedTokens;
    private DistributedRateLimiter distributedRateLimiter;
    private ConfigIntegrityManager configIntegrity;
    private HoneyAccountManager honeyAccounts;
    private PasskeyManager passkeys;
    private GeoRiskManager geoRisk;
    private RecoveryCenterManager recovery;
    private PasswordHistoryManager passwordHistory;
    private int autoBackupTask = -1;
    private int securityGuardTask = -1;
    private File pendingFile;
    private YamlConfiguration pendingData;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        migrateV8ConfigDefaults();

        try { crypto = new CryptoUtil(getDataFolder()); }
        catch (Exception e) {
            getLogger().severe("CRITICAL: no se pudo inicializar master.key: " + e.getMessage());
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        storage = new StorageManager(this, crypto);
        storage.initialize();
        migrateLegacyPending();
        pendingFile = new File(getDataFolder(), "pending.yml");
        storage.bootstrap("pending", pendingFile);
        loadPending();

        lang = new LanguageManager(this);
        lang.initialize();
        audit = new AuditLogger(this, crypto);
        timeline = new SecurityTimelineManager(this);
        deployment = new DeploymentModeManager(this);
        // Mode is fixed at startup; switching auth providers requires a full restart.
        standaloneMode = Bukkit.getPluginManager().getPlugin("PremiumLogin") == null;
        if (standaloneMode) {
            getLogger().info("AUTH MODE: STANDALONE (no PremiumLogin dependency)");
            standaloneAuth = new StandaloneAuthManager(this);
            if (!standaloneAuth.initialize()) {
                getLogger().severe("Standalone authentication could not initialize: failing closed.");
                Bukkit.getPluginManager().disablePlugin(this);
                return;
            }
        } else {
            getLogger().info("AUTH MODE: PREMIUMLOGIN (native /login and /register disabled)");
        }
        hook = new PremiumLoginHook(this);
        if (!hook.hook()) {
            getLogger().severe("Authentication provider unavailable; refusing to start.");
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }
        profiles = new SecurityProfileManager(this);
        security = new OpSecurityManager(this, lang, hook, audit, crypto);
        if (!standaloneMode) {
            loginInterceptor = new PremiumLoginLoginInterceptor(this, security, lang, audit);
            if (!loginInterceptor.install()) {
                getLogger().severe("CRITICAL: PremiumLogin /login bridge unavailable. Disabling fail-closed.");
                Bukkit.getPluginManager().disablePlugin(this);
                return;
            }
        }
        distributedRateLimiter = new DistributedRateLimiter(this, audit);
        reconnect = new ReconnectGuard(this, lang, audit, security);
        passwordHistory = new PasswordHistoryManager(this);
        passwords = new PasswordAdminManager(this, hook, security, audit, lang, storage);
        passwords.initialize();
        adminGuard = new SecurityAdminGuard(this, security, audit, lang);
        risk = new RiskEngine(this, security, hook);
        try { backups = new BackupManager(this, audit); }
        catch (Exception e) {
            getLogger().severe("CRITICAL: no se pudo inicializar backups cifrados: " + e.getMessage());
            Bukkit.getPluginManager().disablePlugin(this); return;
        }
        devices = new TrustedDeviceManager(this, crypto, audit);
        approvals = new ApprovalManager(this, audit, profiles);
        sessions = new SessionManager(this, hook, security, risk, devices, crypto, audit);
        criticalAlerts = new CriticalAlertManager(this, crypto, audit, profiles, devices); criticalAlerts.initialize();
        incidents = new IncidentResponseManager(this, audit);
        maintenance = new MaintenanceWindowManager(this, audit);
        playbooks = new SecurityPlaybookManager(this, audit);
        breakGlass = new BreakGlassManager(this, crypto, audit);
        accountFreeze = new AccountFreezeManager(this, audit);
        stepUp = new StepUpAuthManager(this, security, audit);
        dualControl = new DualControlManager(this, audit);
        honeyAccounts = new HoneyAccountManager(this, audit);
        passkeys = new PasskeyManager(this, audit);
        geoRisk = new GeoRiskManager(this, audit);
        recovery = new RecoveryCenterManager(this, audit);
        signedTokens = new SignedSessionTokenManager(this, crypto);
        adaptiveDefense = new AdaptiveDefenseManager(this, incidents, maintenance, audit);
        reports = new SecurityReportManager(this);
        network = new NetworkSyncManager(this, crypto, audit); network.start();
        keys = new KeyRotationManager(this, crypto, audit, backups);
        notifier = new WebhookNotifier(this, audit, crypto); notifier.initialize();
        auditAnchors = new AuditAnchorManager(this, audit, notifier); auditAnchors.start();
        metrics = new SecurityMetrics(this, security, risk, storage); metrics.start();
        web = new WebPanelManager(this, crypto, security, storage, audit, backups, metrics); web.initialize();
        configIntegrity = new ConfigIntegrityManager(this, crypto, audit);
        posture = new SecurityPostureManager(this, crypto, storage, backups, web);
        posture.hardenSensitiveFiles();
        selfTest = new SecuritySelfTest(crypto, audit);
        gui = new GuiManager(this, lang, security, hook, audit, storage, risk, backups, web);
        gui.initialize();

        Bukkit.getPluginManager().registerEvents(this, this);
        if (!standaloneMode) Bukkit.getPluginManager().registerEvents(new SecurityListener(this, security, lang), this);
        if (standaloneMode) {
            Bukkit.getPluginManager().registerEvents(standaloneAuth, this);
            for (String commandName : List.of("register", "login", "changepassword", "logout")) {
                if (getCommand(commandName) != null) getCommand(commandName).setExecutor(standaloneAuth);
            }
        }
        Bukkit.getPluginManager().registerEvents(reconnect, this);
        Bukkit.getPluginManager().registerEvents(passwords, this);
        Bukkit.getPluginManager().registerEvents(gui, this);
        Bukkit.getPluginManager().registerEvents(sessions, this);
        Bukkit.getPluginManager().registerEvents(incidents, this);
        Bukkit.getPluginManager().registerEvents(stepUp, this);
        Bukkit.getPluginManager().registerEvents(dualControl, this);
        Bukkit.getPluginManager().registerEvents(accountFreeze, this);
        Bukkit.getPluginManager().registerEvents(honeyAccounts, this);
        sessions.start();
        if (Bukkit.getPluginManager().getPlugin("PlaceholderAPI") != null) {
            try {
                Class<?> type = Class.forName("net.axelity.premiumloginforce.PlaceholderIntegration", true, getClassLoader());
                Object expansion = type.getConstructor(PremiumLoginForce.class).newInstance(this);
                Object ok = type.getMethod("register").invoke(expansion);
                getLogger().info("PlaceholderAPI expansion: " + (Boolean.TRUE.equals(ok) ? "READY" : "REJECTED"));
            } catch (Throwable t) { getLogger().warning("PlaceholderAPI expansion no pudo registrarse: " + t.getClass().getSimpleName()); }
        }
        PremiumLoginForceAPI.initialize(this);
        for (String command : List.of("forcelogin", "forceloginall", "flstatus", "plogin", "2fa", "premiumloginforce", "plfgui", "plfpassword")) register(command);

        validateConfig();
        if (configIntegrity != null && configIntegrity.enabled()) {
            ConfigIntegrityManager.Result integrity = configIntegrity.verify();
            if (!integrity.valid()) getLogger().severe("Config integrity mismatch: " + String.join(", ", integrity.mismatches()));
        }
        // The standalone listener locks everyone before primary login. Legacy staff
        // challenges are only used in PremiumLogin mode; they would otherwise race
        // against the standalone password/2FA state machine.
        if (!standaloneMode) startSecurityGuard();
        startAutoBackups();
        audit.log("PLUGIN_ENABLE", "SYSTEM", "-", "version=" + getDescription().getVersion());
        SecurityPostureManager.Report bootPosture = posture.evaluate();
        boolean argonBootTest = getConfig().getBoolean("startup.self-test.argon2", false);
        SecuritySelfTest.Result bootSelfTest = selfTest.run(argonBootTest);
        audit.log("SECURITY_POSTURE", "SYSTEM", "-", "score=" + bootPosture.score() + " grade=" + bootPosture.grade() + " failed=" + bootPosture.failedChecks());
        audit.log("SELF_TEST", "SYSTEM", "-", "success=" + bootSelfTest.success() + " failures=" + bootSelfTest.failures().size());
        StartupConsole.print(this, hook, storage, backups, web, reconnect, passwords, bootPosture, bootSelfTest);
        if (!bootSelfTest.success()) {
            getLogger().severe("Security self-test fallo: " + String.join(" | ", bootSelfTest.failures()));
            if (getConfig().getBoolean("security.hardening.fail-enable-on-self-test-error", true)) {
                getLogger().severe("Fail-safe: deshabilitando PremiumLoginForce por fallo criptografico/integridad.");
                Bukkit.getPluginManager().disablePlugin(this);
                return;
            }
        }
        int minimum = Math.max(0, Math.min(100, getConfig().getInt("security.hardening.minimum-posture-score", 70)));
        if (bootPosture.score() < minimum) {
            getLogger().warning("Security posture " + bootPosture.score() + "/100 por debajo del minimo recomendado " + minimum + ". Usa /plf posture.");
            if (getConfig().getBoolean("security.hardening.auto-lockdown-below-minimum", false)) security.setLockdown(true, "POSTURE");
        }
    }

    @Override
    public void onDisable() {
        if (loginInterceptor != null) loginInterceptor.restore();
        if (standaloneAuth != null) standaloneAuth.shutdown();
        if (gui != null) gui.shutdown();
        if (passwords != null) passwords.shutdown();
        if (sessions != null) sessions.stop();
        if (network != null) network.stop();
        if (geoRisk != null) geoRisk.shutdown();
        if (auditAnchors != null) auditAnchors.stop();
        if (web != null) web.stop();
        if (metrics != null) metrics.stop();
        if (autoBackupTask != -1) Bukkit.getScheduler().cancelTask(autoBackupTask);
        autoBackupTask = -1;
        if (securityGuardTask != -1) Bukkit.getScheduler().cancelTask(securityGuardTask);
        securityGuardTask = -1;
        savePending();
        if (security != null) security.save();
        if (audit != null) audit.log("PLUGIN_DISABLE", "SYSTEM", "-", "normal=true");
        if (storage != null) storage.flushAndShutdown();
    }

    /** Migrates only known stock values; custom operator values are never overwritten. */
    private void migrateV8ConfigDefaults() {
        boolean changed = false;
        String channel = getConfig().getString("network-sync.channel", "");
        if ("premiumloginforce:v7:security".equalsIgnoreCase(channel)
                || "premiumloginforce:v7.1:security".equalsIgnoreCase(channel)) {
            getConfig().set("network-sync.channel", "premiumloginforce:v8:security"); changed = true;
        }
        if (!getConfig().contains("security.op-protection.self-enrollment.enabled")) {
            getConfig().set("security.op-protection.self-enrollment.enabled", true); changed = true;
            getConfig().set("security.op-protection.self-enrollment.allow-when-2fa-required", true);
            getConfig().set("security.op-protection.self-enrollment.allow-all", false);
            getConfig().set("security.op-protection.self-enrollment.permission", "premiumloginforce.2fa.self");
        }
        if (changed) {
            try { saveConfig(); getLogger().info("V8.0.4 config migration applied (network/self-enrollment defaults preserved safely)."); }
            catch (Throwable t) { getLogger().warning("No se pudo persistir la migracion V8 de config.yml: " + t.getMessage()); }
        }
    }

    private void register(String name) {
        if (getCommand(name) != null) {
            getCommand(name).setExecutor(this);
            getCommand(name).setTabCompleter(this);
        }
    }

    private void startAutoBackups() {
        if (autoBackupTask != -1) Bukkit.getScheduler().cancelTask(autoBackupTask);
        autoBackupTask = -1;
        if (!getConfig().getBoolean("backups.auto.enabled", true)) return;
        long minutes = Math.max(15L, getConfig().getLong("backups.auto.interval-minutes", 360L));
        long ticks = Math.min(Long.MAX_VALUE / 20L, minutes * 60L) * 20L;
        autoBackupTask = Bukkit.getScheduler().scheduleSyncRepeatingTask(this, () -> {
            BackupManager.Result r = backups.create("AUTO");
            if (!r.success()) getLogger().warning("Auto backup fallo: " + r.message());
        }, ticks, ticks);
    }

    private void startSecurityGuard() {
        if (securityGuardTask != -1) Bukkit.getScheduler().cancelTask(securityGuardTask);
        securityGuardTask = -1;
        long period = Math.max(20L, getConfig().getLong("security.op-protection.session-guard.period-ticks", 100L));
        // Use the long-standing integer scheduler API here. Besides being stable across
        // Bukkit/Paper releases, it avoids ABI surprises from covariant task-return types.
        securityGuardTask = Bukkit.getScheduler().scheduleSyncRepeatingTask(this, () -> {
            for (Player player : Bukkit.getOnlinePlayers()) security.guard(player);
        }, period, period);
        if (securityGuardTask < 0) throw new IllegalStateException("Paper/Bukkit rejected the SecurityGuard repeating task");
    }

    private void validateConfig() {
        int window = getConfig().getInt("security.op-protection.totp-window", 1);
        if (window > 1) getLogger().warning("Security: totp-window > 1 reduce la seguridad. PremiumLoginForce lo limita internamente a 2.");
        if (!getConfig().getBoolean("security.op-protection.fail-closed", true)) {
            getLogger().warning("Security: fail-closed esta DESACTIVADO. No recomendado para cuentas OP.");
        }
        if (getConfig().getBoolean("security.op-protection.enrollment-output.show-to-command-sender", true)) {
            getLogger().info("2FA enrollment: el secreto puede mostrarse al administrador que ejecuta enroll (configurable).");
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPendingJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        if (!isPending(player.getUniqueId())) return;
        long initial = Math.max(1L, getConfig().getLong("general.force-login.join-delay-ticks", 40L));
        int retries = Math.max(1, getConfig().getInt("general.force-login.join-retries", 3));
        long retryDelay = Math.max(1L, getConfig().getLong("general.force-login.retry-delay-ticks", 20L));
        final int[] attempts = {0};
        final boolean[] success = {false};
        final int[] taskId = {-1};
        taskId[0] = Bukkit.getScheduler().scheduleSyncRepeatingTask(this, () -> {
            if (!player.isOnline()) { Bukkit.getScheduler().cancelTask(taskId[0]); return; }
            attempts[0]++;
            boolean ok = hook.forceLogout(player);
            success[0] |= ok;
            if (ok) security.invalidate(player);
            if (attempts[0] >= retries) {
                if (success[0]) {
                    removePending(player.getUniqueId());
                    lang.sendList(player, "force.player-lines");
                    maybeKick(player);
                }
                Bukkit.getScheduler().cancelTask(taskId[0]);
            }
        }, initial, retryDelay);
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        return switch (command.getName().toLowerCase(Locale.ROOT)) {
            case "forcelogin" -> { handleForceLogin(sender, args); yield true; }
            case "forceloginall" -> { handleForceLoginAll(sender); yield true; }
            case "flstatus" -> { handleStatus(sender, args); yield true; }
            case "plogin" -> { handleAdminLogin(sender, args); yield true; }
            case "2fa" -> {
                if (standaloneMode) standaloneAuth.handleTwoFactor(sender, args);
                else handleTwoFactor(sender, args);
                yield true;
            }
            case "premiumloginforce" -> { handleMain(sender, args); yield true; }
            case "plfgui" -> { handleGui(sender, args); yield true; }
            case "plfpassword" -> { passwords.handleDirectCommand(sender, label, args); yield true; }
            default -> false;
        };
    }

    private void handleForceLogin(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.force")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length != 1) { lang.send(sender, "force.usage"); return; }
        String name = args[0];
        Player target = Bukkit.getPlayerExact(name);
        if (target != null) {
            if (!adminGuard.allow(sender, target, "FORCE_LOGIN")) return;
            if (!ensureHook(sender)) return;
            if (!hook.forceLogout(target)) { lang.send(sender, "general.premiumlogin-unavailable"); return; }
            security.invalidate(target);
            lang.sendList(target, "force.player-lines");
            lang.send(sender, "force.success", "%player%", target.getName());
            audit.log("FORCE_LOGOUT", sender.getName(), target.getName(), "online=true");
            maybeKick(target);
            return;
        }
        if (!getConfig().getBoolean("general.force-login.allow-offline-queue", true)) {
            lang.send(sender, "general.player-not-found", "%player%", name); return;
        }
        @SuppressWarnings("deprecation") OfflinePlayer offline = Bukkit.getOfflinePlayer(name);
        if (!adminGuard.allow(sender, offline, "FORCE_LOGIN_QUEUE")) return;
        if (isPending(offline.getUniqueId())) { lang.send(sender, "force.already-queued", "%player%", name); return; }
        addPending(offline.getUniqueId(), name);
        lang.send(sender, "force.queued", "%player%", name);
        audit.log("FORCE_LOGOUT_QUEUE", sender.getName(), name, "offline=true");
    }

    private void handleForceLoginAll(CommandSender sender) {
        if (!has(sender, "premiumloginforce.force.all")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender) || !ensureHook(sender)) return;
        int count = 0, skipped = 0;
        for (Player target : Bukkit.getOnlinePlayers()) {
            if (!adminGuard.allow(sender, target, "FORCE_LOGIN_ALL", false)) { skipped++; continue; }
            if (hook.forceLogout(target)) {
                security.invalidate(target); lang.sendList(target, "force.player-lines"); maybeKick(target); count++;
            }
        }
        lang.send(sender, "force.all-success", "%count%", Integer.toString(count));
        if (skipped > 0) sender.sendMessage(lang.color(lang.prefix() + "&eSe omitieron &f" + skipped + " &ecuentas protegidas por jerarquía/inmunidad."));
        audit.log("FORCE_LOGOUT_ALL", sender.getName(), "*", "count=" + count + " skipped=" + skipped);
    }

    /** Passwordless administrative login. Protected new-IP targets still MUST finish 2FA. */
    private void handleAdminLogin(CommandSender sender, String[] args) {
        if (standaloneMode) {
            sender.sendMessage("§cEn modo independiente no se permite /plogin. Usa recuperacion fuera del juego.");
            return;
        }
        if (!(sender instanceof ConsoleCommandSender) && !sender.hasPermission("premiumloginforce.login.others")) {
            lang.send(sender, "general.console-or-permission"); return;
        }
        if (!privilegedSenderReady(sender)) return;
        if (args.length != 1) { lang.send(sender, "admin-login.usage"); return; }
        Player target = Bukkit.getPlayerExact(args[0]);
        if (target == null) { lang.send(sender, "general.player-not-found", "%player%", args[0]); return; }
        if (!adminGuard.allow(sender, target, "ADMIN_LOGIN")) return;
        if (!ensureHook(sender)) return;

        if (security.requiresCredentialChallenge(target)) {
            security.approvePasswordStep(target, sender.getName());
            lang.send(sender, "admin-login.password-step-only", "%player%", target.getName());
            return;
        }
        if (security.isLocked(target)) { lang.send(sender, "admin-login.target-security-locked", "%player%", target.getName()); return; }
        if (!hook.forceLogin(target)) { lang.send(sender, "admin-login.failed", "%player%", target.getName()); return; }
        lang.send(sender, "admin-login.success", "%player%", target.getName());
        lang.send(target, "admin-login.target");
        audit.log("ADMIN_LOGIN", sender.getName(), target.getName(), "password-bypassed=true newIp=false");
    }

    private void handleTwoFactor(CommandSender sender, String[] args) {
        if (!(sender instanceof Player player)) { lang.send(sender, "security.player-only-2fa"); return; }
        if (args.length != 1) { lang.send(sender, "security.2fa-usage"); return; }

        String action = args[0].toLowerCase(Locale.ROOT);
        switch (action) {
            case "setup", "enroll" -> { handleSelf2faSetup(player); return; }
            case "cancel" -> { handleSelf2faCancel(player); return; }
            case "status" -> { handleSelf2faStatus(player); return; }
            case "recovery", "backup", "backupcodes" -> { handleSelf2faRecovery(player); return; }
            default -> { /* normal TOTP/recovery-code verification below */ }
        }

        if (security.requiresCredentialChallenge(player) || security.hasPendingEnrollment(player.getUniqueId())) { security.verify(player, args[0]); return; }
        if (stepUp != null && stepUp.hasPending(player)) {
            OpSecurityManager.StepUpResult result = stepUp.verify(player, args[0]);
            if (result == OpSecurityManager.StepUpResult.SUCCESS) player.sendMessage(lang.color(lang.prefix()+"&a✔ Step-up 2FA verificado."));
            else player.sendMessage(lang.color(lang.prefix()+"&c✘ Step-up rechazado: &f"+result));
            return;
        }
        security.verify(player, args[0]);
    }

    /** V8.0.3 self-service enrollment. A protected player can enroll only their own
     * account, and only after PremiumLogin authentication/password verification. */
    private void handleSelf2faSetup(Player player) {
        if (!selfEnrollmentAllowed(player)) {
            lang.send(player, "security.self-enrollment-not-allowed");
            audit.log("2FA_SELF_ENROLL_DENIED", player.getName(), player.getName(), "reason=policy");
            return;
        }
        if (security.hasTotp(player.getUniqueId())) {
            lang.send(player, "security.self-enrollment-already-active");
            return;
        }

        // On a new-IP / critical-session challenge we intentionally keep PremiumLogin
        // logged out. In that state the password-only bridge must have succeeded first.
        if (security.requiresCredentialChallenge(player)) {
            if (security.requiresPasswordForCurrentChallenge(player) && !security.isPasswordStepSatisfied(player)) {
                lang.send(player, "security.self-enrollment-login-first");
                return;
            }
        } else {
            Boolean logged = hook.isLoggedIn(player);
            if (!Boolean.TRUE.equals(logged)) {
                lang.send(player, "security.self-enrollment-login-first");
                audit.log("2FA_SELF_ENROLL_DENIED", player.getName(), player.getName(), "reason=not-authenticated");
                return;
            }
        }

        boolean resumed = security.hasPendingEnrollment(player.getUniqueId());
        OpSecurityManager.Enrollment enrollment = resumed ? security.pendingEnrollment(player) : security.enrollSelf(player);
        if (enrollment == null) {
            lang.send(player, "security.self-enrollment-failed");
            return;
        }
        lang.send(player, resumed ? "security.self-enrollment-resumed" : "security.self-enrollment-started");
        sendEnrollmentDetails(player, enrollment);
        lang.send(player, "security.self-enrollment-confirm");
        audit.log(resumed ? "2FA_SELF_ENROLL_RESUMED" : "2FA_SELF_ENROLL_SECRET_DELIVERED",
                player.getName(), player.getName(), "private=true");
    }

    private void handleSelf2faCancel(Player player) {
        boolean cancelled = security.cancelEnrollment(player.getUniqueId());
        lang.send(player, cancelled ? "security.self-enrollment-cancelled" : "security.self-enrollment-none");
        audit.log("2FA_SELF_ENROLL_CANCEL", player.getName(), player.getName(), "cancelled=" + cancelled);
    }

    private void handleSelf2faStatus(Player player) {
        boolean active = security.hasTotp(player.getUniqueId());
        boolean pending = security.hasPendingEnrollment(player.getUniqueId());
        String profile = profiles == null ? "default" : profiles.resolve(player).name();
        lang.send(player, "security.self-enrollment-status",
                "%active%", Boolean.toString(active), "%pending%", Boolean.toString(pending), "%profile%", profile);
    }

    private void handleSelf2faRecovery(Player player) {
        if (!security.hasTotp(player.getUniqueId())) {
            lang.send(player, "security.self-recovery-not-enrolled");
            return;
        }
        if (security.isLocked(player) || !Boolean.TRUE.equals(hook.isLoggedIn(player))) {
            lang.send(player, "security.self-recovery-login-required");
            return;
        }
        if (stepUp != null && stepUp.enabled() && stepUp.appliesTo(player) && !stepUp.isSatisfied(player)) {
            stepUp.requestVerification(player, "self-recovery-codes");
            lang.send(player, "security.self-recovery-stepup");
            return;
        }
        List<String> codes = security.regenerateBackupCodes(player.getUniqueId(), player.getName(), player.getName());
        if (codes.isEmpty()) {
            lang.send(player, "security.self-recovery-failed");
            return;
        }
        lang.send(player, "security.self-recovery-regenerated");
        lang.sendList(player, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
        audit.log("2FA_SELF_RECOVERY_CODES", player.getName(), player.getName(), "count=" + codes.size());
    }

    public boolean selfEnrollmentAllowed(Player player) {
        if (player == null || !getConfig().getBoolean("security.op-protection.self-enrollment.enabled", true)) return false;
        if (getConfig().getBoolean("security.op-protection.self-enrollment.allow-all", false)) return true;
        String permission = getConfig().getString("security.op-protection.self-enrollment.permission", "premiumloginforce.2fa.self");
        if (permission != null && !permission.isBlank() && player.hasPermission(permission)) return true;
        return getConfig().getBoolean("security.op-protection.self-enrollment.allow-when-2fa-required", true)
                && security != null && security.requiresTotp(player);
    }

    private void handleStatus(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.status")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length != 1) { lang.send(sender, "status.usage"); return; }
        Player target = Bukkit.getPlayerExact(args[0]);
        @SuppressWarnings("deprecation") OfflinePlayer resolved = target != null ? target : Bukkit.getOfflinePlayer(args[0]);
        if (!allowSecurityRead(sender, resolved, "STATUS")) return;
        if (target == null) {
            String pending = isPending(resolved.getUniqueId()) ? lang.raw("status.pending") : lang.raw("status.not-pending");
            lang.send(sender, "status.offline", "%player%", args[0], "%pending%", pending); return;
        }
        Boolean logged = hook.isLoggedIn(target);
        String auth = logged == null ? "UNKNOWN" : logged ? "LOGGED_IN" : "LOGGED_OUT";
        lang.send(sender, "status.online", "%player%", target.getName(), "%auth%", auth, "%security%", security.status(target));
    }

    private void handleMain(CommandSender sender, String[] args) {
        if (args.length == 0) { lang.sendList(sender, "main.help"); return; }
        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "reload" -> handleReload(sender);
            case "languages" -> lang.send(sender, "main.languages", "%count%", Integer.toString(LanguageManager.LANGUAGES.size()), "%languages%", String.join(", ", LanguageManager.LANGUAGES));
            case "trustip" -> handleTrustIp(sender, Arrays.copyOfRange(args,1,args.length));
            case "untrustip" -> handleUntrustIp(sender, Arrays.copyOfRange(args,1,args.length));
            case "2fa" -> handle2faAdmin(sender, Arrays.copyOfRange(args,1,args.length));
            case "security" -> handleSecurityStatus(sender, Arrays.copyOfRange(args,1,args.length));
            case "lockdown" -> handleLockdown(sender, Arrays.copyOfRange(args,1,args.length));
            case "revoke" -> handleRevoke(sender, Arrays.copyOfRange(args,1,args.length));
            case "sessions" -> handleSessionsV6(sender, Arrays.copyOfRange(args,1,args.length));
            case "session" -> handleSession(sender, Arrays.copyOfRange(args,1,args.length));
            case "device", "devices" -> handleDevice(sender, Arrays.copyOfRange(args,1,args.length));
            case "approve" -> handleApprove(sender, Arrays.copyOfRange(args,1,args.length));
            case "deny" -> handleDeny(sender, Arrays.copyOfRange(args,1,args.length));
            case "approvals" -> handleApprovals(sender);
            case "keys" -> handleKeys(sender, Arrays.copyOfRange(args,1,args.length));
            case "network" -> handleNetwork(sender, Arrays.copyOfRange(args,1,args.length));
            case "alerts" -> handleAlerts(sender, Arrays.copyOfRange(args,1,args.length));
            case "profile", "profiles" -> handleProfile(sender, Arrays.copyOfRange(args,1,args.length));
            case "doctor" -> handleDoctor(sender);
            case "posture", "hardening" -> handlePosture(sender);
            case "selftest" -> handleSelfTest(sender);
            case "audit" -> handleAudit(sender, Arrays.copyOfRange(args,1,args.length));
            case "storage", "database", "db" -> handleStorage(sender, Arrays.copyOfRange(args,1,args.length));
            case "gui" -> handleGui(sender, Arrays.copyOfRange(args,1,args.length));
            case "risk" -> handleRisk(sender, Arrays.copyOfRange(args,1,args.length));
            case "backup", "backups" -> handleBackup(sender, Arrays.copyOfRange(args,1,args.length));
            case "web", "panel" -> handleWeb(sender, Arrays.copyOfRange(args,1,args.length));
            case "reconnect", "antireconnect" -> handleReconnect(sender, Arrays.copyOfRange(args,1,args.length));
            case "password", "passwords", "passwd" -> passwords.handleCommand(sender, Arrays.copyOfRange(args,1,args.length));
            case "incident", "incidents", "soc" -> handleIncident(sender, Arrays.copyOfRange(args,1,args.length));
            case "adaptive", "defense" -> handleAdaptive(sender, Arrays.copyOfRange(args,1,args.length));
            case "maintenance" -> handleMaintenance(sender, Arrays.copyOfRange(args,1,args.length));
            case "report" -> handleReport(sender, Arrays.copyOfRange(args,1,args.length));
            case "deployment", "mode" -> handleDeployment(sender);
            case "stepup", "elevate" -> handleStepUp(sender, Arrays.copyOfRange(args,1,args.length));
            case "freeze" -> handleFreeze(sender, Arrays.copyOfRange(args,1,args.length), true);
            case "unfreeze" -> handleFreeze(sender, Arrays.copyOfRange(args,1,args.length), false);
            case "operation", "operations" -> handleOperation(sender, Arrays.copyOfRange(args,1,args.length));
            case "breakglass" -> handleBreakGlass(sender, Arrays.copyOfRange(args,1,args.length));
            case "passkey", "passkeys" -> handlePasskey(sender, Arrays.copyOfRange(args,1,args.length));
            case "timeline" -> handleTimeline(sender, Arrays.copyOfRange(args,1,args.length));
            case "playbook" -> handlePlaybook(sender, Arrays.copyOfRange(args,1,args.length));
            case "configintegrity", "integrity" -> handleConfigIntegrity(sender, Arrays.copyOfRange(args,1,args.length));
            case "recovery" -> handleRecovery(sender, Arrays.copyOfRange(args,1,args.length));
            case "token", "sessiontoken" -> handleSignedToken(sender, Arrays.copyOfRange(args,1,args.length));
            default -> lang.sendList(sender, "main.help");
        }
    }

    private void handleReload(CommandSender sender) {
        if (!has(sender, "premiumloginforce.admin")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        reloadConfig();
        storage.reload();
        lang.reload();
        loadPending();
        security.load();
        reconnect.reload();
        passwords.reload();
        profiles.reload();
        adminGuard.reload();
        devices.reload();
        sessions.reload();
        criticalAlerts.reload();
        network.reload();
        notifier.reload();
        auditAnchors.reload();
        web.reload();
        posture.hardenSensitiveFiles();
        gui.reload();
        // Never hot-switch providers on reload: reload only their configuration.
        if (!standaloneMode) hook.hook();
        validateConfig();
        startAutoBackups();
        lang.send(sender, "general.reloaded", "%language%", lang.getCurrentCode());
        audit.log("RELOAD", sender.getName(), "-", "language=" + lang.getCurrentCode());
    }

    private void handleTrustIp(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length < 1 || args.length > 2) { lang.send(sender, "security.trustip-usage"); return; }
        Player online = Bukkit.getPlayerExact(args[0]);
        UUID uuid; String name = args[0]; String ip;
        if (online != null) {
            uuid = online.getUniqueId(); name = online.getName(); ip = args.length == 2 ? args[1] : security.currentIp(online);
        } else {
            if (args.length != 2) { lang.send(sender, "security.player-must-be-online"); return; }
            @SuppressWarnings("deprecation") OfflinePlayer off = Bukkit.getOfflinePlayer(name); uuid = off.getUniqueId(); ip = args[1];
        }
        @SuppressWarnings("deprecation") OfflinePlayer guardedTarget = Bukkit.getOfflinePlayer(name);
        if (!adminGuard.allow(sender, guardedTarget, "TRUST_IP")) return;
        security.addTrustedIp(uuid, name, ip);
        lang.send(sender, "security.ip-added", "%player%", name, "%ip%", security.maskIp(ip));
        if (online != null && Objects.equals(security.currentIp(online), ip)) {
            security.approveCurrentTrustedIp(online, sender.getName());
            lang.send(online, "security.ip-now-trusted", "%ip%", security.maskIp(ip));
        }
        audit.log("TRUST_IP_ADD", sender.getName(), name, "ip=" + security.maskIp(ip));
    }

    private void handleUntrustIp(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 2) { lang.send(sender, "security.untrustip-usage"); return; }
        @SuppressWarnings("deprecation") OfflinePlayer target = Bukkit.getOfflinePlayer(args[0]);
        if (!adminGuard.allow(sender, target, "UNTRUST_IP")) return;
        boolean removed = security.removeTrustedIp(target.getUniqueId(), args[1]);
        if (removed) lang.send(sender, "security.ip-removed", "%player%", args[0], "%ip%", args[1].equalsIgnoreCase("all") ? "ALL" : security.maskIp(args[1]));
        else lang.send(sender, "security.ip-not-found", "%player%", args[0], "%ip%", security.maskIp(args[1]));
        audit.log("TRUST_IP_REMOVE", sender.getName(), args[0], "removed=" + removed);
    }

    private void handle2faAdmin(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 2) { lang.send(sender, "security.2fa-admin-usage"); return; }
        String action = args[0].toLowerCase(Locale.ROOT); String playerName = args[1];
        Player target = Bukkit.getPlayerExact(playerName);
        @SuppressWarnings("deprecation") OfflinePlayer offline = Bukkit.getOfflinePlayer(playerName);
        if (!adminGuard.allow(sender, offline, "2FA_" + action.toUpperCase(Locale.ROOT))) return;
        switch (action) {
            case "enroll" -> {
                if (target == null) { lang.send(sender, "security.player-must-be-online"); return; }
                OpSecurityManager.Enrollment enrollment = security.enroll(target);
                if (enrollment == null) { lang.send(sender, "security.2fa-already-enrolled", "%player%", target.getName()); return; }
                lang.send(sender, "security.enrolled-admin", "%player%", target.getName());
                boolean toSender = getConfig().getBoolean("security.op-protection.enrollment-output.show-to-command-sender", false);
                if (sender instanceof ConsoleCommandSender && getConfig().getBoolean("security.op-protection.enrollment-output.console-may-view-secret", false)) toSender = true;
                boolean toTarget = getConfig().getBoolean("security.op-protection.enrollment-output.show-to-target-player", true);
                if (toSender) sendEnrollmentDetails(sender, enrollment);
                // If the target is also the command sender, still show the secret privately to that player
                // when target output is enabled; avoid duplicate output when sender output already handled it.
                if (toTarget && (!toSender || sender != target)) sendEnrollmentDetails(target, enrollment);
                if (security.requiresNewIpChallenge(target)) security.beginChallenge(target);
            }
            case "reset" -> {
                security.reset2fa(offline.getUniqueId());
                lang.send(sender, "security.2fa-reset", "%player%", playerName);
                if (target != null) lang.send(target, "security.2fa-reset-target");
                audit.log("2FA_RESET", sender.getName(), playerName, "reset=true");
            }
            case "cancel" -> {
                boolean cancelled = security.cancelEnrollment(offline.getUniqueId());
                lang.send(sender, cancelled ? "security.enrollment-cancelled" : "security.enrollment-not-pending", "%player%", playerName);
                audit.log("2FA_ENROLL_CANCEL", sender.getName(), playerName, "cancelled=" + cancelled);
            }
            case "backup" -> {
                boolean senderMaySee = getConfig().getBoolean("security.op-protection.enrollment-output.show-recovery-codes-to-command-sender", false)
                        || (sender instanceof ConsoleCommandSender && getConfig().getBoolean("security.op-protection.enrollment-output.console-may-view-recovery-codes", false));
                boolean targetMaySee = target != null && getConfig().getBoolean("security.op-protection.enrollment-output.show-to-target-player", true);
                if (!senderMaySee && !targetMaySee) {
                    sender.sendMessage(lang.color(lang.prefix() + "&cNo se regeneraron recovery codes: el jugador debe estar online para recibirlos de forma privada."));
                    return;
                }
                List<String> codes = security.regenerateBackupCodes(offline.getUniqueId(), playerName);
                if (codes.isEmpty()) { lang.send(sender, "security.2fa-not-enrolled-admin", "%player%", playerName); return; }
                lang.send(sender, "security.backup-regenerated", "%player%", playerName);
                if (senderMaySee) lang.sendList(sender, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
                if (targetMaySee && sender != target) lang.sendList(target, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
                if (targetMaySee && sender == target) lang.sendList(target, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
            }
            default -> lang.send(sender, "security.2fa-admin-usage");
        }
    }

    private void sendEnrollmentDetails(CommandSender receiver, OpSecurityManager.Enrollment e) {
        long seconds = Math.max(0, (e.expiresAt() - System.currentTimeMillis()) / 1000L);
        lang.sendList(receiver, "security.enrollment-lines", "%secret%", e.secret(), "%uri%", e.uri(), "%seconds%", Long.toString(seconds));
    }

    private void handleSecurityStatus(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 1) { lang.send(sender, "security.status-usage"); return; }
        Player target = Bukkit.getPlayerExact(args[0]);
        if (target == null) { lang.send(sender, "general.player-not-found", "%player%", args[0]); return; }
        if (!allowSecurityRead(sender, target, "SECURITY_STATUS")) return;
        lang.send(sender, "security.status", "%player%", target.getName(), "%status%", security.status(target),
                "%trusted_count%", Integer.toString(security.getTrustedIpCount(target.getUniqueId())));
    }

    private void handleLockdown(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
            lang.send(sender, "security.lockdown-status", "%state%", security.isLockdown() ? "ON" : "OFF"); return;
        }
        if (args.length != 1 || (!args[0].equalsIgnoreCase("on") && !args[0].equalsIgnoreCase("off"))) {
            lang.send(sender, "security.lockdown-usage"); return;
        }
        boolean on = args[0].equalsIgnoreCase("on"); security.setLockdown(on, sender.getName());
        if (network != null && getConfig().getBoolean("network-sync.events.lockdown", true)) network.publish(on ? "LOCKDOWN_ON" : "LOCKDOWN_OFF", sender.getName());
        Bukkit.getPluginManager().callEvent(new SecurityLockdownEvent(on, sender.getName()));
        lang.send(sender, on ? "security.lockdown-enabled" : "security.lockdown-disabled");
    }

    private void handleRevoke(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 1) { lang.send(sender, "security.revoke-usage"); return; }
        String name = args[0]; Player online = Bukkit.getPlayerExact(name);
        @SuppressWarnings("deprecation") OfflinePlayer offline = Bukkit.getOfflinePlayer(name);
        if (!adminGuard.allow(sender, offline, "SECURITY_REVOKE")) return;
        security.revoke(offline.getUniqueId(), name, online);
        if (sessions != null) sessions.revokeAll(offline.getUniqueId(), sender.getName());
        if (network != null && getConfig().getBoolean("network-sync.events.revoke", true)) network.publish("REVOKE", offline.getUniqueId() + ";" + name);
        lang.send(sender, "security.revoked", "%player%", name);
        audit.log("REVOKE", sender.getName(), name, "at=" + Instant.now());
    }

    private void handleSessions(CommandSender sender) {
        if (!canManageSecurity(sender)) return;
        List<Player> protectedPlayers = new ArrayList<>();
        for (Player p : Bukkit.getOnlinePlayers()) if (security.shouldProtect(p)) protectedPlayers.add(p);
        lang.send(sender, "security.sessions-header", "%count%", Integer.toString(protectedPlayers.size()));
        for (Player p : protectedPlayers) lang.send(sender, "security.sessions-line", "%player%", p.getName(), "%status%", security.status(p));
    }

    private void handleDoctor(CommandSender sender) {
        if (!canManageSecurity(sender)) return;
        AuditLogger.Verification v = audit.verifyCurrentLog();
        lang.sendList(sender, "security.doctor-lines",
                "%hook%", hook.diagnostics(),
                "%key%", Boolean.toString(crypto.keyHealthy()),
                "%audit%", v.valid() + " (" + v.entries() + ", " + v.reason() + ")",
                "%lockdown%", Boolean.toString(security.isLockdown()),
                "%languages%", Integer.toString(LanguageManager.LANGUAGES.size()),
                "%storage%", storage.statusLine());
    }

    private void handlePosture(CommandSender sender) {
        if (!canManageSecurity(sender)) return;
        SecurityPostureManager.Report r = posture.evaluate();
        sender.sendMessage(lang.color("&8&m----------------------------------------------------------------"));
        sender.sendMessage(lang.color("&b&l✦ PREMIUMLOGINFORCE INDUSTRIAL SECURITY POSTURE ✦"));
        String color = r.score() >= 95 ? "&a" : r.score() >= 80 ? "&e" : "&c";
        sender.sendMessage(lang.color("&7Score efectivo: " + color + "&l" + r.score() + "/100 &8• " + color + r.grade()));
        sender.sendMessage(lang.color("&7Checks que requieren revision: &f" + r.failedChecks()));
        sender.sendMessage(lang.color(""));
        for (SecurityPostureManager.Check c : r.checks()) {
            if (c.passed()) sender.sendMessage(lang.color("&a✔ &f" + c.label()));
            else {
                sender.sendMessage(lang.color("&c✘ &f" + c.label()));
                sender.sendMessage(lang.color("   &8↳ &7" + c.remediation()));
            }
        }
        sender.sendMessage(lang.color("&8&m----------------------------------------------------------------"));
        audit.log("POSTURE_CHECK", sender.getName(), "-", "score=" + r.score() + " grade=" + r.grade());
    }

    private void handleSelfTest(CommandSender sender) {
        if (!canManageSecurity(sender)) return;
        sender.sendMessage(lang.color(lang.prefix() + "&7Ejecutando pruebas criptograficas locales..."));
        SecuritySelfTest.Result r = selfTest.run(true);
        if (r.success()) {
            sender.sendMessage(lang.color(lang.prefix() + "&a✔ AES-256-GCM / HMAC-SHA256 / TOTP / Argon2id / Audit: PASS"));
        } else {
            sender.sendMessage(lang.color(lang.prefix() + "&c✘ SELF-TEST FAILED"));
            for (String f : r.failures()) sender.sendMessage(lang.color("&8  ↳ &c" + f));
        }
        audit.log("SELF_TEST_MANUAL", sender.getName(), "-", "success=" + r.success() + " failures=" + r.failures().size());
    }

    private void handleAudit(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 1 || !args[0].equalsIgnoreCase("verify")) { lang.send(sender, "security.audit-usage"); return; }
        AuditLogger.Verification v = audit.verifyCurrentLog();
        lang.send(sender, v.valid() ? "security.audit-valid" : "security.audit-invalid",
                "%entries%", Integer.toString(v.entries()), "%reason%", v.reason());
    }

    private void handleGui(CommandSender sender, String[] args) {
        if (!(sender instanceof Player viewer)) { lang.send(sender, "gui.player-only"); return; }
        if (!viewer.hasPermission("premiumloginforce.gui")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        Player target = viewer;
        if (args.length > 1) { lang.send(sender, "gui.usage"); return; }
        if (args.length == 1) {
            if (!viewer.hasPermission("premiumloginforce.gui.others")) { lang.send(sender, "general.no-permission"); return; }
            target = Bukkit.getPlayerExact(args[0]);
            if (target == null) { lang.send(sender, "general.player-not-found", "%player%", args[0]); return; }
            if (!allowSecurityRead(sender, target, "GUI")) return;
        }
        gui.open(viewer, target);
    }

    private void handleStorage(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
            lang.send(sender, "storage.status", "%status%", storage.statusLine());
            return;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "test" -> {
                StorageManager.TestResult r = storage.testConnection();
                lang.send(sender, r.success() ? "storage.test-ok" : "storage.test-fail",
                        "%mode%", r.mode(), "%latency%", Long.toString(r.latencyMs()), "%message%", r.message());
                audit.log("STORAGE_TEST", sender.getName(), "-", "success=" + r.success() + " latency=" + r.latencyMs());
            }
            case "sync", "migrate" -> {
                savePending(); security.save();
                StorageManager.TestResult r = storage.syncNow();
                lang.send(sender, r.success() ? "storage.sync-ok" : "storage.sync-fail",
                        "%mode%", r.mode(), "%latency%", Long.toString(r.latencyMs()), "%message%", r.message());
                audit.log("STORAGE_SYNC", sender.getName(), "-", "success=" + r.success());
            }
            default -> lang.send(sender, "storage.usage");
        }
    }


    private void handleRisk(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length != 1) { sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf risk <jugador>")); return; }
        Player target = Bukkit.getPlayerExact(args[0]);
        if (target == null) { lang.send(sender, "general.player-not-found", "%player%", args[0]); return; }
        if (!allowSecurityRead(sender, target, "RISK")) return;
        RiskEngine.Assessment a = risk.assess(target);
        sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
        sender.sendMessage(lang.color("&b&l✦ PREMIUMLOGINFORCE RISK ENGINE ✦"));
        sender.sendMessage(lang.color("&7Jugador: &f" + target.getName()));
        sender.sendMessage(lang.color("&7Risk score: &f" + a.score() + "/100 &8• &e" + a.level()));
        for (String factor : a.factors()) sender.sendMessage(lang.color("&8  • &7" + factor));
        sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
        audit.log("RISK_CHECK", sender.getName(), target.getName(), "score=" + a.score() + " level=" + a.level());
    }

    private void handleBackup(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length == 0) {
            sender.sendMessage(lang.color(lang.prefix() + "&e/plf backup create &8| &e/plf backup list &8| &e/plf backup verify <archivo> &8| &e/plf backup restore <archivo> CONFIRM"));
            return;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "create" -> {
                BackupManager.Result r = backups.create(sender.getName());
                sender.sendMessage(lang.color(lang.prefix() + (r.success() ? "&a✔ Backup cifrado creado: &f" + r.file() + " &7(" + r.bytes() + " bytes)" : "&c✘ Error creando backup: &f" + r.message())));
            }
            case "list" -> {
                List<String> list = backups.list();
                sender.sendMessage(lang.color(lang.prefix() + "&bBackups cifrados: &f" + list.size()));
                for (String name : list.stream().limit(15).toList()) sender.sendMessage(lang.color("&8 • &f" + name));
            }
            case "verify" -> {
                if (args.length != 2) { sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf backup verify <archivo.plfb>")); return; }
                BackupManager.Result r = backups.verify(args[1]);
                sender.sendMessage(lang.color(lang.prefix() + (r.success() ? "&a✔ Backup válido: &f" + r.file() + " &7" + r.message() : "&c✘ Backup inválido: &f" + r.message())));
            }
            case "prune" -> sender.sendMessage(lang.color(lang.prefix() + "&aBackups eliminados por retención: &f" + backups.prune()));
            case "restore" -> {
                if (!(sender instanceof ConsoleCommandSender)) { sender.sendMessage(lang.color(lang.prefix() + "&cRestore solo puede ejecutarse desde consola.")); return; }
                if (args.length != 3 || !args[2].equals("CONFIRM")) { sender.sendMessage("Uso: plf backup restore <archivo.plfb> CONFIRM"); return; }
                if (!security.isLockdown()) { sender.sendMessage("Activa primero: plf lockdown on"); return; }
                if (!Bukkit.getOnlinePlayers().isEmpty()) { sender.sendMessage("El servidor debe estar vacio para restaurar."); return; }
                BackupManager.Result r = backups.restore(args[1], sender.getName());
                sender.sendMessage(r.success() ? "Backup restaurado. REINICIA COMPLETAMENTE el servidor antes de aceptar conexiones." : "Restore falló: " + r.message());
            }
            default -> sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf backup <create|list|verify|prune|restore>"));
        }
    }


    private void handleReconnect(CommandSender sender, String[] args) {
        if (!canManageSecurity(sender)) return;
        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
            sender.sendMessage(lang.color(lang.prefix() + "&bAnti-Reconnect: &f" + reconnect.statusLine()));
            sender.sendMessage(lang.color("&8  ↳ &7Config: &freconnect.yml &8• &7Mensaje 100% editable"));
            return;
        }
        if (args[0].equalsIgnoreCase("clearall")) {
            reconnect.clearAll();
            sender.sendMessage(lang.color(lang.prefix() + "&a✔ Se limpiaron todos los cooldowns de reconexion activos."));
            audit.log("RECONNECT_CLEAR_ALL", sender.getName(), "-", "manual=true");
            return;
        }
        if (args[0].equalsIgnoreCase("clear")) {
            if (args.length != 2) {
                sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf reconnect clear <jugador>"));
                return;
            }
            @SuppressWarnings("deprecation") OfflinePlayer target = Bukkit.getOfflinePlayer(args[1]);
            boolean removed = reconnect.clear(target.getUniqueId());
            sender.sendMessage(lang.color(lang.prefix() + (removed
                    ? "&a✔ Cooldown de reconexion eliminado para &f" + args[1] + "&a."
                    : "&7No habia un cooldown activo para &f" + args[1] + "&7.")));
            audit.log("RECONNECT_CLEAR", sender.getName(), args[1], "removed=" + removed);
            return;
        }
        sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf reconnect <status|clear <jugador>|clearall>"));
    }

    private void handleWeb(CommandSender sender, String[] args) {
        if (!(sender instanceof ConsoleCommandSender) && !sender.hasPermission("premiumloginforce.web.manage")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
            sender.sendMessage(lang.color(lang.prefix() + "&bWeb Security Console: &f" + web.statusLine())); return;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "start" -> sender.sendMessage(lang.color(lang.prefix() + (web.start() ? "&a✔ Web panel iniciado." : "&c✘ No se pudo iniciar: " + web.statusLine())));
            case "stop" -> { web.stop(); sender.sendMessage(lang.color(lang.prefix() + "&eWeb panel detenido.")); }
            case "restart", "reload" -> { web.reload(); sender.sendMessage(lang.color(lang.prefix() + "&fWeb panel: &e" + web.statusLine())); }
            case "token" -> {
                if (args.length != 2 || !args[1].equalsIgnoreCase("rotate")) { sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf web token rotate")); return; }
                String token = web.rotateToken(sender.getName());
                sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
                sender.sendMessage(lang.color("&b&lWEB SECURITY TOKEN &8(&cSE MUESTRA UNA VEZ&8)"));
                sender.sendMessage(lang.color("&e" + token));
                sender.sendMessage(lang.color("&7Guárdalo en un gestor de contraseñas. Rotarlo invalida el token anterior."));
                sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
            }
            case "admin" -> {
                if (args.length != 2 || !args[1].equalsIgnoreCase("password")) { sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf web admin password")); return; }
                String password = web.resetAdminPassword(sender.getName());
                sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
                sender.sendMessage(lang.color("&b&lSOC ROOT PASSWORD &8(&cSE MUESTRA UNA VEZ&8)"));
                sender.sendMessage(lang.color("&7Usuario: &froot &8| &7Correo: &fcontacto@axelity.net"));
                sender.sendMessage(lang.color("&e" + password));
                sender.sendMessage(lang.color("&7La contraseña anterior y las sesiones activas quedan invalidadas."));
                sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
            }
            default -> sender.sendMessage(lang.color(lang.prefix() + "&eUso: /plf web <status|start|stop|restart|token rotate|admin password>"));
        }
    }

    private void handleSessionsV6(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.session.manage") && !canManageSecurityQuiet(sender)) { lang.send(sender, "general.no-permission"); return; }
        List<SessionManager.Session> list = new ArrayList<>();
        for (SessionManager.Session session : sessions.activeSessions()) {
            @SuppressWarnings("deprecation") OfflinePlayer target = Bukkit.getOfflinePlayer(session.uuid);
            if (allowSecurityRead(sender, target, "SESSION", false)) list.add(session);
        }
        sender.sendMessage(lang.color(lang.prefix() + "&b&lACTIVE SECURITY SESSIONS &8• &f" + list.size()));
        for (SessionManager.Session session : list) sender.sendMessage(lang.color("&8▸ &f" + session.playerName + " &8• &b" + session.id + " &8• &7" + session.server + " &8• &e" + session.riskScore + "/100 " + session.riskLevel + " &8• &7" + session.maskedIp));
    }

    private void handleSession(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.session.manage")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length < 1) { sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf session <revoke ID|revokeall jugador>")); return; }
        if (args[0].equalsIgnoreCase("revoke") && args.length==2) {
            SessionManager.Session existing = sessions.findById(args[1]);
            if (existing != null) { @SuppressWarnings("deprecation") OfflinePlayer off = Bukkit.getOfflinePlayer(existing.uuid); if (!adminGuard.allow(sender, off, "SESSION_REVOKE")) return; }
            boolean ok=sessions.revokeById(args[1],sender.getName()); if(ok&&network!=null&&getConfig().getBoolean("network-sync.events.session-revoke",true))network.publish("SESSION_REVOKE",args[1]);
            sender.sendMessage(lang.color(lang.prefix()+(ok?"&a✔ Sesión revocada.":"&cSesión no encontrada."))); return;
        }
        if (args[0].equalsIgnoreCase("revokeall") && args.length==2) {
            @SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(args[1]); if (!adminGuard.allow(sender, off, "SESSION_REVOKE_ALL")) return; int n=sessions.revokeAll(off.getUniqueId(),sender.getName());
            sender.sendMessage(lang.color(lang.prefix()+"&a✔ Sesiones revocadas: &f"+n)); return;
        }
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf session <revoke ID|revokeall jugador>"));
    }

    private void handleDevice(CommandSender sender, String[] args) {
        if (!has(sender,"premiumloginforce.device.manage")) { lang.send(sender,"general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if(args.length<2){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf device <status|trust|revoke> <jugador> [id|all|alias]"));return;}
        Player p=Bukkit.getPlayerExact(args[1]); @SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(args[1]);
        String deviceAction = args[0].toLowerCase(Locale.ROOT);
        if ((deviceAction.equals("trust") || deviceAction.equals("revoke")) && !adminGuard.allow(sender, off, "DEVICE_" + deviceAction.toUpperCase(Locale.ROOT))) return;
        if ((deviceAction.equals("status") || deviceAction.equals("list")) && !allowSecurityRead(sender, off, "DEVICE")) return;
        switch(deviceAction){
            case "status","list"->{List<TrustedDeviceManager.DeviceInfo> list=devices.list(off.getUniqueId());sender.sendMessage(lang.color(lang.prefix()+"&bTrusted Device Signals: &f"+list.size()));for(var d:list)sender.sendMessage(lang.color("&8▸ &b"+d.id()+" &8• &f"+d.alias()+" &8• &7last="+new java.util.Date(d.lastSeen())));if(p!=null)sender.sendMessage(lang.color("&8▸ &7Actual: &f"+devices.shortId(p)+" &8• &7trusted=&f"+devices.isTrusted(p)));}
            case "trust"->{if(p==null){lang.send(sender,"security.player-must-be-online");return;}String alias=args.length>=3?String.join(" ",Arrays.copyOfRange(args,2,args.length)):"";String id=devices.trustCurrent(p,sender.getName(),alias);sender.sendMessage(lang.color(lang.prefix()+"&a✔ Dispositivo/señal confiable: &f"+id));}
            case "revoke"->{if(args.length<3){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf device revoke <jugador> <id|all>"));return;}boolean ok=devices.revoke(off.getUniqueId(),args[2]);sender.sendMessage(lang.color(lang.prefix()+(ok?"&a✔ Revocado.":"&cNo encontrado.")));}
            default->sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf device <status|trust|revoke> <jugador> [id|all|alias]"));
        }
    }

    private void handleApprove(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.approval.manage")){lang.send(sender,"general.no-permission");return;}if(args.length!=1){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf approve <jugador|request-id>"));return;}ApprovalManager.Result r=approvals.approve(sender,args[0]);sender.sendMessage(lang.color(lang.prefix()+(r.success()?"&a✔ ":"&c✘ ")+r.state()+" &8• &f"+r.approvals()+"/"+r.required()));}
    private void handleDeny(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.approval.manage")){lang.send(sender,"general.no-permission");return;}if(args.length!=1){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf deny <jugador|request-id>"));return;}ApprovalManager.Result r=approvals.deny(sender,args[0]);sender.sendMessage(lang.color(lang.prefix()+(r.success()?"&a✔ ":"&c✘ ")+r.state()));}
    private void handleApprovals(CommandSender sender){if(!has(sender,"premiumloginforce.approval.manage")){lang.send(sender,"general.no-permission");return;}List<ApprovalManager.Request> visible=new ArrayList<>();for(var r:approvals.list()){@SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(r.uuid);if(allowSecurityRead(sender,off,"APPROVAL",false))visible.add(r);}sender.sendMessage(lang.color(lang.prefix()+"&b&lPENDING APPROVALS &8• &f"+visible.size()));for(var r:visible)sender.sendMessage(lang.color("&8▸ &f"+r.playerName+" &8• &b"+r.id+" &8• &7"+r.maskedIp+" &8• &e"+r.approvers.size()+" approvals"));}

    private void handleKeys(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.keys.manage")){lang.send(sender,"general.no-permission");return;}if(!privilegedSenderReady(sender))return;if(args.length==0||args[0].equalsIgnoreCase("status")){long t=keys.lastRotation();sender.sendMessage(lang.color(lang.prefix()+"&bKey Vault: &fhealthy="+crypto.keyHealthy()+" &8• &7lastRotation="+(t==0?"never":new java.util.Date(t))));return;}if(args[0].equalsIgnoreCase("rotate")){boolean force=args.length>1&&args[1].equalsIgnoreCase("force");KeyRotationManager.Result r=keys.rotate(sender.getName(),force);sender.sendMessage(lang.color(lang.prefix()+(r.success()?"&a✔ Key rotation completada.":"&c✘ Key rotation: "+r.state())));return;}sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf keys <status|rotate [force]>"));}

    private void handleNetwork(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.network.manage")){lang.send(sender,"general.no-permission");return;}if(args.length==0||args[0].equalsIgnoreCase("status")){sender.sendMessage(lang.color(lang.prefix()+"&bNetwork Sync: &f"+network.status()));return;}if(args[0].equalsIgnoreCase("reload")){network.reload();sender.sendMessage(lang.color(lang.prefix()+"&a✔ Network sync recargado: &f"+network.status()));return;}if(args[0].equalsIgnoreCase("test")){network.publish("TEST","actor="+sender.getName());sender.sendMessage(lang.color(lang.prefix()+"&a✔ Evento de prueba publicado."));return;}sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf network <status|reload|test>"));}

    private void handleAlerts(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.alerts.manage")){lang.send(sender,"general.no-permission");return;}if(args.length==0||args[0].equalsIgnoreCase("status")){sender.sendMessage(lang.color(lang.prefix()+"&bCritical Alerts: &f"+criticalAlerts.status()));return;}if(args[0].equalsIgnoreCase("reload")){criticalAlerts.reload();sender.sendMessage(lang.color(lang.prefix()+"&a✔ Alertas recargadas."));return;}if(args[0].equalsIgnoreCase("test")&&args.length==2){Player p=Bukkit.getPlayerExact(args[1]);if(p==null){lang.send(sender,"general.player-not-found","%player%",args[1]);return;}if(!allowSecurityRead(sender,p,"ALERT_TEST"))return;criticalAlerts.test(p,sender.getName());sender.sendMessage(lang.color(lang.prefix()+"&a✔ Alerta de prueba enviada."));return;}sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf alerts <status|reload|test jugador>"));}

    private void handleProfile(CommandSender sender,String[] args){if(!canManageSecurity(sender))return;if(args.length!=1){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf profile <jugador>"));return;}Player p=Bukkit.getPlayerExact(args[0]);if(p==null){lang.send(sender,"general.player-not-found","%player%",args[0]);return;}if(!allowSecurityRead(sender,p,"PROFILE"))return;var pr=profiles.resolve(p);sender.sendMessage(lang.color(lang.prefix()+"&bProfile &8• &f"+p.getName()+" &8→ &b"+pr.name()+" &8(&f"+pr.group()+"&8)"));sender.sendMessage(lang.color("&8▸ &7protected=&f"+pr.protectedAccount()+" &8• &7critical=&f"+pr.critical()+" &8• &72fa=&f"+pr.require2fa()+" &8• &7everySession=&f"+pr.require2faEverySession()+" &8• &7approval=&f"+pr.requireApprovalOnNewIp()));}


    private void handleIncident(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.incident.manage")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length == 0 || args[0].equalsIgnoreCase("list")) {
            boolean all = args.length > 1 && args[1].equalsIgnoreCase("all");
            List<IncidentResponseManager.Incident> list = new ArrayList<>();
            for (var incident : incidents.list(all)) {
                if (incident.player() == null || incident.player().equals("-") || incident.player().isBlank()) { list.add(incident); continue; }
                @SuppressWarnings("deprecation") OfflinePlayer target = Bukkit.getOfflinePlayer(incident.player());
                if (allowSecurityRead(sender, target, "INCIDENT", false)) list.add(incident);
            }
            sender.sendMessage(lang.color(lang.prefix()+"&b&lSECURITY OPERATIONS CENTER &8• &f"+list.size()+" incidents"));
            int shown=0; for (var i:list) { if(shown++>=20) break; sender.sendMessage(lang.color("&8▸ &f"+i.id()+" &8• &"+severityColor(i.severity())+i.severity()+" &8• &7"+i.status()+" &8• &f"+i.player()+" &8• &7"+i.type())); }
            return;
        }
        if (args[0].equalsIgnoreCase("show") && args.length == 2) {
            var i=incidents.get(args[1]); if(i==null){sender.sendMessage(lang.color(lang.prefix()+"&cIncidente no encontrado."));return;}
            if (i.player()!=null && !i.player().equals("-") && !i.player().isBlank()) { @SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(i.player()); if(!allowSecurityRead(sender,off,"INCIDENT"))return; }
            sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
            sender.sendMessage(lang.color("&b&l"+i.id()+" &8• &"+severityColor(i.severity())+i.severity()+" &8• &f"+i.status()));
            sender.sendMessage(lang.color("&7Tipo: &f"+i.type()));
            sender.sendMessage(lang.color("&7Jugador: &f"+i.player()+" &8• &7Actor: &f"+i.actor()));
            sender.sendMessage(lang.color("&7Resumen: &f"+i.summary()));
            sender.sendMessage(lang.color("&7Ocurrencias: &f"+i.occurrences()+" &8• &7Ultimo: &f"+new java.util.Date(i.lastSeen())));
            sender.sendMessage(lang.color("&8&m--------------------------------------------------")); return;
        }
        if (args[0].equalsIgnoreCase("ack") && args.length==2) { var i=incidents.get(args[1]); if(i!=null&&i.player()!=null&&!i.player().equals("-")&&!i.player().isBlank()){@SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(i.player());if(!adminGuard.allow(sender,off,"INCIDENT_ACK"))return;} boolean ok=incidents.acknowledge(args[1],sender.getName()); sender.sendMessage(lang.color(lang.prefix()+(ok?"&a✔ Incidente reconocido.":"&cIncidente no encontrado/cerrado."))); return; }
        if (args[0].equalsIgnoreCase("close") && args.length>=2) { var i=incidents.get(args[1]); if(i!=null&&i.player()!=null&&!i.player().equals("-")&&!i.player().isBlank()){@SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(i.player());if(!adminGuard.allow(sender,off,"INCIDENT_CLOSE"))return;} String note=args.length>2?String.join(" ",Arrays.copyOfRange(args,2,args.length)):"closed"; boolean ok=incidents.close(args[1],sender.getName(),note); sender.sendMessage(lang.color(lang.prefix()+(ok?"&a✔ Incidente cerrado.":"&cIncidente no encontrado."))); return; }
        if (args[0].equalsIgnoreCase("purge") && args.length==2) { try { int d=Integer.parseInt(args[1]); int n=incidents.purgeClosedOlderThanDays(d); sender.sendMessage(lang.color(lang.prefix()+"&a✔ Incidentes cerrados eliminados: &f"+n)); } catch(Exception e){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf incident purge <dias>"));} return; }
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf incident <list [all]|show ID|ack ID|close ID [nota]|purge dias>"));
    }

    private String severityColor(IncidentResponseManager.Severity s) {
        return switch (s) { case CRITICAL -> "c"; case HIGH -> "6"; case MEDIUM -> "e"; case LOW -> "a"; default -> "7"; };
    }

    private void handleAdaptive(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.adaptive.manage")) { lang.send(sender, "general.no-permission"); return; }
        if (args.length==0 || args[0].equalsIgnoreCase("status")) {
            sender.sendMessage(lang.color(lang.prefix()+"&bAdaptive Defense: &fenabled="+adaptiveDefense.enabled()+" &8• &7mode=&f"+adaptiveDefense.mode()+" &8• &7maintenance=&f"+maintenance.active()));
            return;
        }
        if (args[0].equalsIgnoreCase("test") && args.length==2) {
            Player p=Bukkit.getPlayerExact(args[1]); if(p==null){lang.send(sender,"general.player-not-found","%player%",args[1]);return;}
            if (!allowSecurityRead(sender, p, "ADAPTIVE")) return;
            var d=adaptiveDefense.evaluate(p,sessions.get(p.getUniqueId())); sender.sendMessage(lang.color(lang.prefix()+"&bDecision: &f"+d.score()+"/100 &8• &e"+d.level()+" &8• &f"+d.action()+" &8• &7contained="+d.contained())); return;
        }
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf adaptive <status|test jugador>"));
    }

    private void handleMaintenance(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.maintenance.manage")) { lang.send(sender, "general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if(args.length==0||args[0].equalsIgnoreCase("status")){sender.sendMessage(lang.color(lang.prefix()+"&bMaintenance: &f"+(maintenance.active()?"ACTIVE "+maintenance.remainingSeconds()+"s by "+maintenance.actor()+" &8• &7"+maintenance.reason():"OFF")));return;}
        if(args[0].equalsIgnoreCase("off")){maintenance.clear(sender.getName());sender.sendMessage(lang.color(lang.prefix()+"&a✔ Maintenance window finalizada."));return;}
        if(args[0].equalsIgnoreCase("on")&&args.length>=2){try{int m=Integer.parseInt(args[1]);String reason=args.length>2?String.join(" ",Arrays.copyOfRange(args,2,args.length)):"planned maintenance";maintenance.start(sender.getName(),m,reason);sender.sendMessage(lang.color(lang.prefix()+"&a✔ Maintenance window activa por &f"+m+" minutos&a."));}catch(Exception e){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf maintenance on <minutos> [motivo]"));}return;}
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf maintenance <status|on minutos [motivo]|off>"));
    }

    private void handleReport(CommandSender sender, String[] args) {
        if (!has(sender, "premiumloginforce.report.manage")) { lang.send(sender, "general.no-permission"); return; }
        if(args.length<1){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf report <jugador> [export]"));return;}
        Player p=Bukkit.getPlayerExact(args[0]); if(p==null){lang.send(sender,"general.player-not-found","%player%",args[0]);return;}
        if (!allowSecurityRead(sender, p, "REPORT")) return;
        if(args.length>1&&args[1].equalsIgnoreCase("export")){try{File f=reports.export(p);sender.sendMessage(lang.color(lang.prefix()+"&a✔ Reporte redactado exportado: &f"+f.getPath()));}catch(Exception e){sender.sendMessage(lang.color(lang.prefix()+"&cNo se pudo exportar: &f"+e.getMessage()));}return;}
        var r=risk.assess(p); var pr=profiles.resolve(p); var s=sessions.get(p.getUniqueId());
        sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
        sender.sendMessage(lang.color("&b&lSECURITY REPORT &8• &f"+p.getName()));
        sender.sendMessage(lang.color("&7Profile: &f"+pr.name()+" &8• &7Group: &f"+pr.group()+" &8• &7Critical: &f"+pr.critical()));
        sender.sendMessage(lang.color("&7Authenticated: &f"+apiIsAuthenticated(p)+" &8• &7Locked: &f"+security.isLocked(p)+" &8• &72FA: &f"+security.hasTotp(p.getUniqueId())));
        sender.sendMessage(lang.color("&7Risk: &f"+r.score()+"/100 &8• &e"+r.level()+" &8• &7Session: &f"+(s==null?"none":s.id)));
        sender.sendMessage(lang.color("&7IP: &f"+security.maskIp(security.currentIp(p))+" &8• &7Trusted Device: &f"+devices.isTrusted(p)+" &8• &7Open Incidents: &f"+incidents.openCount()));
        sender.sendMessage(lang.color("&8&m--------------------------------------------------"));
    }


    private void handleDeployment(CommandSender sender) {
        if (!has(sender, "premiumloginforce.admin")) { lang.send(sender,"general.no-permission"); return; }
        deployment.reload();
        sender.sendMessage(lang.color(lang.prefix()+"&bDeployment: &f"+deployment.status()));
        sender.sendMessage(lang.color("&8▸ &7Standalone no requiere Redis. Network activa sincronizacion cuando network-sync.enabled=true."));
    }

    private void handleStepUp(CommandSender sender, String[] args) {
        if (!(sender instanceof Player p)) { sender.sendMessage(lang.color(lang.prefix()+"&eEste comando de elevacion es para jugadores.")); return; }
        if (!security.shouldProtect(p) && !p.hasPermission("premiumloginforce.stepup.required")) { sender.sendMessage(lang.color(lang.prefix()+"&7Tu cuenta no requiere Step-Up.")); return; }
        if (args.length>0 && args[0].equalsIgnoreCase("status")) { sender.sendMessage(lang.color(lang.prefix()+"&bStep-Up: &f"+(stepUp.isSatisfied(p)?"ACTIVE "+stepUp.remaining(p)+"s":"NOT VERIFIED"))); return; }
        if (args.length>0 && args[0].equalsIgnoreCase("revoke")) { stepUp.revoke(p.getUniqueId()); sender.sendMessage(lang.color(lang.prefix()+"&eStep-Up revocado.")); return; }
        stepUp.requestElevation(p);
    }

    private void handleFreeze(CommandSender sender, String[] args, boolean freeze) {
        if (!has(sender,"premiumloginforce.freeze.manage")) { lang.send(sender,"general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length < 1) { sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf "+(freeze?"freeze":"unfreeze")+" <jugador> [motivo]")); return; }
        @SuppressWarnings("deprecation") OfflinePlayer target=Bukkit.getOfflinePlayer(args[0]);
        if (!adminGuard.allow(sender,target,freeze?"ACCOUNT_FREEZE":"ACCOUNT_UNFREEZE")) return;
        if (freeze) {
            String reason=args.length>1?String.join(" ",Arrays.copyOfRange(args,1,args.length)):"Security freeze";
            accountFreeze.freeze(target,sender.getName(),reason);
            if (deployment.network() && network!=null) network.publish("FREEZE",target.getUniqueId()+";"+safeNetwork(target.getName())+";"+safeNetwork(reason));
            sender.sendMessage(lang.color(lang.prefix()+"&c⛔ Cuenta congelada: &f"+target.getName()));
        } else {
            boolean ok=accountFreeze.unfreeze(target,sender.getName());
            if (deployment.network() && network!=null) network.publish("UNFREEZE",target.getUniqueId().toString());
            sender.sendMessage(lang.color(lang.prefix()+(ok?"&a✔ Cuenta descongelada: &f":"&eNo estaba congelada: &f")+target.getName()));
        }
    }

    private void handleOperation(CommandSender sender, String[] args) {
        if (!has(sender,"premiumloginforce.operation.approve")) { lang.send(sender,"general.no-permission"); return; }
        if (!privilegedSenderReady(sender)) return;
        if (args.length==0 || args[0].equalsIgnoreCase("list")) {
            List<DualControlManager.Op> list=dualControl.list(); sender.sendMessage(lang.color(lang.prefix()+"&bDual-Control pending: &f"+list.size()));
            for (DualControlManager.Op o:list) sender.sendMessage(lang.color("&8▸ &f"+o.id+" &8• &7"+o.requesterName+" &8• &e"+o.command.split("\\s+",2)[0]));
            return;
        }
        if (args.length==2 && args[0].equalsIgnoreCase("approve")) { DualControlManager.Result r=dualControl.approve(sender,args[1]); sender.sendMessage(lang.color(lang.prefix()+(r.ok()?"&a✔ ":"&c✘ ")+"Operation "+args[1]+": &f"+r.state())); return; }
        if (args.length==2 && args[0].equalsIgnoreCase("deny")) { sender.sendMessage(lang.color(lang.prefix()+(dualControl.deny(sender,args[1])?"&a✔ Operacion denegada.":"&cNo encontrada."))); return; }
        if (args.length==2 && args[0].equalsIgnoreCase("show")) { DualControlManager.Op o=dualControl.get(args[1]); if(o==null){sender.sendMessage(lang.color(lang.prefix()+"&cNo encontrada."));return;} sender.sendMessage(lang.color(lang.prefix()+"&b"+o.id+" &8• &f"+o.requesterName+" &8• &e"+o.command)); return; }
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf operation <list|show|approve|deny> [id]"));
    }

    private void handleBreakGlass(CommandSender sender, String[] args) {
        if (args.length>=1 && args[0].equalsIgnoreCase("use")) {
            if (!(sender instanceof Player p) || args.length!=2) { sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf breakglass use <codigo>")); return; }
            boolean ok=breakGlass.use(p,args[1]); sender.sendMessage(lang.color(lang.prefix()+(ok?"&c⚠ BREAK-GLASS ACTIVADO. Esta accion fue auditada y alertada.":"&cCodigo invalido o ya utilizado."))); return;
        }
        if (args.length>=1 && args[0].equalsIgnoreCase("status")) {
            if (!(sender instanceof Player p)) { sender.sendMessage(lang.color(lang.prefix()+"&eUsa este status dentro del juego.")); return; }
            sender.sendMessage(lang.color(lang.prefix()+"&bBreak-Glass: &f"+(breakGlass.active(p)?"ACTIVE "+breakGlass.remaining(p)+"s":"INACTIVE"))); return;
        }
        if (!has(sender,"premiumloginforce.breakglass.manage")) { lang.send(sender,"general.no-permission"); return; }
        if (args.length==2 && args[0].equalsIgnoreCase("generate")) { Player p=Bukkit.getPlayerExact(args[1]); if(p==null){lang.send(sender,"general.player-not-found","%player%",args[1]);return;} if(!adminGuard.allow(sender,p,"BREAKGLASS_GENERATE"))return; List<String> codes=breakGlass.generate(p.getUniqueId(),p.getName(),sender.getName()); sender.sendMessage(lang.color(lang.prefix()+"&c⚠ Codigos Break-Glass para &f"+p.getName()+"&c (mostrar una sola vez):")); for(String c:codes)sender.sendMessage(lang.color("&f"+c)); return; }
        if (args.length==2 && args[0].equalsIgnoreCase("revoke")) { Player p=Bukkit.getPlayerExact(args[1]); if(p==null){lang.send(sender,"general.player-not-found","%player%",args[1]);return;} breakGlass.revoke(p.getUniqueId()); sender.sendMessage(lang.color(lang.prefix()+"&aBreak-Glass temporal revocado.")); return; }
        sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf breakglass <use codigo|status|generate jugador|revoke jugador>"));
    }

    private void handlePasskey(CommandSender sender, String[] args) {
        if (!(sender instanceof Player p)) { sender.sendMessage(lang.color(lang.prefix()+"&ePasskeys requieren un jugador conectado y el panel HTTPS.")); return; }
        if (!passkeys.enabled()) { sender.sendMessage(lang.color(lang.prefix()+"&ePasskeys/WebAuthn estan desactivadas en config.yml.")); return; }
        String sub=args.length==0?"status":args[0].toLowerCase(Locale.ROOT);
        switch(sub){
            case "status" -> sender.sendMessage(lang.color(lang.prefix()+"&bPasskeys registradas: &f"+passkeys.count(p.getUniqueId())));
            case "enroll", "register" -> { String url=passkeys.begin(p,PasskeyManager.Mode.REGISTER); sender.sendMessage(lang.color(lang.prefix()+"&bAbre este enlace HTTPS para registrar tu Passkey:")); sender.sendMessage(url==null?"No disponible":url); sender.sendMessage(lang.color("&7El ticket expira rapidamente y es de un solo uso.")); }
            case "auth", "verify" -> { String url=passkeys.begin(p,PasskeyManager.Mode.AUTH); if(url==null){sender.sendMessage(lang.color(lang.prefix()+"&cNo tienes Passkeys registradas."));return;} sender.sendMessage(lang.color(lang.prefix()+"&bAbre para confirmar el Step-Up con Passkey:")); sender.sendMessage(url); }
            default -> sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf passkey <status|enroll|auth>"));
        }
    }

    private void handleTimeline(CommandSender sender, String[] args) {
        if (!has(sender,"premiumloginforce.timeline.view")) { lang.send(sender,"general.no-permission"); return; }
        if (args.length<1){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf timeline <jugador> [limite]"));return;}
        @SuppressWarnings("deprecation") OfflinePlayer off=Bukkit.getOfflinePlayer(args[0]); if(!allowSecurityRead(sender,off,"TIMELINE"))return; int limit=20; if(args.length>1)try{limit=Math.max(1,Math.min(100,Integer.parseInt(args[1])));}catch(Exception ignored){}
        List<SecurityTimelineManager.Entry> rows=timeline.list(off.getUniqueId(),limit);sender.sendMessage(lang.color(lang.prefix()+"&bSecurity Timeline &8• &f"+off.getName()+" &8• &7"+rows.size()+" eventos"));for(var e:rows)sender.sendMessage(lang.color("&8▸ &7"+new Date(e.time())+" &8• &b"+e.type()+" &8• &f"+e.detail()));
    }

    private void handlePlaybook(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.playbook.manage")){lang.send(sender,"general.no-permission");return;}if(args.length<3||!args[0].equalsIgnoreCase("run")){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf playbook run <nombre> <jugador> [detalle]"));return;}Player p=Bukkit.getPlayerExact(args[2]);if(p==null){lang.send(sender,"general.player-not-found","%player%",args[2]);return;}if(!adminGuard.allow(sender,p,"PLAYBOOK"))return;String detail=args.length>3?String.join(" ",Arrays.copyOfRange(args,3,args.length)):"manual";var r=playbooks.execute(args[1],p,sender.getName(),detail);sender.sendMessage(lang.color(lang.prefix()+(r.success()?"&a✔":"&c✘")+" Playbook &f"+args[1]+" &8• &7actions="+r.actions()+" state="+r.state()));}

    private void handleConfigIntegrity(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.integrity.manage")){lang.send(sender,"general.no-permission");return;}String sub=args.length==0?"verify":args[0].toLowerCase(Locale.ROOT);if(sub.equals("sign")){var r=configIntegrity.sign(sender.getName());sender.sendMessage(lang.color(lang.prefix()+(r.valid()?"&a✔ Configs firmadas.":"&cNo se pudieron firmar.")));return;}var r=configIntegrity.verify();sender.sendMessage(lang.color(lang.prefix()+(r.valid()?"&a✔ Config integrity OK.":"&c✘ Configs modificadas: &f"+String.join(", ",r.mismatches()))));}

    private void handleRecovery(CommandSender sender,String[] args){if(!(sender instanceof Player p)){sender.sendMessage(lang.color(lang.prefix()+"&eRecovery Center de usuario se usa dentro del juego."));return;}String sub=args.length==0?"status":args[0].toLowerCase(Locale.ROOT);if(sub.equals("status")){sender.sendMessage(lang.color(lang.prefix()+"&bRecovery: &f"+recovery.status(p)));return;}if(sub.equals("codes")){if(!stepUp.isSatisfied(p)){stepUp.requestElevation(p);sender.sendMessage(lang.color(lang.prefix()+"&eRepite &f/plf recovery codes &etras completar el Step-Up."));return;}List<String>codes=recovery.regenerateTotpBackup(p,p.getName());sender.sendMessage(lang.color(lang.prefix()+"&cNuevos recovery codes (una sola vez):"));for(String c:codes)sender.sendMessage(c);return;}sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf recovery <status|codes>"));}

    private void handleSignedToken(CommandSender sender,String[] args){if(!has(sender,"premiumloginforce.session.manage")){lang.send(sender,"general.no-permission");return;}if(args.length!=2||!args[0].equalsIgnoreCase("status")){sender.sendMessage(lang.color(lang.prefix()+"&eUso: /plf token status <jugador>"));return;}Player p=Bukkit.getPlayerExact(args[1]);if(p==null){lang.send(sender,"general.player-not-found","%player%",args[1]);return;}if(!allowSecurityRead(sender,p,"SESSION_TOKEN"))return;SignedSessionTokenManager.TokenInfo t=signedTokens.latest(p.getUniqueId());sender.sendMessage(lang.color(lang.prefix()+"&bSigned Session Token: &f"+(t==null?"NONE":"ACTIVE session="+t.sessionId()+" expires="+new Date(t.expiresAt())+" server="+t.server())));}

    private String safeNetwork(String s){if(s==null)return "-";return s.replace(';','_').replace('|','_').replace('\n',' ').replace('\r',' ').substring(0,Math.min(120,s.length()));}

    private boolean allowSecurityRead(CommandSender sender, OfflinePlayer target, String operation) {
        return allowSecurityRead(sender, target, operation, true);
    }

    private boolean allowSecurityRead(CommandSender sender, OfflinePlayer target, String operation, boolean notify) {
        if (!getConfig().getBoolean("security-administration.protect-read-operations", true)) return true;
        if (sender instanceof Player actor && target != null && actor.getUniqueId().equals(target.getUniqueId())) return true;
        return adminGuard.allow(sender, target, "READ_" + operation, notify);
    }

    private boolean canManageSecurityQuiet(CommandSender sender){return sender instanceof ConsoleCommandSender || sender.hasPermission("premiumloginforce.security.manage");}

    void saveAllState() { savePending(); if (security != null) security.save(); saveConfig(); }

    StorageManager getStorageManager() { return storage; }
    WebhookNotifier getNotifier() { return notifier; }
    RiskEngine getRiskEngine() { return risk; }
    BackupManager getBackupManager() { return backups; }
    WebPanelManager getWebPanel() { return web; }
    OpSecurityManager getSecurityManager() { return security; }
    PremiumLoginHook getPremiumLoginHook() { return hook; }
    boolean isStandaloneMode() { return standaloneMode; }
    boolean is2faBypassed(UUID id) {
        if (id == null || !getConfig().getBoolean("standalone-auth.two-factor.bypass.enabled", false)) return false;
        return getConfig().getStringList("standalone-auth.two-factor.bypass.uuids")
                .stream().anyMatch(raw -> id.toString().equalsIgnoreCase(raw));
    }
    StandaloneAuthManager getStandaloneAuth() { return standaloneAuth; }
    AuditLogger getAuditLogger() { return audit; }
    LanguageManager getLanguageManager() { return lang; }
    ReconnectGuard getReconnectGuard() { return reconnect; }
    PasswordAdminManager getPasswordAdminManager() { return passwords; }
    public SecurityAdminGuard getSecurityAdminGuard() { return adminGuard; }
    public CryptoUtil getCrypto() { return crypto; }
    public SecurityProfileManager getSecurityProfiles() { return profiles; }
    public TrustedDeviceManager getTrustedDevices() { return devices; }
    public SessionManager getSessionManager() { return sessions; }
    public ApprovalManager getApprovalManager() { return approvals; }
    public NetworkSyncManager getNetworkSync() { return network; }
    public CriticalAlertManager getCriticalAlerts() { return criticalAlerts; }
    public IncidentResponseManager getIncidentResponse() { return incidents; }
    public MaintenanceWindowManager getMaintenanceWindow() { return maintenance; }
    public AdaptiveDefenseManager getAdaptiveDefense() { return adaptiveDefense; }
    public DeploymentModeManager getDeployment() { return deployment; }
    public StepUpAuthManager getStepUpAuth() { return stepUp; }
    public AccountFreezeManager getAccountFreeze() { return accountFreeze; }
    public DualControlManager getDualControl() { return dualControl; }
    public BreakGlassManager getBreakGlass() { return breakGlass; }
    public SecurityTimelineManager getTimeline() { return timeline; }
    public SecurityPlaybookManager getPlaybooks() { return playbooks; }
    public SignedSessionTokenManager getSignedTokens() { return signedTokens; }
    public DistributedRateLimiter getDistributedRateLimiter() { return distributedRateLimiter; }
    public ConfigIntegrityManager getConfigIntegrity() { return configIntegrity; }
    public PasskeyManager getPasskeys() { return passkeys; }
    public GeoRiskManager getGeoRisk() { return geoRisk; }
    public RecoveryCenterManager getRecoveryCenter() { return recovery; }
    public PasswordHistoryManager getPasswordHistory() { return passwordHistory; }

    public boolean apiIsAuthenticated(Player p) { return Boolean.TRUE.equals(hook.isLoggedIn(p)) && (standaloneMode || !security.isLocked(p)); }
    public boolean apiIsSecurityLocked(Player p) { return security.isLocked(p); }
    public boolean apiIsCritical(Player p) { return profiles != null && profiles.isCritical(p); }
    public int apiRiskScore(Player p) { return risk.assess(p).score(); }
    public String apiRiskLevel(Player p) { return risk.assess(p).level(); }
    public String apiSessionId(Player p) { SessionManager.Session s=sessions==null?null:sessions.get(p.getUniqueId()); return s==null?null:s.id; }
    public boolean apiForceReauthentication(Player p,String actor) { boolean ok=hook.forceLogout(p); if(ok){security.invalidate(p); if(sessions!=null)sessions.close(p.getUniqueId(),"API_FORCE",actor==null?"API":actor);} return ok; }

    public void onSecureAuthentication(Player player, SessionManager.Session session, String method) {
        if (signedTokens != null) signedTokens.issue(player, session);
        if (timeline != null) timeline.record(player.getUniqueId(), player.getName(), "SECURE_AUTH", "method="+method+" session="+session.id+" risk="+session.riskScore);
        if (geoRisk != null) geoRisk.observe(player);
        if (criticalAlerts != null) criticalAlerts.login(player, session, method);
        if (adaptiveDefense != null) adaptiveDefense.evaluate(player, session);
        Bukkit.getPluginManager().callEvent(new SecureAuthenticationEvent(player, session.id, method, session.riskScore));
        if (profiles != null && profiles.isCritical(player)) Bukkit.getPluginManager().callEvent(new CriticalAccountLoginEvent(player, session.id, session.riskScore));
    }

    public void reloadAfterKeyRotation() {
        reloadConfig(); security.load(); if (criticalAlerts != null) criticalAlerts.reload(); if (notifier != null) notifier.reload(); if (network != null) network.reload(); if (web != null) web.reload();
        storage.queueMirrorSave("security", new File(getDataFolder(), "security.yml"));
    }

    private boolean canManageSecurity(CommandSender sender) {
        if (!(sender instanceof ConsoleCommandSender) && !sender.hasPermission("premiumloginforce.security.manage")) {
            lang.send(sender, "general.console-or-permission"); return false;
        }
        return privilegedSenderReady(sender);
    }

    private boolean privilegedSenderReady(CommandSender sender) {
        if (sender instanceof Player player && !security.canUsePrivilegedCommands(player)) {
            lang.send(sender, "security.admin-command-blocked"); return false;
        }
        return true;
    }

    private boolean has(CommandSender sender, String permission) { return sender instanceof ConsoleCommandSender || sender.hasPermission(permission); }
    private boolean ensureHook(CommandSender sender) {
        if (hook.isReady() || hook.hook()) return true;
        lang.send(sender, "general.premiumlogin-unavailable"); return false;
    }

    private void maybeKick(Player player) {
        if (!getConfig().getBoolean("general.force-login.kick-after-force", false)) return;
        String message = lang.color(lang.raw("force.kick-message"));
        Bukkit.getScheduler().runTaskLater(this, () -> { if (player.isOnline()) player.kickPlayer(message); }, 2L);
    }

    private void migrateLegacyPending() {
        File target = new File(getDataFolder(), "pending.yml");
        if (target.exists()) return;
        File pluginsDir = getDataFolder().getParentFile(); if (pluginsDir == null) return;
        File legacy = new File(new File(pluginsDir, "AxelityForceLogin"), "pending.yml"); if (!legacy.exists()) return;
        try { if (!getDataFolder().exists()) getDataFolder().mkdirs(); java.nio.file.Files.copy(legacy.toPath(), target.toPath()); }
        catch (IOException e) { getLogger().warning("No se pudo migrar pending.yml: " + e.getMessage()); }
    }
    private void loadPending() {
        pendingFile = new File(getDataFolder(), "pending.yml");
        if (!pendingFile.exists()) try { if (!getDataFolder().exists()) getDataFolder().mkdirs(); pendingFile.createNewFile(); }
        catch (IOException e) { getLogger().severe("No se pudo crear pending.yml: " + e.getMessage()); }
        pendingData = YamlConfiguration.loadConfiguration(pendingFile);
    }
    private void savePending() { try { if (pendingData != null) { pendingData.save(pendingFile); if (storage != null) storage.queueMirrorSave("pending", pendingFile); } } catch (IOException e) { getLogger().warning(e.getMessage()); } }
    private boolean isPending(UUID uuid) { return pendingData.getString("pending." + uuid + ".name") != null; }
    private void addPending(UUID uuid, String name) { pendingData.set("pending." + uuid + ".name", name); pendingData.set("pending." + uuid + ".created", System.currentTimeMillis()); savePending(); }
    private void removePending(UUID uuid) { pendingData.set("pending." + uuid, null); savePending(); }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        String cmd = command.getName().toLowerCase(Locale.ROOT);
        if ((cmd.equals("forcelogin") || cmd.equals("flstatus") || cmd.equals("plogin")) && args.length == 1) return onlineNames(args[0]);
        if (cmd.equals("plfgui") && args.length == 1) return onlineNames(args[0]);
        if (cmd.equals("2fa") && args.length == 1) return filter(List.of("setup","cancel","status","recovery"), args[0]);
        if (cmd.equals("plfpassword")) {
            String used = alias == null ? "" : alias.toLowerCase(Locale.ROOT);
            if (used.equals("setpassword")) {
                if (args.length == 1) return onlineNames(args[0]);
                return Collections.emptyList();
            }
            if (args.length == 1) return filter(List.of("status","set","generate","expire","clearforce","policy","show"), args[0]);
            if (args.length == 2 && List.of("status","set","generate","expire","clearforce").contains(args[0].toLowerCase(Locale.ROOT))) return onlineNames(args[1]);
        }
        if (cmd.equals("premiumloginforce")) {
            if (args.length == 1) return filter(List.of("reload","languages","trustip","untrustip","2fa","security","lockdown","revoke","sessions","session","device","approve","deny","approvals","keys","network","alerts","profile","doctor","posture","selftest","audit","storage","gui","risk","backup","web","reconnect","password","incident","soc","adaptive","maintenance","report","deployment","mode","stepup","elevate","freeze","unfreeze","operation","operations","breakglass","passkey","passkeys","timeline","playbook","configintegrity","integrity","recovery","token","sessiontoken"), args[0]);
            if ((args[0].equalsIgnoreCase("trustip") || args[0].equalsIgnoreCase("untrustip") || args[0].equalsIgnoreCase("security") || args[0].equalsIgnoreCase("revoke")) && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("2fa") && args.length == 2) return filter(List.of("enroll","reset","cancel","backup"), args[1]);
            if (args[0].equalsIgnoreCase("2fa") && args.length == 3) return onlineNames(args[2]);
            if (args[0].equalsIgnoreCase("lockdown") && args.length == 2) return filter(List.of("on","off","status"), args[1]);
            if (args[0].equalsIgnoreCase("audit") && args.length == 2) return filter(List.of("verify"), args[1]);
            if ((args[0].equalsIgnoreCase("storage") || args[0].equalsIgnoreCase("database") || args[0].equalsIgnoreCase("db")) && args.length == 2) return filter(List.of("status","test","sync","migrate"), args[1]);
            if (args[0].equalsIgnoreCase("gui") && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("risk") && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("backup") && args.length == 2) return filter(List.of("create","list","verify","prune","restore"), args[1]);
            if (args[0].equalsIgnoreCase("backup") && args.length == 3 && (args[1].equalsIgnoreCase("verify") || args[1].equalsIgnoreCase("restore"))) return filter(backups.list(), args[2]);
            if (args[0].equalsIgnoreCase("web") && args.length == 2) return filter(List.of("status","start","stop","restart","token"), args[1]);
            if (args[0].equalsIgnoreCase("web") && args.length == 3 && args[1].equalsIgnoreCase("token")) return filter(List.of("rotate"), args[2]);
            if (args[0].equalsIgnoreCase("reconnect") && args.length == 2) return filter(List.of("status","clear","clearall"), args[1]);
            if (args[0].equalsIgnoreCase("reconnect") && args.length == 3 && args[1].equalsIgnoreCase("clear")) return onlineNames(args[2]);
            if (args[0].equalsIgnoreCase("session") && args.length == 2) return filter(List.of("revoke","revokeall"), args[1]);
            if (args[0].equalsIgnoreCase("device") && args.length == 2) return filter(List.of("status","trust","revoke"), args[1]);
            if (args[0].equalsIgnoreCase("device") && args.length == 3) return onlineNames(args[2]);
            if ((args[0].equalsIgnoreCase("approve") || args[0].equalsIgnoreCase("deny") || args[0].equalsIgnoreCase("profile")) && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("keys") && args.length == 2) return filter(List.of("status","rotate"), args[1]);
            if (args[0].equalsIgnoreCase("network") && args.length == 2) return filter(List.of("status","reload","test"), args[1]);
            if (args[0].equalsIgnoreCase("alerts") && args.length == 2) return filter(List.of("status","reload","test"), args[1]);
            if (args[0].equalsIgnoreCase("alerts") && args.length == 3 && args[1].equalsIgnoreCase("test")) return onlineNames(args[2]);
            if (args[0].equalsIgnoreCase("password") && args.length == 2) return filter(List.of("status","set","generate","expire","clearforce","policy","show"), args[1]);
            if (args[0].equalsIgnoreCase("password") && args.length == 3 && List.of("status","set","generate","expire","clearforce").contains(args[1].toLowerCase(Locale.ROOT))) return onlineNames(args[2]);
            if ((args[0].equalsIgnoreCase("incident") || args[0].equalsIgnoreCase("soc")) && args.length == 2) return filter(List.of("list","show","ack","close","purge"), args[1]);
            if (args[0].equalsIgnoreCase("adaptive") && args.length == 2) return filter(List.of("status","test"), args[1]);
            if (args[0].equalsIgnoreCase("adaptive") && args.length == 3 && args[1].equalsIgnoreCase("test")) return onlineNames(args[2]);
            if (args[0].equalsIgnoreCase("maintenance") && args.length == 2) return filter(List.of("status","on","off"), args[1]);
            if (args[0].equalsIgnoreCase("report") && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("report") && args.length == 3) return filter(List.of("export"), args[2]);
            if ((args[0].equalsIgnoreCase("stepup") || args[0].equalsIgnoreCase("elevate")) && args.length == 2) return filter(List.of("status","revoke"), args[1]);
            if ((args[0].equalsIgnoreCase("freeze") || args[0].equalsIgnoreCase("unfreeze")) && args.length == 2) return onlineNames(args[1]);
            if ((args[0].equalsIgnoreCase("operation") || args[0].equalsIgnoreCase("operations")) && args.length == 2) return filter(List.of("list","show","approve","deny"), args[1]);
            if (args[0].equalsIgnoreCase("breakglass") && args.length == 2) return filter(List.of("use","status","generate","revoke"), args[1]);
            if (args[0].equalsIgnoreCase("breakglass") && args.length == 3 && List.of("status","generate","revoke").contains(args[1].toLowerCase(Locale.ROOT))) return onlineNames(args[2]);
            if ((args[0].equalsIgnoreCase("passkey") || args[0].equalsIgnoreCase("passkeys")) && args.length == 2) return filter(List.of("status","enroll","auth"), args[1]);
            if ((args[0].equalsIgnoreCase("passkey") || args[0].equalsIgnoreCase("passkeys")) && args.length == 3 && List.of("status","enroll","auth").contains(args[1].toLowerCase(Locale.ROOT))) return onlineNames(args[2]);
            if (args[0].equalsIgnoreCase("timeline") && args.length == 2) return onlineNames(args[1]);
            if (args[0].equalsIgnoreCase("playbook") && args.length == 2) return filter(List.of("run"), args[1]);
            if ((args[0].equalsIgnoreCase("configintegrity") || args[0].equalsIgnoreCase("integrity")) && args.length == 2) return filter(List.of("sign","verify"), args[1]);
            if (args[0].equalsIgnoreCase("recovery") && args.length == 2) return filter(List.of("status","codes"), args[1]);
            if ((args[0].equalsIgnoreCase("token") || args[0].equalsIgnoreCase("sessiontoken")) && args.length == 2) return filter(List.of("status"), args[1]);
            if ((args[0].equalsIgnoreCase("token") || args[0].equalsIgnoreCase("sessiontoken")) && args.length == 3 && args[1].equalsIgnoreCase("status")) return onlineNames(args[2]);
        }
        return Collections.emptyList();
    }
    private List<String> onlineNames(String partial) {
        String p = partial.toLowerCase(Locale.ROOT); List<String> names = new ArrayList<>();
        for (Player player : Bukkit.getOnlinePlayers()) if (player.getName().toLowerCase(Locale.ROOT).startsWith(p)) names.add(player.getName());
        Collections.sort(names); return names;
    }
    private List<String> filter(List<String> values, String partial) {
        String p = partial.toLowerCase(Locale.ROOT); List<String> out = new ArrayList<>();
        for (String value : values) if (value.startsWith(p)) out.add(value); return out;
    }
}

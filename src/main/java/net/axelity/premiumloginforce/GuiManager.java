package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.OfflinePlayer;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryCloseEvent;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.inventory.meta.SkullMeta;

import java.io.File;
import java.util.*;
import java.util.concurrent.CompletableFuture;

/** Fully configurable security dashboard GUI. */
public final class GuiManager implements Listener {
    private final PremiumLoginForce plugin;
    private final LanguageManager lang;
    private final OpSecurityManager security;
    private final PremiumLoginHook hook;
    private final AuditLogger audit;
    private final StorageManager storage;
    private final RiskEngine risk;
    private final BackupManager backups;
    private final WebPanelManager web;
    private final Map<UUID, Session> sessions = new HashMap<>();
    private File file;
    private YamlConfiguration config;
    private int refreshTask = -1;

    public GuiManager(PremiumLoginForce plugin, LanguageManager lang, OpSecurityManager security,
                      PremiumLoginHook hook, AuditLogger audit, StorageManager storage, RiskEngine risk,
                      BackupManager backups, WebPanelManager web) {
        this.plugin = plugin;
        this.lang = lang;
        this.security = security;
        this.hook = hook;
        this.audit = audit;
        this.storage = storage;
        this.risk = risk;
        this.backups = backups;
        this.web = web;
    }

    public void initialize() {
        file = new File(plugin.getDataFolder(), "gui.yml");
        if (!file.exists()) plugin.saveResource("gui.yml", false);
        else {
            try {
                YamlConfiguration old = YamlConfiguration.loadConfiguration(file);
                if (old.getInt("meta.schema", 0) < 8) {
                    File backup = new File(plugin.getDataFolder(), "gui.pre-8.0.bak.yml");
                    if (!backup.exists()) java.nio.file.Files.copy(file.toPath(), backup.toPath());
                    plugin.saveResource("gui.yml", true);
                    plugin.getLogger().info("GUI actualizada a schema v8; backup: gui.pre-8.0.bak.yml");
                }
            } catch (Exception e) { plugin.getLogger().warning("No se pudo migrar gui.yml: " + e.getMessage()); }
        }
        reload();
    }

    public void reload() {
        if (file == null) file = new File(plugin.getDataFolder(), "gui.yml");
        config = YamlConfiguration.loadConfiguration(file);
        if (refreshTask != -1) Bukkit.getScheduler().cancelTask(refreshTask);
        refreshTask = -1;
        if (isEnabled() && config.getBoolean("gui.auto-refresh.enabled", true)) {
            long ticks = Math.max(20L, config.getLong("gui.auto-refresh.ticks", 40L));
            refreshTask = Bukkit.getScheduler().scheduleSyncRepeatingTask(plugin, this::refreshOpenGuis, ticks, ticks);
        }
    }

    public void shutdown() {
        if (refreshTask != -1) Bukkit.getScheduler().cancelTask(refreshTask);
        refreshTask = -1;
        sessions.clear();
    }

    public boolean isEnabled() { return config != null && config.getBoolean("gui.enabled", true); }

    public void open(Player viewer, Player target) {
        if (!isEnabled()) { lang.send(viewer, "gui.disabled"); return; }
        if (viewer != target && !viewer.hasPermission("premiumloginforce.gui.others")) {
            lang.send(viewer, "general.no-permission"); return;
        }
        if (!security.canUsePrivilegedCommands(viewer)) { lang.send(viewer, "security.admin-command-blocked"); return; }

        try {
            int rows = Math.max(1, Math.min(6, config.getInt("gui.rows", 6)));
            int size = rows * 9;
            String title = color(replace(config.getString("gui.title", "&8✦ &bPremiumLoginForce &8• &f%player%"), target));
            Inventory inv = createInventorySafe(size, title, target.getName());
            Session session = new Session(inv, target.getUniqueId(), target.getName(), new HashMap<>(), false, null);
            sessions.put(viewer.getUniqueId(), session);

            try {
                render(viewer, target, session);
            } catch (Throwable renderError) {
                logGuiError("render", viewer, target, renderError);
                renderEmergencyFallback(inv, target, renderError);
            }

            viewer.openInventory(inv);
            play(viewer, "gui.sounds.open", "block.ender_chest.open", 0.7f, 1.15f);
        } catch (Throwable error) {
            sessions.remove(viewer.getUniqueId());
            logGuiError("open", viewer, target, error);
            try {
                Inventory fallback = Bukkit.createInventory(null, 27, safeLegacyTitle("§8PLF §7| §b" + target.getName()));
                renderEmergencyFallback(fallback, target, error);
                viewer.openInventory(fallback);
                viewer.sendMessage(color("&e⚠ Security Center abrió en modo seguro. Revisa la consola para ver el componente que falló."));
            } catch (Throwable second) {
                logGuiError("emergency-open", viewer, target, second);
                viewer.sendMessage(color("&c✘ No se pudo abrir Security Center. Revisa la consola: [PLF-GUI-501]."));
            }
        }
    }

    private void render(Player viewer, Player target, Session session) {
        Inventory inv = session.inventory;
        inv.clear();
        session.buttons.clear();
        fill(inv, target);

        ConfigurationSection items = config.getConfigurationSection("gui.items");
        if (items == null) return;
        for (String id : items.getKeys(false)) {
            ConfigurationSection section = items.getConfigurationSection(id);
            if (section == null || !section.getBoolean("enabled", true)) continue;
            String permission = section.getString("permission", "");
            boolean permitted = permission == null || permission.isBlank() || viewer.hasPermission(permission);
            if (!permitted && section.getBoolean("hide-without-permission", false)) continue;
            Action action = parseAction(section.getString("action", "NONE"));
            boolean state = state(section.getString("state", ""), target);
            ItemStack item = buildItem(section, target, state, permitted);
            for (int slot : slots(section)) {
                if (slot < 0 || slot >= inv.getSize()) continue;
                inv.setItem(slot, item.clone());
                session.buttons.put(slot, new Button(id, action, permission == null ? "" : permission,
                        section.getBoolean("confirm", false), permitted));
            }
        }
    }

    private void fill(Inventory inv, Player target) {
        if (!config.getBoolean("gui.filler.enabled", true)) return;
        ConfigurationSection f = config.getConfigurationSection("gui.filler");
        if (f == null) return;
        ItemStack item = buildItem(f, target, false, true);
        for (int i = 0; i < inv.getSize(); i++) inv.setItem(i, item.clone());
    }

    private ItemStack buildItem(ConfigurationSection section, Player target, boolean state, boolean permitted) {
        String materialName = section.getString("material", "STONE");
        if (section.contains("material-true") || section.contains("material-false")) {
            materialName = section.getString(state ? "material-true" : "material-false", materialName);
        }
        Material material = Material.matchMaterial(materialName == null ? "STONE" : materialName);
        if (material == null) material = Material.STONE;
        int amount = Math.max(1, Math.min(64, section.getInt("amount", 1)));
        ItemStack item = new ItemStack(material, amount);
        ItemMeta meta = item.getItemMeta();
        if (meta != null) {
            meta.setDisplayName(color(replace(section.getString("name", "&f" + material.name()), target)));
            List<String> lore = new ArrayList<>();
            for (String line : section.getStringList("lore")) lore.add(color(replace(line, target)));
            if (!permitted) {
                lore.add("");
                lore.add(color(config.getString("gui.no-permission-lore", "&c✘ No tienes permiso para esta accion.")));
            }
            meta.setLore(lore);
            int model = section.getInt("custom-model-data", 0);
            if (model > 0) {
                try { meta.setCustomModelData(model); } catch (Throwable ignored) {}
            }
            if (material == Material.PLAYER_HEAD && meta instanceof SkullMeta skull) {
                try { skull.setOwningPlayer(target); } catch (Throwable ignored) {}
            }
            if (section.getBoolean("glow", false)) {
                try {
                    // Modern Paper exposes a native enchantment-glint override. Reflection keeps
                    // the jar compatible across 1.21.x API revisions without fake enchants.
                    meta.getClass().getMethod("setEnchantmentGlintOverride", Boolean.class).invoke(meta, Boolean.TRUE);
                } catch (Throwable ignored) {}
            }
            if (meta != null) item.setItemMeta(meta);
        }
        return item;
    }

    private List<Integer> slots(ConfigurationSection section) {
        List<Integer> result = section.getIntegerList("slots");
        if (!result.isEmpty()) return result;
        return List.of(section.getInt("slot", -1));
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onClick(InventoryClickEvent event) {
        if (!(event.getWhoClicked() instanceof Player viewer)) return;
        Session session = sessions.get(viewer.getUniqueId());
        if (session == null || event.getView().getTopInventory() != session.inventory) return;
        event.setCancelled(true);
        int slot = event.getRawSlot();
        if (slot < 0 || slot >= session.inventory.getSize()) return;

        if (!security.canUsePrivilegedCommands(viewer)) {
            viewer.closeInventory();
            lang.send(viewer, "security.admin-command-blocked");
            return;
        }

        if (session.confirmation) {
            int yes = config.getInt("confirmation.confirm.slot", 11);
            int no = config.getInt("confirmation.cancel.slot", 15);
            if (slot == no) {
                play(viewer, "gui.sounds.cancel", "ui.button.click", 0.7f, 0.8f);
                reopenFromSession(viewer, session);
            } else if (slot == yes && session.pendingAction != null) {
                Action action = session.pendingAction;
                Player target = Bukkit.getPlayer(session.targetUuid);
                if (target == null) { viewer.closeInventory(); lang.send(viewer, "general.player-not-found", "%player%", session.targetName); return; }
                execute(viewer, target, action);
                if (viewer.isOnline()) Bukkit.getScheduler().runTaskLater(plugin, () -> { if (viewer.isOnline()) open(viewer, target); }, 1L);
            }
            return;
        }

        Button button = session.buttons.get(slot);
        if (button == null || button.action == Action.NONE) return;
        if (!button.permitted || !hasActionPermission(viewer, button)) {
            play(viewer, "gui.sounds.denied", "block.note_block.bass", 0.8f, 0.65f);
            lang.send(viewer, "general.no-permission");
            return;
        }
        Player target = Bukkit.getPlayer(session.targetUuid);
        if (target == null) { viewer.closeInventory(); lang.send(viewer, "general.player-not-found", "%player%", session.targetName); return; }
        play(viewer, "gui.sounds.click", "ui.button.click", 0.7f, 1.15f);
        if (button.confirm) openConfirmation(viewer, target, button.action);
        else {
            execute(viewer, target, button.action);
            if (viewer.isOnline() && button.action != Action.CLOSE) render(viewer, target, session);
        }
    }

    @EventHandler
    public void onClose(InventoryCloseEvent event) {
        if (!(event.getPlayer() instanceof Player player)) return;
        Session s = sessions.get(player.getUniqueId());
        if (s != null && event.getInventory() == s.inventory) sessions.remove(player.getUniqueId());
    }

    private void openConfirmation(Player viewer, Player target, Action action) {
        int rows = Math.max(1, Math.min(6, config.getInt("confirmation.rows", 3)));
        String confirmationTitle = color(replace(config.getString("confirmation.title", "&8Confirmar • &f%player%"), target));
        Inventory inv = createInventorySafe(rows * 9, confirmationTitle, target.getName());
        ConfigurationSection filler = config.getConfigurationSection("confirmation.filler");
        if (filler != null && filler.getBoolean("enabled", true)) {
            ItemStack f = buildItem(filler, target, false, true);
            for (int i = 0; i < inv.getSize(); i++) inv.setItem(i, f.clone());
        }
        ConfigurationSection info = config.getConfigurationSection("confirmation.info");
        if (info != null) inv.setItem(config.getInt("confirmation.info.slot", 13), buildItem(info, target, false, true));
        ConfigurationSection yes = config.getConfigurationSection("confirmation.confirm");
        ConfigurationSection no = config.getConfigurationSection("confirmation.cancel");
        if (yes != null) inv.setItem(config.getInt("confirmation.confirm.slot", 11), buildItem(yes, target, false, true));
        if (no != null) inv.setItem(config.getInt("confirmation.cancel.slot", 15), buildItem(no, target, false, true));
        Session s = new Session(inv, target.getUniqueId(), target.getName(), new HashMap<>(), true, action);
        sessions.put(viewer.getUniqueId(), s);
        viewer.openInventory(inv);
    }

    private void reopenFromSession(Player viewer, Session old) {
        Player target = Bukkit.getPlayer(old.targetUuid);
        if (target == null) { viewer.closeInventory(); return; }
        open(viewer, target);
    }

    private void execute(Player viewer, Player target, Action action) {
        if (requiresTargetHierarchy(action) && viewer != target && plugin.getSecurityAdminGuard() != null
                && !plugin.getSecurityAdminGuard().allow(viewer, target, "GUI_" + action.name())) return;
        if (requiresFreshFactor(action) && plugin.getConfig().getBoolean("zero-trust.step-up.protect-gui-actions", true)
                && plugin.getStepUpAuth() != null && plugin.getStepUpAuth().enabled()
                && plugin.getStepUpAuth().appliesTo(viewer) && !plugin.getStepUpAuth().isSatisfied(viewer)) {
            plugin.getStepUpAuth().requestVerification(viewer, "GUI_" + action.name());
            return;
        }
        switch (action) {
            case NONE -> {}
            case REFRESH -> open(viewer, target);
            case CLOSE -> viewer.closeInventory();
            case FORCE_LOGIN -> {
                if (hook.forceLogout(target)) {
                    security.invalidate(target);
                    lang.send(viewer, "force.success", "%player%", target.getName());
                    lang.sendList(target, "force.player-lines");
                    audit.log("GUI_FORCE_LOGOUT", viewer.getName(), target.getName(), "gui=true");
                } else lang.send(viewer, "general.premiumlogin-unavailable");
            }
            case ADMIN_LOGIN -> {
                if (security.requiresNewIpChallenge(target)) {
                    security.approvePasswordStep(target, viewer.getName());
                    lang.send(viewer, "admin-login.password-step-only", "%player%", target.getName());
                } else if (security.isLocked(target)) {
                    lang.send(viewer, "admin-login.target-security-locked", "%player%", target.getName());
                } else if (hook.forceLogin(target)) {
                    lang.send(viewer, "admin-login.success", "%player%", target.getName());
                    lang.send(target, "admin-login.target");
                    audit.log("GUI_ADMIN_LOGIN", viewer.getName(), target.getName(), "password-bypassed=true");
                } else lang.send(viewer, "admin-login.failed", "%player%", target.getName());
            }
            case TRUST_CURRENT_IP -> {
                String ip = security.currentIp(target);
                if (ip == null) { lang.send(viewer, "gui.ip-unavailable"); return; }
                security.approveCurrentTrustedIp(target, viewer.getName());
                lang.send(viewer, "security.ip-added", "%player%", target.getName(), "%ip%", security.maskIp(ip));
                lang.send(target, "security.ip-now-trusted", "%ip%", security.maskIp(ip));
            }
            case REVOKE_IPS -> {
                security.revoke(target.getUniqueId(), target.getName(), target);
                lang.send(viewer, "security.revoked", "%player%", target.getName());
                audit.log("GUI_REVOKE", viewer.getName(), target.getName(), "all-ips=true");
            }
            case RESET_2FA -> {
                security.reset2fa(target.getUniqueId());
                lang.send(viewer, "security.2fa-reset", "%player%", target.getName());
                lang.send(target, "security.2fa-reset-target");
                audit.log("GUI_2FA_RESET", viewer.getName(), target.getName(), "reset=true");
            }
            case ENROLL_2FA -> {
                OpSecurityManager.Enrollment e = security.enroll(target);
                if (e == null) { lang.send(viewer, "security.2fa-already-enrolled", "%player%", target.getName()); return; }
                lang.send(viewer, "security.enrolled-admin", "%player%", target.getName());
                sendEnrollment(viewer, e);
                if (viewer != target && plugin.getConfig().getBoolean("security.op-protection.enrollment-output.show-to-target-player", true)) sendEnrollment(target, e);
                if (security.requiresNewIpChallenge(target)) security.beginChallenge(target);
            }
            case BACKUP_CODES -> {
                List<String> codes = security.regenerateBackupCodes(target.getUniqueId(), target.getName());
                if (codes.isEmpty()) { lang.send(viewer, "security.2fa-not-enrolled-admin", "%player%", target.getName()); return; }
                lang.send(viewer, "security.backup-regenerated", "%player%", target.getName());
                lang.sendList(viewer, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
                if (viewer != target && plugin.getConfig().getBoolean("security.op-protection.enrollment-output.show-to-target-player", true)) {
                    lang.sendList(target, "security.backup-codes-lines", "%backup_codes%", String.join(" ", codes));
                }
            }
            case LOCKDOWN_TOGGLE -> {
                boolean next = !security.isLockdown();
                security.setLockdown(next, viewer.getName());
                lang.send(viewer, next ? "security.lockdown-enabled" : "security.lockdown-disabled");
            }
            case STORAGE_TEST -> asyncStorage(viewer, false);
            case STORAGE_SYNC -> {
                security.save();
                asyncStorage(viewer, true);
            }
            case BACKUP_CREATE -> {
                BackupManager.Result result = backups.create(viewer.getName());
                viewer.sendMessage(color(result.success() ? "&a✔ Backup cifrado creado: &f" + result.file() : "&c✘ Backup falló: &f" + result.message()));
            }
            case WEB_TOKEN_ROTATE -> {
                String token = web.rotateToken(viewer.getName());
                viewer.sendMessage(color("&b&lPremiumLoginForce &8» &fNuevo token web (se muestra una sola vez):"));
                viewer.sendMessage(color("&e" + token));
                viewer.sendMessage(color("&7Guárdalo fuera del chat. Rotarlo invalida el anterior."));
            }
            case WEB_RESTART -> {
                web.reload();
                viewer.sendMessage(color("&b&lPremiumLoginForce &8» &fWeb panel: &e" + web.statusLine()));
            }
            case FREEZE_TOGGLE -> {
                if (plugin.getAccountFreeze() == null) return;
                if (plugin.getAccountFreeze().isFrozen(target.getUniqueId())) {
                    plugin.getAccountFreeze().unfreeze(target, viewer.getName());
                    viewer.sendMessage(color("&b&lPremiumLoginForce &8» &aCuenta descongelada: &f" + target.getName()));
                } else {
                    plugin.getAccountFreeze().freeze(target, viewer.getName(), "Security Center GUI");
                    viewer.sendMessage(color("&b&lPremiumLoginForce &8» &cCuenta congelada: &f" + target.getName()));
                }
            }
            case STEPUP_REVOKE -> {
                if (plugin.getStepUpAuth() != null) plugin.getStepUpAuth().revoke(target.getUniqueId());
                viewer.sendMessage(color("&b&lPremiumLoginForce &8» &eStep-Up revocado para &f" + target.getName()));
            }
            case PASSKEY_ENROLL -> {
                if (plugin.getPasskeys() == null || !plugin.getPasskeys().enabled()) {
                    viewer.sendMessage(color("&b&lPremiumLoginForce &8» &cPasskeys/WebAuthn está desactivado en config.yml."));
                    return;
                }
                String url = plugin.getPasskeys().begin(target, PasskeyManager.Mode.REGISTER);
                if (url == null) { viewer.sendMessage(color("&cNo se pudo crear el enrollment Passkey.")); return; }
                target.sendMessage(color("&b&lPremiumLoginForce &8» &fAbre este enlace HTTPS para registrar tu Passkey:"));
                target.sendMessage(color("&b" + url));
                if (viewer != target) viewer.sendMessage(color("&aEnrollment Passkey enviado a &f" + target.getName() + "&a."));
            }
        }
    }

    private boolean requiresTargetHierarchy(Action action) {
        return switch (action) {
            case FORCE_LOGIN, ADMIN_LOGIN, TRUST_CURRENT_IP, REVOKE_IPS, RESET_2FA, ENROLL_2FA,
                    BACKUP_CODES, FREEZE_TOGGLE, STEPUP_REVOKE, PASSKEY_ENROLL -> true;
            default -> false;
        };
    }
    private boolean requiresFreshFactor(Action action) {
        return switch (action) {
            case FORCE_LOGIN, ADMIN_LOGIN, TRUST_CURRENT_IP, REVOKE_IPS, RESET_2FA, ENROLL_2FA,
                    BACKUP_CODES, LOCKDOWN_TOGGLE, STORAGE_SYNC, BACKUP_CREATE, WEB_TOKEN_ROTATE,
                    WEB_RESTART, FREEZE_TOGGLE, STEPUP_REVOKE, PASSKEY_ENROLL -> true;
            default -> false;
        };
    }

    private void asyncStorage(Player viewer, boolean sync) {
        UUID uuid = viewer.getUniqueId();
        lang.send(viewer, "storage.working");
        CompletableFuture.supplyAsync(() -> sync ? storage.syncNow() : storage.testConnection())
                .whenComplete((result, error) -> Bukkit.getScheduler().runTask(plugin, () -> {
                    Player player = Bukkit.getPlayer(uuid);
                    if (player == null) return;
                    if (error != null || result == null) {
                        lang.send(player, "storage.test-fail", "%mode%", storage.mode().name(), "%latency%", "-", "%message%", error == null ? "unknown" : error.getMessage());
                    } else {
                        String key = sync ? (result.success() ? "storage.sync-ok" : "storage.sync-fail") : (result.success() ? "storage.test-ok" : "storage.test-fail");
                        lang.send(player, key, "%mode%", result.mode(), "%latency%", Long.toString(result.latencyMs()), "%message%", result.message());
                    }
                }));
    }

    private void sendEnrollment(Player receiver, OpSecurityManager.Enrollment e) {
        long seconds = Math.max(0, (e.expiresAt() - System.currentTimeMillis()) / 1000L);
        lang.sendList(receiver, "security.enrollment-lines", "%secret%", e.secret(), "%uri%", e.uri(), "%seconds%", Long.toString(seconds));
    }

    private boolean hasActionPermission(Player viewer, Button button) {
        if (button.permission != null && !button.permission.isBlank()) return viewer.hasPermission(button.permission);
        String permission = switch (button.action) {
            case FORCE_LOGIN -> "premiumloginforce.force";
            case ADMIN_LOGIN -> "premiumloginforce.login.others";
            case TRUST_CURRENT_IP, REVOKE_IPS, RESET_2FA, ENROLL_2FA, BACKUP_CODES, LOCKDOWN_TOGGLE, STORAGE_TEST, STORAGE_SYNC, BACKUP_CREATE -> "premiumloginforce.security.manage";
            case WEB_TOKEN_ROTATE, WEB_RESTART -> "premiumloginforce.web.manage";
            case FREEZE_TOGGLE -> "premiumloginforce.freeze.manage";
            case STEPUP_REVOKE, PASSKEY_ENROLL -> "premiumloginforce.security.manage";
            default -> "premiumloginforce.gui";
        };
        return viewer.hasPermission(permission);
    }

    private boolean state(String raw, Player target) {
        if (raw == null || raw.isBlank()) return false;
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "TOTP", "2FA" -> security.hasTotp(target.getUniqueId());
            case "LOCKED" -> security.isLocked(target);
            case "NEW_IP" -> security.requiresNewIpChallenge(target);
            case "PROTECTED" -> security.shouldProtect(target);
            case "LOCKDOWN" -> security.isLockdown();
            case "DATABASE", "STORAGE" -> storage.isDatabaseMode() && storage.isReady();
            case "AUTH", "AUTHENTICATED", "LOGIN" -> Boolean.TRUE.equals(hook.isLoggedIn(target));
            case "ONLINE" -> target.isOnline();
            case "RISK_HIGH" -> risk.assess(target).score() >= 55;
            case "RISK_CRITICAL" -> risk.assess(target).score() >= 80;
            case "WEB", "WEB_PANEL" -> web != null && web.isRunning();
            case "BACKUP_KEY" -> backups != null && backups.keyHealthy();
            case "CRITICAL" -> plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().isCritical(target);
            case "TRUSTED_DEVICE", "DEVICE" -> plugin.getTrustedDevices() != null && plugin.getTrustedDevices().isTrusted(target);
            case "APPROVAL_PENDING" -> plugin.getApprovalManager() != null && plugin.getApprovalManager().get(target.getUniqueId()) != null;
            case "NETWORK" -> plugin.getNetworkSync() != null && plugin.getNetworkSync().enabled();
            case "NETWORK_MODE", "DEPLOYMENT_NETWORK" -> plugin.getDeployment() != null && plugin.getDeployment().network();
            case "FROZEN" -> plugin.getAccountFreeze() != null && plugin.getAccountFreeze().isFrozen(target.getUniqueId());
            case "STEPUP" -> plugin.getStepUpAuth() != null && plugin.getStepUpAuth().isSatisfied(target);
            case "PASSKEY", "PASSKEYS" -> plugin.getPasskeys() != null && plugin.getPasskeys().count(target.getUniqueId()) > 0;
            case "SIGNED_SESSION" -> plugin.getSignedTokens() != null && plugin.getSignedTokens().latest(target.getUniqueId()) != null;
            default -> false;
        };
    }

    private String replace(String input, Player target) {
        String s = input == null ? "" : input;
        Boolean logged = hook.isLoggedIn(target);
        String ip = security.currentIp(target);
        Map<String, String> r = new LinkedHashMap<>();
        r.put("%player%", target.getName());
        r.put("%uuid%", target.getUniqueId().toString());
        r.put("%ip%", security.maskIp(ip));
        r.put("%protected%", yn(security.shouldProtect(target)));
        r.put("%locked%", yn(security.isLocked(target)));
        r.put("%new_ip%", yn(security.requiresNewIpChallenge(target)));
        r.put("%totp%", security.hasTotp(target.getUniqueId()) ? "&aACTIVO" : "&cNO CONFIGURADO");
        r.put("%trusted_ips%", Integer.toString(security.getTrustedIpCount(target.getUniqueId())));
        r.put("%auth%", logged == null ? "&eDESCONOCIDO" : logged ? "&aAUTENTICADO" : "&cNO AUTENTICADO");
        r.put("%lockdown%", security.isLockdown() ? "&cACTIVO" : "&aDESACTIVADO");
        r.put("%storage%", storage.mode().name());
        r.put("%storage_ready%", storage.isReady() ? "&aCONECTADO" : "&cERROR");
        r.put("%storage_queue%", Integer.toString(storage.queuedWrites()));
        RiskEngine.Assessment assessment = risk.assess(target);
        r.put("%risk_score%", Integer.toString(assessment.score()));
        r.put("%risk_level%", assessment.level());
        long ttl = security.trustedIpRemainingSeconds(target.getUniqueId(), ip);
        r.put("%trusted_ip_ttl%", ttl == Long.MAX_VALUE ? "never" : ttl < 0 ? "unknown" : Long.toString(ttl));
        r.put("%backup_count%", Integer.toString(backups == null ? 0 : backups.list().size()));
        r.put("%web_running%", web != null && web.isRunning() ? "&aONLINE" : "&cOFFLINE");
        r.put("%web_token%", web != null && web.hasToken() ? "&aCONFIGURADO" : "&cSIN TOKEN");
        SecurityProfileManager.Profile profile = plugin.getSecurityProfiles() == null ? null : plugin.getSecurityProfiles().resolve(target);
        r.put("%profile%", profile == null ? "default" : profile.name());
        r.put("%group%", profile == null ? "default" : profile.group());
        r.put("%critical%", yn(plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().isCritical(target)));
        r.put("%trusted_device%", yn(plugin.getTrustedDevices() != null && plugin.getTrustedDevices().isTrusted(target)));
        r.put("%device_id%", plugin.getTrustedDevices() == null ? "OFF" : plugin.getTrustedDevices().shortId(target));
        SessionManager.Session activeSession = plugin.getSessionManager() == null ? null : plugin.getSessionManager().get(target.getUniqueId());
        r.put("%session_id%", activeSession == null ? "none" : activeSession.id);
        r.put("%approval_pending%", yn(plugin.getApprovalManager() != null && plugin.getApprovalManager().get(target.getUniqueId()) != null));
        r.put("%network_sync%", plugin.getNetworkSync() == null ? "OFF" : plugin.getNetworkSync().status());
        r.put("%critical_alerts%", plugin.getCriticalAlerts() == null ? "OFF" : plugin.getCriticalAlerts().status());
        r.put("%deployment%", plugin.getDeployment() == null ? "UNKNOWN" : plugin.getDeployment().mode().name());
        r.put("%frozen%", yn(plugin.getAccountFreeze() != null && plugin.getAccountFreeze().isFrozen(target.getUniqueId())));
        r.put("%stepup%", yn(plugin.getStepUpAuth() != null && plugin.getStepUpAuth().isSatisfied(target)));
        r.put("%stepup_seconds%", Long.toString(plugin.getStepUpAuth() == null ? 0 : plugin.getStepUpAuth().remaining(target)));
        r.put("%passkeys%", Integer.toString(plugin.getPasskeys() == null ? 0 : plugin.getPasskeys().count(target.getUniqueId())));
        r.put("%signed_session%", yn(plugin.getSignedTokens() != null && plugin.getSignedTokens().latest(target.getUniqueId()) != null));
        r.put("%version%", plugin.getDescription().getVersion());
        for (Map.Entry<String, String> e : r.entrySet()) s = s.replace(e.getKey(), e.getValue());
        return s;
    }

    private String yn(boolean value) { return value ? "&aSI" : "&cNO"; }
    private String color(String s) { return lang.color(s); }

    private Action parseAction(String raw) {
        try { return Action.valueOf(raw == null ? "NONE" : raw.trim().toUpperCase(Locale.ROOT)); }
        catch (IllegalArgumentException ex) { return Action.NONE; }
    }

    private void play(Player player, String path, String fallback, float volume, float pitch) {
        if (!config.getBoolean("gui.sounds.enabled", true)) return;
        String sound = config.getString(path, fallback);
        if (sound == null || sound.isBlank()) return;
        try { player.playSound(player.getLocation(), sound, volume, pitch); } catch (Throwable ignored) {}
    }


    /**
     * Paper 1.21.x prefers Adventure Component inventory titles. Older String titles can
     * behave differently between forks and can reject long RGB legacy strings. This
     * method first uses the modern Component overload through reflection and then falls
     * back to a deliberately short legacy title.
     */
    private Inventory createInventorySafe(int size, String legacyTitle, String targetName) {
        try {
            Class<?> componentClass = Class.forName("net.kyori.adventure.text.Component");
            Class<?> serializerClass = Class.forName("net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer");
            Object serializer = serializerClass.getMethod("legacySection").invoke(null);
            Object component = serializerClass.getMethod("deserialize", String.class).invoke(serializer, legacyTitle == null ? "" : legacyTitle);
            Class<?> holderClass = Class.forName("org.bukkit.inventory.InventoryHolder");
            java.lang.reflect.Method method = Bukkit.class.getMethod("createInventory", holderClass, int.class, componentClass);
            Object inventory = method.invoke(null, null, size, component);
            if (inventory instanceof Inventory inv) return inv;
        } catch (Throwable ignored) {
            // Safe legacy fallback below.
        }
        String fallback = safeLegacyTitle("§8PLF §7| §b" + (targetName == null ? "Security" : targetName));
        try {
            return Bukkit.createInventory(null, size, fallback);
        } catch (Throwable ignored) {
            // Last-resort overload without a custom title is the most stable Bukkit path.
            return Bukkit.createInventory(null, size);
        }
    }

    private String safeLegacyTitle(String input) {
        String value = input == null ? "PLF" : input;
        // A few forks still impose conservative limits on legacy String titles. Keep it
        // under 30 Java chars including section color codes.
        if (value.length() <= 30) return value;
        return value.substring(0, 30);
    }

    private void renderEmergencyFallback(Inventory inv, Player target, Throwable error) {
        try {
            inv.clear();
            ItemStack border = new ItemStack(Material.BLACK_STAINED_GLASS_PANE, 1);
            ItemMeta borderMeta = border.getItemMeta();
            if (borderMeta != null) {
                try { borderMeta.setDisplayName(" "); } catch (Throwable ignored) {}
                try { border.setItemMeta(borderMeta); } catch (Throwable ignored) {}
            }
            for (int i = 0; i < inv.getSize(); i++) {
                if (i < 9 || i >= inv.getSize() - 9) inv.setItem(i, border.clone());
            }

            ItemStack core = new ItemStack(Material.NETHER_STAR, 1);
            ItemMeta meta = core.getItemMeta();
            if (meta != null) {
                try { meta.setDisplayName(color("&b&lPREMIUMLOGINFORCE &f&lSAFE MODE")); } catch (Throwable ignored) {}
                try {
                    meta.setLore(List.of(
                            color("&7Jugador: &f" + target.getName()),
                            "",
                            color("&eLa GUI completa detectó una incompatibilidad"),
                            color("&econ este build de Paper y fue aislada."),
                            "",
                            color("&7Código: &fPLF-GUI-501"),
                            color("&7Error: &f" + shortThrowable(error)),
                            "",
                            color("&aEl plugin continúa funcionando con seguridad.")
                    ));
                } catch (Throwable ignored) {}
                try { core.setItemMeta(meta); } catch (Throwable ignored) {}
            }
            int center = Math.min(inv.getSize() - 1, Math.max(0, inv.getSize() / 2));
            inv.setItem(center, core);
        } catch (Throwable ignored) {}
    }

    private void logGuiError(String stage, Player viewer, Player target, Throwable error) {
        plugin.getLogger().severe("[PLF-GUI-501] GUI failure stage=" + stage
                + " viewer=" + (viewer == null ? "?" : viewer.getName())
                + " target=" + (target == null ? "?" : target.getName())
                + " error=" + shortThrowable(error));
        try { error.printStackTrace(); } catch (Throwable ignored) {}
    }

    private String shortThrowable(Throwable error) {
        if (error == null) return "unknown";
        Throwable root = error;
        int guard = 0;
        while (root.getCause() != null && root.getCause() != root && guard++ < 8) root = root.getCause();
        String message = root.getMessage();
        String value = root.getClass().getSimpleName() + (message == null || message.isBlank() ? "" : ": " + message);
        return value.length() > 100 ? value.substring(0, 100) : value;
    }

    private void refreshOpenGuis() {
        if (sessions.isEmpty()) return;
        for (UUID viewerId : new ArrayList<>(sessions.keySet())) {
            Session s = sessions.get(viewerId);
            if (s == null || s.confirmation) continue;
            Player viewer = Bukkit.getPlayer(viewerId);
            Player target = Bukkit.getPlayer(s.targetUuid);
            if (viewer == null || target == null || !viewer.isOnline()) { sessions.remove(viewerId); continue; }
            try {
                if (viewer.getOpenInventory().getTopInventory() == s.inventory) render(viewer, target, s);
            } catch (Throwable ignored) {}
        }
    }

    private enum Action {
        NONE, REFRESH, CLOSE, FORCE_LOGIN, ADMIN_LOGIN, TRUST_CURRENT_IP, REVOKE_IPS,
        RESET_2FA, ENROLL_2FA, BACKUP_CODES, LOCKDOWN_TOGGLE, STORAGE_TEST, STORAGE_SYNC,
        BACKUP_CREATE, WEB_TOKEN_ROTATE, WEB_RESTART, FREEZE_TOGGLE, STEPUP_REVOKE, PASSKEY_ENROLL
    }

    private record Button(String id, Action action, String permission, boolean confirm, boolean permitted) {}
    private static final class Session {
        final Inventory inventory;
        final UUID targetUuid;
        final String targetName;
        final Map<Integer, Button> buttons;
        final boolean confirmation;
        final Action pendingAction;
        Session(Inventory inventory, UUID targetUuid, String targetName, Map<Integer, Button> buttons, boolean confirmation, Action pendingAction) {
            this.inventory = inventory; this.targetUuid = targetUuid; this.targetName = targetName;
            this.buttons = buttons; this.confirmation = confirmation; this.pendingAction = pendingAction;
        }
    }
}

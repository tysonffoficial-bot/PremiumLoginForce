package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerTeleportEvent;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Safe administrative password controls for PremiumLogin.
 *
 * IMPORTANT: this class deliberately never exposes password hashes or attempts
 * to recover plaintext passwords. PremiumLogin stores BCrypt hashes, which are
 * one-way by design. Administration is performed by replacing/expiring a
 * credential, never by revealing it.
 */
public final class PasswordAdminManager implements Listener {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String SAFE_RANDOM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";

    private final PremiumLoginForce plugin;
    private final PremiumLoginHook hook;
    private final OpSecurityManager security;
    private final AuditLogger audit;
    private final LanguageManager lang;
    private final StorageManager storage;
    private final LuckPermsBridge groups;

    private File stateFile;
    private YamlConfiguration state;
    private final Map<UUID, Long> reminderCooldown = new HashMap<>();

    public PasswordAdminManager(PremiumLoginForce plugin, PremiumLoginHook hook, OpSecurityManager security,
                                AuditLogger audit, LanguageManager lang, StorageManager storage) {
        this.plugin = plugin;
        this.hook = hook;
        this.security = security;
        this.audit = audit;
        this.lang = lang;
        this.storage = storage;
        this.groups = new LuckPermsBridge(plugin);
    }

    public void initialize() {
        stateFile = new File(plugin.getDataFolder(), "password-state.yml");
        storage.bootstrap("password-state", stateFile);
        load();
        groups.hook();
        if (enabled()) {
            plugin.getLogger().info("Password Admin Shield: ACTIVE | provider=" + groups.status()
                    + " | plaintext-view=PERMANENTLY_DISABLED");
        }
    }

    public void reload() {
        load();
        groups.hook();
    }

    public void shutdown() { save(); }

    public boolean enabled() { return plugin.getConfig().getBoolean("password-administration.enabled", true); }

    public String startupState() {
        if (!enabled()) return "OFF";
        return groups.isAvailable() ? "GROUP-GUARDED" : "FAIL-CLOSED";
    }

    public void handleDirectCommand(CommandSender sender, String label, String[] args) {
        if (label != null && label.equalsIgnoreCase("setpassword")) {
            String[] forwarded = new String[args.length + 1];
            forwarded[0] = "set";
            System.arraycopy(args, 0, forwarded, 1, args.length);
            handleCommand(sender, forwarded);
            return;
        }
        handleCommand(sender, args);
    }

    public void handleCommand(CommandSender sender, String[] args) {
        if (!enabled()) { send(sender, "disabled"); return; }
        if (args.length == 0) { help(sender); return; }

        String action = args[0].toLowerCase(Locale.ROOT);
        switch (action) {
            case "show", "view", "reveal", "get" -> send(sender, "view-disabled");
            case "policy" -> showPolicy(sender);
            case "status", "info" -> {
                if (args.length != 2) { send(sender, "usage-status"); return; }
                OfflinePlayer target = resolveTarget(sender, args[1]);
                if (target == null) return;
                Access access = checkAccess(sender, target, true);
                if (!access.allowed()) { sendAccessDenied(sender, access, target); return; }
                showStatus(sender, target, access);
            }
            case "set", "change" -> {
                if (args.length != 4) { send(sender, "usage-set"); return; }
                OfflinePlayer target = resolveTarget(sender, args[1]);
                if (target == null) return;
                Access access = checkAccess(sender, target, false);
                if (!access.allowed()) { sendAccessDenied(sender, access, target); return; }
                if (!Objects.equals(args[2], args[3])) { send(sender, "password-mismatch"); return; }
                String problem = validatePassword(args[2], target.getName());
                if (problem != null) { send(sender, "policy-failed", "%reason%", problem); return; }
                setPassword(sender, target, args[2], false, access);
            }
            case "generate", "reset", "temporary", "temp" -> {
                if (args.length != 2) { send(sender, "usage-generate"); return; }
                OfflinePlayer target = resolveTarget(sender, args[1]);
                if (target == null) return;
                Access access = checkAccess(sender, target, false);
                if (!access.allowed()) { sendAccessDenied(sender, access, target); return; }
                String temporary = generatePassword();
                setPassword(sender, target, temporary, true, access);
                send(sender, "temporary-header", "%player%", safeName(target));
                sendRaw(sender, "&8&m------------------------------------------------------------");
                sendRaw(sender, "&x&0&0&E&5&F&F&lTEMPORARY PASSWORD &8(&cSE MUESTRA UNA SOLA VEZ&8)");
                sendRaw(sender, "&f" + temporary);
                sendRaw(sender, "&7Entrégala al jugador por un canal seguro. Al entrar deberá cambiarla.");
                sendRaw(sender, "&8&m------------------------------------------------------------");
            }
            case "expire", "forcechange", "rotate" -> {
                if (args.length != 2) { send(sender, "usage-expire"); return; }
                OfflinePlayer target = resolveTarget(sender, args[1]);
                if (target == null) return;
                Access access = checkAccess(sender, target, false);
                if (!access.allowed()) { sendAccessDenied(sender, access, target); return; }
                if (!hook.hasRegisteredPassword(target.getUniqueId())) { send(sender, "not-registered", "%player%", safeName(target)); return; }
                requireChange(target.getUniqueId(), safeName(target), sender.getName(), "ADMIN_EXPIRE");
                revokeAfterPasswordOperation(target, "PASSWORD_EXPIRE");
                send(sender, "expired", "%player%", safeName(target));
                notifyTarget(target, "target-expired");
                audit.log("PASSWORD_EXPIRE", sender.getName(), safeName(target), "group=" + access.targetGroup());
            }
            case "clearforce", "unexpire", "clear" -> {
                if (args.length != 2) { send(sender, "usage-clearforce"); return; }
                OfflinePlayer target = resolveTarget(sender, args[1]);
                if (target == null) return;
                Access access = checkAccess(sender, target, false);
                if (!access.allowed()) { sendAccessDenied(sender, access, target); return; }
                boolean removed = clearRequiredChange(target.getUniqueId());
                send(sender, removed ? "forcechange-cleared" : "forcechange-not-set", "%player%", safeName(target));
                audit.log("PASSWORD_FORCECHANGE_CLEAR", sender.getName(), safeName(target), "removed=" + removed);
            }
            default -> help(sender);
        }
    }

    private void setPassword(CommandSender sender, OfflinePlayer target, String password, boolean temporary, Access access) {
        UUID uuid = target.getUniqueId();
        boolean registered = hook.hasRegisteredPassword(uuid);
        if (!registered && !plugin.getConfig().getBoolean("password-administration.behavior.allow-create-registration", false)) {
            send(sender, "not-registered", "%player%", safeName(target));
            return;
        }
        PasswordHistoryManager history = plugin.getPasswordHistory();
        if (history != null && history.wasUsed(uuid, password)) {
            send(sender, "policy-failed", "%reason%", "No puedes reutilizar una de las últimas contraseñas de esta cuenta.");
            audit.log("PASSWORD_HISTORY_REJECT", sender.getName(), safeName(target), "reused=true");
            return;
        }
        if (!hook.setPassword(uuid, password)) {
            send(sender, "change-failed", "%player%", safeName(target));
            return;
        }
        if (history != null) history.record(uuid, safeName(target), password);

        long now = System.currentTimeMillis();
        String base = "players." + uuid;
        state.set(base + ".name", safeName(target));
        state.set(base + ".last-admin-change", now);
        state.set(base + ".last-admin-actor", sender.getName());
        state.set(base + ".last-change-type", temporary ? "TEMPORARY_RESET" : "ADMIN_SET");
        save();

        boolean force = temporary || plugin.getConfig().getBoolean("password-administration.behavior.force-change-after-admin-set", false);
        if (force) requireChange(uuid, safeName(target), sender.getName(), temporary ? "TEMPORARY_RESET" : "ADMIN_SET");
        revokeAfterPasswordOperation(target, temporary ? "PASSWORD_TEMP_RESET" : "PASSWORD_ADMIN_SET");

        send(sender, temporary ? "temporary-created" : "changed", "%player%", safeName(target));
        notifyTarget(target, temporary ? "target-temporary" : "target-changed");
        audit.log(temporary ? "PASSWORD_TEMP_RESET" : "PASSWORD_ADMIN_SET", sender.getName(), safeName(target),
                "group=" + access.targetGroup() + " forceChange=" + force + " secretLogged=false");
        if (plugin.getSessionManager() != null) plugin.getSessionManager().revokeAll(uuid, sender.getName());
        if (plugin.getNetworkSync() != null && plugin.getConfig().getBoolean("network-sync.events.password-change", true))
            plugin.getNetworkSync().publish("PASSWORD_CHANGED", uuid + ";" + safeName(target));
        Player criticalOnline = target.getPlayer();
        if (criticalOnline != null && plugin.getCriticalAlerts() != null) plugin.getCriticalAlerts().passwordAdminChange(criticalOnline, sender.getName());
    }

    private void revokeAfterPasswordOperation(OfflinePlayer target, String reason) {
        boolean revokeTrust = plugin.getConfig().getBoolean("password-administration.behavior.revoke-trusted-ips-after-change", true);
        boolean logout = plugin.getConfig().getBoolean("password-administration.behavior.logout-after-change", true);
        Player online = target.getPlayer();
        if (revokeTrust) security.revoke(target.getUniqueId(), safeName(target), online);
        else {
            hook.invalidateSavedIp(target.getUniqueId());
            if (online != null && logout) {
                hook.forceLogout(online);
                security.invalidate(online);
            }
        }
        if (online != null && logout && revokeTrust) hook.forceLogout(online);
        audit.log("PASSWORD_SESSION_REVOKE", "SYSTEM", safeName(target), "reason=" + reason + " trust=" + revokeTrust);
    }

    private OfflinePlayer resolveTarget(CommandSender sender, String name) {
        @SuppressWarnings("deprecation") OfflinePlayer target = Bukkit.getOfflinePlayer(name);
        if (!target.hasPlayedBefore() && target.getPlayer() == null
                && !plugin.getConfig().getBoolean("password-administration.behavior.allow-never-joined", false)) {
            send(sender, "never-joined", "%player%", name);
            return null;
        }
        return target;
    }

    private Access checkAccess(CommandSender sender, OfflinePlayer target, boolean metadataOnly) {
        if (sender instanceof ConsoleCommandSender) {
            if (plugin.getConfig().getBoolean("password-administration.group-protection.console-bypasses-protection", true)) {
                GroupInfo tg = groups.resolve(target.getUniqueId());
                return new Access(true, "CONSOLE", tg.group(), Integer.MAX_VALUE, tg.weight(), false, tg.available());
            }
        } else {
            String manage = plugin.getConfig().getString("password-administration.permissions.manage", "premiumloginforce.password.manage");
            if (!sender.hasPermission(manage)) return Access.denied("NO_PERMISSION");
            if (sender instanceof Player p && !security.canUsePrivilegedCommands(p)) return Access.denied("SECURITY_LOCKED");
        }

        boolean override = !(sender instanceof ConsoleCommandSender)
                && sender.hasPermission(plugin.getConfig().getString("password-administration.permissions.override", "premiumloginforce.password.override"));

        Player onlineTarget = target.getPlayer();
        String immunePerm = plugin.getConfig().getString("password-administration.permissions.target-immunity", "premiumloginforce.password.immune");
        if (onlineTarget != null && onlineTarget.hasPermission(immunePerm) && !override) return Access.denied("IMMUNE_PERMISSION");

        boolean groupProtection = plugin.getConfig().getBoolean("password-administration.group-protection.enabled", true);
        GroupInfo targetGroup = groups.resolve(target.getUniqueId());
        if (groupProtection && !targetGroup.available()
                && plugin.getConfig().getBoolean("password-administration.group-protection.fail-closed-if-provider-unavailable", true)
                && !(sender instanceof ConsoleCommandSender)) return Access.denied("GROUP_PROVIDER_UNAVAILABLE");

        Set<String> protectedGroups = lowerSet(plugin.getConfig().getStringList("password-administration.group-protection.protected-groups"));
        if (protectedGroups.contains(targetGroup.group().toLowerCase(Locale.ROOT)) && !override) {
            return new Access(false, "PROTECTED_GROUP", targetGroup.group(), 0, targetGroup.weight(), true, targetGroup.available());
        }

        if (sender instanceof Player actor && groupProtection
                && plugin.getConfig().getBoolean("password-administration.group-protection.deny-same-or-higher-weight", true)
                && !override) {
            GroupInfo actorGroup = groups.resolve(actor.getUniqueId());
            if (!actorGroup.available() && plugin.getConfig().getBoolean("password-administration.group-protection.fail-closed-if-provider-unavailable", true)) {
                return Access.denied("GROUP_PROVIDER_UNAVAILABLE");
            }
            if (targetGroup.weight() >= actorGroup.weight()) {
                return new Access(false, "SAME_OR_HIGHER", targetGroup.group(), actorGroup.weight(), targetGroup.weight(), false, targetGroup.available());
            }
            return new Access(true, "OK", targetGroup.group(), actorGroup.weight(), targetGroup.weight(), false, targetGroup.available());
        }

        return new Access(true, "OK", targetGroup.group(), Integer.MAX_VALUE, targetGroup.weight(), false, targetGroup.available());
    }

    private void sendAccessDenied(CommandSender sender, Access access, OfflinePlayer target) {
        switch (access.reason()) {
            case "NO_PERMISSION" -> send(sender, "no-permission");
            case "SECURITY_LOCKED" -> send(sender, "sender-security-locked");
            case "IMMUNE_PERMISSION" -> send(sender, "target-immune", "%player%", safeName(target));
            case "PROTECTED_GROUP" -> send(sender, "protected-group", "%player%", safeName(target), "%group%", access.targetGroup());
            case "SAME_OR_HIGHER" -> send(sender, "same-or-higher", "%player%", safeName(target), "%group%", access.targetGroup());
            case "GROUP_PROVIDER_UNAVAILABLE" -> send(sender, "group-provider-unavailable");
            default -> send(sender, "access-denied", "%player%", safeName(target));
        }
    }

    private void showStatus(CommandSender sender, OfflinePlayer target, Access access) {
        UUID uuid = target.getUniqueId();
        boolean registered = hook.hasRegisteredPassword(uuid);
        boolean required = isRequiredChange(uuid);
        long changed = state.getLong("players." + uuid + ".last-admin-change", 0L);
        String actor = state.getString("players." + uuid + ".last-admin-actor", "-");
        String type = state.getString("players." + uuid + ".last-change-type", "-");
        sendRaw(sender, "&8&m------------------------------------------------------------");
        sendRaw(sender, "&x&0&0&E&5&F&F&lPASSWORD SECURITY &8• &f" + safeName(target));
        sendRaw(sender, "&8▸ &7Registrado: " + (registered ? "&aSI" : "&cNO"));
        sendRaw(sender, "&8▸ &7Grupo: &f" + access.targetGroup());
        sendRaw(sender, "&8▸ &7Cambio obligatorio: " + (required ? "&eSI" : "&aNO"));
        sendRaw(sender, "&8▸ &7Ultimo cambio admin: &f" + (changed <= 0 ? "Nunca" : formatTime(changed)));
        sendRaw(sender, "&8▸ &7Actor: &f" + actor + " &8• &7Tipo: &f" + type);
        sendRaw(sender, "&8▸ &7Password/hash visible: &cNUNCA");
        sendRaw(sender, "&8&m------------------------------------------------------------");
    }

    private void showPolicy(CommandSender sender) {
        if (!basePermission(sender)) return;
        sendRaw(sender, "&8&m------------------------------------------------------------");
        sendRaw(sender, "&x&0&0&E&5&F&F&lPASSWORD POLICY");
        sendRaw(sender, "&8▸ &7Longitud: &f" + minLength() + "-" + maxLength() + " caracteres");
        sendRaw(sender, "&8▸ &7Mayuscula: " + yn("password-administration.policy.require-uppercase"));
        sendRaw(sender, "&8▸ &7Minuscula: " + yn("password-administration.policy.require-lowercase"));
        sendRaw(sender, "&8▸ &7Numero: " + yn("password-administration.policy.require-digit"));
        sendRaw(sender, "&8▸ &7Simbolo: " + yn("password-administration.policy.require-symbol"));
        sendRaw(sender, "&8▸ &7Proteccion grupos: &f" + (plugin.getConfig().getBoolean("password-administration.group-protection.enabled", true) ? "ON" : "OFF"));
        sendRaw(sender, "&8▸ &7Proveedor: &f" + groups.status());
        sendRaw(sender, "&8&m------------------------------------------------------------");
    }

    private boolean basePermission(CommandSender sender) {
        if (sender instanceof ConsoleCommandSender) return true;
        String manage = plugin.getConfig().getString("password-administration.permissions.manage", "premiumloginforce.password.manage");
        if (!sender.hasPermission(manage)) { send(sender, "no-permission"); return false; }
        if (sender instanceof Player p && !security.canUsePrivilegedCommands(p)) { send(sender, "sender-security-locked"); return false; }
        return true;
    }

    private void help(CommandSender sender) {
        if (!basePermission(sender)) return;
        sendRaw(sender, "&8&m------------------------------------------------------------");
        sendRaw(sender, "&x&0&0&E&5&F&F&lPASSWORD ADMIN SHIELD &8• &fv" + plugin.getDescription().getVersion());
        sendRaw(sender, "&b/plf password status <jugador> &8- &7Estado, nunca la clave");
        sendRaw(sender, "&b/plf password set <jugador> <nueva> <confirmar> &8- &7Cambiar");
        sendRaw(sender, "&b/plf password generate <jugador> &8- &7Temporal + cambio obligatorio");
        sendRaw(sender, "&b/plf password expire <jugador> &8- &7Forzar rotacion");
        sendRaw(sender, "&b/plf password clearforce <jugador> &8- &7Cancelar rotacion");
        sendRaw(sender, "&b/plf password policy &8- &7Ver politica");
        sendRaw(sender, "&b/setpassword <jugador> <nueva> <confirmar> &8- &7Atajo");
        sendRaw(sender, "&8&m------------------------------------------------------------");
    }

    private String validatePassword(String password, String playerName) {
        if (password == null) return "La contraseña no puede estar vacía.";
        int length = password.codePointCount(0, password.length());
        if (length < minLength()) return "Debe tener al menos " + minLength() + " caracteres.";
        if (length > maxLength()) return "No puede superar " + maxLength() + " caracteres.";
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) return "BCrypt admite como máximo 72 bytes; usa una contraseña más corta.";
        if (plugin.getConfig().getBoolean("password-administration.policy.require-uppercase", true) && password.chars().noneMatch(Character::isUpperCase)) return "Debe incluir una mayúscula.";
        if (plugin.getConfig().getBoolean("password-administration.policy.require-lowercase", true) && password.chars().noneMatch(Character::isLowerCase)) return "Debe incluir una minúscula.";
        if (plugin.getConfig().getBoolean("password-administration.policy.require-digit", true) && password.chars().noneMatch(Character::isDigit)) return "Debe incluir un número.";
        if (plugin.getConfig().getBoolean("password-administration.policy.require-symbol", false) && password.chars().allMatch(Character::isLetterOrDigit)) return "Debe incluir un símbolo.";
        if (plugin.getConfig().getBoolean("password-administration.policy.disallow-player-name", true)
                && playerName != null && playerName.length() >= 3 && password.toLowerCase(Locale.ROOT).contains(playerName.toLowerCase(Locale.ROOT))) return "No debe contener el nombre del jugador.";
        Set<String> blocked = lowerSet(plugin.getConfig().getStringList("password-administration.policy.blocked-passwords"));
        if (blocked.contains(password.toLowerCase(Locale.ROOT))) return "Esa contraseña está bloqueada por la política del servidor.";
        return null;
    }

    private int minLength() { return Math.max(4, plugin.getConfig().getInt("password-administration.policy.min-length", 10)); }
    private int maxLength() { return Math.min(64, Math.max(minLength(), plugin.getConfig().getInt("password-administration.policy.max-length", 64))); }

    private String generatePassword() {
        int len = Math.max(minLength(), Math.min(48, plugin.getConfig().getInt("password-administration.generated-password.length", 20)));
        while (true) {
            StringBuilder out = new StringBuilder(len);
            for (int i = 0; i < len; i++) out.append(SAFE_RANDOM.charAt(RANDOM.nextInt(SAFE_RANDOM.length())));
            String candidate = out.toString();
            if (validatePassword(candidate, null) == null) return candidate;
        }
    }

    public boolean isRequiredChange(UUID uuid) {
        return state != null && state.getBoolean("players." + uuid + ".force-change.required", false);
    }

    private void requireChange(UUID uuid, String name, String actor, String reason) {
        String base = "players." + uuid + ".force-change";
        state.set(base + ".required", true);
        state.set(base + ".name", name);
        state.set(base + ".actor", actor);
        state.set(base + ".reason", reason);
        state.set(base + ".since", System.currentTimeMillis());
        save();
    }

    private boolean clearRequiredChange(UUID uuid) {
        if (!isRequiredChange(uuid)) return false;
        state.set("players." + uuid + ".force-change", null);
        save();
        return true;
    }

    private void load() {
        if (stateFile == null) stateFile = new File(plugin.getDataFolder(), "password-state.yml");
        try {
            if (!stateFile.exists()) {
                File parent = stateFile.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                stateFile.createNewFile();
            }
        } catch (IOException e) { plugin.getLogger().warning("No se pudo crear password-state.yml: " + e.getMessage()); }
        state = YamlConfiguration.loadConfiguration(stateFile);
    }

    public void save() {
        if (state == null || stateFile == null) return;
        try {
            state.save(stateFile);
            storage.queueMirrorSave("password-state", stateFile);
        } catch (IOException e) { plugin.getLogger().warning("No se pudo guardar password-state.yml: " + e.getMessage()); }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        if (!isRequiredChange(player.getUniqueId())) return;
        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (player.isOnline() && isRequiredChange(player.getUniqueId())) sendForceChangeReminder(player);
        }, 50L);
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (!isRequiredChange(player.getUniqueId())) return;
        String original = event.getMessage().trim();
        String lower = original.toLowerCase(Locale.ROOT);

        if (lower.equals("/login") || lower.startsWith("/login ")
                || lower.equals("/2fa") || lower.startsWith("/2fa ")
                || lower.equals("/twofactor") || lower.startsWith("/twofactor ") || lower.equals("/plf2fa") || lower.startsWith("/plf2fa ") || lower.equals("/premiumloginforce:2fa") || lower.startsWith("/premiumloginforce:2fa ")) return;

        boolean change = lower.startsWith("/premiumlogin changepassword ") || lower.startsWith("/pl changepassword ");
        if (change) {
            String before = hook.passwordFingerprint(player.getUniqueId());
            Bukkit.getScheduler().runTaskLater(plugin, () -> {
                String after = hook.passwordFingerprint(player.getUniqueId());
                if (before != null && after != null && !before.equals(after)) {
                    clearRequiredChange(player.getUniqueId());
                    send(player, "forcechange-completed");
                    audit.log("PASSWORD_FORCECHANGE_COMPLETED", player.getName(), player.getName(), "self=true");
                }
            }, 2L);
            return;
        }

        event.setCancelled(true);
        sendForceChangeReminder(player);
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onMove(PlayerMoveEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) { e.setCancelled(true); remindThrottled(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onTeleport(PlayerTeleportEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) { e.setCancelled(true); remindThrottled(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInteract(PlayerInteractEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) { e.setCancelled(true); remindThrottled(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onBreak(BlockBreakEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) { e.setCancelled(true); remindThrottled(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPlace(BlockPlaceEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) { e.setCancelled(true); remindThrottled(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInventory(InventoryClickEvent e) { if (e.getWhoClicked() instanceof Player p && isRequiredChange(p.getUniqueId())) { e.setCancelled(true); remindThrottled(p); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInventoryDrag(InventoryDragEvent e) { if (e.getWhoClicked() instanceof Player p && isRequiredChange(p.getUniqueId())) { e.setCancelled(true); remindThrottled(p); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onChat(AsyncPlayerChatEvent e) { if (isRequiredChange(e.getPlayer().getUniqueId())) e.setCancelled(true); }

    private void remindThrottled(Player player) {
        long now = System.currentTimeMillis();
        if (now - reminderCooldown.getOrDefault(player.getUniqueId(), 0L) < 1800L) return;
        reminderCooldown.put(player.getUniqueId(), now);
        sendForceChangeReminder(player);
    }

    private void sendForceChangeReminder(Player player) {
        List<String> lines = plugin.getConfig().getStringList("password-administration.messages.forcechange-reminder");
        if (lines.isEmpty()) {
            sendRaw(player, "&c&lCONTRASEÑA EXPIRADA &8• &7Usa &f/pl changepassword <nueva>&7.");
            return;
        }
        for (String line : lines) sendRaw(player, replaceCommon(line, player.getName()));
    }

    private void notifyTarget(OfflinePlayer target, String key) {
        Player p = target.getPlayer();
        if (p != null) send(p, key);
    }

    private String safeName(OfflinePlayer player) {
        String name = player.getName();
        return name == null || name.isBlank() ? player.getUniqueId().toString() : name;
    }

    private void send(CommandSender sender, String key, String... replacements) {
        String raw = plugin.getConfig().getString("password-administration.messages." + key, defaultMessage(key));
        if (raw == null || raw.isBlank()) return;
        for (int i = 0; i + 1 < replacements.length; i += 2) raw = raw.replace(replacements[i], replacements[i + 1]);
        sendRaw(sender, raw);
    }

    private void sendRaw(CommandSender sender, String raw) {
        if (raw == null) return;
        sender.sendMessage(lang.color(raw.replace("%prefix%", lang.prefix())));
    }

    private String replaceCommon(String raw, String player) {
        return raw.replace("%prefix%", lang.prefix()).replace("%player%", player == null ? "-" : player);
    }

    private String defaultMessage(String key) {
        return switch (key) {
            case "disabled" -> "%prefix%&cPassword Administration está desactivado.";
            case "no-permission" -> "%prefix%&cNo tienes permiso para administrar contraseñas.";
            case "view-disabled" -> "%prefix%&cLas contraseñas NO pueden mostrarse. PremiumLogin usa BCrypt y PremiumLoginForce nunca expone credenciales ni hashes.";
            case "sender-security-locked" -> "%prefix%&cDebes completar tu propia autenticación antes de usar comandos de seguridad.";
            case "target-immune" -> "%prefix%&c%player% está protegido por inmunidad de credenciales.";
            case "protected-group" -> "%prefix%&c%player% pertenece al grupo protegido &f%group%&c.";
            case "same-or-higher" -> "%prefix%&cNo puedes administrar a %player%: su grupo &f%group% &ctiene igual o mayor jerarquía.";
            case "group-provider-unavailable" -> "%prefix%&cLuckPerms/grupos no pudieron verificarse. Fail-closed bloqueó la operación.";
            case "access-denied" -> "%prefix%&cOperación de credenciales denegada para %player%.";
            case "usage-status" -> "%prefix%&eUso: /plf password status <jugador>";
            case "usage-set" -> "%prefix%&eUso: /plf password set <jugador> <nueva> <confirmar>";
            case "usage-generate" -> "%prefix%&eUso: /plf password generate <jugador>";
            case "usage-expire" -> "%prefix%&eUso: /plf password expire <jugador>";
            case "usage-clearforce" -> "%prefix%&eUso: /plf password clearforce <jugador>";
            case "password-mismatch" -> "%prefix%&cLas dos contraseñas no coinciden.";
            case "policy-failed" -> "%prefix%&cLa contraseña no cumple la política: &f%reason%";
            case "not-registered" -> "%prefix%&c%player% no está registrado en PremiumLogin.";
            case "change-failed" -> "%prefix%&cNo se pudo actualizar la contraseña de %player%.";
            case "changed" -> "%prefix%&a✔ Contraseña de &f%player% &aactualizada de forma segura. Sesiones/IPs revocadas según config.";
            case "temporary-created" -> "%prefix%&a✔ Se generó una contraseña temporal para &f%player%&a.";
            case "temporary-header" -> "%prefix%&eLa siguiente credencial temporal es para %player%.";
            case "expired" -> "%prefix%&a✔ %player% deberá cambiar su contraseña después de autenticarse.";
            case "forcechange-cleared" -> "%prefix%&a✔ Se canceló el cambio obligatorio de contraseña para %player%.";
            case "forcechange-not-set" -> "%prefix%&7%player% no tenía un cambio obligatorio pendiente.";
            case "target-changed" -> "%prefix%&eUn administrador actualizó tu contraseña. Tus sesiones de confianza pueden haber sido revocadas.";
            case "target-temporary" -> "%prefix%&eTu contraseña fue restablecida temporalmente. Inicia sesión con la credencial entregada y cámbiala inmediatamente.";
            case "target-expired" -> "%prefix%&eTu contraseña ha sido marcada para rotación. Después de autenticarte usa &f/pl changepassword <nueva>&e.";
            case "forcechange-completed" -> "%prefix%&a✔ Nueva contraseña confirmada. Acceso normal restaurado.";
            default -> "%prefix%&cOperación de contraseña no disponible.";
        };
    }

    private String formatTime(long millis) {
        return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(millis));
    }

    private String yn(String path) { return plugin.getConfig().getBoolean(path, false) ? "&aSI" : "&cNO"; }

    private static Set<String> lowerSet(List<String> values) {
        Set<String> out = new HashSet<>();
        if (values != null) for (String value : values) if (value != null) out.add(value.toLowerCase(Locale.ROOT));
        return out;
    }

    private record Access(boolean allowed, String reason, String targetGroup, int actorWeight, int targetWeight,
                          boolean protectedGroup, boolean providerAvailable) {
        static Access denied(String reason) { return new Access(false, reason, "unknown", 0, 0, false, false); }
    }

    private record GroupInfo(String group, int weight, boolean available) {}

    /** Reflection-only LuckPerms bridge: no hard dependency and works with offline users. */
    private static final class LuckPermsBridge {
        private final PremiumLoginForce plugin;
        private Object api;
        private Object userManager;
        private Object groupManager;
        private boolean available;
        private String status = "UNAVAILABLE";

        LuckPermsBridge(PremiumLoginForce plugin) { this.plugin = plugin; }

        void hook() {
            available = false; api = null; userManager = null; groupManager = null; status = "UNAVAILABLE";
            try {
                org.bukkit.plugin.Plugin lp = Bukkit.getPluginManager().getPlugin("LuckPerms");
                if (lp == null || !lp.isEnabled()) { status = "LUCKPERMS_NOT_INSTALLED"; return; }
                ClassLoader cl = lp.getClass().getClassLoader();
                Class<?> provider = Class.forName("net.luckperms.api.LuckPermsProvider", true, cl);
                api = provider.getMethod("get").invoke(null);
                userManager = api.getClass().getMethod("getUserManager").invoke(api);
                groupManager = api.getClass().getMethod("getGroupManager").invoke(api);
                available = api != null && userManager != null;
                status = available ? "LUCKPERMS" : "LUCKPERMS_API_ERROR";
            } catch (Throwable t) {
                status = "LUCKPERMS_ERROR:" + t.getClass().getSimpleName();
                plugin.getLogger().warning("Password group protection: " + status);
            }
        }

        boolean isAvailable() { return available; }
        String status() { return status; }

        GroupInfo resolve(UUID uuid) {
            if (!available) return fallback("unknown", false);
            try {
                Object user = invoke(userManager, "getUser", new Class<?>[]{UUID.class}, uuid);
                if (user == null) {
                    Object future = invoke(userManager, "loadUser", new Class<?>[]{UUID.class}, uuid);
                    if (future instanceof CompletableFuture<?> cf) user = cf.get(1800L, TimeUnit.MILLISECONDS);
                }
                if (user == null) return fallback("unknown", false);
                Object primary = invoke(user, "getPrimaryGroup", new Class<?>[0]);
                String group = primary == null ? "default" : String.valueOf(primary);
                return new GroupInfo(group, weight(group), true);
            } catch (Throwable t) {
                return fallback("unknown", false);
            }
        }

        private int weight(String group) {
            Integer configured = configuredWeight(group);
            if (groupManager == null) return configured;
            try {
                Object g = invoke(groupManager, "getGroup", new Class<?>[]{String.class}, group);
                if (g == null) return configured;
                Object result = invoke(g, "getWeight", new Class<?>[0]);
                if (result instanceof OptionalInt oi && oi.isPresent()) return oi.getAsInt();
                if (result instanceof Optional<?> o && o.isPresent() && o.get() instanceof Number n) return n.intValue();
            } catch (Throwable ignored) {}
            return configured;
        }

        private GroupInfo fallback(String group, boolean ok) { return new GroupInfo(group, configuredWeight(group), ok); }

        private int configuredWeight(String group) {
            return plugin.getConfig().getInt("password-administration.group-protection.fallback-weights." + group.toLowerCase(Locale.ROOT),
                    plugin.getConfig().getInt("password-administration.group-protection.fallback-weights.default", 0));
        }

        private Object invoke(Object target, String name, Class<?>[] params, Object... args) throws Exception {
            Method m = target.getClass().getMethod(name, params);
            m.setAccessible(true);
            return m.invoke(target, args);
        }
    }
}

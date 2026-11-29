package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.*;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/** Independent auth backend. Inactive whenever PremiumLogin is present. */
public final class StandaloneAuthManager implements Listener, CommandExecutor {
    private final PremiumLoginForce plugin;
    private File accountDir;
    private final Set<UUID> loggedIn = ConcurrentHashMap.newKeySet();
    private final Set<UUID> verifiedPassword = ConcurrentHashMap.newKeySet();
    private final Set<UUID> busy = ConcurrentHashMap.newKeySet();
    private final Map<UUID, UUID> connectionTokens = new ConcurrentHashMap<>();
    private final Map<UUID, String> enrollmentSecrets = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> failures = new ConcurrentHashMap<>();
    private final Map<UUID, Long> lockedUntil = new ConcurrentHashMap<>();
    private final Map<UUID, Long> joinTimes = new ConcurrentHashMap<>();
    private final AtomicBoolean alive = new AtomicBoolean(false);

    StandaloneAuthManager(PremiumLoginForce plugin) { this.plugin = plugin; }

    boolean initialize() {
        if (!plugin.getConfig().getBoolean("standalone-auth.enabled", true)) {
            plugin.getLogger().severe("Standalone auth disabled but PremiumLogin is absent. Refusing unsafe startup.");
            return false;
        }
        accountDir = new File(plugin.getDataFolder(), "standalone-accounts");
        if (!accountDir.isDirectory() && !accountDir.mkdirs()) return false;
        alive.set(true);
        Bukkit.getScheduler().runTaskTimer(plugin, () -> {
            if (!alive.get()) return;
            long now = System.currentTimeMillis();
            long limit = Math.max(30, plugin.getConfig().getLong("standalone-auth.timeout-seconds", 120)) * 1000L;
            for (Player p : Bukkit.getOnlinePlayers()) {
                UUID id = p.getUniqueId();
                if (!loggedIn.contains(id) && now - joinTimes.getOrDefault(id, now) > limit) {
                    p.kickPlayer("§cTiempo de autenticacion agotado.");
                }
            }
        }, 20L, 20L);
        return true;
    }

    void shutdown() {
        alive.set(false);
        loggedIn.clear(); verifiedPassword.clear(); busy.clear(); connectionTokens.clear();
        enrollmentSecrets.clear(); failures.clear(); joinTimes.clear(); lockedUntil.clear();
    }
    boolean hasAccount(UUID id) { return file(id).isFile(); }
    boolean isAuthenticated(Player p) { return loggedIn.contains(p.getUniqueId()); }
    void logout(Player p) {
        UUID id = p.getUniqueId();
        loggedIn.remove(id); verifiedPassword.remove(id); enrollmentSecrets.remove(id);
        connectionTokens.put(id, UUID.randomUUID());
    }
    private File file(UUID id) { return new File(accountDir, id + ".yml"); }
    private YamlConfiguration read(UUID id) { return YamlConfiguration.loadConfiguration(file(id)); }
    private void saveAtomic(UUID id, YamlConfiguration cfg) throws IOException {
        Path target = file(id).toPath();
        Path temp = Files.createTempFile(accountDir.toPath(), "account-", ".tmp");
        try {
            Files.writeString(temp, cfg.saveToString(), StandardCharsets.UTF_8);
            try { Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (java.nio.file.AtomicMoveNotSupportedException ignored) { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING); }
        } finally { Files.deleteIfExists(temp); }
    }
    private void tell(CommandSender sender, String msg) { sender.sendMessage("§b§lPLF §8» §7" + msg); }
    private int minLength() { return Math.max(8, plugin.getConfig().getInt("standalone-auth.minimum-password-length", 10)); }
    private int maxLength() { return Math.max(minLength(), plugin.getConfig().getInt("standalone-auth.maximum-password-length", 128)); }
    private boolean strong(String pw) { return pw.length() >= minLength() && pw.length() <= maxLength(); }
    private boolean locked(UUID id) {
        long until = lockedUntil.getOrDefault(id, 0L);
        if (until <= System.currentTimeMillis()) return false;
        return true;
    }
    private void wrong(Player p) {
        UUID id = p.getUniqueId();
        int n = failures.merge(id, 1, Integer::sum);
        if (n >= Math.max(2, plugin.getConfig().getInt("standalone-auth.max-attempts", 5))) {
            lockedUntil.put(id, System.currentTimeMillis() + Math.max(30, plugin.getConfig().getLong("standalone-auth.lockout-seconds", 300)) * 1000L);
            failures.remove(id);
            tell(p, "§cDemasiados intentos. Acceso bloqueado temporalmente.");
        } else tell(p, "§cCredenciales incorrectas.");
    }
    private boolean bypass(UUID id) {
        return plugin.is2faBypassed(id);
    }
    private boolean needs2fa(Player p, YamlConfiguration d) {
        UUID id = p.getUniqueId();
        if (bypass(id) || !plugin.getConfig().getBoolean("standalone-auth.two-factor.enabled", true)) return false;
        boolean protectedStaff = plugin.getConfig().getBoolean("standalone-auth.require-2fa-for-staff", true)
                && (p.isOp() || p.hasPermission("premiumloginforce.protected"));
        return protectedStaff || plugin.getConfig().getBoolean("standalone-auth.require-2fa-for-all", false)
                || !d.getString("twofa.encrypted-secret", "").isBlank();
    }
    private void finishPassword(Player p, YamlConfiguration d) {
        UUID id = p.getUniqueId();
        failures.remove(id);
        if (needs2fa(p, d)) {
            verifiedPassword.add(id);
            String value = d.getString("twofa.encrypted-secret", "");
            if (value.isBlank()) tell(p, "§eDebes configurar el 2FA. Usa §f/2fa setup§e.");
            else tell(p, "§eContraseña correcta. Usa §f/2fa <codigo>§e.");
        } else finish(p);
    }
    private void finish(Player p) {
        UUID id = p.getUniqueId();
        loggedIn.add(id); verifiedPassword.remove(id); enrollmentSecrets.remove(id);
        failures.remove(id); lockedUntil.remove(id);
        tell(p, "§aAutenticacion completada. Bienvenido.");
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer(); UUID id = p.getUniqueId();
        logout(p); joinTimes.put(id, System.currentTimeMillis());
        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (!p.isOnline()) return;
            tell(p, hasAccount(id) ? "§eInicia sesion: §f/login <contraseña>" : "§eRegistra tu cuenta: §f/register <contraseña> <contraseña>");
        }, 10L);
    }
    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent e) {
        UUID id = e.getPlayer().getUniqueId(); logout(e.getPlayer()); joinTimes.remove(id);
    }

    @Override public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player p)) { tell(sender, "§cSolo jugadores pueden usar este comando."); return true; }
        UUID id = p.getUniqueId(); String cmd = command.getName().toLowerCase(Locale.ROOT);
        if (cmd.equals("logout")) {
            if (!loggedIn.contains(id)) { tell(p, "§cNo tienes una sesion iniciada."); return true; }
            logout(p); tell(p, "§eSesion cerrada. Usa /login para continuar."); return true;
        }
        if (busy.contains(id)) { tell(p, "§eEspera a que termine la operacion anterior."); return true; }
        if (locked(id)) { tell(p, "§cDebes esperar antes de reintentar."); return true; }
        if (cmd.equals("register")) {
            if (hasAccount(id)) { tell(p, "§cYa estas registrado. Usa /login."); return true; }
            if (args.length != 2 || !args[0].equals(args[1]) || !strong(args[0])) {
                tell(p, "§eUso: /register <contraseña> <contraseña> (" + minLength() + "-" + maxLength() + " caracteres)"); return true;
            }
            if (!busy.add(id)) return true;
            final String password = args[0];
            final UUID token = connectionTokens.get(id);
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                String hash = null;
                try { hash = StandalonePasswordUtil.hash(password.toCharArray()); }
                catch (Throwable err) { plugin.getLogger().severe("Registration hash failed: " + err.getClass().getSimpleName()); }
                final String result = hash;
                Bukkit.getScheduler().runTask(plugin, () -> {
                    busy.remove(id);
                    if (!sessionValid(p, token)) return;
                    if (result == null) { tell(p, "§cError al procesar la contraseña."); return; }
                    if (hasAccount(id)) { tell(p, "§cLa cuenta ya existe."); return; }
                    YamlConfiguration data = new YamlConfiguration();
                    data.set("account.name", p.getName()); data.set("password.hash", result);
                    try { saveAtomic(id, data); finishPassword(p, data); }
                    catch (IOException error) { plugin.getLogger().severe("Account write failed for " + id); tell(p, "§cNo se pudo guardar la cuenta."); }
                });
            });
            return true;
        }
        if (cmd.equals("login")) {
            if (loggedIn.contains(id)) { tell(p, "§aYa has iniciado sesion."); return true; }
            if (!hasAccount(id)) { tell(p, "§cUsa /register antes de iniciar sesion."); return true; }
            if (verifiedPassword.contains(id)) { tell(p, "§eIntroduce tu codigo /2fa <codigo>."); return true; }
            if (args.length != 1) { tell(p, "§eUso: /login <contraseña>"); return true; }
            YamlConfiguration data = read(id); String hash = data.getString("password.hash", "");
            if (!busy.add(id)) return true;
            final String password = args[0]; final UUID token = connectionTokens.get(id);
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                boolean ok = false;
                try { ok = StandalonePasswordUtil.verify(password.toCharArray(), hash); }
                catch (Throwable err) { plugin.getLogger().warning("Password verification error: " + err.getClass().getSimpleName()); }
                final boolean valid = ok;
                Bukkit.getScheduler().runTask(plugin, () -> {
                    busy.remove(id);
                    if (!sessionValid(p, token)) return;
                    if (valid && hash.equals(read(id).getString("password.hash", ""))) finishPassword(p, read(id));
                    else wrong(p);
                });
            });
            return true;
        }
        if (cmd.equals("changepassword")) {
            if (!loggedIn.contains(id)) { tell(p, "§cPrimero inicia sesion y completa el 2FA."); return true; }
            if (args.length != 2 || !strong(args[1]) || args[0].equals(args[1])) {
                tell(p, "§eUso: /changepassword <actual> <nueva> (" + minLength() + "-" + maxLength() + " caracteres)"); return true;
            }
            YamlConfiguration data = read(id); String hash = data.getString("password.hash", "");
            if (!busy.add(id)) return true;
            final String oldPassword = args[0], newPassword = args[1]; final UUID token = connectionTokens.get(id);
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                boolean valid = false; String nextHash = null;
                try { valid = StandalonePasswordUtil.verify(oldPassword.toCharArray(), hash);
                    if (valid) nextHash = StandalonePasswordUtil.hash(newPassword.toCharArray()); }
                catch (Throwable err) { plugin.getLogger().warning("Change-password failed: " + err.getClass().getSimpleName()); }
                final boolean ok = valid; final String next = nextHash;
                Bukkit.getScheduler().runTask(plugin, () -> {
                    busy.remove(id);
                    if (!sessionValid(p, token)) return;
                    if (!ok) { wrong(p); return; }
                    if (next == null) { tell(p, "§cError interno al cambiar la contraseña."); return; }
                    YamlConfiguration latest = read(id);
                    if (!hash.equals(latest.getString("password.hash", ""))) { tell(p, "§cLa cuenta cambio durante la operacion. Reintenta."); return; }
                    latest.set("password.hash", next);
                    try { saveAtomic(id, latest); logout(p); tell(p, "§aContraseña cambiada. Vuelve a usar /login."); }
                    catch (IOException error) { tell(p, "§cNo se pudo guardar la contraseña."); }
                });
            });
            return true;
        }
        return false;
    }

    private boolean sessionValid(Player p, UUID token) {
        return alive.get() && p.isOnline() && token != null && token.equals(connectionTokens.get(p.getUniqueId()));
    }

    void handleTwoFactor(CommandSender sender, String[] args) {
        if (!(sender instanceof Player p)) { tell(sender, "§cSolo jugadores."); return; }
        UUID id = p.getUniqueId();
        if (locked(id)) { tell(p, "§cDebes esperar antes de reintentar."); return; }
        if (!hasAccount(id)) { tell(p, "§cPrimero usa /register."); return; }
        if (!loggedIn.contains(id) && !verifiedPassword.contains(id)) { tell(p, "§cPrimero utiliza /login."); return; }
        if (args.length == 0) { tell(p, "§eUso: /2fa <codigo|setup|confirm|disable|status>"); return; }
        YamlConfiguration data = read(id);
        String secretEncrypted = data.getString("twofa.encrypted-secret", "");
        String secret = plugin.getCrypto().decrypt(secretEncrypted);
        String action = args[0].toLowerCase(Locale.ROOT);
        switch (action) {
            case "status" -> { tell(p, "§7Estado: " + (secret == null ? "§cdesactivado" : "§aactivado") + ", bypass: " + bypass(id)); return; }
            case "setup" -> {
                if (!plugin.getConfig().getBoolean("standalone-auth.two-factor.enabled", true)) { tell(p, "§c2FA desactivado en el servidor."); return; }
                if (secret != null) { tell(p, "§cYa tienes 2FA activado."); return; }
                String pending = TotpUtil.generateSecret(20);
                enrollmentSecrets.put(id, pending);
                String issuer = plugin.getConfig().getString("standalone-auth.issuer", "Axelity Network");
                tell(p, "§eClave 2FA (privada): §f" + pending);
                tell(p, "§7Introducela en Google Authenticator y usa /2fa confirm <codigo>.");
                tell(p, "§7URI: §f" + TotpUtil.buildUri(issuer, p.getName(), pending));
                return;
            }
            case "confirm" -> {
                String pending = enrollmentSecrets.get(id);
                if (pending == null || args.length != 2) { tell(p, "§eUso: /2fa setup y luego /2fa confirm <codigo>."); return; }
                long accepted = TotpUtil.verifyStep(pending, args[1], 1);
                if (accepted == Long.MIN_VALUE) { wrong(p); return; }
                data.set("twofa.encrypted-secret", plugin.getCrypto().encrypt(pending));
                data.set("twofa.last-counter", accepted);
                try { saveAtomic(id, data); enrollmentSecrets.remove(id); finish(p); tell(p, "§a2FA activado."); }
                catch (IOException err) { tell(p, "§cNo se pudo guardar el 2FA."); }
                return;
            }
            case "disable" -> {
                if (!loggedIn.contains(id) || secret == null) { tell(p, "§cDebes iniciar sesion con 2FA activado."); return; }
                if (plugin.getConfig().getBoolean("standalone-auth.require-2fa-for-all", false) && !bypass(id)) {
                    tell(p, "§cEl servidor exige 2FA."); return;
                }
                if (args.length != 2) { tell(p, "§eUso: /2fa disable <codigo>"); return; }
                long accepted = TotpUtil.verifyStep(secret, args[1], 1);
                if (accepted == Long.MIN_VALUE || accepted <= data.getLong("twofa.last-counter", -1)) { wrong(p); return; }
                data.set("twofa.encrypted-secret", null); data.set("twofa.last-counter", -1);
                try { saveAtomic(id, data); tell(p, "§a2FA desactivado."); }
                catch (IOException err) { tell(p, "§cError al guardar."); }
                return;
            }
            default -> {
                if (!verifiedPassword.contains(id) || secret == null || args.length != 1) {
                    tell(p, "§cNo tienes una verificacion pendiente."); return;
                }
                long accepted = TotpUtil.verifyStep(secret, args[0], 1);
                if (accepted == Long.MIN_VALUE || accepted <= data.getLong("twofa.last-counter", -1)) { wrong(p); return; }
                data.set("twofa.last-counter", accepted);
                try { saveAtomic(id, data); finish(p); }
                catch (IOException err) { tell(p, "§cNo se pudo guardar el estado de 2FA."); }
            }
        }
    }
    private boolean blocked(Player player) { return !loggedIn.contains(player.getUniqueId()); }
    @EventHandler(priority=EventPriority.HIGHEST, ignoreCancelled=true)
    public void onCommands(PlayerCommandPreprocessEvent e) {
        if (!blocked(e.getPlayer())) return;
        String[] segments = e.getMessage().split(" ", 2);
        String cmd = segments[0].toLowerCase(Locale.ROOT);
        if (Set.of("/register", "/login", "/l", "/2fa", "/twofactor", "/plf2fa", "/logout", "/changepassword").contains(cmd)) return;
        e.setCancelled(true);
        tell(e.getPlayer(), "§cDebes autenticarte primero.");
    }
    @EventHandler(ignoreCancelled=true)
    public void onMove(PlayerMoveEvent e) {
        if (!blocked(e.getPlayer()) || e.getTo() == null) return;
        if (e.getFrom().getX() != e.getTo().getX() || e.getFrom().getY() != e.getTo().getY() || e.getFrom().getZ() != e.getTo().getZ()) e.setCancelled(true);
    }
    @EventHandler(ignoreCancelled=true) public void onTeleport(PlayerTeleportEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onInteract(PlayerInteractEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onInteractEntity(PlayerInteractEntityEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onBreak(BlockBreakEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onPlace(BlockPlaceEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onClick(InventoryClickEvent e) { if (e.getWhoClicked() instanceof Player p && blocked(p)) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onDrag(InventoryDragEvent e) { if (e.getWhoClicked() instanceof Player p && blocked(p)) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onDrop(PlayerDropItemEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onPickup(EntityPickupItemEvent e) { if (e.getEntity() instanceof Player p && blocked(p)) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onDamage(EntityDamageEvent e) { if (e.getEntity() instanceof Player p && blocked(p)) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onAttack(EntityDamageByEntityEvent e) { if (e.getDamager() instanceof Player p && blocked(p)) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onChat(AsyncPlayerChatEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onInventoryHeld(PlayerItemHeldEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onHandSwap(PlayerSwapHandItemsEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(ignoreCancelled=true) public void onConsume(PlayerItemConsumeEvent e) { if (blocked(e.getPlayer())) e.setCancelled(true); }
}

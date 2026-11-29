package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;

import java.io.File;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Four-eyes approval for extremely dangerous commands. */
public final class DualControlManager implements Listener {
    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final File file;
    private YamlConfiguration data;
    private final Map<String, Op> pending = new ConcurrentHashMap<>();
    private final Map<UUID, ExecutionPermit> executionPermits = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public DualControlManager(PremiumLoginForce p, AuditLogger a) {
        plugin = p; audit = a;
        file = new File(p.getDataFolder(), "operations.yml");
        p.getStorageManager().bootstrap("operations", file);
        data = YamlConfiguration.loadConfiguration(file);
        load();
    }

    public boolean enabled() { return plugin.getConfig().getBoolean("zero-trust.dual-control.enabled", true); }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onCommand(PlayerCommandPreprocessEvent e) {
        if (!enabled()) return;
        Player p = e.getPlayer();
        String cmd = e.getMessage().trim();
        if (!applies(p) || !sensitive(cmd)) return;

        // Step-up is enforced independently so a custom dual-control list cannot
        // accidentally create a critical command that skips the fresh factor.
        if (plugin.getStepUpAuth() != null && plugin.getStepUpAuth().enabled()
                && plugin.getStepUpAuth().appliesTo(p) && !plugin.getStepUpAuth().isSatisfied(p)) {
            e.setCancelled(true);
            plugin.getStepUpAuth().requestVerification(p, "DUAL_CONTROL:" + root(cmd));
            return;
        }

        // After all required approvals, the original player re-executes the
        // command. It is NOT dispatched as console: normal permissions and
        // hierarchy guards still apply.
        if (consumeExecutionPermit(p, cmd)) {
            audit.log("DUAL_CONTROL_EXECUTE", p.getName(), p.getName(), "command=" + root(cmd));
            return;
        }

        Op existing = findFor(p.getUniqueId(), cmd);
        if (existing != null && existing.approvers.size() >= requiredApprovers()) {
            pending.remove(existing.id);
            persist();
            audit.log("DUAL_CONTROL_EXECUTE", p.getName(), p.getName(), "id=" + existing.id + " command=" + root(cmd));
            return; // allow Bukkit to execute as the requester
        }

        e.setCancelled(true);
        Op op = existing == null ? createOrReuse(p, cmd) : existing;
        p.sendMessage(color("&b&lPremiumLoginForce &8» &eOperación crítica retenida. ID: &f" + op.id
                + " &8• &7Requiere aprobación de otro administrador."));
        audit.log("DUAL_CONTROL_PENDING", p.getName(), p.getName(), "id=" + op.id + " command=" + root(cmd));
        if (plugin.getTimeline() != null)
            plugin.getTimeline().record(p.getUniqueId(), p.getName(), "DUAL_CONTROL_PENDING", "id=" + op.id + " command=" + root(cmd));
    }

    private boolean applies(Player p) {
        String scope = plugin.getConfig().getString("zero-trust.dual-control.scope", "CRITICAL");
        return "ALL".equalsIgnoreCase(scope)
                || ("PROTECTED".equalsIgnoreCase(scope) && plugin.getSecurityManager().shouldProtect(p))
                || (plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().isCritical(p));
    }

    private boolean sensitive(String command) {
        String input = canonical(command);
        for (String raw : plugin.getConfig().getStringList("zero-trust.dual-control.commands")) {
            String x = canonical(raw);
            if (x.isBlank()) continue;
            if (input.equals(x) || input.startsWith(x + " ")) return true;
        }
        return false;
    }

    private synchronized Op createOrReuse(Player p, String command) {
        cleanup();
        Op old = findFor(p.getUniqueId(), command);
        if (old != null) return old;
        String id = "OP-" + Long.toString(System.currentTimeMillis(), 36).toUpperCase(Locale.ROOT)
                + "-" + Integer.toString(random.nextInt(36 * 36 * 36), 36).toUpperCase(Locale.ROOT);
        Op op = new Op(id, p.getUniqueId(), p.getName(), command, System.currentTimeMillis(),
                new LinkedHashSet<>(Set.of(p.getUniqueId())));
        pending.put(id, op); persist(); return op;
    }

    private Op findFor(UUID requester, String command) {
        for (Op x : pending.values())
            if (x.requester.equals(requester) && canonical(x.command).equals(canonical(command))) return x;
        return null;
    }

    public synchronized Result approve(CommandSender sender, String id) {
        cleanup();
        Op op = pending.get(id);
        if (op == null) return new Result(false, "NOT_FOUND", null);

        if (!(sender instanceof ConsoleCommandSender)) {
            if (!sender.hasPermission("premiumloginforce.operation.approve")) return new Result(false, "NO_PERMISSION", op);
            if (!(sender instanceof Player p)) return new Result(false, "INVALID_ACTOR", op);
            if (op.approvers.contains(p.getUniqueId())) return new Result(false, "SAME_ACTOR", op);
            if (!plugin.getSecurityManager().canUsePrivilegedCommands(p)) return new Result(false, "SECURITY_LOCKED", op);
            // Approval itself is a sensitive action; the approver must have a fresh factor.
            if (plugin.getStepUpAuth() != null && plugin.getStepUpAuth().enabled()
                    && plugin.getStepUpAuth().appliesTo(p) && !plugin.getStepUpAuth().isSatisfied(p)) {
                plugin.getStepUpAuth().requestVerification(p, "DUAL_APPROVAL:" + id);
                return new Result(false, "STEP_UP_REQUIRED", op);
            }
            op.approvers.add(p.getUniqueId());
        } else {
            op.approvers.add(new UUID(0L, 1L));
        }

        int required = requiredApprovers();
        if (op.approvers.size() < required) { persist(); return new Result(true, "WAITING", op); }

        Player requester = Bukkit.getPlayer(op.requester);
        if (requester == null || !requester.isOnline()) {
            persist();
            audit.log("DUAL_CONTROL_APPROVED_WAITING", sender.getName(), op.requesterName, "id=" + id + " requester=offline");
            return new Result(true, "APPROVED_WAITING_REQUESTER", op);
        }

        pending.remove(id); persist();
        executionPermits.put(requester.getUniqueId(), new ExecutionPermit(canonical(op.command), System.currentTimeMillis() + 10_000L));
        audit.log("DUAL_CONTROL_APPROVED", sender.getName(), op.requesterName, "id=" + id + " command=" + root(op.command));
        Bukkit.getScheduler().runTask(plugin, () -> {
            if (requester.isOnline()) requester.performCommand(op.command.startsWith("/") ? op.command.substring(1) : op.command);
        });
        return new Result(true, "EXECUTING_AS_REQUESTER", op);
    }

    public synchronized boolean deny(CommandSender sender, String id) {
        Op op = pending.remove(id);
        if (op == null) return false;
        persist(); audit.log("DUAL_CONTROL_DENIED", sender.getName(), op.requesterName, "id=" + id); return true;
    }

    public List<Op> list() { cleanup(); return new ArrayList<>(pending.values()); }
    public Op get(String id) { cleanup(); return pending.get(id); }

    private boolean consumeExecutionPermit(Player p, String command) {
        ExecutionPermit permit = executionPermits.get(p.getUniqueId());
        if (permit == null) return false;
        if (permit.expiresAt < System.currentTimeMillis()) { executionPermits.remove(p.getUniqueId(), permit); return false; }
        if (!permit.command.equals(canonical(command))) return false;
        return executionPermits.remove(p.getUniqueId(), permit);
    }

    private int requiredApprovers() {
        return Math.max(2, plugin.getConfig().getInt("zero-trust.dual-control.required-distinct-approvers", 2));
    }

    private void cleanup() {
        long ttl = Math.max(30, plugin.getConfig().getLong("zero-trust.dual-control.ttl-seconds", 180)) * 1000L;
        long now = System.currentTimeMillis();
        boolean changed = pending.values().removeIf(o -> now - o.created > ttl);
        executionPermits.entrySet().removeIf(x -> x.getValue().expiresAt < now);
        if (changed) persist();
    }

    private void load() {
        if (data.getConfigurationSection("pending") == null) return;
        for (String id : data.getConfigurationSection("pending").getKeys(false)) {
            try {
                String r = "pending." + id;
                UUID u = UUID.fromString(data.getString(r + ".uuid"));
                Set<UUID> a = new LinkedHashSet<>();
                for (String s : data.getStringList(r + ".approvers")) a.add(UUID.fromString(s));
                String command = "";
                String enc = data.getString(r + ".command-encrypted", "");
                if (!enc.isBlank() && plugin.getCrypto() != null) command = plugin.getCrypto().decrypt(enc);
                if (command == null || command.isBlank()) command = data.getString(r + ".command", ""); // V7 migration
                if (command == null || command.isBlank()) continue;
                pending.put(id, new Op(id, u, data.getString(r + ".name", "-"), command, data.getLong(r + ".created"), a));
            } catch (Exception ignored) {}
        }
        cleanup();
    }

    private void persist() {
        data.set("pending", null);
        for (Op o : pending.values()) {
            String r = "pending." + o.id;
            data.set(r + ".uuid", o.requester.toString());
            data.set(r + ".name", o.requesterName);
            data.set(r + ".command", null); // never persist raw command arguments in V8
            data.set(r + ".command-encrypted", plugin.getCrypto() == null ? "" : plugin.getCrypto().encrypt(o.command));
            data.set(r + ".created", o.created);
            data.set(r + ".approvers", o.approvers.stream().map(UUID::toString).toList());
        }
        try { data.save(file); plugin.getStorageManager().queueMirrorSave("operations", file); }
        catch (IOException e) { plugin.getLogger().warning("Operations save: " + e.getMessage()); }
    }

    private String canonical(String command) {
        String v = command == null ? "" : command.trim().toLowerCase(Locale.ROOT);
        if (v.isBlank()) return v;
        if (!v.startsWith("/")) v = "/" + v;
        String[] parts = v.split("\\s+", 2);
        String root = parts[0];
        int colon = root.indexOf(':');
        if (colon >= 0 && colon + 1 < root.length()) root = "/" + root.substring(colon + 1);
        root = switch (root) {
            case "/premiumloginforce" -> "/plf";
            case "/authlogin", "/loginplayer" -> "/plogin";
            case "/adminpassword", "/setpassword" -> "/plfpassword";
            default -> root;
        };
        return parts.length == 2 ? root + " " + parts[1] : root;
    }

    private String root(String c) {
        String x = canonical(c);
        return x.isBlank() ? "-" : x.split("\\s+", 2)[0];
    }
    private String color(String s) { return org.bukkit.ChatColor.translateAlternateColorCodes('&', s); }

    public static final class Op {
        public final String id; public final UUID requester; public final String requesterName;
        public final String command; public final long created; public final Set<UUID> approvers;
        Op(String i, UUID u, String n, String c, long t, Set<UUID> a) { id=i; requester=u; requesterName=n; command=c; created=t; approvers=a; }
    }
    private record ExecutionPermit(String command, long expiresAt) {}
    public record Result(boolean ok, String state, Op operation) {}
}

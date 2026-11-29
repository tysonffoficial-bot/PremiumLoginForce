package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import java.io.File;
import java.io.IOException;
import java.util.*;

/** Redacted per-account security timeline. Never stores plaintext passwords, TOTP secrets or recovery codes. */
public final class SecurityTimelineManager {
    private final PremiumLoginForce plugin;
    private final File file;
    private YamlConfiguration data;

    public SecurityTimelineManager(PremiumLoginForce plugin) {
        this.plugin = plugin;
        this.file = new File(plugin.getDataFolder(), "timeline.yml");
        plugin.getStorageManager().bootstrap("timeline", file);
        data = YamlConfiguration.loadConfiguration(file);
    }

    public synchronized void record(UUID uuid, String name, String type, String detail) {
        if (uuid == null || !plugin.getConfig().getBoolean("zero-trust.timeline.enabled", true)) return;
        String id = Long.toString(System.currentTimeMillis(), 36) + "-" + Integer.toString(new java.security.SecureRandom().nextInt(36*36*36),36);
        String root = "users." + uuid + ".events." + id;
        data.set("users." + uuid + ".name", name == null ? uuid.toString() : name);
        data.set(root + ".time", System.currentTimeMillis());
        data.set(root + ".type", safe(type));
        data.set(root + ".detail", safe(detail));
        prune(uuid);
        save();
    }

    public synchronized List<Entry> list(UUID uuid, int limit) {
        String root = "users." + uuid + ".events";
        if (data.getConfigurationSection(root) == null) return List.of();
        List<Entry> out = new ArrayList<>();
        for (String id : data.getConfigurationSection(root).getKeys(false)) {
            String p = root + "." + id;
            out.add(new Entry(id, data.getLong(p+".time"), data.getString(p+".type","UNKNOWN"), data.getString(p+".detail","-")));
        }
        out.sort(Comparator.comparingLong(Entry::time).reversed());
        return List.copyOf(out.subList(0, Math.min(Math.max(1,limit), out.size())));
    }

    private void prune(UUID uuid) {
        int max = Math.max(20, plugin.getConfig().getInt("zero-trust.timeline.max-events-per-user", 200));
        String root = "users." + uuid + ".events";
        if (data.getConfigurationSection(root) == null) return;
        List<String> ids = new ArrayList<>(data.getConfigurationSection(root).getKeys(false));
        ids.sort(Comparator.comparingLong(id -> data.getLong(root+"."+id+".time",0L)));
        while (ids.size() > max) data.set(root+"."+ids.remove(0), null);
    }
    private void save(){try{data.save(file);plugin.getStorageManager().queueMirrorSave("timeline",file);}catch(IOException e){plugin.getLogger().warning("Timeline save: "+e.getMessage());}}
    private String safe(String s){if(s==null)return "-";s=s.replace('\n',' ').replace('\r',' ');return s.substring(0,Math.min(300,s.length()));}
    public record Entry(String id,long time,String type,String detail){}
}

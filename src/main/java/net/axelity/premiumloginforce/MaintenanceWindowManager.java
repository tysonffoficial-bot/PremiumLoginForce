package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import java.io.File;
import java.io.IOException;

/** Planned maintenance window. Security logging remains active, but automatic containment may be suppressed. */
public final class MaintenanceWindowManager {
    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final File file;
    private YamlConfiguration data;

    public MaintenanceWindowManager(PremiumLoginForce plugin, AuditLogger audit) {
        this.plugin=plugin; this.audit=audit; this.file=new File(plugin.getDataFolder(), "maintenance.yml"); reload();
    }
    public synchronized void reload(){data=YamlConfiguration.loadConfiguration(file);}
    public synchronized boolean active(){long until=data.getLong("window.until",0L);if(until>0&&until<System.currentTimeMillis()){clear("SYSTEM_EXPIRE");return false;}return until>System.currentTimeMillis();}
    public synchronized long remainingSeconds(){return active()?Math.max(0,(data.getLong("window.until")-System.currentTimeMillis()+999)/1000):0;}
    public synchronized String actor(){return data.getString("window.actor","-");}
    public synchronized String reason(){return data.getString("window.reason","-");}
    public synchronized void start(String actor,int minutes,String reason){long until=System.currentTimeMillis()+Math.max(1,minutes)*60000L;data.set("window.until",until);data.set("window.started",System.currentTimeMillis());data.set("window.actor",actor);data.set("window.reason",reason==null?"maintenance":reason);save();audit.log("MAINTENANCE_START",actor,"-","minutes="+minutes+" reason="+safe(reason));}
    public synchronized void clear(String actor){boolean was=data.getLong("window.until",0L)>0;data.set("window",null);save();if(was)audit.log("MAINTENANCE_END",actor,"-","normal=true");}
    private String safe(String s){if(s==null)return "-";s=s.replace('\n',' ').replace('\r',' ');return s.substring(0,Math.min(200,s.length()));}
    private void save(){try{data.save(file);plugin.getStorageManager().queueMirrorSave("maintenance",file);}catch(IOException e){plugin.getLogger().warning("No se pudo guardar maintenance.yml: "+e.getMessage());}}
}

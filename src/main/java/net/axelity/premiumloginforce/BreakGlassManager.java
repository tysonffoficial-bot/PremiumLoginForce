package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import java.io.File;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** One-time emergency recovery codes. Every use is audited as CRITICAL. */
public final class BreakGlassManager {
    private final PremiumLoginForce plugin; private final CryptoUtil crypto; private final AuditLogger audit; private final File file; private YamlConfiguration data;
    private final SecureRandom random=new SecureRandom(); private final Map<UUID,Long> active=new ConcurrentHashMap<>();
    public BreakGlassManager(PremiumLoginForce p,CryptoUtil c,AuditLogger a){plugin=p;crypto=c;audit=a;file=new File(p.getDataFolder(),"breakglass.yml");p.getStorageManager().bootstrap("breakglass",file);data=YamlConfiguration.loadConfiguration(file);}
    public synchronized List<String> generate(UUID uuid,String name,String actor){int n=Math.max(2,Math.min(12,plugin.getConfig().getInt("zero-trust.break-glass.code-count",6)));List<String> plain=new ArrayList<>(), hashes=new ArrayList<>();for(int i=0;i<n;i++){String c=code();plain.add(c);hashes.add(hash(uuid,c));}String r="users."+uuid;data.set(r+".name",name);data.set(r+".hashes",hashes);data.set(r+".generated-at",System.currentTimeMillis());data.set(r+".generated-by",actor);save();audit.log("BREAK_GLASS_CODES_GENERATED",actor,name,"count="+n);return plain;}
    public synchronized boolean use(Player p,String code){String r="users."+p.getUniqueId()+".hashes";List<String> hashes=new ArrayList<>(data.getStringList(r));String h=hash(p.getUniqueId(),code);boolean ok=hashes.removeIf(x->crypto.constantTimeEquals(x,h));if(!ok)return false;data.set(r,hashes);save();long min=Math.max(1,plugin.getConfig().getInt("zero-trust.break-glass.elevation-minutes",10));active.put(p.getUniqueId(),System.currentTimeMillis()+min*60000L);audit.log("BREAK_GLASS_USED",p.getName(),p.getName(),"critical=true remainingCodes="+hashes.size());if(plugin.getIncidentResponse()!=null)plugin.getIncidentResponse().open("BREAK_GLASS_USED", IncidentResponseManager.Severity.CRITICAL,p.getName(),p.getName(),"Emergency recovery credential used",java.util.Map.of("source","break-glass"));if(plugin.getCriticalAlerts()!=null)plugin.getCriticalAlerts().test(p,"BREAK_GLASS");if(plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"BREAK_GLASS_USED","elevation="+min+"m");return true;}
    public boolean active(Player p){Long u=active.get(p.getUniqueId());if(u==null)return false;if(u<System.currentTimeMillis()){active.remove(p.getUniqueId());return false;}return true;}
    public long remaining(Player p){Long u=active.get(p.getUniqueId());return u==null?0:Math.max(0,(u-System.currentTimeMillis())/1000L);}
    public void revoke(UUID u){active.remove(u);}
    private String code(){String chars="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";StringBuilder s=new StringBuilder("PLF8-");for(int g=0;g<4;g++){if(g>0)s.append('-');for(int i=0;i<5;i++)s.append(chars.charAt(random.nextInt(chars.length())));}return s.toString();}
    private String hash(UUID u,String c){return crypto.hmacHex("breakglass:"+u,c==null?"":c.trim().toUpperCase(Locale.ROOT).replace(" ",""));}
    private void save(){try{data.save(file);plugin.getStorageManager().queueMirrorSave("breakglass",file);}catch(IOException e){plugin.getLogger().warning("BreakGlass save: "+e.getMessage());}}
}

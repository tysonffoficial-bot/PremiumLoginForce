package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import java.io.File;
import java.io.IOException;
import java.util.*;

/** Argon2id password history for admin-managed changes. Stores no plaintext credentials. */
public final class PasswordHistoryManager {
    private final PremiumLoginForce plugin; private final File file; private YamlConfiguration data;
    public PasswordHistoryManager(PremiumLoginForce p){plugin=p;file=new File(p.getDataFolder(),"password-history.yml");p.getStorageManager().bootstrap("password-history",file);data=YamlConfiguration.loadConfiguration(file);}
    public synchronized boolean wasUsed(UUID u,String password){if(!plugin.getConfig().getBoolean("zero-trust.password-history.enabled",true))return false;for(String h:data.getStringList("users."+u+".hashes"))try{if(Argon2Util.verify(password,h))return true;}catch(Throwable ignored){}return false;}
    public synchronized void record(UUID u,String name,String password){if(!plugin.getConfig().getBoolean("zero-trust.password-history.enabled",true))return;int m=plugin.getConfig().getInt("zero-trust.password-history.argon2.memory-kib",32768),it=plugin.getConfig().getInt("zero-trust.password-history.argon2.iterations",2),par=plugin.getConfig().getInt("zero-trust.password-history.argon2.parallelism",1);String h=Argon2Util.hash(password,m,it,par);List<String>x=new ArrayList<>(data.getStringList("users."+u+".hashes"));x.add(0,h);int max=Math.max(1,plugin.getConfig().getInt("zero-trust.password-history.remember",5));if(x.size()>max)x=new ArrayList<>(x.subList(0,max));data.set("users."+u+".name",name);data.set("users."+u+".hashes",x);save();}
    private void save(){try{data.save(file);plugin.getStorageManager().queueMirrorSave("password-history",file);}catch(IOException e){plugin.getLogger().warning("Password history save: "+e.getMessage());}}
}

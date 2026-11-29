package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import java.io.*;
import java.nio.file.Files;
import java.util.*;

/** Optional HMAC signatures for critical configuration files. */
public final class ConfigIntegrityManager {
    private final PremiumLoginForce plugin; private final CryptoUtil crypto; private final AuditLogger audit; private final File signatures;
    public ConfigIntegrityManager(PremiumLoginForce p,CryptoUtil c,AuditLogger a){plugin=p;crypto=c;audit=a;signatures=new File(p.getDataFolder(),"config-signatures.yml");}
    public boolean enabled(){return plugin.getConfig().getBoolean("zero-trust.config-integrity.enabled",false);}
    public synchronized Result verify(){if(!enabled())return new Result(true,List.of(),"DISABLED");YamlConfiguration y=YamlConfiguration.loadConfiguration(signatures);List<String> bad=new ArrayList<>();for(String n:files()){File f=new File(plugin.getDataFolder(),n);if(!f.isFile())continue;String expected=y.getString("files."+key(n),"");String actual=hash(f);if(expected.isBlank()||!crypto.constantTimeEquals(expected,actual))bad.add(n);}if(!bad.isEmpty()){audit.log("CONFIG_INTEGRITY_FAIL","SYSTEM","-","files="+String.join(",",bad));if(plugin.getConfig().getBoolean("zero-trust.config-integrity.lockdown-on-failure",false))plugin.getSecurityManager().setLockdown(true,"CONFIG_INTEGRITY");return new Result(false,List.copyOf(bad),"MISMATCH");}return new Result(true,List.of(),"OK");}
    public synchronized Result sign(String actor){YamlConfiguration y=new YamlConfiguration();for(String n:files()){File f=new File(plugin.getDataFolder(),n);if(f.isFile())y.set("files."+key(n),hash(f));}y.set("signed-at",System.currentTimeMillis());y.set("signed-by",actor);try{y.save(signatures);audit.log("CONFIG_INTEGRITY_SIGN",actor,"-","files="+files().size());return new Result(true,List.of(),"SIGNED");}catch(IOException e){return new Result(false,List.of(),"SAVE_FAILED");}}
    private List<String> files(){List<String>x=plugin.getConfig().getStringList("zero-trust.config-integrity.files");return x.isEmpty()?List.of("config.yml","critical-alerts.yml","web.yml","reconnect.yml","single-session.yml"):x;}
    private String hash(File f){try{return crypto.hmacHex("config-integrity:v8:"+f.getName(),Base64.getEncoder().encodeToString(Files.readAllBytes(f.toPath())));}catch(IOException e){return "ERROR";}}
    private String key(String s){return s.replace('.','_').replace('/','_');}public record Result(boolean valid,List<String> mismatches,String state){}
}

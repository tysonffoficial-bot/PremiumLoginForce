package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.*;

/** Transactional rotation of master.key and known AES-GCM protected secrets. */
public final class KeyRotationManager {
    private final PremiumLoginForce plugin; private final CryptoUtil crypto; private final AuditLogger audit; private final BackupManager backups;
    private final File stateFile;
    public KeyRotationManager(PremiumLoginForce plugin,CryptoUtil crypto,AuditLogger audit,BackupManager backups){this.plugin=plugin;this.crypto=crypto;this.audit=audit;this.backups=backups;this.stateFile=new File(plugin.getDataFolder(),"key-rotation.yml");}
    public long lastRotation(){return YamlConfiguration.loadConfiguration(stateFile).getLong("last-rotation",0L);} public boolean enabled(){return plugin.getConfig().getBoolean("key-rotation.enabled",true);}
    public synchronized Result rotate(String actor, boolean force){
        // Fail safely: v8 rotation does not re-encrypt standalone account files.
        if (plugin.isStandaloneMode()) return new Result(false,"STANDALONE_ROTATION_NOT_IMPLEMENTED",0);
        if(!enabled())return new Result(false,"DISABLED",0);
        int min=Math.max(0,plugin.getConfig().getInt("key-rotation.minimum-days-between-rotations",30));long last=lastRotation();long now=System.currentTimeMillis();
        if(!force&&last>0&&now-last<min*86400000L)return new Result(false,"TOO_SOON",(min*86400000L-(now-last))/86400000L+1);
        File dir=new File(plugin.getDataFolder(),"key-rotation-snapshots/"+now);dir.mkdirs();
        List<File> targets=List.of(new File(plugin.getDataFolder(),"security.yml"),new File(plugin.getDataFolder(),"notifications.yml"),new File(plugin.getDataFolder(),"critical-alerts.yml"),new File(plugin.getDataFolder(),"config.yml"),new File(plugin.getDataFolder(),"web-panel.secret"));
        try{
            BackupManager.Result backup=backups.create("KEY_ROTATION"); if(!backup.success()) return new Result(false,"BACKUP_FAILED",0);
            for(File f:targets)if(f.isFile())Files.copy(f.toPath(),new File(dir,f.getName()).toPath(),StandardCopyOption.REPLACE_EXISTING);
            File keyFile=new File(plugin.getDataFolder(),"master.key");
            byte[] oldKey=crypto.exportKeyBytes(), newKey=crypto.newRandomKey();
            reencryptYaml(new File(plugin.getDataFolder(),"security.yml"),oldKey,newKey,Set.of("totp-secret","pending-totp-secret"));
            reencryptYaml(new File(plugin.getDataFolder(),"notifications.yml"),oldKey,newKey,Set.of("url-encrypted"));
            reencryptYaml(new File(plugin.getDataFolder(),"critical-alerts.yml"),oldKey,newKey,Set.of("webhook-url-encrypted","app-password-encrypted"));
            reencryptYaml(new File(plugin.getDataFolder(),"config.yml"),oldKey,newKey,Set.of("shared-secret-encrypted","password-encrypted"));
            File webSecret=new File(plugin.getDataFolder(),"web-panel.secret");if(webSecret.isFile()){
                String enc=Files.readString(webSecret.toPath(),StandardCharsets.UTF_8).trim();String plain=crypto.decryptWithKey(oldKey,enc);if(plain==null)throw new IllegalStateException("web-panel.secret no pudo descifrarse");
                Files.writeString(webSecret.toPath(),crypto.encryptWithKey(newKey,plain),StandardCharsets.UTF_8);
            }
            if(plugin.getConfig().getBoolean("key-rotation.archive-audit-before-rotation",true))audit.beginNewEpoch("KEY_ROTATION");
            crypto.installKey(newKey);
            YamlConfiguration st=YamlConfiguration.loadConfiguration(stateFile);st.set("last-rotation",now);st.set("actor",actor);st.set("snapshot",dir.getName());st.save(stateFile);
            plugin.reloadAfterKeyRotation(); audit.log("KEY_ROTATION","SYSTEM","-","actor="+actor+" at="+Instant.ofEpochMilli(now));
            return new Result(true,"OK",0);
        }catch(Exception e){
            plugin.getLogger().severe("Key rotation fallo, restaurando snapshot: "+e.getMessage());
            try{for(File f:targets){File b=new File(dir,f.getName());if(b.isFile())Files.copy(b.toPath(),f.toPath(),StandardCopyOption.REPLACE_EXISTING);}/* master.key is replaced only after every secret file was re-encrypted successfully. */}catch(Exception ignored){}
            return new Result(false,"ERROR:"+e.getClass().getSimpleName(),0);
        }
    }
    private void reencryptYaml(File file,byte[] oldKey,byte[] newKey,Set<String> leafs)throws Exception{
        if(!file.isFile())return;YamlConfiguration y=YamlConfiguration.loadConfiguration(file);boolean changed=false;
        for(String key:new ArrayList<>(y.getKeys(true))){String leaf=key.contains(".")?key.substring(key.lastIndexOf('.')+1):key;if(!leafs.contains(leaf))continue;String val=y.getString(key);if(val==null||val.isBlank()||(!val.startsWith("v1:")&&!val.startsWith("v2:")))continue;String plain=crypto.decryptWithKey(oldKey,val);if(plain==null)throw new IllegalStateException("No se pudo descifrar "+file.getName()+":"+key);y.set(key,crypto.encryptWithKey(newKey,plain));changed=true;}
        if(changed)y.save(file);
    }
    public record Result(boolean success,String state,long daysRemaining){}
}

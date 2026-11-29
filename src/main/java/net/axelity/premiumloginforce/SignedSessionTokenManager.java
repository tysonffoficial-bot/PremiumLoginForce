package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Short-lived signed session assertions for backend/network integrations. */
public final class SignedSessionTokenManager {
    private final PremiumLoginForce plugin;private final CryptoUtil crypto;private final SecureRandom random=new SecureRandom();private final Map<UUID,TokenInfo> latest=new ConcurrentHashMap<>();
    public SignedSessionTokenManager(PremiumLoginForce p,CryptoUtil c){plugin=p;crypto=c;}
    public String issue(Player p,SessionManager.Session session){long now=System.currentTimeMillis();long ttl=Math.max(60,plugin.getConfig().getLong("zero-trust.signed-sessions.ttl-seconds",900))*1000L;String nonce=random();String server=plugin.getConfig().getString("network-sync.server-name","server");String core="v8|"+p.getUniqueId()+"|"+session.id+"|"+now+"|"+(now+ttl)+"|"+server+"|"+nonce;String token=b64(core.getBytes(StandardCharsets.UTF_8))+"."+sign(core);latest.put(p.getUniqueId(),new TokenInfo(session.id,now,now+ttl,server,token));return token;}
    public Verification verify(String token){try{String[] x=token.split("\\.",2);if(x.length!=2)return new Verification(false,"FORMAT",null);String core=new String(Base64.getUrlDecoder().decode(x[0]),StandardCharsets.UTF_8);if(!constant(sign(core),x[1]))return new Verification(false,"SIGNATURE",null);String[] p=core.split("\\|",7);if(p.length!=7||!p[0].equals("v8"))return new Verification(false,"VERSION",null);long exp=Long.parseLong(p[4]);if(exp<System.currentTimeMillis())return new Verification(false,"EXPIRED",null);return new Verification(true,"OK",UUID.fromString(p[1]));}catch(Exception e){return new Verification(false,"INVALID",null);}}
    public TokenInfo latest(UUID u){TokenInfo t=latest.get(u);if(t!=null&&t.expiresAt<System.currentTimeMillis()){latest.remove(u);return null;}return t;}
    public void revoke(UUID u){latest.remove(u);}
    private String sign(String core){try{Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key().getBytes(StandardCharsets.UTF_8),"HmacSHA256"));return b64(mac.doFinal(("PremiumLoginForce:signed-session:v8\0"+core).getBytes(StandardCharsets.UTF_8)));}catch(Exception e){throw new IllegalStateException(e);}}
    private String key(){String enc=plugin.getConfig().getString("network-sync.shared-secret-encrypted","");String shared=crypto.decrypt(enc);if(plugin.getDeployment()!=null&&plugin.getDeployment().network()&&shared!=null&&shared.length()>=32)return shared;return crypto.hmacHex("signed-session-root","local-v8");}
    private boolean constant(String a,String b){return java.security.MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII),b.getBytes(StandardCharsets.US_ASCII));}
    private String b64(byte[] b){return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}private String random(){byte[]b=new byte[18];random.nextBytes(b);return b64(b);}
    public record TokenInfo(String sessionId,long issuedAt,long expiresAt,String server,String token){}
    public record Verification(boolean valid,String reason,UUID uuid){}
}

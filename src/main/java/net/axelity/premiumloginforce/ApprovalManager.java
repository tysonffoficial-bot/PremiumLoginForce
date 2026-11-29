package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.entity.Player;

import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Two-person/console approval gate for critical new-IP access. */
public final class ApprovalManager {
    private final PremiumLoginForce plugin; private final AuditLogger audit; private final SecurityProfileManager profiles;
    private final Map<UUID,Request> pending=new ConcurrentHashMap<>(); private final SecureRandom random=new SecureRandom();
    public ApprovalManager(PremiumLoginForce plugin,AuditLogger audit,SecurityProfileManager profiles){this.plugin=plugin;this.audit=audit;this.profiles=profiles;}
    public boolean enabled(){return plugin.getConfig().getBoolean("emergency-approval.enabled",true);}
    public boolean requiresApproval(Player p){return enabled()&&profiles.resolve(p).requireApprovalOnNewIp();}
    public Request request(Player p,String ip){
        Request existing=pending.get(p.getUniqueId());if(existing!=null&&!existing.expired())return existing;
        long ttl=Math.max(30,plugin.getConfig().getInt("emergency-approval.request-expires-seconds",300))*1000L;
        Request r=new Request(code(),p.getUniqueId(),p.getName(),plugin.getSecurityManager().maskIp(ip),System.currentTimeMillis(),System.currentTimeMillis()+ttl,new LinkedHashSet<>());
        pending.put(p.getUniqueId(),r);audit.log("APPROVAL_REQUEST","SYSTEM",p.getName(),"request="+r.id+" ip="+r.maskedIp);
        plugin.getCriticalAlerts().approvalPending(p);
        for(Player online:Bukkit.getOnlinePlayers())if(online.hasPermission(plugin.getConfig().getString("emergency-approval.permission","premiumloginforce.approval.manage")))
            online.sendMessage(plugin.getLanguageManager().color(plugin.getLanguageManager().prefix()+"&c&l⚠ CRITICAL APPROVAL &8• &f"+p.getName()+" &7solicita acceso desde &f"+r.maskedIp+" &8[&b"+r.id+"&8]"));
        return r;
    }
    public Result approve(CommandSender sender,String token){
        Request r=find(token);if(r==null)return new Result(false,"NOT_FOUND",0,required());if(r.expired()){pending.remove(r.uuid);return new Result(false,"EXPIRED",0,required());}
        if(!(sender instanceof ConsoleCommandSender)&&!sender.hasPermission(plugin.getConfig().getString("emergency-approval.permission","premiumloginforce.approval.manage")))return new Result(false,"NO_PERMISSION",r.approvers.size(),required());
        @SuppressWarnings("deprecation") org.bukkit.OfflinePlayer guarded=Bukkit.getOfflinePlayer(r.uuid);
        if(plugin.getSecurityAdminGuard()!=null&&!plugin.getSecurityAdminGuard().allow(sender,guarded,"APPROVAL_GRANT"))return new Result(false,"HIERARCHY_DENIED",r.approvers.size(),required());
        if(sender instanceof Player sp&&!plugin.getConfig().getBoolean("emergency-approval.allow-self-approval",false)&&sp.getUniqueId().equals(r.uuid))return new Result(false,"SELF_DENIED",r.approvers.size(),required());
        String actor=sender instanceof ConsoleCommandSender?"CONSOLE":sender.getName();r.approvers.add(actor.toLowerCase(Locale.ROOT));audit.log("APPROVAL_VOTE",actor,r.playerName,"request="+r.id+" approvals="+r.approvers.size());
        if(r.approvers.size()>=required()){
            Player target=Bukkit.getPlayer(r.uuid);if(target==null){pending.remove(r.uuid);return new Result(false,"PLAYER_OFFLINE",r.approvers.size(),required());}
            boolean ok=plugin.getSecurityManager().completeApprovedNewIp(target,actor,r.id);if(ok){pending.remove(r.uuid);audit.log("APPROVAL_GRANTED",actor,r.playerName,"request="+r.id);return new Result(true,"GRANTED",r.approvers.size(),required());}
            return new Result(false,"COMPLETE_FAILED",r.approvers.size(),required());
        }
        return new Result(true,"VOTE_RECORDED",r.approvers.size(),required());
    }
    public Result deny(CommandSender sender,String token){
        Request r=find(token);if(r==null)return new Result(false,"NOT_FOUND",0,required());if(!(sender instanceof ConsoleCommandSender)&&!sender.hasPermission(plugin.getConfig().getString("emergency-approval.permission","premiumloginforce.approval.manage")))return new Result(false,"NO_PERMISSION",r.approvers.size(),required());
        @SuppressWarnings("deprecation") org.bukkit.OfflinePlayer guarded=Bukkit.getOfflinePlayer(r.uuid);
        if(plugin.getSecurityAdminGuard()!=null&&!plugin.getSecurityAdminGuard().allow(sender,guarded,"APPROVAL_DENY"))return new Result(false,"HIERARCHY_DENIED",r.approvers.size(),required());
        pending.remove(r.uuid);Player p=Bukkit.getPlayer(r.uuid);if(p!=null){plugin.getPremiumLoginHook().forceLogout(p);p.kickPlayer(plugin.getLanguageManager().color("&cAcceso crítico denegado por un administrador."));}
        audit.log("APPROVAL_DENIED",sender.getName(),r.playerName,"request="+r.id);return new Result(true,"DENIED",r.approvers.size(),required());
    }
    public Request get(UUID uuid){Request r=pending.get(uuid);if(r!=null&&r.expired()){pending.remove(uuid);return null;}return r;}
    public List<Request> list(){List<Request> out=new ArrayList<>();for(Request r:pending.values())if(!r.expired())out.add(r);out.sort(Comparator.comparingLong(a->a.created));return out;}
    public void clear(UUID uuid){pending.remove(uuid);} private int required(){return Math.max(1,plugin.getConfig().getInt("emergency-approval.required-approvals",1));}
    private Request find(String t){if(t==null)return null;Player p=Bukkit.getPlayerExact(t);if(p!=null)return get(p.getUniqueId());for(Request r:list())if(r.id.equalsIgnoreCase(t)||r.playerName.equalsIgnoreCase(t))return r;return null;}
    private String code(){byte[] b=new byte[5];random.nextBytes(b);return Base64.getUrlEncoder().withoutPadding().encodeToString(b).toUpperCase(Locale.ROOT);}
    public record Result(boolean success,String state,int approvals,int required){}
    public static final class Request{public final String id;public final UUID uuid;public final String playerName;public final String maskedIp;public final long created;public final long expires;public final Set<String> approvers;Request(String id,UUID u,String n,String ip,long c,long e,Set<String>a){this.id=id;uuid=u;playerName=n;maskedIp=ip;created=c;expires=e;approvers=a;}public boolean expired(){return System.currentTimeMillis()>expires;}}
}

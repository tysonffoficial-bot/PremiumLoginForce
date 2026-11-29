package net.axelity.premiumloginforce;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Cross-node counters transported through the existing authenticated Redis channel. */
public final class DistributedRateLimiter {
    private final PremiumLoginForce plugin; private final AuditLogger audit; private final Map<String,Bucket> buckets=new ConcurrentHashMap<>();
    public DistributedRateLimiter(PremiumLoginForce p,AuditLogger a){plugin=p;audit=a;}
    public void recordLocal(UUID uuid,String ipFp,String kind){if(!enabled())return;record(key(uuid,ipFp),System.currentTimeMillis());if(plugin.getDeployment()!=null&&plugin.getDeployment().network()&&plugin.getNetworkSync()!=null)plugin.getNetworkSync().publish("RATE_HIT",uuid+";"+safe(ipFp)+";"+safe(kind));}
    public void applyRemote(String payload,String origin){if(!enabled())return;String[]x=payload.split(";",3);if(x.length<2)return;try{UUID u=UUID.fromString(x[0]);record(key(u,x[1]),System.currentTimeMillis());audit.log("DISTRIBUTED_RATE_HIT","NETWORK:"+origin,u.toString(),"kind="+(x.length>2?safe(x[2]):"unknown"));}catch(Exception ignored){}}
    public long blockedSeconds(UUID uuid,String ipFp){if(!enabled())return 0;Bucket b=buckets.get(key(uuid,ipFp));if(b==null)return 0;long now=System.currentTimeMillis();cleanup(b,now);int max=Math.max(3,plugin.getConfig().getInt("zero-trust.distributed-rate-limit.max-attempts",10));if(b.times.size()<max)return 0;long window=Math.max(10,plugin.getConfig().getLong("zero-trust.distributed-rate-limit.window-seconds",60))*1000L;long until=b.times.peekFirst()+window;return until>now?Math.max(1,(until-now+999)/1000):0;}
    private boolean enabled(){return plugin.getConfig().getBoolean("zero-trust.distributed-rate-limit.enabled",true);}
    private void record(String k,long now){Bucket b=buckets.computeIfAbsent(k,x->new Bucket());synchronized(b){b.times.addLast(now);cleanup(b,now);int cap=Math.max(20,plugin.getConfig().getInt("zero-trust.distributed-rate-limit.max-attempts",10)*4);while(b.times.size()>cap)b.times.removeFirst();}}
    private void cleanup(Bucket b,long now){long w=Math.max(10,plugin.getConfig().getLong("zero-trust.distributed-rate-limit.window-seconds",60))*1000L;while(!b.times.isEmpty()&&now-b.times.peekFirst()>w)b.times.removeFirst();}
    private String key(UUID u,String ip){return u+":"+(ip==null?"-":ip);}private String safe(String s){if(s==null)return "-";return s.replace(';','_').substring(0,Math.min(96,s.length()));}private static final class Bucket{final Deque<Long> times=new ArrayDeque<>();}
}

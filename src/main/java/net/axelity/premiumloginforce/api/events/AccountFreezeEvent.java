package net.axelity.premiumloginforce.api.events;

import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;
import java.util.UUID;

/** Fired whenever PremiumLoginForce changes the persistent frozen state of an account. */
public final class AccountFreezeEvent extends Event {
    private static final HandlerList HANDLERS = new HandlerList();
    private final UUID uuid; private final String playerName; private final boolean frozen; private final String actor; private final String reason;
    public AccountFreezeEvent(UUID uuid,String playerName,boolean frozen,String actor,String reason){this.uuid=uuid;this.playerName=playerName;this.frozen=frozen;this.actor=actor;this.reason=reason;}
    public UUID getUuid(){return uuid;} public String getPlayerName(){return playerName;} public boolean isFrozen(){return frozen;} public String getActor(){return actor;} public String getReason(){return reason;}
    @Override public HandlerList getHandlers(){return HANDLERS;} public static HandlerList getHandlerList(){return HANDLERS;}
}

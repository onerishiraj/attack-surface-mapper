package io.attacksurfacemapper.domain;

/** Scope test for an origin + request target. Backed by Burp's target scope or by operator-chosen domains. */
@FunctionalInterface
public interface ScopeCheck {
    boolean inScope(Origin origin, String target);

    ScopeCheck ALL = (o, t) -> true;
}

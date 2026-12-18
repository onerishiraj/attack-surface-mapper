package io.attacksurfacemapper.ai;

import java.util.List;

/**
 * A chat model the operator can send an endpoint to. Implementations never send anything on their own: they are
 * called only after the operator reviewed the exact payload and pressed Send.
 */
public interface AiProvider {
    /** Stable id stored with each analysis (e.g. "burp-ai"). */
    String id();

    /** Name shown to the operator, including the model when relevant. */
    String label();

    /** True when data stays on this machine (local model). */
    boolean local();

    /** Null when ready, otherwise why it cannot be used right now. */
    String unavailableReason();

    /** Sends the conversation and returns the model's text answer. Blocking; never call on the EDT. */
    String complete(List<AiMessage> messages, double temperature) throws AiException;
}

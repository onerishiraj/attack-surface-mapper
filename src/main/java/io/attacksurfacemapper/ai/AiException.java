package io.attacksurfacemapper.ai;

/** A model call failed (provider unavailable, credits exhausted, network or protocol error). */
public final class AiException extends Exception {
    public AiException(String message) { super(message); }
    public AiException(String message, Throwable cause) { super(message, cause); }
}

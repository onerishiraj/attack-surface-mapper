package io.attacksurfacemapper.ai;

/** One chat message sent to a model. */
public record AiMessage(Role role, String content) {
    public enum Role { SYSTEM, USER, ASSISTANT }

    public static AiMessage system(String s) { return new AiMessage(Role.SYSTEM, s); }
    public static AiMessage user(String s) { return new AiMessage(Role.USER, s); }
}

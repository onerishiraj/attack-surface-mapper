package io.attacksurfacemapper.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ai.chat.Message;
import burp.api.montoya.ai.chat.PromptOptions;
import io.attacksurfacemapper.ai.AiException;
import io.attacksurfacemapper.ai.AiMessage;
import io.attacksurfacemapper.ai.AiProvider;

import java.util.List;

/** Burp AI (Professional, uses the user's AI credits). Nothing is sent until the operator presses Send. */
final class BurpAiProvider implements AiProvider {
    private final MontoyaApi api;
    private final boolean pro;

    BurpAiProvider(MontoyaApi api, boolean pro) {
        this.api = api;
        this.pro = pro;
    }

    @Override public String id() { return "burp-ai"; }
    @Override public String label() { return "Burp AI"; }
    @Override public boolean local() { return false; }

    @Override
    public String unavailableReason() {
        if (!pro) return "Burp AI needs Burp Suite Professional";
        try {
            return api.ai().isEnabled() ? null : "Burp AI is off: enable AI for this extension in Burp's Extensions settings";
        } catch (RuntimeException e) {
            return "Burp AI is not available in this Burp version";
        }
    }

    @Override
    public String complete(List<AiMessage> messages, double temperature) throws AiException {
        String why = unavailableReason();
        if (why != null) throw new AiException(why);
        Message[] ms = messages.stream().map(m -> switch (m.role()) {
            case SYSTEM -> Message.systemMessage(m.content());
            case USER -> Message.userMessage(m.content());
            case ASSISTANT -> Message.assistantMessage(m.content());
        }).toArray(Message[]::new);
        try {
            String out = api.ai().prompt().execute(PromptOptions.promptOptions().withTemperature(temperature), ms).content();
            return out == null ? "" : out;
        } catch (Exception e) {
            throw new AiException("Burp AI request failed: " + e.getMessage(), e);
        }
    }
}

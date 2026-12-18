package io.attacksurfacemapper.ai;

import java.util.ArrayList;
import java.util.List;

/** In-memory provider for tests: records what it was sent and answers with a fixed reply (or fails). */
public final class FakeProvider implements AiProvider {
    public final List<List<AiMessage>> calls = new ArrayList<>();
    public volatile String reply = "Looks like an IDOR candidate. Try id=8.";
    public volatile String fail;
    public volatile String unavailable;

    @Override public String id() { return "fake"; }
    @Override public String label() { return "Fake model"; }
    @Override public boolean local() { return true; }
    @Override public String unavailableReason() { return unavailable; }

    @Override
    public synchronized String complete(List<AiMessage> messages, double temperature) throws AiException {
        calls.add(List.copyOf(messages));
        if (fail != null) throw new AiException(fail);
        return reply;
    }
}

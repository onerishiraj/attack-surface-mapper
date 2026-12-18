package io.attacksurfacemapper.assessment;

/**
 * One request to an AI model about an endpoint, and its answer (or error). Saved per project as an audit trail of what
 * was sent where. The answer is model output: untrusted, unverified, and always shown as plain text.
 */
public record AiAnalysis(String id, String endpointId, String provider, String templateId, String templateName, String scenarioRule,
                         boolean redacted, int promptChars, String promptSha256, String response, String error, long created) {
    public boolean failed() { return error != null; }
}

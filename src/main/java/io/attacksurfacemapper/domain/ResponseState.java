package io.attacksurfacemapper.domain;

/** Response correlation state. A missing response is never an HTTP error status. */
public enum ResponseState {
    RECEIVED("Response received"),
    PENDING("Awaiting response"),
    NO_RESPONSE("No response observed (timed out, dropped or failed)"),
    NOT_AVAILABLE("No response in source data");

    private final String label;

    ResponseState(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}

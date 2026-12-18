package io.attacksurfacemapper.ui.views;

/** Test access to package-private SequenceView actions. */
public final class SequenceViewAccess {
    private SequenceViewAccess() {}

    public static void activate(SequenceView v, int row) { v.activate(row); }
}

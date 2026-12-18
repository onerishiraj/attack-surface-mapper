package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;

import javax.swing.JComponent;
import java.util.Set;

/** One visualization (graph view or table) hosted in a workspace. Views are created per window. */
public interface View {
    String id();

    String title();

    JComponent component();

    /** Called on the EDT whenever the window's filter changes. */
    void setFilter(EndpointFilter filter);

    /** Coalesced model change notification on the EDT. Only called while the view is visible. */
    void refresh(Set<ChangeKind> kinds);

    /** The shared selection changed (possibly from another window). */
    void selectionChanged(Object source);

    /** Moves the viewport to show the given node, if the view has it. */
    default void reveal(String nodeId) {}

    default void fitToScreen() {}

    /** Moves keyboard focus into the view. */
    default void focus() { component().requestFocusInWindow(); }

    default void zoom(double factor) {}

    default boolean supportsZoom() { return false; }

    /** Current visible-item count / total item count for the status bar. */
    default String counts() { return ""; }

    /** Views that build their rows in the background call this listener (on the EDT) when {@link #counts()} changes. */
    default void setCountsListener(Runnable listener) {}

    default void dispose() {}
}

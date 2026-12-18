package io.attacksurfacemapper.ui;

import javax.swing.SwingUtilities;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Selection shared by the Burp tab and every pop-out window (EDT only). Keeps back/forward navigation history of
 * the primary selection.
 */
public final class SelectionModel {
    public interface Listener {
        void selectionChanged(Object source);
    }

    private final List<Listener> listeners = new CopyOnWriteArrayList<>();
    private final Deque<String> back = new ArrayDeque<>();
    private final Deque<String> forward = new ArrayDeque<>();
    private Set<String> selected = Set.of();
    private String primary;
    private String selectedEdge;

    public void addListener(Listener l) { listeners.add(l); }
    public void removeListener(Listener l) { listeners.remove(l); }

    public String primary() { return primary; }
    public Set<String> selected() { return selected; }
    public String selectedEdge() { return selectedEdge; }

    public void select(Object source, String nodeId) {
        select(source, nodeId == null ? Set.of() : Set.of(nodeId), nodeId);
    }

    public void select(Object source, Set<String> ids, String primaryId) {
        assert SwingUtilities.isEventDispatchThread();
        if (primaryId != null && primary != null && !primaryId.equals(primary)) {
            back.push(primary);
            if (back.size() > 100) back.removeLast();
            forward.clear();
        }
        selected = Set.copyOf(new LinkedHashSet<>(ids));
        primary = primaryId;
        selectedEdge = null;
        fire(source);
    }

    public void selectEdge(Object source, String edgeId) {
        selectedEdge = edgeId;
        fire(source);
    }

    public boolean canGoBack() { return !back.isEmpty(); }
    public boolean canGoForward() { return !forward.isEmpty(); }

    public void goBack(Object source) {
        if (back.isEmpty()) return;
        if (primary != null) forward.push(primary);
        primary = back.pop();
        selected = Set.of(primary);
        fire(source);
    }

    public void goForward(Object source) {
        if (forward.isEmpty()) return;
        if (primary != null) back.push(primary);
        primary = forward.pop();
        selected = Set.of(primary);
        fire(source);
    }

    public void clear(Object source) {
        selected = Set.of();
        primary = null;
        selectedEdge = null;
        fire(source);
    }

    private void fire(Object source) {
        for (Listener l : listeners) l.selectionChanged(source);
    }
}

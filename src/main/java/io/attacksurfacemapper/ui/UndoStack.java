package io.attacksurfacemapper.ui;

import java.util.ArrayDeque;
import java.util.Deque;

/** Undo/redo for user edits (annotations, rules, layout moves, edge decisions). Never covers captured data. */
public final class UndoStack {
    public record Edit(String label, Runnable undo, Runnable redo) {}

    private static final int MAX = 200;
    private final Deque<Edit> undo = new ArrayDeque<>();
    private final Deque<Edit> redo = new ArrayDeque<>();
    private final java.util.List<Runnable> listeners = new java.util.concurrent.CopyOnWriteArrayList<>();

    public void addListener(Runnable r) { listeners.add(r); }
    public void removeListener(Runnable r) { listeners.remove(r); }

    private void changed() { listeners.forEach(Runnable::run); }

    /** Records an edit that has already been applied. */
    public void push(String label, Runnable undoAction, Runnable redoAction) {
        undo.push(new Edit(label, undoAction, redoAction));
        if (undo.size() > MAX) undo.removeLast();
        redo.clear();
        changed();
    }

    public boolean canUndo() { return !undo.isEmpty(); }
    public boolean canRedo() { return !redo.isEmpty(); }
    public String undoLabel() { return undo.isEmpty() ? null : undo.peek().label(); }
    public String redoLabel() { return redo.isEmpty() ? null : redo.peek().label(); }

    public void undo() {
        Edit e = undo.poll();
        if (e == null) return;
        e.undo().run();
        redo.push(e);
        changed();
    }

    public void redo() {
        Edit e = redo.poll();
        if (e == null) return;
        e.redo().run();
        undo.push(e);
        changed();
    }

    public void clear() {
        undo.clear();
        redo.clear();
        changed();
    }
}

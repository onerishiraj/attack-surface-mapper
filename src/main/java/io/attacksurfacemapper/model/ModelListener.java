package io.attacksurfacemapper.model;

import java.util.Set;

/** Called after a write, outside the model lock, on the writing thread. UI listeners must hop to the EDT. */
@FunctionalInterface
public interface ModelListener {
    void modelChanged(Set<ChangeKind> kinds, long seq);
}

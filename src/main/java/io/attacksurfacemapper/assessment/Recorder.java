package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;

import java.util.Set;

/**
 * Starts and stops workflow recordings. Only live traffic captured while a recording is active becomes workflow
 * steps; at most one recording is active at a time so steps are never attributed to two journeys.
 */
public final class Recorder {
    private Recorder() {}

    /** Must run inside model.write(). Stops any active recording first. */
    public static Recording start(ProjectModel m, String name, String roleId, String session, Set<String> origins) {
        stopAll(m);
        Recording r = new Recording(Ids.random("rec"), name == null || name.isBlank() ? "Workflow" : name.strip(), roleId, session,
                System.currentTimeMillis());
        r.origins = origins == null ? Set.of() : Set.copyOf(origins);
        m.putRecording(r);
        return r;
    }

    public static void stopAll(ProjectModel m) {
        for (Recording r : m.recordings()) {
            if (r.state == Recording.State.RECORDING || r.state == Recording.State.PAUSED) {
                r.state = Recording.State.STOPPED;
                r.stopped = System.currentTimeMillis();
                m.putRecording(r);
            }
        }
    }

    public static void pause(ProjectModel m, String id, boolean paused) {
        Recording r = m.recording(id);
        if (r == null || r.state == Recording.State.STOPPED) return;
        r.state = paused ? Recording.State.PAUSED : Recording.State.RECORDING;
        m.putRecording(r);
    }

    public static Recording active(ProjectModel m) {
        for (Recording r : m.recordings()) if (r.state != Recording.State.STOPPED) return r;
        return null;
    }
}

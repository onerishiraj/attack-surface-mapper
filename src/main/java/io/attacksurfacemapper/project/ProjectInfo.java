package io.attacksurfacemapper.project;

import java.nio.file.Path;

public record ProjectInfo(String id, String name, long created, Path dir) {
    public Path database() {
        return dir.resolve("project.db");
    }
}

package io.attacksurfacemapper.project;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.util.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/** Projects live in separate directories under the Attack Surface Mapper home, each with its own database. */
public final class ProjectManager {
    private final Path root;

    public ProjectManager(Path home) throws IOException {
        this.root = FilePermissions.privateDir(home.resolve("projects"));
    }

    public static Path defaultHome() {
        String override = System.getProperty(io.attacksurfacemapper.Product.HOME_PROPERTY);
        return override != null ? Path.of(override) : Path.of(System.getProperty("user.home"), io.attacksurfacemapper.Product.HOME_DIR);
    }

    public Path root() {
        return root;
    }

    public List<ProjectInfo> list() throws IOException {
        List<ProjectInfo> out = new ArrayList<>();
        try (Stream<Path> dirs = Files.list(root)) {
            for (Path d : dirs.filter(Files::isDirectory).toList()) {
                ProjectInfo p = read(d);
                if (p != null) out.add(p);
            }
        }
        out.sort(Comparator.comparingLong(ProjectInfo::created).reversed());
        return out;
    }

    public ProjectInfo create(String name) throws IOException {
        String clean = cleanName(name);
        String id = Ids.random("p");
        Path dir = FilePermissions.privateDir(root.resolve(slug(clean) + "-" + id.substring(2, 10)));
        ProjectInfo info = new ProjectInfo(id, clean, System.currentTimeMillis(), dir);
        write(info);
        return info;
    }

    public ProjectInfo rename(ProjectInfo p, String name) throws IOException {
        ProjectInfo n = new ProjectInfo(p.id(), cleanName(name), p.created(), p.dir());
        write(n);
        return n;
    }

    /** Deletes a project directory. The UI asks for typed confirmation first. */
    public void delete(ProjectInfo p) throws IOException {
        Path dir = p.dir().toRealPath();
        if (!dir.startsWith(root.toRealPath())) throw new IOException("Refusing to delete outside project root: " + dir);
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path f : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(f);
        }
    }

    public ProjectInfo findById(String id) throws IOException {
        for (ProjectInfo p : list()) if (p.id().equals(id)) return p;
        return null;
    }

    private static ProjectInfo read(Path dir) {
        Path f = dir.resolve("project.json");
        if (!Files.isRegularFile(f)) return null;
        try {
            JsonNode n = Json.MAPPER.readTree(Files.readString(f, StandardCharsets.UTF_8));
            return new ProjectInfo(n.path("id").asText(), n.path("name").asText("Untitled"), n.path("created").asLong(), dir);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static void write(ProjectInfo p) throws IOException {
        ObjectNode n = Json.MAPPER.createObjectNode();
        n.put("format", "attack-surface-mapper-project");
        n.put("id", p.id());
        n.put("name", p.name());
        n.put("created", p.created());
        Path f = p.dir().resolve("project.json");
        Path tmp = p.dir().resolve("project.json.tmp");
        Files.writeString(tmp, Json.MAPPER.writeValueAsString(n), StandardCharsets.UTF_8);
        Files.move(tmp, f, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        FilePermissions.privateFile(f);
    }

    static String cleanName(String name) {
        String n = name == null ? "" : name.strip().replaceAll("[\\p{Cntrl}]", "");
        if (n.isEmpty()) n = "Untitled assessment";
        return n.length() > 120 ? n.substring(0, 120) : n;
    }

    static String slug(String name) {
        String s = name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
        if (s.isEmpty()) s = "project";
        return s.length() > 40 ? s.substring(0, 40) : s;
    }
}

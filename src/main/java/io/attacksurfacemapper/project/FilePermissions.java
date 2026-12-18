package io.attacksurfacemapper.project;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/** Owner-only permissions on POSIX systems (0700 dirs, 0600 files). Windows relies on the user profile ACLs. */
public final class FilePermissions {
    private FilePermissions() {}

    public static boolean posix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    public static Path privateDir(Path dir) throws IOException {
        Files.createDirectories(dir);
        if (posix()) Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        return dir;
    }

    public static void privateFile(Path file) {
        try {
            if (posix() && Files.exists(file)) Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        } catch (IOException ignored) {
            // best effort; directory is already private
        }
    }
}

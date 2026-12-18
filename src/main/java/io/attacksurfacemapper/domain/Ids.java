package io.attacksurfacemapper.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Stable, deterministic identifiers derived from canonical keys (same key → same id across runs and exports). */
public final class Ids {
    private Ids() {}

    public static String stable(String prefix, String canonicalKey) {
        return prefix + "-" + hex(canonicalKey, 12);
    }

    public static String hex(String s, int bytes) {
        return hex(s.getBytes(StandardCharsets.UTF_8), bytes);
    }

    public static String hex(byte[] data, int bytes) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            return HexFormat.of().formatHex(d, 0, Math.min(bytes, d.length));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String random(String prefix) {
        return prefix + "-" + java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }
}

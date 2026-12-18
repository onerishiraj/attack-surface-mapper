package io.attacksurfacemapper.util;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public final class Bytes {
    private Bytes() {}

    public static byte[] gzip(byte[] data) {
        if (data == null) return null;
        try (var bos = new ByteArrayOutputStream(Math.max(64, data.length / 3)); var gz = new GZIPOutputStream(bos)) {
            gz.write(data);
            gz.finish();
            return bos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Decompresses with an output cap, so a crafted stored blob cannot exhaust memory. */
    public static byte[] gunzip(byte[] data, int maxBytes) {
        if (data == null) return null;
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(data))) {
            return readBounded(in, maxBytes);
        } catch (IOException e) {
            throw new IllegalStateException("Corrupt stored message", e);
        }
    }

    public static byte[] readBounded(InputStream in, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        long total = 0;
        int n;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) throw new IOException("Input exceeds limit of " + maxBytes + " bytes");
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    public static byte[] head(byte[] data, int max) {
        if (data == null || data.length <= max) return data;
        return Arrays.copyOf(data, max);
    }

    public static int indexOf(byte[] data, byte[] needle, int from) {
        outer:
        for (int i = Math.max(0, from); i <= data.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    /** Heuristic: more than 10% control bytes in the first KB means binary content. */
    public static boolean looksBinary(byte[] data) {
        if (data == null || data.length == 0) return false;
        int n = Math.min(data.length, 1024), ctl = 0;
        for (int i = 0; i < n; i++) {
            int b = data[i] & 0xff;
            if (b == 0) return true;
            if (b < 9 || (b > 13 && b < 32)) ctl++;
        }
        return ctl * 10 > n;
    }
}

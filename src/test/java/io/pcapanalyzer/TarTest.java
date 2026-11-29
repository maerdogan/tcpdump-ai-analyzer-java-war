package io.pcapanalyzer;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.GZIPInputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TarTest {
    @TempDir Path dir;

    private static void header(ByteArrayOutputStream out, String name, char type, int mode, long size, String link) {
        byte[] h = new byte[512];
        byte[] n = name.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(n, 0, h, 0, Math.min(100, n.length));
        put(h, 100, String.format("%07o", mode));
        put(h, 124, String.format("%011o", size));
        h[156] = (byte) type;
        put(h, 157, link);
        put(h, 257, "ustar");
        out.writeBytes(h);
    }

    private static void put(byte[] h, int off, String v) {
        byte[] b = v.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(b, 0, h, off, b.length);
    }

    private static void body(ByteArrayOutputStream out, byte[] data) {
        out.writeBytes(data);
        out.writeBytes(new byte[(512 - data.length % 512) % 512]);
    }

    private static void extract(ByteArrayOutputStream out, Path to) throws IOException {
        out.writeBytes(new byte[1024]);
        BundledTShark.Tar.extract(new ByteArrayInputStream(out.toByteArray()), to);
    }

    @Test
    void unpacksFilesFoldersLinksAndLongNames() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        header(out, "t/bin/", '5', 0755, 0, "");
        header(out, "t/bin/run", '0', 0755, 3, "");
        body(out, "abc".getBytes(StandardCharsets.UTF_8));
        String longName = "t/" + "x".repeat(150) + ".txt";
        header(out, "././@LongLink", 'L', 0644, longName.length() + 1, "");
        body(out, (longName + "\0").getBytes(StandardCharsets.UTF_8));
        header(out, "ignored", '0', 0644, 2, "");
        body(out, "hi".getBytes(StandardCharsets.UTF_8));
        header(out, "t/bin/alias", '2', 0777, 0, "run");
        extract(out, dir);
        assertEquals("abc", Files.readString(dir.resolve("t/bin/run")));
        assertTrue(Files.isExecutable(dir.resolve("t/bin/run")));
        assertEquals("hi", Files.readString(dir.resolve(longName)));
        assertTrue(Files.isSymbolicLink(dir.resolve("t/bin/alias")));
        assertEquals("abc", Files.readString(dir.resolve("t/bin/alias")));
    }

    @Test
    void refusesEntriesAndLinksOutsideTheFolder() {
        ByteArrayOutputStream a = new ByteArrayOutputStream();
        header(a, "../evil", '0', 0644, 1, "");
        body(a, new byte[] {1});
        assertThrows(IOException.class, () -> extract(a, dir.resolve("a")));
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        header(b, "t/link", '2', 0777, 0, "../../etc");
        assertThrows(IOException.class, () -> extract(b, dir.resolve("b")));
        ByteArrayOutputStream c = new ByteArrayOutputStream();
        header(c, "t/link", '2', 0777, 0, "/etc/passwd");
        assertThrows(IOException.class, () -> extract(c, dir.resolve("c")));
    }

    @Test
    void unpacksTheBundledArchive() throws IOException {
        var url = BundledTShark.class.getResource("/tshark/tshark-linux-x86_64.tar.gz");
        assertNotNull(url);
        try (var in = new GZIPInputStream(url.openStream())) { BundledTShark.Tar.extract(in, dir); }
        assertTrue(Files.isExecutable(dir.resolve("tshark/bin/tshark.real")));
        assertTrue(Files.isExecutable(dir.resolve("tshark/lib/ld-musl-x86_64.so.1")));
        assertTrue(Files.isDirectory(dir.resolve("tshark/share/wireshark")));
    }
}

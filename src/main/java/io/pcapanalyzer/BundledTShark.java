package io.pcapanalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.zip.GZIPInputStream;

/**
 * The tshark packed into the WAR, unpacked once into a folder of its own. It brings its own musl loader and libraries and is started
 * through that loader, so it needs nothing from the system: no glibc, no shell, no tar. A folder that may not run programs (noexec)
 * is skipped for the next one that can.
 */
final class BundledTShark {
    private static final Logger LOG = Logger.getLogger(BundledTShark.class.getName());
    private static final String ARCHIVE = "/tshark/tshark-linux-x86_64.tar.gz";
    private static final String LOADER = "tshark/lib/ld-musl-x86_64.so.1";
    private static volatile Path home;
    private static volatile boolean tried;

    private BundledTShark() {}

    /** The name the app uses for the bundled tshark; {@link #resolve} turns it into the real command. */
    static Path path() {
        Path h = home();
        return h == null ? null : h.resolve("tshark/bin/tshark");
    }

    static Path dataDir() {
        Path h = home();
        return h == null ? null : h.resolve("tshark/share/wireshark");
    }

    /** The command that runs the bundled tshark: its own loader with its own libraries, as bin/tshark does, without a shell. */
    static List<String> command(Path home) {
        List<String> cmd = new ArrayList<>();
        cmd.add(home.resolve(LOADER).toString());
        cmd.add("--library-path");
        cmd.add(home.resolve("tshark/lib").toString());
        cmd.add(home.resolve("tshark/bin/tshark.real").toString());
        return cmd;
    }

    /** {@code cmd} with the bundled tshark's name replaced by the command that runs it; other commands as they are. */
    static List<String> resolve(List<String> cmd) {
        Path p = path();
        if (p == null || cmd.isEmpty() || !cmd.get(0).equals(p.toString())) return cmd;
        List<String> out = command(home);
        out.addAll(cmd.subList(1, cmd.size()));
        return out;
    }

    private static Path home() {
        if (tried) return home;
        synchronized (BundledTShark.class) {
            if (!tried) {
                try { home = find(); } catch (RuntimeException e) { LOG.log(Level.WARNING, "The bundled tshark could not be unpacked; tshark from PATH is used", e); }
                if (home == null) LOG.warning("The bundled tshark is not used; tshark from PATH or PCAP_ANALYZER_TSHARK is used");
                tried = true;
            }
        }
        return home;
    }

    /** Folders to unpack into, in order: the work folder, then the server's and the system's temp folders. */
    private static Set<Path> places() {
        Set<Path> out = new LinkedHashSet<>();
        out.add(Settings.workdir().resolve(".runtime"));
        String base = System.getProperty("catalina.base");
        if (base != null && !base.isBlank()) out.add(Path.of(base, "temp", "pcap-analyzer-runtime"));
        out.add(Path.of(System.getProperty("java.io.tmpdir"), "pcap-analyzer-runtime"));
        out.add(Path.of("/dev/shm", "pcap-analyzer-runtime"));
        return out;
    }

    private static Path find() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT), arch = System.getProperty("os.arch", "");
        if (!os.contains("linux") || !(arch.equals("amd64") || arch.equals("x86_64"))) return null;
        java.net.URL url = BundledTShark.class.getResource(ARCHIVE);
        if (url == null) return null;
        long size;
        try { size = url.openConnection().getContentLengthLong(); } catch (IOException e) { throw new java.io.UncheckedIOException(e); }
        for (Path place : places()) {
            // one folder per archive, so a new WAR with another tshark unpacks next to the old one
            Path dir = place.toAbsolutePath().resolve("tshark-" + Long.toString(size, 36));
            try {
                if (!(Files.exists(dir.resolve(".complete")) && runs(dir))) {
                    unpack(url, dir);
                    if (!runs(dir)) { LOG.warning("The bundled tshark cannot run from " + place + " (mounted noexec?); trying the next folder"); continue; }
                }
                LOG.info("Bundled tshark ready in " + dir);
                return dir;
            } catch (IOException | RuntimeException e) {
                LOG.log(Level.WARNING, "The bundled tshark could not be unpacked into " + place + "; trying the next folder", e);
            }
        }
        return null;
    }

    /** Whether tshark starts from this folder. */
    private static boolean runs(Path dir) {
        try {
            List<String> cmd = command(dir);
            cmd.add("--version");
            ProcessBuilder b = new ProcessBuilder(cmd).redirectErrorStream(true);
            b.environment().put("WIRESHARK_DATA_DIR", dir.resolve("tshark/share/wireshark").toString());
            Process p = b.start();
            String out = new String(p.getInputStream().readNBytes(4000), StandardCharsets.UTF_8);
            if (!p.waitFor(60, TimeUnit.SECONDS)) { p.destroyForcibly(); return false; }
            return p.exitValue() == 0 && out.contains("TShark");
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static void unpack(java.net.URL url, Path dir) throws IOException {
        Files.createDirectories(dir.getParent());
        Path tmp = Files.createTempDirectory(dir.getParent(), "unpack-");
        try {
            try (InputStream in = new GZIPInputStream(url.openStream(), 1 << 16)) { Tar.extract(in, tmp); }
            Files.createFile(tmp.resolve(".complete"));
            if (Files.exists(dir, LinkOption.NOFOLLOW_LINKS) && !Files.exists(dir.resolve(".complete"))) delete(dir);  // an unfinished copy
            try {
                Files.move(tmp, dir, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                if (!Files.exists(dir.resolve(".complete"))) throw e;  // else another node of a shared work folder was first
            }
        } finally {
            if (Files.exists(tmp, LinkOption.NOFOLLOW_LINKS)) delete(tmp);
        }
    }

    private static void delete(Path p) throws IOException {
        try (var walk = Files.walk(p)) { walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
    }

    /** A reader of the tar archives GNU tar writes: files, folders and symbolic links, with long names, kept inside one folder. */
    static final class Tar {
        private Tar() {}

        static void extract(InputStream in, Path target) throws IOException {
            Path root = target.toAbsolutePath().normalize();
            byte[] h = new byte[512];
            String longName = null, longLink = null;
            List<Path[]> links = new ArrayList<>();
            while (true) {
                if (in.readNBytes(h, 0, 512) < 512) throw new IOException("archive is cut short");
                if (allZero(h)) break;
                String name = longName != null ? longName : str(h, 0, 100);
                String prefix = str(h, 345, 155);
                if (longName == null && !prefix.isEmpty()) name = prefix + "/" + name;
                String link = longLink != null ? longLink : str(h, 157, 100);
                longName = null;
                longLink = null;
                long size = octal(h, 124, 12);
                int mode = (int) octal(h, 100, 8);
                char type = (char) (h[156] == 0 ? '0' : h[156]);
                if (type == 'L' || type == 'K') {
                    String v = new String(in.readNBytes((int) size), StandardCharsets.UTF_8);
                    skip(in, pad(size));
                    v = v.indexOf('\0') >= 0 ? v.substring(0, v.indexOf('\0')) : v;
                    if (type == 'L') longName = v; else longLink = v;
                    continue;
                }
                if (type == 'x' || type == 'g') {
                    String pax = new String(in.readNBytes((int) size), StandardCharsets.UTF_8);
                    skip(in, pad(size));
                    for (String rec : pax.split("\n")) {
                        int sp = rec.indexOf(' '), eq = rec.indexOf('=');
                        if (type != 'x' || sp < 0 || eq < sp) continue;
                        String k = rec.substring(sp + 1, eq), v = rec.substring(eq + 1);
                        if (k.equals("path")) longName = v;
                        if (k.equals("linkpath")) longLink = v;
                    }
                    continue;
                }
                Path out = root.resolve(name).normalize();
                if (!out.startsWith(root) || (out.equals(root) && type != '5')) throw new IOException("archive entry outside the folder: " + name);
                switch (type) {
                    case '5' -> Files.createDirectories(out);
                    case '0', '7' -> {
                        Files.createDirectories(out.getParent());
                        try (var os = Files.newOutputStream(out)) { copy(in, os, size); }
                        skip(in, pad(size));
                        Files.setPosixFilePermissions(out, perms(mode));
                    }
                    case '2' -> {
                        Path to = Path.of(link);
                        if (to.isAbsolute() || !out.getParent().resolve(to).normalize().startsWith(root)) throw new IOException("link outside the folder: " + name);
                        links.add(new Path[] {out, to});
                        skip(in, size + pad(size));
                    }
                    default -> skip(in, size + pad(size));  // hard links, devices and fifos: the bundle has none
                }
            }
            // links last, so none can point a later file outside the folder
            for (Path[] l : links) {
                Files.createDirectories(l[0].getParent());
                Files.deleteIfExists(l[0]);
                Files.createSymbolicLink(l[0], l[1]);
            }
        }

        private static boolean allZero(byte[] b) {
            for (byte x : b) if (x != 0) return false;
            return true;
        }

        private static String str(byte[] b, int off, int len) {
            int end = off;
            while (end < off + len && b[end] != 0) end++;
            return new String(b, off, end - off, StandardCharsets.UTF_8);
        }

        private static long octal(byte[] b, int off, int len) {
            if ((b[off] & 0x80) != 0) {  // GNU base-256 for large numbers
                long v = 0;
                for (int i = off + 1; i < off + len; i++) v = (v << 8) | (b[i] & 0xff);
                return v;
            }
            String s = str(b, off, len).trim();
            return s.isEmpty() ? 0 : Long.parseLong(s, 8);
        }

        private static long pad(long size) { return (512 - size % 512) % 512; }

        private static void copy(InputStream in, java.io.OutputStream out, long size) throws IOException {
            byte[] buf = new byte[1 << 16];
            while (size > 0) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, size));
                if (n < 0) throw new IOException("archive is cut short");
                out.write(buf, 0, n);
                size -= n;
            }
        }

        private static void skip(InputStream in, long n) throws IOException {
            while (n > 0) {
                long s = in.skip(n);
                if (s <= 0) { if (in.read() < 0) throw new IOException("archive is cut short"); s = 1; }
                n -= s;
            }
        }

        /** Read and write for the owner, read for others, and run for all when the archive says so; nothing is writable by others. */
        private static Set<PosixFilePermission> perms(int mode) {
            Set<PosixFilePermission> p = EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.GROUP_READ, PosixFilePermission.OTHERS_READ);
            if ((mode & 0100) != 0) p.addAll(EnumSet.of(PosixFilePermission.OWNER_EXECUTE, PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_EXECUTE));
            return p;
        }
    }
}

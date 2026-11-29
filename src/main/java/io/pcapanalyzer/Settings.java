package io.pcapanalyzer;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Settings come from environment variables, like the Python version. */
public final class Settings {
    public static final long MAX_UPLOAD = 1L << 30;
    private Settings() {}

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    /** Random bytes as lowercase hex: ids of analyses, tokens and saved filters. */
    static String randomHex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return java.util.HexFormat.of().formatHex(b);
    }

    private static volatile Path workdir;

    /**
     * PCAP_ANALYZER_WORKDIR when set, else a data folder next to the server that runs the app: Tomcat's instance folder, or the folder
     * the JVM was started in. When the app may not write there, as in a container whose Tomcat folder belongs to root, the user's home
     * folder is used, and last the temp folder.
     */
    public static Path workdir() {
        String v = System.getenv("PCAP_ANALYZER_WORKDIR");
        if (v != null && !v.isBlank()) return Path.of(v);
        Path w = workdir;
        if (w != null) return w;
        synchronized (Settings.class) {
            if (workdir != null) return workdir;
            String base = System.getProperty("catalina.base");
            List<Path> places = List.of(Path.of(base != null && !base.isBlank() ? base : System.getProperty("user.dir"), "data"),
                    Path.of(System.getProperty("user.home", "/nonexistent"), ".pcap-analyzer"), Path.of(System.getProperty("java.io.tmpdir"), "pcap-analyzer-data"));
            for (Path p : places) {
                if (writable(p)) {
                    if (p != places.get(0)) java.util.logging.Logger.getLogger(Settings.class.getName()).warning("The app may not write " + places.get(0) + ", so its data is kept in " + p
                            + ". Set PCAP_ANALYZER_WORKDIR to a lasting folder, such as a mounted volume.");
                    return workdir = p;
                }
            }
            return workdir = places.get(0);  // nothing writable: the first, so the errors name the expected place
        }
    }

    private static boolean writable(Path p) {
        try {
            Files.createDirectories(p);
            return Files.isDirectory(p) && Files.isWritable(p);
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
    }

    /** /tmp, where a system tshark under AppArmor may read; the JVM's temp folder when /tmp cannot be written, as with a read-only root. */
    public static Path tmp() {
        Path t = Path.of("/tmp");
        return Files.isDirectory(t) && Files.isWritable(t) ? t : Path.of(System.getProperty("java.io.tmpdir"));
    }

    /** tshark: PCAP_ANALYZER_TSHARK when set, else the copy bundled in the WAR (Linux x86_64), else tshark from PATH. */
    public static String tshark() {
        String v = System.getenv("PCAP_ANALYZER_TSHARK");
        if (v != null && !v.isBlank()) return v;
        Path bundled = BundledTShark.path();
        return bundled != null ? bundled.toString() : "tshark";
    }

    /** Environment for a tshark run: the bundled copy reads its dissector data from its own share folder, unless WIRESHARK_DATA_DIR is set. */
    public static void tsharkEnv(java.util.Map<String, String> env, String binary) {
        Path data = BundledTShark.dataDir();
        if (data != null && binary.equals(String.valueOf(BundledTShark.path())) && System.getenv("WIRESHARK_DATA_DIR") == null) env.put("WIRESHARK_DATA_DIR", data.toString());
    }

    public static String adminUser() {
        String v = System.getenv("PCAP_ANALYZER_ADMIN_USER");
        return v != null && !v.isBlank() ? v : "admin";
    }

    /** Plain admin password. Empty means no one can sign in. */
    public static String adminPassword() {
        String v = System.getenv("PCAP_ANALYZER_ADMIN_PASSWORD");
        return v == null ? "" : v;
    }

    /** The capture stays on disk so packets, graphs and followed streams can be read again. Set PCAP_ANALYZER_KEEP_CAPTURE=0 to delete it after the analysis. */
    public static boolean keepCapture() { return !"0".equals(System.getenv("PCAP_ANALYZER_KEEP_CAPTURE")); }

    public static int ttlDays() {
        try { return Math.max(1, Integer.parseInt(System.getenv("PCAP_ANALYZER_TTL_DAYS"))); } catch (RuntimeException e) { return 7; }
    }

    public static long timeoutSeconds() {
        try { return Long.parseLong(System.getenv("PCAP_ANALYZER_TIMEOUT_S")); } catch (RuntimeException e) { return 900; }
    }
}

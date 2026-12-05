package io.pcapanalyzer;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Settings come from environment variables, like the Python version. The ones in EDITABLE can also be set online on Settings → Application
 * settings: they are kept in $CATALINA_BASE/conf/pcap-analyzer/settings.properties (another file with PCAP_ANALYZER_SETTINGS) and win over
 * the environment. The file is read again whenever it changes, so a change on the page or in the file by hand takes effect without a restart.
 * The data folder, the setup admin and the secrets stay in the environment only: the encryption and the portal depend on them.
 */
public final class Settings {
    public static final long MAX_UPLOAD = 1L << 30;
    private Settings() {}

    /** The settings that can be changed online, in the order the page shows them. */
    public static final List<String> EDITABLE = List.of("PCAP_ANALYZER_TTL_DAYS", "PCAP_ANALYZER_TIMEOUT_S", "PCAP_ANALYZER_KEEP_CAPTURE", "PCAP_ANALYZER_TSHARK",
            "PCAP_ANALYZER_OPENCODE", "PCAP_ANALYZER_GEOIP_DIR", "PCAP_ANALYZER_HEALTH_PATHS", "PCAP_ANALYZER_CLIENT_IP_HEADER", "PCAP_ANALYZER_REQUEST_ID_HEADER",
            "PCAP_ANALYZER_AUDIT_STDOUT");
    /** Settings shown on the page but set only in the environment. */
    public static final List<String> FIXED = List.of("PCAP_ANALYZER_WORKDIR", "PCAP_ANALYZER_ADMIN_USER");

    private static final Object LOCK = new Object();
    private static Properties cached = new Properties();
    private static Path cachedPath;
    private static long cachedStamp = Long.MIN_VALUE, checked;

    /** The settings file; it does not depend on any setting it holds. */
    public static Path file() {
        String v = startup("PCAP_ANALYZER_SETTINGS");
        if (v != null) return Path.of(v).toAbsolutePath().normalize();
        String base = System.getProperty("catalina.base", System.getProperty("user.dir"));
        return Path.of(base, "conf", "pcap-analyzer", "settings.properties");
    }

    /** The environment variable, or the system property of the same name in lower case with dots (pcap.analyzer.ttl.days), as set at start. */
    static String startup(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) v = System.getProperty(name.toLowerCase(Locale.ROOT).replace('_', '.'));
        return v == null || v.isBlank() ? null : v.trim();
    }

    /** The value saved online, or null. */
    public static String saved(String name) {
        if (!EDITABLE.contains(name)) return null;
        String v = props().getProperty(name);
        return v == null || v.isBlank() ? null : v.trim();
    }

    /** The value in effect: saved online, then the environment, else null. */
    public static String get(String name) {
        String v = saved(name);
        return v != null ? v : startup(name);
    }

    /** Where the value in effect comes from: "file", "env" or "default". */
    public static String source(String name) {
        if (saved(name) != null) return "file";
        return startup(name) != null ? "env" : "default";
    }

    /** The file as it is now; read again at most once a second, and only when it has changed. */
    private static Properties props() {
        synchronized (LOCK) {
            long now = System.currentTimeMillis();
            Path p = file();
            if (now - checked < 1000 && p.equals(cachedPath)) return cached;
            checked = now;
            long stamp;
            try { stamp = Files.getLastModifiedTime(p).toMillis() ^ Files.size(p); } catch (IOException e) { stamp = -1; }
            if (stamp != cachedStamp || !p.equals(cachedPath)) {
                Properties np = new Properties();
                if (stamp != -1) {
                    try (Reader r = Files.newBufferedReader(p, StandardCharsets.UTF_8)) { np.load(r); } catch (IOException e) { /* unreadable: as if empty */ }
                }
                cached = np; cachedPath = p; cachedStamp = stamp;
            }
            return cached;
        }
    }

    /** A value the page refuses: the message is a text to translate, with {name} the setting. */
    public static final class Bad extends Exception {
        public final String name;
        public final Object[] more;
        Bad(String name, String message, Object... more) { super(message); this.name = name; this.more = more; }
    }

    /** Checks and saves the given values; an empty value removes the setting, so the environment or the default applies again. Returns the names changed. */
    public static List<String> save(Map<String, String> values) throws Bad, IOException {
        synchronized (LOCK) {
            Properties np = new Properties();
            np.putAll(props());
            List<String> changed = new java.util.ArrayList<>();
            for (String k : EDITABLE) {
                if (!values.containsKey(k)) continue;
                String v = values.get(k) == null ? "" : values.get(k).strip();
                String old = np.getProperty(k, "");
                if (v.isEmpty()) np.remove(k);
                else { check(k, v); np.setProperty(k, v); }
                if (!v.equals(old)) changed.add(k);
            }
            if (changed.isEmpty()) return changed;
            Path p = file();
            Files.createDirectories(p.getParent());
            Path tmp = p.resolveSibling(".settings.properties.tmp");
            try (Writer w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                np.store(w, " pcap-analyzer settings: changed on Settings > Application settings or by hand; read again on change, no restart needed");
            }
            Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            checked = 0; cachedStamp = Long.MIN_VALUE;
            return changed;
        }
    }

    private static void check(String k, String v) throws Bad {
        switch (k) {
            case "PCAP_ANALYZER_TTL_DAYS" -> number(k, v, 1, 3650);
            case "PCAP_ANALYZER_TIMEOUT_S" -> number(k, v, 0, 86400);
            case "PCAP_ANALYZER_KEEP_CAPTURE", "PCAP_ANALYZER_AUDIT_STDOUT" -> { if (!v.equals("0") && !v.equals("1")) throw new Bad(k, "{name} must be 0 or 1."); }
            case "PCAP_ANALYZER_TSHARK", "PCAP_ANALYZER_OPENCODE" -> { Path f = absolute(k, v); if (!Files.isRegularFile(f) || !Files.isExecutable(f)) throw new Bad(k, "{name}: no program the app may run is there."); }
            case "PCAP_ANALYZER_GEOIP_DIR" -> { if (!Files.isDirectory(absolute(k, v))) throw new Bad(k, "{name}: the folder does not exist."); }
            case "PCAP_ANALYZER_HEALTH_PATHS" -> { for (String s : v.split(",")) if (!s.isBlank() && !s.strip().matches("/[^\\s]*")) throw new Bad(k, "{name}: each path must start with /."); }
            case "PCAP_ANALYZER_CLIENT_IP_HEADER" -> { for (String s : v.split(",")) if (!s.strip().matches("[A-Za-z0-9-]+")) throw new Bad(k, "{name}: header names, separated by commas."); }
            case "PCAP_ANALYZER_REQUEST_ID_HEADER" -> { if (!v.matches("[A-Za-z0-9-]+")) throw new Bad(k, "{name}: one header name."); }
            default -> throw new Bad(k, "{name} cannot be changed here.");
        }
    }

    private static Path absolute(String k, String v) throws Bad {
        try {
            Path p = Path.of(v);
            if (!p.isAbsolute()) throw new Bad(k, "{name}: give the full path, starting with /.");
            return p.normalize();
        } catch (InvalidPathException e) {
            throw new Bad(k, "{name}: the path is not valid.");
        }
    }

    private static void number(String k, String v, int min, int max) throws Bad {
        int n;
        try { n = Integer.parseInt(v); } catch (NumberFormatException e) { throw new Bad(k, "{name} must be a whole number."); }
        if (n < min || n > max) throw new Bad(k, "{name} must be between {min} and {max}.", "min", min, "max", max);
    }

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
        String v = get("PCAP_ANALYZER_TSHARK");
        if (v != null) return v;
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
    public static boolean keepCapture() { return !"0".equals(get("PCAP_ANALYZER_KEEP_CAPTURE")); }

    public static int ttlDays() {
        try { return Math.max(1, Integer.parseInt(get("PCAP_ANALYZER_TTL_DAYS"))); } catch (RuntimeException e) { return 7; }
    }

    public static long timeoutSeconds() {
        try { return Long.parseLong(get("PCAP_ANALYZER_TIMEOUT_S")); } catch (RuntimeException e) { return 900; }
    }
}

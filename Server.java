import com.sun.net.httpserver.*;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** MR KIMZ INTERNET: client login API + static site server. Java 17+, no external libraries. */
public class Server {
    record User(String email, String name, String salt, String hash, String plan) {}

    static final Map<String, User> users = new ConcurrentHashMap<>();
    static final Map<String, String> sessions = new ConcurrentHashMap<>();
    static final Map<String, long[]> fails = new ConcurrentHashMap<>();
    static final Path DB = Paths.get("data", "users.tsv");
    static final Path PUB = Paths.get("public").toAbsolutePath().normalize();
    static final SecureRandom RNG = new SecureRandom();
    static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    static final Set<String> PLANS = Set.of("1 hour", "3 hours", "5 hours", "8 hours", "12 hours",
            "18 hours", "1 day", "2 days", "7 days", "1 month");

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        load();
        HttpServer s = HttpServer.create(new InetSocketAddress(port), 0);
        s.createContext("/api/", Server::api);
        s.createContext("/", Server::stat);
        s.setExecutor(Executors.newFixedThreadPool(8));
        s.start();
        System.out.println("MR KIMZ INTERNET running at http://localhost:" + port);
    }

    // ---------- storage ----------
    static void load() throws IOException {
        Files.createDirectories(DB.getParent());
        if (!Files.exists(DB)) return;
        for (String l : Files.readAllLines(DB)) {
            String[] p = l.split("\t", -1);
            if (p.length == 5) users.put(p[0], new User(p[0], p[1], p[2], p[3], p[4]));
        }
    }

    static synchronized void save() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (User u : users.values())
            sb.append(String.join("\t", u.email(), u.name(), u.salt(), u.hash(), u.plan())).append('\n');
        Path tmp = DB.resolveSibling("users.tmp");
        Files.writeString(tmp, sb.toString());
        Files.move(tmp, DB, StandardCopyOption.REPLACE_EXISTING);
    }

    static String hash(String pw, String saltB64) throws Exception {
        byte[] salt = Base64.getDecoder().decode(saltB64);
        var f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return Base64.getEncoder().encodeToString(f.generateSecret(new PBEKeySpec(pw.toCharArray(), salt, 120_000, 256)).getEncoded());
    }

    // ---------- API ----------
    static void api(HttpExchange x) throws IOException {
        try {
            String path = x.getRequestURI().getPath(), m = x.getRequestMethod();
            if (m.equals("POST")) {
                String ct = x.getRequestHeaders().getFirst("Content-Type");
                if (ct == null || !ct.startsWith("application/json")) { send(x, 415, err("JSON only")); return; }
            }
            String body = m.equals("POST") ? new String(x.getRequestBody().readNBytes(10_000), StandardCharsets.UTF_8) : "";
            switch (m + " " + path) {
                case "POST /api/register" -> register(x, body);
                case "POST /api/login" -> login(x, body);
                case "POST /api/logout" -> {
                    String t = token(x);
                    if (t != null) sessions.remove(t);
                    x.getResponseHeaders().add("Set-Cookie", "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
                    send(x, 200, "{\"ok\":true}");
                }
                case "GET /api/me" -> {
                    User u = current(x);
                    send(x, 200, u == null ? "{\"user\":null}" : userJson(u));
                }
                case "POST /api/plan" -> {
                    User u = current(x);
                    if (u == null) { send(x, 401, err("Not signed in")); return; }
                    String plan = field(body, "plan");
                    if (!PLANS.contains(plan)) { send(x, 400, err("Unknown plan")); return; }
                    User n = new User(u.email(), u.name(), u.salt(), u.hash(), plan);
                    users.put(n.email(), n);
                    save();
                    send(x, 200, userJson(n));
                }
                default -> send(x, 404, err("Not found"));
            }
        } catch (Exception e) {
            e.printStackTrace();
            send(x, 500, err("Server error"));
        }
    }

    static void register(HttpExchange x, String b) throws Exception {
        String name = clean(field(b, "name"), 60), email = clean(field(b, "email"), 120).toLowerCase(), pw = field(b, "password");
        if (name.isEmpty()) { send(x, 400, err("Please enter your name.")); return; }
        if (!EMAIL.matcher(email).matches()) { send(x, 400, err("Please enter a valid email.")); return; }
        if (pw.length() < 8 || pw.length() > 100) { send(x, 400, err("Password must be 8 to 100 characters.")); return; }
        byte[] s = new byte[16];
        RNG.nextBytes(s);
        String salt = Base64.getEncoder().encodeToString(s);
        User u = new User(email, name, salt, hash(pw, salt), "");
        synchronized (Server.class) {
            if (users.putIfAbsent(email, u) != null) { send(x, 409, err("That email already has an account. Try signing in.")); return; }
            save();
        }
        startSession(x, email);
        send(x, 201, userJson(u));
    }

    static void login(HttpExchange x, String b) throws Exception {
        String ip = x.getRemoteAddress().getAddress().getHostAddress();
        long now = System.currentTimeMillis();
        long[] f = fails.compute(ip, (k, v) -> v == null || now - v[1] > 600_000 ? new long[]{0, now} : v);
        if (f[0] >= 5) { send(x, 429, err("Too many attempts. Please wait 10 minutes.")); return; }
        User u = users.get(clean(field(b, "email"), 120).toLowerCase());
        String pw = field(b, "password");
        boolean ok = u != null && MessageDigest.isEqual(hash(pw, u.salt()).getBytes(), u.hash().getBytes());
        if (!ok) { f[0]++; send(x, 401, err("Wrong email or password.")); return; }
        fails.remove(ip);
        startSession(x, u.email());
        send(x, 200, userJson(u));
    }

    static void startSession(HttpExchange x, String email) {
        byte[] t = new byte[32];
        RNG.nextBytes(t);
        String tok = Base64.getUrlEncoder().withoutPadding().encodeToString(t);
        sessions.put(tok, email);
        x.getResponseHeaders().add("Set-Cookie", "sid=" + tok + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800");
    }

    static String token(HttpExchange x) {
        String c = x.getRequestHeaders().getFirst("Cookie");
        if (c == null) return null;
        for (String p : c.split(";\\s*")) if (p.startsWith("sid=")) return p.substring(4);
        return null;
    }

    static User current(HttpExchange x) {
        String t = token(x), e = t == null ? null : sessions.get(t);
        return e == null ? null : users.get(e);
    }

    // ---------- static files ----------
    static void stat(HttpExchange x) throws IOException {
        if (!x.getRequestMethod().equals("GET")) { send(x, 405, err("Method not allowed")); return; }
        String p = x.getRequestURI().getPath();
        if (p.equals("/")) p = "/index.html";
        Path f = PUB.resolve(p.substring(1)).normalize();
        if (!f.startsWith(PUB) || !Files.isRegularFile(f)) { send(x, 404, err("Not found")); return; }
        String n = f.getFileName().toString();
        String type = n.endsWith(".html") ? "text/html; charset=utf-8" : n.endsWith(".css") ? "text/css"
                : n.endsWith(".js") ? "text/javascript" : n.endsWith(".svg") ? "image/svg+xml"
                : n.endsWith(".png") ? "image/png" : n.endsWith(".ico") ? "image/x-icon" : "application/octet-stream";
        byte[] data = Files.readAllBytes(f);
        x.getResponseHeaders().add("Content-Type", type);
        x.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
        x.sendResponseHeaders(200, data.length);
        try (OutputStream o = x.getResponseBody()) { o.write(data); }
    }

    // ---------- helpers ----------
    static void send(HttpExchange x, int code, String json) throws IOException {
        byte[] d = json.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");
        x.getResponseHeaders().add("Cache-Control", "no-store");
        x.sendResponseHeaders(code, d.length);
        try (OutputStream o = x.getResponseBody()) { o.write(d); }
    }

    static String err(String m) { return "{\"error\":" + q(m) + "}"; }

    static String userJson(User u) {
        return "{\"user\":{\"name\":" + q(u.name()) + ",\"email\":" + q(u.email()) + ",\"plan\":" + q(u.plan()) + "}}";
    }

    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 32) b.append(' ');
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static String clean(String s, int max) {
        s = s.replaceAll("[\\t\\r\\n]", " ").trim();
        return s.length() > max ? s.substring(0, max) : s;
    }

    static String field(String json, String key) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(json);
        if (!m.find()) return "";
        return m.group(1).replaceAll("\\\\n", "\n").replaceAll("\\\\(.)", "$1");
    }
}

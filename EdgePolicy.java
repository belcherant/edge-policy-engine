import java.util.HashMap;
import java.util.Map;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    // Per-IP token bucket limiter. 
    // Looks up "ip", create new if missing, refills based on elapsed time, and consumes 1 token if available.
    public boolean allowRateLimit(String ip, long nowMs) {
        // set b
        TokenBucket b = buckets.get(ip);
        if (b == null) {
            b = new TokenBucket(bucketCapacity, nowMs);
            buckets.put(ip, b);
        } else {
            // timer
            double elapsedSec = Math.max(0.0, (nowMs - b.lastMs) / 1000.0);
            b.tokens = Math.min((double) bucketCapacity, b.tokens + elapsedSec * refillPerSec);
            b.lastMs = nowMs;
        }
        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }
        return false;
    }

    // BOLA and Ownership Authentication
    // Identity first, route shape second, ownership third fails closed.
    public String checkAuthAndBola(String token, String path) {
        if (token == null || token.equals("-")) {
            return "UNAUTHENTICATED";
        }
        // info is null, return unauthenticated
        TokenInfo info = tokens.get(token);
        if (info == null) {
            return "UNAUTHENTICATED";
        }
        // path is null or does not start with /, return "unknown_route"
        if (path == null || !path.startsWith("/")) {
            return "UNKNOWN_ROUTE";
        }
        String[] segs = path.substring(1).split("/", -1);
        if (segs.length < 2 || segs[1].isEmpty()
                || !(segs[0].equals("users") || segs[0].equals("orders"))) {
            return "UNKNOWN_ROUTE";
        }
        if ("admin".equals(info.role) || info.userId.equals(segs[1])) {
            return "OK";
        }
        return "BOLA_FORBIDDEN";
    }

    // Positive allowlist
    // Anything not exactly recognized is rejected, accepted if body is null, empty, -
    public boolean validateSchema(String method, String path, String body) {
        if (method == null) {
            return false;
        }
        // if get
        if (method.equals("GET")) {
            return body == null || body.isEmpty() || body.equals("-");
        }
        // if post
        if (method.equals("POST") && path != null && path.startsWith("/orders/")) {
            if (body == null || body.isEmpty() || body.equals("-")) {
                return false;
            }
            String item = null;
            String amount = null;
            java.util.Set<String> seen = new java.util.HashSet<>();
            // for loop
            for (String pair : body.split(";", -1)) {
                int eq = pair.indexOf('=');
                if (eq <= 0 || eq >= pair.length() - 1) {
                    return false;
                }
                String key = pair.substring(0, eq);
                String value = pair.substring(eq + 1);
                if (!key.equals("item") && !key.equals("amount")) {
                    return false;
                }
                if (!seen.add(key)) {
                    return false;
                }
                if (key.equals("item")) {
                    item = value;
                } else {
                    amount = value;
                }
            }
            // if itemm / amount is null, return false
            if (item == null || amount == null) {
                return false;
            }
            if (item.length() < 1 || item.length() > 32) {
                return false;
            }
            // if amount length is less than 1 or greater than 5, return false
            for (int i = 0; i < item.length(); i++) {
                char c = item.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_' || c == '-';
                if (!ok) {
                    return false;
                }
            }
            for (int i = 0; i < amount.length(); i++) {
                char c = amount.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            try {
                int amt = Integer.parseInt(amount);
                return amt >= 1 && amt <= 10000;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    // Evaluate full defense in depthy pipeline
    // Rate limit -> auth/BOLA -> schema -> allow.
    public Main.Decision evaluate(Main.Request req) {
        if (!allowRateLimit(req.ip, req.timestampMs)) {
            return new Main.Decision(false, 429, "RATE_LIMIT", "-");
        }
        // auth string
        String auth = checkAuthAndBola(req.token, req.path);
        // if equals unauthenticated, return 401
        if (auth.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, "UNAUTHENTICATED", "-");
        }
        // not equal okay, return 403
        if (!auth.equals("OK")) {
            return new Main.Decision(false, 403, auth, "-");
        }
        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");
        }
        return new Main.Decision(true, 200, "OK", tokens.get(req.token).userId);
    }
}

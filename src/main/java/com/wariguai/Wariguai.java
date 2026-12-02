package com.wariguai;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Bibliothèque officielle Wariguai pour Java 11+ et Kotlin (Spring Boot, Quarkus, Ktor…).
 * Zéro dépendance externe.
 * Documentation : https://developpeur.wariguai.com/docs#sdk
 *
 * Exemple Payin (encaissement) :
 *   Wariguai client = new Wariguai(System.getenv("WARIGUAI_SECRET_KEY"));
 *   String json = client.createPayment(5000, "CMD-1001", "https://monsite.bf/merci", null);
 *
 * Exemple Payout (retrait / versement sortant) :
 *   String payout = client.createPayout("ORANGE_MONEY", "76123456", 25000, "VERSEMENT-01");
 *
 * Vérification webhook :
 *   Wariguai.verifyWebhook(rawBody, signatureHeader, System.getenv("WARIGUAI_WEBHOOK_SECRET"));
 */
public class Wariguai {
    public static final String VERSION = "1.3.0";
    public static final String DEFAULT_BASE_URL = "https://api.wariguai.com/api/v1";

    private final String secretKey;
    private final String baseUrl;
    private final HttpClient http;
    private final Duration timeout;
    public final String mode;

    public static class WariguaiException extends RuntimeException {
        public final int status;
        public final String code;
        public final String raw;

        public WariguaiException(String message, int status, String code, String raw) {
            super(message);
            this.status = status;
            this.code = code;
            this.raw = raw;
        }
    }

    public Wariguai(String secretKey) {
        this(secretKey, DEFAULT_BASE_URL, Duration.ofSeconds(20));
    }

    public Wariguai(String secretKey, String baseUrl, Duration timeout) {
        if (secretKey == null || !secretKey.matches("^sk_(test|live)_[0-9A-Za-z]{32}$")) {
            throw new IllegalArgumentException("Clé secrète Wariguai invalide : utilise sk_test_… ou sk_live_…");
        }
        this.secretKey = secretKey;
        this.mode = secretKey.startsWith("sk_live_") ? "live" : "test";
        this.baseUrl = (baseUrl == null ? DEFAULT_BASE_URL : baseUrl).replaceAll("/+$", "");
        this.timeout = timeout == null ? Duration.ofSeconds(20) : timeout;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    // ───── Payin (Paiements entrants) ─────

    public String createPayment(Map<String, Object> params) {
        return createPayment(params, null);
    }

    public String createPayment(Map<String, Object> params, String idempotencyKey) {
        return request("POST", "/payments", toJson(params), idempotencyKey);
    }

    public String createPayment(long amount, String reference, String returnUrl, String description) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("amount", amount);
        if (reference != null) map.put("reference", reference);
        if (returnUrl != null) map.put("return_url", returnUrl);
        if (description != null) map.put("description", description);
        return createPayment(map, null);
    }

    public String getPayment(String paymentId) {
        return request("GET", "/payments/" + enc(paymentId), null, null);
    }

    public String listPayments(Map<String, String> query) {
        return request("GET", "/payments" + qs(query), null, null);
    }

    public String cancelPayment(String paymentId) {
        return request("POST", "/payments/" + enc(paymentId) + "/cancel", "{}", null);
    }

    public String simulatePayment(String paymentId, String outcome) {
        return request("POST", "/payments/" + enc(paymentId) + "/simulate", toJson(Map.of("outcome", outcome)), null);
    }

    public boolean isPaid(String paymentId) {
        String body = getPayment(paymentId);
        return body.contains("\"status\":\"succeeded\"") || body.contains("\"status\": \"succeeded\"");
    }

    // ───── Payout (Retraits / Versements sortants) ─────

    public String createPayout(Map<String, Object> params, String idempotencyKey) {
        return request("POST", "/payouts", toJson(params), idempotencyKey);
    }

    public String createPayout(String channel, String number, long amount, String reference) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("channel", channel);
        map.put("number", number);
        map.put("amount", amount);
        if (reference != null) map.put("reference", reference);
        return createPayout(map, null);
    }

    public String getPayout(String payoutId) {
        return request("GET", "/payouts/" + enc(payoutId), null, null);
    }

    public String listPayouts(Map<String, String> query) {
        return request("GET", "/payouts" + qs(query), null, null);
    }

    // ───── Liens de paiement ─────

    public String createLink(Map<String, Object> params) {
        return request("POST", "/links", toJson(params), null);
    }

    public String getLink(String linkId) {
        return request("GET", "/links/" + enc(linkId), null, null);
    }

    public String listLinks(Map<String, String> query) {
        return request("GET", "/links" + qs(query), null, null);
    }

    // ───── API SMS (numéro au format international +indicatif obligatoire) ─────

    public String sendSms(String to, String message, String channel, String reference) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("to", to);
        map.put("message", message);
        if (channel != null) map.put("channel", channel);
        if (reference != null) map.put("reference", reference);
        return request("POST", "/sms", toJson(map), null);
    }

    public String getSms(String smsId) {
        return request("GET", "/sms/" + enc(smsId), null, null);
    }

    public String getSmsBalance() {
        return request("GET", "/sms/balance", null, null);
    }

    // ───── Solde & Moyens de paiement ─────

    public String getBalance() {
        return request("GET", "/balance", null, null);
    }

    public String getChannels() {
        return request("GET", "/channels", null, null);
    }

    // ───── Vérification de signature Webhook (HMAC-SHA256) ─────

    public static void verifyWebhook(String rawPayload, String signatureHeader, String secret) {
        verifyWebhook(rawPayload, signatureHeader, secret, 300);
    }

    public static void verifyWebhook(String rawPayload, String signatureHeader, String secret, long toleranceSeconds) {
        if (secret == null || secret.isEmpty()) {
            throw new WariguaiException("Secret du webhook manquant (whsec_…)", 0, "missing_secret", null);
        }
        Map<String, String> parts = new HashMap<>();
        if (signatureHeader != null) {
            for (String item : signatureHeader.split(",")) {
                int idx = item.indexOf('=');
                if (idx > 0) parts.put(item.substring(0, idx).trim(), item.substring(idx + 1).trim());
            }
        }
        long timestamp;
        try {
            timestamp = Long.parseLong(parts.getOrDefault("t", "0"));
        } catch (NumberFormatException e) {
            timestamp = 0;
        }
        String given = parts.getOrDefault("v1", "");
        if (timestamp == 0 || given.isEmpty()) {
            throw new WariguaiException("En-tête Wariguai-Signature absent ou mal formé", 400, "invalid_signature", null);
        }
        if (Math.abs(Instant.now().getEpochSecond() - timestamp) > toleranceSeconds) {
            throw new WariguaiException("Webhook trop ancien (horodatage dépassé)", 400, "timestamp_too_old", null);
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal((timestamp + "." + rawPayload).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) hex.append(String.format("%02x", b));
            if (!MessageDigest.isEqual(hex.toString().getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8))) {
                throw new WariguaiException("Signature du webhook invalide", 400, "invalid_signature", null);
            }
        } catch (WariguaiException e) {
            throw e;
        } catch (Exception e) {
            throw new WariguaiException("Impossible de vérifier la signature : " + e.getMessage(), 500, "crypto_error", null);
        }
    }

    // ───── Requête HTTP ─────

    public String request(String method, String path, String jsonBody, String idempotencyKey) {
        String key = "POST".equals(method) ? (idempotencyKey != null ? idempotencyKey : UUID.randomUUID().toString()) : null;
        WariguaiException lastError = null;
        for (int attempt = 1; attempt <= 2; attempt++) {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + path))
                    .timeout(timeout)
                    .header("Authorization", "Bearer " + secretKey)
                    .header("Accept", "application/json")
                    .header("User-Agent", "wariguai-java/" + VERSION);
            if ("POST".equals(method)) {
                builder.header("Content-Type", "application/json; charset=utf-8");
                if (key != null) builder.header("Idempotency-Key", key);
                builder.POST(HttpRequest.BodyPublishers.ofString(jsonBody == null ? "{}" : jsonBody, StandardCharsets.UTF_8));
            } else {
                builder.GET();
            }
            try {
                HttpResponse<String> res = http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (res.statusCode() >= 200 && res.statusCode() < 300) return res.body();
                lastError = new WariguaiException("Erreur Wariguai " + res.statusCode() + " : " + res.body(), res.statusCode(), "api_error", res.body());
                if (res.statusCode() < 500 || attempt == 2) throw lastError;
            } catch (WariguaiException e) {
                throw e;
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                lastError = new WariguaiException("Wariguai injoignable : " + e.getMessage(), 0, "network_error", null);
                if (attempt == 2) throw lastError;
            }
            try { Thread.sleep(800); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }
        throw lastError;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String qs(Map<String, String> query) {
        if (query == null || query.isEmpty()) return "";
        StringJoiner sj = new StringJoiner("&", "?", "");
        for (Map.Entry<String, String> e : query.entrySet()) {
            if (e.getValue() != null && !e.getValue().isEmpty()) sj.add(enc(e.getKey()) + "=" + enc(e.getValue()));
        }
        return sj.length() > 1 ? sj.toString() : "";
    }

    private static String toJson(Object value) {
        if (value == null) return "null";
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof Map<?, ?>) {
            Map<?, ?> map = (Map<?, ?>) value;
            StringJoiner sj = new StringJoiner(",", "{", "}");
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (e.getValue() != null) sj.add(quote(String.valueOf(e.getKey())) + ":" + toJson(e.getValue()));
            }
            return sj.toString();
        }
        if (value instanceof Collection<?>) {
            Collection<?> col = (Collection<?>) value;
            StringJoiner sj = new StringJoiner(",", "[", "]");
            for (Object item : col) sj.add(toJson(item));
            return sj.toString();
        }
        return quote(String.valueOf(value));
    }

    private static String quote(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                    break;
            }
        }
        return sb.append('"').toString();
    }
}

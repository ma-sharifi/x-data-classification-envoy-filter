package io.xdataclassification.policy;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Turns one sensitive value into its loggable form. Anything that goes wrong ends in a full mask. */
public final class Masker {

    static final String MASK = "***";

    private static final int KEEP = 4;
    private static final int MAX_MASK_RUN = 32;
    private static final int DIGEST_CHARS = 16;
    /** Backtracking patterns get slow on long input, and the input is chosen by the caller of the API. */
    private static final int MAX_REGEX_INPUT = 1024;

    private final SecretKeySpec tokenKey;

    public Masker(byte[] tokenSecret) {
        this.tokenKey = new SecretKeySpec(tokenSecret, "HmacSHA256");
    }

    /** @param masking any strategy except {@code REMOVE}, which has no replacement value */
    String mask(String value, Masking masking) {
        String full = String.valueOf(masking.maskChar()).repeat(MASK.length());
        try {
            return switch (masking.strategy()) {
                case REMOVE, FULL -> full;
                case PARTIAL -> partial(value, masking, full);
                case REGEX -> regex(value, masking, full);
                case HASH -> "sha256:" + hex(MessageDigest.getInstance("SHA-256").digest(bytes(value)));
                case TOKENIZE -> {
                    Mac mac = Mac.getInstance("HmacSHA256");
                    mac.init(tokenKey);
                    yield "tok_" + hex(mac.doFinal(bytes(value)));
                }
            };
        } catch (GeneralSecurityException | RuntimeException | StackOverflowError failure) {
            return full;
        }
    }

    private static String partial(String value, Masking masking, String full) {
        if (value.length() <= KEEP) {
            return full;
        }
        String run = String.valueOf(masking.maskChar()).repeat(Math.min(value.length() - KEEP, MAX_MASK_RUN));
        return masking.keepFirst()
                ? value.substring(0, KEEP) + run
                : run + value.substring(value.length() - KEEP);
    }

    /** A pattern that does not match would leave the raw value in place, so that case is masked instead. */
    private static String regex(String value, Masking masking, String full) {
        if (value.length() > MAX_REGEX_INPUT) {
            return full;
        }
        Matcher matcher = Pattern.compile(masking.pattern()).matcher(value);
        String replaced = matcher.replaceAll(masking.replacement());
        return replaced.equals(value) ? full : replaced;
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static String hex(byte[] digest) {
        return HexFormat.of().formatHex(digest).substring(0, DIGEST_CHARS);
    }
}

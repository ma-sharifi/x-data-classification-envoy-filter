package io.xdataclassification.policy;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.Collection;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The {@code masking} part of one {@code x-data-classification} annotation.
 *
 * @param keepFirst for {@link Strategy#PARTIAL}: keep the first four characters instead of the last four
 */
public record Masking(Strategy strategy, char maskChar, boolean keepFirst, String pattern, String replacement) {

    /** Declared strictest first, which is what {@link #strictest} relies on. */
    public enum Strategy { REMOVE, FULL, TOKENIZE, HASH, PARTIAL, REGEX }

    public static final String EXTENSION = "x-data-classification";
    public static final Masking FULL = new Masking(Strategy.FULL, '*', false, null, null);

    private static final Set<String> CATEGORIES = Set.of(
            "PII", "financial", "government-id", "health", "secret", "credential", "contact", "other");
    private static final Set<String> SENSITIVITIES = Set.of("public", "internal", "confidential", "restricted");

    /** @throws IllegalArgumentException if the annotation does not follow the extension's schema */
    public static Masking parse(JsonNode annotation) {
        require(CATEGORIES.contains(annotation.path("category").asText()), "missing or unknown category");
        require(!annotation.has("sensitivity") || SENSITIVITIES.contains(annotation.get("sensitivity").asText()),
                "unknown sensitivity");
        JsonNode masking = annotation.path("masking");
        String maskChar = masking.path("maskChar").asText("*");
        require(maskChar.length() == 1, "maskChar must be one character");
        char mask = maskChar.charAt(0);

        String strategy = masking.path("strategy").asText();
        switch (strategy) {
            case "full":
                return new Masking(Strategy.FULL, mask, false, null, null);
            case "partial":
                String keep = masking.path("keep").asText();
                require(keep.equals("last-4") || keep.equals("first-4"), "keep must be last-4 or first-4");
                return new Masking(Strategy.PARTIAL, mask, keep.equals("first-4"), null, null);
            case "regex":
                require(masking.path("pattern").isTextual() && masking.path("replacement").isTextual(),
                        "regex needs pattern and replacement");
                Pattern.compile(masking.get("pattern").asText());
                return new Masking(Strategy.REGEX, mask, false,
                        masking.get("pattern").asText(), masking.get("replacement").asText());
            case "hash":
                require(masking.path("algorithm").asText("sha256").equals("sha256"), "only sha256 is supported");
                return new Masking(Strategy.HASH, mask, false, null, null);
            case "remove":
                return new Masking(Strategy.REMOVE, mask, false, null, null);
            case "tokenize":
                return new Masking(Strategy.TOKENIZE, mask, false, null, null);
            default:
                throw new IllegalArgumentException("missing or unknown masking strategy");
        }
    }

    /**
     * One value can be described by several schemas (allOf, oneOf, a $ref with siblings). The strictest
     * masking wins, and two different ones of equal rank become a full mask.
     */
    static Masking strictest(Collection<Masking> candidates) {
        Masking result = null;
        for (Masking next : candidates) {
            if (result == null || next.strategy.compareTo(result.strategy) < 0) {
                result = next;
            } else if (next.strategy == result.strategy && !next.equals(result)
                    && result.strategy != Strategy.REMOVE) {
                result = FULL;
            }
        }
        return result;
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }
}

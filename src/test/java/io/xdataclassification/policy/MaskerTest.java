package io.xdataclassification.policy;

import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MaskerTest {

    private final Masker masker = new Masker("secret".getBytes());

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
            "{strategy: full}                         | hunter2          | ***",
            "{strategy: full, maskChar: '#'}          | hunter2          | ###",
            "{strategy: partial, keep: last-4}        | 4111111111111234 | ************1234",
            "{strategy: partial, keep: first-4}       | 12345678         | 1234****",
            "{strategy: partial, keep: last-4}        | 1234             | ***",
            "{strategy: regex, pattern: '(^.).*(@.*)$', replacement: '$1***$2'} | ada@example.com | a***@example.com",
            "{strategy: regex, pattern: '(^.).*(@.*)$', replacement: '$1***$2'} | no-at-sign      | ***",
            "{strategy: regex, pattern: 'a', replacement: '$9'}                 | ada             | ***",
            "{strategy: hash}                         | abc              | sha256:ba7816bf8f01cfea",
    })
    void appliesTheStrategy(String masking, String value, String expected) throws Exception {
        assertThat(masker.mask(value, parse("{category: PII, masking: " + masking + "}"))).isEqualTo(expected);
    }

    @Test
    void tokensAreStableAndDependOnTheSecret() throws Exception {
        Masking tokenize = parse("{category: PII, masking: {strategy: tokenize}}");
        String token = masker.mask("ada", tokenize);
        assertThat(token).startsWith("tok_").isEqualTo(masker.mask("ada", tokenize))
                .isNotEqualTo(new Masker("other".getBytes()).mask("ada", tokenize));
    }

    @Test
    void doesNotRunAPatternOnVeryLongInput() throws Exception {
        Masking regex = parse("{category: PII, masking: {strategy: regex, pattern: b, replacement: c}}");
        assertThat(masker.mask("ab".repeat(1000), regex)).isEqualTo("***");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{masking: {strategy: full}}",
            "{category: unknown, masking: {strategy: full}}",
            "{category: PII}",
            "{category: PII, sensitivity: high, masking: {strategy: full}}",
            "{category: PII, masking: {strategy: partial}}",
            "{category: PII, masking: {strategy: regex, pattern: a}}",
            "{category: PII, masking: {strategy: regex, pattern: '(', replacement: a}}",
            "{category: PII, masking: {strategy: hash, algorithm: md5}}",
    })
    void rejectsInvalidAnnotations(String annotation) {
        assertThatThrownBy(() -> parse(annotation)).isInstanceOf(IllegalArgumentException.class);
    }

    private static Masking parse(String yaml) throws Exception {
        return Masking.parse(new YAMLMapper().readTree(yaml));
    }
}

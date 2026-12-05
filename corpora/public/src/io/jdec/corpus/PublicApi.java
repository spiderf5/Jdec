/* Copyright (c) 2026 jdec contributors (MIT License) */
package io.jdec.corpus;

import java.util.Arrays;
import java.util.List;

public final class PublicApi {
    private PublicApi() {
    }

    public static int verbCalc(String verb, int a, int b) {
        return TokenCodec.dispatchVerb(verb, a, b);
    }

    public static int parseHex(String hex) {
        return TokenCodec.decodeHexPair(hex);
    }

    public static String toHex(byte[] data) {
        return TokenCodec.encodeBytesHex(data);
    }

    public static String tagLabel(String tag) {
        return TokenCodec.normalizeTag(tag);
    }

    public static int rpn(String expr) {
        return ExprEval.evalRpn(expr);
    }

    public static int opPrecedence(String token) {
        return ExprEval.parseOp(token).precedence();
    }

    public static int stepHash(int count, int seed) {
        return ExprEval.checksumSteps(count, seed);
    }

    public static String summarizeKeys(List<String> keys, int offset) {
        return LedgerMap.formatPairs(keys, offset);
    }

    public static int scoreArray(String mode, int[] values) {
        return LedgerMap.weightedScore(mode, values);
    }

    public static int pipelineSmoke(String label, int n) {
        String norm = TokenCodec.normalizeTag(label);
        int base = TokenCodec.dispatchVerb(norm.startsWith("tier-1") ? "mix" : "add", n, 9);
        int hash = ExprEval.checksumSteps(Math.max(0, Math.min(n, 8)), base);
        return LedgerMap.weightedScore("double", new int[]{base, hash})
            + TokenCodec.encodeBytesHex(new byte[]{(byte) n, (byte) hash}).length()
            + summarizeKeys(Arrays.asList(label, norm), 1).length();
    }
}

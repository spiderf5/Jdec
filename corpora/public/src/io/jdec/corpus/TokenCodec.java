/* Copyright (c) 2026 jdec contributors (MIT License) */
package io.jdec.corpus;

final class TokenCodec {
    private static final String ALPHABET = "0123456789ABCDEF";
    private static final int MASK_SEED = 0x13572468;

    private TokenCodec() {
    }

    static int dispatchVerb(String verb, int x, int y) {
        if (verb == null) {
            throw new IllegalArgumentException("null verb");
        }
        int salt = MASK_SEED ^ 0x1F;
        switch (verb) {
            case "add":
                return x + y + (salt & 0x7FFF);
            case "sub":
                return x - y + (salt & 0xFF);
            case "mul":
                return x * y + (salt & 0x0F);
            case "mix":
                return ((x << 3) ^ (y >>> 2)) + (salt & 0x3FF);
            case "clamp":
                return Math.max(0, Math.min(255, x + y));
            case "parity":
                return ((x ^ y) & 1) == 0 ? 1 : -1;
            default:
                return -(salt & 0xFF);
        }
    }

    static int decodeHexPair(String s) {
        if (s == null || s.isEmpty()) {
            throw new IllegalArgumentException("empty hex");
        }
        int acc = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = Character.toUpperCase(s.charAt(i));
            int idx = ALPHABET.indexOf(ch);
            if (idx < 0) {
                throw new IllegalArgumentException("invalid hex char: " + ch);
            }
            acc = (acc << 4) | idx;
        }
        return acc;
    }

    static String encodeBytesHex(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("null bytes");
        }
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            int v = b & 0xFF;
            sb.append(ALPHABET.charAt(v >>> 4));
            sb.append(ALPHABET.charAt(v & 0x0F));
        }
        return sb.toString();
    }

    static String normalizeTag(String raw) {
        if (raw == null) {
            return "none";
        }
        switch (raw.trim().toLowerCase()) {
            case "alpha":
            case "a":
                return "tier-1";
            case "beta":
            case "b":
                return "tier-2";
            case "gamma":
            case "g":
                return "tier-3";
            case "prod":
                return "tier-release";
            default:
                return "tier-other";
        }
    }
}

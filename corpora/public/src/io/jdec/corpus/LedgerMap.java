/* Copyright (c) 2026 jdec contributors (MIT License) */
package io.jdec.corpus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

final class LedgerMap {
    private LedgerMap() {
    }

    static String formatPairs(List<String> keys, int baseOffset) {
        if (keys == null) {
            throw new IllegalArgumentException("null list");
        }
        List<String> filtered = keys.stream()
            .filter(s -> s != null && !s.isEmpty())
            .map(s -> s.trim().toLowerCase())
            .collect(Collectors.toList());
        if (filtered.isEmpty()) {
            return "empty";
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        int idx = 0;
        for (String item : filtered) {
            counts.put(item, counts.getOrDefault(item, baseOffset) + idx + 1);
            idx++;
        }
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            out.add(entry.getKey() + "=" + entry.getValue());
        }
        Collections.sort(out);
        return String.join(";", out);
    }

    static int weightedScore(String mode, int[] values) {
        if (values == null) {
            throw new IllegalArgumentException("null values");
        }
        int weight;
        if (mode == null) {
            weight = 1;
        } else {
            switch (mode) {
                case "double":
                    weight = 2;
                    break;
                case "triple":
                    weight = 3;
                    break;
                case "zero":
                    weight = 0;
                    break;
                default:
                    weight = 1;
                    break;
            }
        }
        int total = 0;
        for (int v : values) {
            total += v * weight;
        }
        return total;
    }
}

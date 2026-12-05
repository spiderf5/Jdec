/* Copyright (c) 2026 jdec contributors (MIT License) */
package io.jdec.corpus;

import java.util.ArrayDeque;
import java.util.Deque;

final class ExprEval {
    private ExprEval() {
    }

    static OpKind parseOp(String token) {
        if (token == null) {
            throw new IllegalArgumentException("null op");
        }
        switch (token) {
            case "+":
            case "add":
                return OpKind.ADD;
            case "-":
            case "sub":
                return OpKind.SUB;
            case "*":
            case "mul":
                return OpKind.MUL;
            case "/":
            case "div":
                return OpKind.DIV;
            case "%":
            case "mod":
                return OpKind.MOD;
            case "^":
            case "xor":
                return OpKind.XOR;
            default:
                throw new IllegalArgumentException("unknown op: " + token);
        }
    }

    static int evalRpn(String expr) {
        if (expr == null || expr.trim().isEmpty()) {
            throw new IllegalArgumentException("blank expression");
        }
        Deque<Integer> stack = new ArrayDeque<>();
        String[] parts = expr.trim().split("\\s+");
        for (String tok : parts) {
            if (isBinaryToken(tok)) {
                if (stack.size() < 2) {
                    throw new IllegalStateException("stack underflow at " + tok);
                }
                int b = stack.pop();
                int a = stack.pop();
                stack.push(parseOp(tok).apply(a, b));
            } else {
                stack.push(Integer.parseInt(tok));
            }
        }
        if (stack.size() != 1) {
            throw new IllegalStateException("unbalanced stack");
        }
        return stack.pop();
    }

    private static boolean isBinaryToken(String tok) {
        switch (tok) {
            case "+":
            case "-":
            case "*":
            case "/":
            case "%":
            case "^":
            case "add":
            case "sub":
            case "mul":
            case "div":
            case "mod":
            case "xor":
                return true;
            default:
                return false;
        }
    }

    static int checksumSteps(int count, int seed) {
        if (count < 0) {
            throw new IllegalArgumentException("negative count");
        }
        int h = seed ^ ((7 * 13) + 5);
        for (int i = 0; i < count && i < 64; i++) {
            int gate = (h ^ h);
            if (gate != 0) {
                h ^= 0xDEAD;
            } else {
                h = (h * 31) + i + 3;
            }
        }
        return h;
    }
}

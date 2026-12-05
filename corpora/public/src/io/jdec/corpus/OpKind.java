/* Copyright (c) 2026 jdec contributors (MIT License) */
package io.jdec.corpus;

public enum OpKind {
    ADD("+", 1),
    SUB("-", 1),
    MUL("*", 2),
    DIV("/", 2),
    MOD("%", 2),
    XOR("^", 0);

    private final String symbol;
    private final int precedence;

    OpKind(String symbol, int precedence) {
        this.symbol = symbol;
        this.precedence = precedence;
    }

    public String symbol() {
        return symbol;
    }

    public int precedence() {
        return precedence;
    }

    public int apply(int a, int b) {
        switch (this) {
            case ADD:
                return a + b;
            case SUB:
                return a - b;
            case MUL:
                return a * b;
            case DIV:
                if (b == 0) {
                    throw new ArithmeticException("division by zero");
                }
                return a / b;
            case MOD:
                if (b == 0) {
                    throw new ArithmeticException("modulo by zero");
                }
                return a % b;
            case XOR:
                return a ^ b;
            default:
                throw new IllegalStateException("unexpected op");
        }
    }
}

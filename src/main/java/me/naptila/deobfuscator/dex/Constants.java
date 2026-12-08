package me.naptila.deobfuscator.dex;

import java.util.Arrays;
import java.util.Objects;

/** Missing register = unknown. Values are int bit patterns, strings, or validated field identities. */
public final class Constants {
    /** Symbolic identity of a validated static field, not its contents or a runtime object. */
    public record FieldValue(String signature) {}

    private static final Object[] EMPTY = new Object[0];
    private Object[] registers;
    private Object result;

    public Constants() {
        this.registers = EMPTY;
    }

    private Constants(Object[] registers, Object result) {
        this.registers = registers;
        this.result = result;
    }

    public Object get(int register) {
        return register >= 0 && register < registers.length ? registers[register] : null;
    }

    public Object result() {
        return result;
    }

    public void result(Object value) {
        result = value;
    }

    public void put(int register, Object value) {
        if (register < 0) throw new IllegalArgumentException("Negative register: " + register);
        // Writing register clobbers the high half of any wide value stored in (register - 1, register).
        if (register > 0 && register - 1 < registers.length && registers[register - 1] instanceof Long) {
            registers[register - 1] = null;
        }
        if (value == null) {
            if (register < registers.length) registers[register] = null;
            return;
        }
        if (!(value instanceof Integer || value instanceof Long || value instanceof String || value instanceof FieldValue)) {
            throw new IllegalArgumentException("Unsupported constant");
        }
        ensureCapacity(register + 1);
        registers[register] = value;
    }

    public void putWide(int register, Long value) {
        if (register < 0) throw new IllegalArgumentException("Negative register: " + register);
        if (register > 0 && register - 1 < registers.length && registers[register - 1] instanceof Long) {
            registers[register - 1] = null;
        }
        if (value == null) {
            if (register < registers.length) registers[register] = null;
            if (register + 1 < registers.length) registers[register + 1] = null;
            return;
        }
        ensureCapacity(register + 2);
        registers[register] = value;
        registers[register + 1] = null;
    }

    private void ensureCapacity(int minLength) {
        if (minLength > registers.length) {
            int cap = Math.max(16, Math.max(registers.length * 2, minLength));
            registers = Arrays.copyOf(registers, cap);
        }
    }

    public Constants copy() {
        return new Constants(registers.length == 0 ? EMPTY : registers.clone(), result);
    }

    public boolean merge(Constants other) {
        boolean changed = false;
        Object[] oregs = other.registers;
        int olen = oregs.length;
        for (int i = 0; i < registers.length; i++) {
            Object v = registers[i];
            if (v != null && (i >= olen || !v.equals(oregs[i]))) {
                registers[i] = null;
                changed = true;
            }
        }
        if (result != null && !Objects.equals(result, other.result)) {
            result = null;
            changed = true;
        }
        return changed;
    }
}

package com.xtarwall.xdefend;

import java.util.Map;
import java.util.function.Consumer;

/**
 * The console plug-in a guard reports to ({@link Options#reporter}): {@code com.xtarwall.xdefend.console.Console} from
 * the separate Maven artifact {@code com.xtarwall:xdefend-console}, the ONLY code of XDefend for the JVM that talks to
 * the network. This core library has no network code: it hands the reporter each rule match and, when the console
 * answers with a VERIFIED answer (signature, time window, org, newest per field: the reporter's job), gets that answer
 * through the {@link Sink} it attached, and bounds every field again.
 *
 * <p>Every method must return at once: they are called on request threads and may only queue work for the reporter's
 * own threads. One reporter per guard: {@link #attach} throws {@link IllegalStateException} when called a second time
 * ({@link XDefend#create} then throws). A reporter that also implements {@link TrapReporter} gets each slam action.
 */
public interface Reporter {
    /** Called once by {@link XDefend#create} with the guard's sink; throws when already attached to a guard. */
    void attach(Sink sink);

    /** One rule match; action is "observed" or "blocked". */
    void event(String ruleId, String action, ReportInfo info);

    /** Called on every request: a reporter starts a pull when one is due (never waits for it). */
    void tick();

    /** Asks the console for its answer now (off the calling thread). */
    void pull();

    /** Waits at most timeoutMs for every report still queued or in flight; true when nothing is left. */
    boolean drain(long timeoutMs);

    /**
     * What a guard hands its reporter, once: the ONLY way to apply a console answer. {@link #apply} takes the fields of
     * an answer the reporter has already verified (decoded JSON as Java values: a Map of String keys to String, Number,
     * Boolean, null, List or Map; only "mode", "disable", "block", "blockSeconds" and "slam" are read) and is safe to
     * call from any thread; {@link #onError} is the guard's onError.
     */
    final class Sink {
        private final Consumer<Map<String, ?>> apply;
        private final Consumer<Throwable> onError;

        Sink(Consumer<Map<String, ?>> apply, Consumer<Throwable> onError) {
            this.apply = apply;
            this.onError = onError;
        }

        /** applies one verified answer (never throws) */
        public void apply(Map<String, ?> answer) { apply.accept(answer); }

        /** the guard's onError (never throws) */
        public void onError(Throwable e) { onError.accept(e); }
    }
}

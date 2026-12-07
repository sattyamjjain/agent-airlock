package io.github.sattyamjjain.agentairlock.client;

/** Why a check could not be made, and whether trying again may help. Never leaves the client. */
final class CheckFailed extends Exception {
    private static final long serialVersionUID = 1L;

    final boolean retryable;

    CheckFailed(String message, boolean retryable) {
        super(message);
        this.retryable = retryable;
    }
}

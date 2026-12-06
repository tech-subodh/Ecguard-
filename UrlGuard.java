package com.emotionalcreator.mod.guard;

public final class UrlGuard {
    static {
        System.loadLibrary("ecguard");
    }

    private UrlGuard() {
    }

    /**
     * Verifies the integrity of classes10.dex inside the running APK.
     * Immediately terminates the process with SIGKILL on any mismatch or error.
     */
    private static native void verifyDex();

    public static void check() {
        verifyDex();
    }
}

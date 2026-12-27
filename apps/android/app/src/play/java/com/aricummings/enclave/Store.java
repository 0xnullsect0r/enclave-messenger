package com.aricummings.enclave;

/** What differs between the release APKs and the Play build. */
final class Store {
    /** Google Play updates the Play build: it never installs its own (ApkUpdate). */
    static final boolean SELF_UPDATE = false;

    private Store() {}
}

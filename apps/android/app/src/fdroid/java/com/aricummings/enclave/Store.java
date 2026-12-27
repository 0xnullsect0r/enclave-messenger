package com.aricummings.enclave;

/** What differs between the release APKs and the Play build. */
final class Store {
    /** The GitHub release APKs (this flavour) install their own updates (ApkUpdate). */
    static final boolean SELF_UPDATE = true;

    private Store() {}
}

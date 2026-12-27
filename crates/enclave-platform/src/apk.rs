//! Android: Enclave's own APK installing its updates (the GitHub release
//! APKs; `ApkUpdate.java`). The app downloads and checks the file
//! (enclave-app's updater); this asks the activity whether this copy may
//! update itself and hands it the file. Android's installer then asks the
//! person to confirm: nothing is installed silently.

/// Whether this copy installs its own updates: the GitHub build, not one
/// Google Play installed.
pub fn self_update_allowed() -> bool {
    crate::jvm::with(|env, a| env.call_method(a, "selfUpdateAllowed", "()Z", &[])?.z())
        .unwrap_or(false)
}

/// Hand the checked APK at `path` to Android's installer.
pub fn install(path: &std::path::Path) -> Result<(), String> {
    let answer = crate::jvm::with(|env, a| {
        let p = env.new_string(path.to_string_lossy())?;
        let r = env
            .call_method(
                a,
                "installApk",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[jni::objects::JValue::Object(&p)],
            )?
            .l()?;
        let s: String = env.get_string(&jni::objects::JString::from(r))?.into();
        Ok(s)
    })
    .ok_or("Enclave's window isn't open")?;
    if answer.is_empty() {
        Ok(())
    } else {
        Err(answer)
    }
}

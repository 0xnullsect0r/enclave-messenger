package com.aricummings.enclave;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/** Installing an update of Enclave's own APK (the GitHub release APKs, not
 *  Google Play's build): the app has downloaded the release file over Tor
 *  and checked it against the release the maintainers signed
 *  (enclave-app's updater.rs). Here the file must also be signed with the
 *  key the installed app was, and Android's installer asks the person: it
 *  never installs without them. */
final class ApkUpdate {
    private static final String STATUS = "com.aricummings.enclave.APK_UPDATE_STATUS";

    private ApkUpdate() {}

    /** Whether this copy updates itself: the GitHub ("fdroid") flavor, not
     *  installed by Google Play (which updates its own installs). */
    @SuppressWarnings("deprecation") // getInstallerPackageName, before Android 11 only
    static boolean allowed(Context c) {
        if (!Store.SELF_UPDATE) return false;
        String installer = null;
        try {
            PackageManager pm = c.getPackageManager();
            if (Build.VERSION.SDK_INT >= 30) {
                installer = pm.getInstallSourceInfo(c.getPackageName()).getInstallingPackageName();
            } else {
                installer = pm.getInstallerPackageName(c.getPackageName());
            }
        } catch (Exception ignored) {
        }
        return !"com.android.vending".equals(installer);
    }

    /** Hand the checked APK at `path` to Android's installer. "" when the
     *  installer took it (it asks the person to confirm), else why not. */
    static String install(Activity a, String path) {
        File apk = new File(path);
        String signer = sameSigner(a, apk);
        if (!signer.isEmpty()) return signer;
        if (!a.getPackageManager().canRequestPackageInstalls()) {
            // Android's own switch for this app: the person turns it on,
            // then taps Update again.
            a.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + a.getPackageName())));
            return "Allow Enclave to install updates in the settings that opened, then tap Update again.";
        }
        try {
            PackageInstaller pi = a.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params =
                    new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            params.setAppPackageName(a.getPackageName());
            int id = pi.createSession(params);
            try (PackageInstaller.Session s = pi.openSession(id)) {
                try (InputStream in = new FileInputStream(apk);
                     OutputStream out = s.openWrite("enclave.apk", 0, apk.length())) {
                    byte[] buf = new byte[1 << 16];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    s.fsync(out);
                }
                listen(a);
                Intent status = new Intent(STATUS).setPackage(a.getPackageName());
                PendingIntent pending = PendingIntent.getBroadcast(a, id, status,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
                s.commit(pending.getIntentSender());
            }
            return "";
        } catch (Exception e) {
            return "Android's installer refused the update: " + e.getMessage();
        }
    }

    /** "" if `apk` is signed with exactly the installed app's keys. */
    private static String sameSigner(Context c, File apk) {
        try {
            PackageManager pm = c.getPackageManager();
            int flags = PackageManager.GET_SIGNING_CERTIFICATES;
            PackageInfo theirs = pm.getPackageArchiveInfo(apk.getPath(), flags);
            PackageInfo ours = pm.getPackageInfo(c.getPackageName(), flags);
            if (theirs == null || theirs.signingInfo == null || ours.signingInfo == null) {
                return "The update isn't a readable APK.";
            }
            if (!c.getPackageName().equals(theirs.packageName)) {
                return "The update is a different app.";
            }
            if (!digests(theirs.signingInfo.getApkContentsSigners())
                    .equals(digests(ours.signingInfo.getApkContentsSigners()))) {
                return "The update isn't signed with Enclave's key, so it wasn't installed.";
            }
            return "";
        } catch (Exception e) {
            return "The update couldn't be checked: " + e.getMessage();
        }
    }

    private static Set<String> digests(Signature[] sigs) throws Exception {
        Set<String> out = new HashSet<>();
        if (sigs == null) return out;
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (Signature s : sigs) out.add(Arrays.toString(md.digest(s.toByteArray())));
        return out;
    }

    @SuppressWarnings("deprecation") // the untyped getter, before Android 13 only
    private static Intent confirmation(Intent i) {
        if (Build.VERSION.SDK_INT >= 33) return i.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
        return i.getParcelableExtra(Intent.EXTRA_INTENT);
    }

    private static boolean listening;

    /** The installer's answer: it wants the person's confirmation (its own
     *  screen, started here), or it is done. */
    private static synchronized void listen(Activity a) {
        if (listening) return;
        listening = true;
        BroadcastReceiver r = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                    Intent confirm = confirmation(i);
                    if (confirm != null) {
                        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        c.startActivity(confirm);
                    }
                }
            }
        };
        IntentFilter f = new IntentFilter(STATUS);
        if (Build.VERSION.SDK_INT >= 33) {
            a.getApplicationContext().registerReceiver(r, f, Context.RECEIVER_NOT_EXPORTED);
        } else {
            a.getApplicationContext().registerReceiver(r, f);
        }
    }
}

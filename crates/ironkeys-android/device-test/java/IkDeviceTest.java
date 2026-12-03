// Loads the IronKeys Android device test into this Java VM and runs it.
//
//   CLASSPATH=classes.dex app_process / IkDeviceTest <path to .so> [phase]
//
// The application context comes from ActivityThread by reflection, as
// app_process has no Application of its own; if that fails, the test runs
// without one (it is used only to read the StrongBox feature flag).
public final class IkDeviceTest {
    static native int run(Object context, int phase);

    private static Object systemContext() {
        try {
            Class<?> looper = Class.forName("android.os.Looper");
            looper.getMethod("prepareMainLooper").invoke(null);
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object thread = at.getMethod("systemMain").invoke(null);
            return at.getMethod("getSystemContext").invoke(thread);
        } catch (Throwable t) {
            System.out.println("NOTE no context: " + t);
            return null;
        }
    }

    // An app process gets the "AndroidKeyStore" JCA provider installed during
    // startup; app_process does not, so install it the same way here
    // (android.security.keystore2 from Android 12, android.security.keystore
    // before it). Without it every KeyStore.getInstance("AndroidKeyStore")
    // fails with "AndroidKeyStore not found".
    private static void installKeystoreProvider() {
        String[] classes = {
            "android.security.keystore2.AndroidKeyStoreProvider",
            "android.security.keystore.AndroidKeyStoreProvider",
        };
        for (String name : classes) {
            try {
                Class.forName(name).getMethod("install").invoke(null);
                return;
            } catch (Throwable t) {
                // try the next one
            }
        }
        System.out.println("NOTE AndroidKeyStore provider not installed");
    }

    public static void main(String[] args) {
        installKeystoreProvider();
        System.load(args[0]);
        String name = args.length > 1 ? args[1] : "all";
        int phase;
        switch (name) {
            case "all": phase = 0; break;
            case "auth-create": phase = 1; break;
            case "auth-use": phase = 2; break;
            case "auth-cleanup": phase = 3; break;
            default: throw new IllegalArgumentException("phase: all, auth-create, auth-use, auth-cleanup");
        }
        int failures = run(systemContext(), phase);
        System.out.println(failures == 0 ? "DEVICE TEST PASSED" : "DEVICE TEST FAILED: " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}

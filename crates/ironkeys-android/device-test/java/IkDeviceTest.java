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

    public static void main(String[] args) {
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

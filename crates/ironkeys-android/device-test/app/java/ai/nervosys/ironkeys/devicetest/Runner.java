// Runs one phase of the IronKeys Android device test inside an installed app.
//
//   adb shell am start -n ai.nervosys.ironkeys.devicetest/.Runner --es phase <phase>
//
// The phase (all, auth-create, auth-use, auth-cleanup) runs on a worker
// thread. Its output, which the native library prints to stdout, goes to
// files/<phase>.log, and its failure count to files/<phase>.done once it is
// over; read both with `run-as`. Sealer generations are kept in the files
// directory too, so a later phase in a new process can reopen a sealer.
package ai.nervosys.ironkeys.devicetest;

import android.app.Activity;
import android.os.Bundle;
import android.system.Os;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileDescriptor;
import java.io.PrintStream;
import java.lang.reflect.Method;

public final class Runner extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String name = getIntent().getStringExtra("phase");
        final String phase = name == null ? "all" : name;
        final File dir = getFilesDir();
        new Thread(() -> {
            int failures = runPhase(dir, phase);
            try (FileOutputStream done = new FileOutputStream(new File(dir, phase + ".done"))) {
                done.write(Integer.toString(failures).getBytes());
            } catch (Throwable t) {
                // The missing .done file reports it.
            }
            runOnUiThread(this::finish);
        }, "ironkeys-device-test").start();
    }

    private int runPhase(File dir, String phase) {
        int code;
        switch (phase) {
            case "all": code = 0; break;
            case "auth-create": code = 1; break;
            case "auth-use": code = 2; break;
            case "auth-cleanup": code = 3; break;
            default: return -1;
        }
        // An app's System.out goes to logcat, not to file descriptor 1:
        // write this file's own lines through `out`. It shares its file
        // offset with descriptors 1 and 2 after dup2, so lines stay in order.
        try (FileOutputStream log = new FileOutputStream(new File(dir, phase + ".log"));
             PrintStream out = new PrintStream(log, true)) {
            FileDescriptor fd = log.getFD();
            Os.dup2(fd, 1);
            Os.dup2(fd, 2);
            Os.setenv("IRONKEYS_DT_STATE", dir.getAbsolutePath(), true);
            System.loadLibrary("ironkeys_device_test");
            // IkDeviceTest is in the unnamed package, which named-package
            // source cannot refer to; its native method binds to
            // Java_IkDeviceTest_run either way.
            Method run = Class.forName("IkDeviceTest")
                .getDeclaredMethod("run", Object.class, int.class);
            run.setAccessible(true);
            int failures = (Integer) run.invoke(null, getApplicationContext(), code);
            out.println(failures == 0 ? "DEVICE TEST PASSED" : "DEVICE TEST FAILED: " + failures);
            return failures;
        } catch (Throwable t) {
            // Opening the log failed, or the phase threw: logcat, and the
            // .done file's -1, report it.
            System.out.println("FAIL runner: " + t);
            return -1;
        }
    }
}

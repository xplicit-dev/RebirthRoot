package com.rebirthroot;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Runs inside Shizuku's shell process (uid 2000 with ADB backend).
 * It does the two things an Android app cannot easily do itself: install and
 * execute the exploit binary with shell privilege, and
 * capture its output for the UI.
 */
public class RebirthUserService extends IRebirthService.Stub {

    private final Object lock = new Object();
    private final StringBuilder logBuffer = new StringBuilder();
    private Process process;
    private Thread readerThread;
    private volatile boolean running;
    private volatile int exitCode = Integer.MIN_VALUE;
    private FileOutputStream logFileOut;

    public RebirthUserService() {
    }

    public RebirthUserService(Context context) {
    }

    @Override
    public void destroy() {
        System.exit(0);
    }

    @Override
    public void exit() {
        destroy();
    }

    @Override
    public boolean ping() {
        return true;
    }

    @Override
    public boolean rebootDevice() {
        try {
            new ProcessBuilder("/system/bin/sh", "-c", "reboot").start();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public String getIdentity() {
        StringBuilder out = new StringBuilder();
        try {
            out.append("uid=").append(Os.getuid())
               .append(" euid=").append(Os.geteuid())
               .append(" gid=").append(Os.getgid())
               .append(" pid=").append(Os.getpid()).append('\n');
        } catch (Throwable t) {
            out.append("uid_error=").append(t).append('\n');
        }
        appendFileLine(out, "/proc/self/status", "Uid:");
        appendFileLine(out, "/proc/self/status", "Gid:");
        appendFileLine(out, "/proc/self/status", "Groups:");
        appendFileLine(out, "/proc/self/status", "CapEff:");
        appendFileLine(out, "/proc/self/status", "Seccomp:");
        out.append("context=").append(readText("/proc/self/attr/current", 256).trim()).append('\n');
        out.append("kernel=").append(System.getProperty("os.version")).append('\n');
        out.append("service_version=").append(BuildConfig.VERSION_NAME).append('\n');
        return out.toString();
    }

    @Override
    public boolean isKernelSuLoaded() {
        return new File("/sys/module/kernelsu").exists()
                || readText("/proc/modules", 262144).contains("kernelsu ");
    }

    @Override
    public boolean isPwnStageAlive() {
        if (running && process != null && process.isAlive()) return true;
        try {
            FileDescriptor fd = Os.open("/data/local/tmp/rebirthroot/pwn_stage", OsConstants.O_WRONLY, 0);
            Os.close(fd);
            return false;
        } catch (ErrnoException e) {
            return e.errno == OsConstants.ETXTBSY;
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public float getLoad1() {
        try {
            String[] parts = readText("/proc/loadavg", 256).trim().split("\\s+");
            return Float.parseFloat(parts[0]);
        } catch (Throwable t) {
            return -1f;
        }
    }

    @Override
    public String runShellCommand(String command) {
        if (command == null || command.isEmpty()) return "SHELL_EMPTY";
        if (command.length() > 16384) return "SHELL_TOO_LONG";
        return runCommand(command);
    }

    @Override
    public int getPwnPid() {
        String marker = readText("/data/local/tmp/rebirthroot/pwn_stage.pid", 64).trim();
        try {
            return Integer.parseInt(marker);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    @Override
    public String runSuCommand(String command) {
        if (command == null || command.isEmpty()) return "SU_EMPTY";
        StringBuilder out = new StringBuilder();
        try {
            Process p = new ProcessBuilder("/system/bin/su", "-c", command)
                    .redirectErrorStream(true).start();
            if (!p.waitFor(20, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return "SU_TIMEOUT";
            }
            try (InputStream in = p.getInputStream()) {
                byte[] buffer = new byte[4096];
                int count;
                while ((count = in.read(buffer)) > 0) {
                    out.append(new String(buffer, 0, count, StandardCharsets.UTF_8));
                }
            }
            return "SU_RC=" + p.exitValue() + "\n" + out;
        } catch (Throwable t) {
            return "SU_ERROR: " + t;
        }
    }

    @Override
    public String getDiagnostics() {
        StringBuilder out = new StringBuilder();
        out.append("--- engine service ---\n").append(getIdentity());
        out.append("--- shell checks ---\n");
        out.append(runCommand("id; getenforce; grep -E '^kmalloc-(1k|2k) |^skbuff_fclone_cache ' /proc/slabinfo 2>&1; ls -l /data/local/tmp/rebirthroot/pwn_stage /data/local/tmp/root_payload 2>&1; cat /proc/sys/kernel/tainted 2>&1"));
        return out.toString();
    }

    @Override
    public boolean writeFile(String path, int offset, byte[] data, boolean last) {
        if (path == null || data == null || offset < 0) return false;
        if (!path.startsWith("/data/local/tmp/")) return false;
        try {
            File file = new File(path);
            File parent = file.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs()) return false;
            try (RandomAccessFile raf = new RandomAccessFile(file, "rw")) {
                if (offset == 0) raf.setLength(0);
                raf.seek(offset);
                raf.write(data);
                if (last) raf.getFD().sync();
            }
            if (last) chmodExecutable(path);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public boolean startExploit(String exploitPath, String payloadPath, int passes,
                                String method) {
        synchronized (lock) {
            if (running && process != null && process.isAlive()) return false;
            File exploit = new File(exploitPath);
            File payload = new File(payloadPath);
            if (!exploit.isFile() || !payload.isFile()) return false;
            if (!exploit.canExecute()) chmodExecutable(exploitPath);
            if (!exploit.canExecute()) return false;

            synchronized (logBuffer) {
                logBuffer.setLength(0);
            }
            if (logFileOut != null) {
                try { logFileOut.close(); } catch (Throwable ignored) {}
                logFileOut = null;
            }
            try {
                logFileOut = new FileOutputStream(
                        "/data/local/tmp/rebirthroot/last_engine.log", false);
            } catch (Throwable ignored) {
            }
            exitCode = Integer.MIN_VALUE;
            try {
                ProcessBuilder builder = new ProcessBuilder(exploitPath);
                builder.directory(new File("/data/local/tmp"));
                builder.redirectErrorStream(true);
                String methodId = RootMethod.fromId(method).id;
                if (logFileOut != null) {
                    try {
                        logFileOut.write(("# method=" + methodId
                                + " path=" + exploitPath + "\n")
                                .getBytes(StandardCharsets.UTF_8));
                        logFileOut.getFD().sync();
                    } catch (Throwable ignored) {
                    }
                }
                if (RootMethod.CVE_2026_143466.id.equals(methodId)) {
                    builder.environment().put("UAR466_SAFE_WAIT_MAP", "1");
                    builder.environment().put("UAR466_PAYLOAD_PATH", payloadPath);
                } else {
                    builder.environment().put("REBIRTH_PASSES",
                            Integer.toString(clampPasses(passes)));
                    builder.environment().put("REBIRTH_PAYLOAD_PATH", payloadPath);
                    builder.environment().put("REBIRTH_MARKER_PATH",
                            "/data/local/tmp/ROOTED_FLAG");
                    builder.environment().put("REBIRTH_EXIT_ON_FAIL", "1");
                }
                final Process p = builder.start();
                process = p;
                running = true;
                readerThread = new Thread(() -> readProcessOutput(p), "rebirth-engine-log");
                readerThread.start();
                return true;
            } catch (Throwable t) {
                running = false;
                synchronized (logBuffer) {
                    logBuffer.append("start_exploit_error: ").append(t).append('\n');
                }
                return false;
            }
        }
    }

    private void readProcessOutput(Process p) {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                synchronized (logBuffer) {
                    logBuffer.append(line).append('\n');
                }
                FileOutputStream fileOut = logFileOut;
                if (fileOut != null) {
                    try {
                        fileOut.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                        fileOut.getFD().sync();
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            exitCode = p.waitFor();
        } catch (Throwable t) {
            exitCode = -1;
        }
        running = false;
        FileOutputStream fileOut = logFileOut;
        if (fileOut != null) {
            try { fileOut.close(); } catch (Throwable ignored) {}
            logFileOut = null;
        }
    }

    @Override
    public String getLog() {
        synchronized (logBuffer) {
            return logBuffer.toString();
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }

    @Override
    public String readMarker(String path) {
        if (path == null || !path.startsWith("/data/local/tmp/")) return null;
        return readText(path, 4096);
    }

    private static int clampPasses(int passes) {
        if (passes < 1) return 1;
        if (passes > 8) return 8;
        return passes;
    }

    private static void chmodExecutable(String path) {
        try {
            Os.chmod(path, 0755);
            return;
        } catch (Throwable ignored) {
        }
        File file = new File(path);
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(true, false);
        //noinspection ResultOfMethodCallIgnored
        file.setExecutable(true, false);
    }

    private static void appendFileLine(StringBuilder out, String path, String prefix) {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(path), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith(prefix)) {
                    out.append(line).append('\n');
                    return;
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static String readText(String path, int maxBytes) {
        File file = new File(path);
        if (!file.isFile()) return "";
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[maxBytes];
            int count = in.read(buffer);
            if (count <= 0) return "";
            return new String(buffer, 0, count, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "";
        }
    }

    private static String runCommand(String command) {
        StringBuilder out = new StringBuilder();
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", command)
                    .redirectErrorStream(true).start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                int lines = 0;
                while ((line = reader.readLine()) != null && lines++ < 200) {
                    out.append(line).append('\n');
                }
            }
            p.waitFor();
        } catch (Throwable t) {
            out.append("command_error: ").append(t).append('\n');
        }
        return out.toString();
    }
}

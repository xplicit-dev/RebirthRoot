package com.rebirthroot;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import rikka.shizuku.Shizuku;

/**
 * Owns the Shizuku bind. The actual exploit runs in Shizuku's UserService
 * process (uid 2000 with an ADB-started Shizuku), which survives this
 * activity and is daemon-backed.
 */
public final class EngineManager {

    public interface Listener {
        void onEngineUpdate();
    }

    public static final String EXPLOIT_PATH = "/data/local/tmp/rebirthroot/pwn_stage";
    public static final String PAYLOAD_PATH = "/data/local/tmp/rebirthroot/root_payload";
    public static final String MARKER_PATH = "/data/local/tmp/ROOTED_FLAG";
    public static final String SU_HELPER_PATH = "/data/local/tmp/rebirthroot/rebirth_su";
    public static final String SOCKET_HOLDER_PATH = "/data/local/tmp/rebirthroot/socket_holder";
    public static final String SOCKET_HOLDER_ACTIVE_PATH = "/data/local/tmp/rebirthroot/socket_holder.active";
    public static final int ROOT_SHELL_PORT = 14444;
    public static final int SHIZUKU_REQUEST_CODE = 4107;

    private static final int CHUNK_SIZE = 32 * 1024;
    private static EngineManager instance;

    private final Context app;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newFixedThreadPool(2);
    private final Object stateLock = new Object();
    private final Shizuku.UserServiceArgs userServiceArgs;

    private volatile IRebirthService service;
    private volatile Listener listener;
    private volatile boolean binding;
    private volatile boolean startedOrStarting;
    private volatile boolean starting;
    private volatile boolean startRequested;
    private volatile int pendingPasses = 4;
    private volatile String selectedMethodId = RootMethod.DEFAULT.id;
    private volatile boolean running;
    private volatile int exitCode = Integer.MIN_VALUE;
    private volatile String logText = "";
    private volatile String identity = "";
    private volatile String lastError;
    private volatile String diagnosticsText = "";
    private volatile boolean diagnosticsRunning;
    private volatile boolean prepareRunning;
    private volatile boolean ksuLoaded;
    private volatile boolean socketHolderActive;

    private volatile boolean rootAchieved;
    private volatile boolean failed;
    private volatile boolean quarantined;
    private volatile boolean stage1Done;
    private volatile boolean stage2Started;
    private volatile int attempt = -1;
    private volatile String phaseLine = "Idle";

    private final AtomicBoolean pollInFlight = new AtomicBoolean(false);
    private volatile boolean pollingActive;
    private final Runnable pollRunnable = new Runnable() {
        @Override
        public void run() {
            if (!pollingActive) return;
            pollOnce();
            main.postDelayed(this, 250);
        }
    };

    private final Shizuku.OnBinderReceivedListener binderReceivedListener = () -> {
        if (hasShizukuPermission()) ensureBound();
        notifyUi();
    };

    private final Shizuku.OnBinderDeadListener binderDeadListener = () -> {
        service = null;
        binding = false;
        notifyUi();
    };

    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (requestCode, grantResult) -> {
                if (requestCode == SHIZUKU_REQUEST_CODE &&
                        grantResult == PackageManager.PERMISSION_GRANTED) {
                    ensureBound();
                }
                notifyUi();
            };

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = IRebirthService.Stub.asInterface(binder);
            binding = false;
            lastError = null;
            main.post(() -> {
                if (startRequested) {
                    startRequested = false;
                    performStart();
                } else {
                    refreshState();
                }
                startPolling();
                notifyUi();
            });
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            binding = false;
            notifyUi();
        }
    };

    private EngineManager(Context context) {
        app = context.getApplicationContext();
        userServiceArgs = new Shizuku.UserServiceArgs(
                new ComponentName(app.getPackageName(), RebirthUserService.class.getName()))
                .daemon(true)
                .processNameSuffix("engine")
                .debuggable(BuildConfig.DEBUG)
                .version(BuildConfig.VERSION_CODE)
                .tag("rebirthroot-engine");
        initShizukuListeners();
        if (hasShizukuPermission()) ensureBound();
    }

    public static synchronized EngineManager get(Context context) {
        if (instance == null) instance = new EngineManager(context);
        return instance;
    }

    private void initShizukuListeners() {
        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
            Shizuku.addBinderDeadListener(binderDeadListener);
            Shizuku.addRequestPermissionResultListener(permissionListener);
        } catch (Throwable t) {
            lastError = "shizuku_listener: " + t;
        }
    }

    public void setListener(Listener value) {
        listener = value;
        if (value != null) {
            startPolling();
        } else {
            pollingActive = false;
        }
    }

    private void notifyUi() {
        Listener current = listener;
        if (current != null) main.post(current::onEngineUpdate);
    }

    public boolean hasShizukuBinder() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    public boolean hasShizukuPermission() {
        try {
            return hasShizukuBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    public int getShizukuUid() {
        try {
            return hasShizukuBinder() ? Shizuku.getUid() : -1;
        } catch (Throwable t) {
            return -1;
        }
    }

    public int getShizukuVersion() {
        try {
            return hasShizukuBinder() ? Shizuku.getVersion() : -1;
        } catch (Throwable t) {
            return -1;
        }
    }

    public void requestShizukuPermission() {
        try {
            if (hasShizukuBinder()) {
                Shizuku.requestPermission(SHIZUKU_REQUEST_CODE);
            }
        } catch (Throwable t) {
            lastError = "request_permission: " + t;
            notifyUi();
        }
    }

    public boolean isShizukuInstalled() {
        try {
            app.getPackageManager().getPackageInfo("moe.shizuku.privileged.api", 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public void ensureBound() {
        if (service != null || binding) return;
        if (!hasShizukuPermission()) return;
        binding = true;
        try {
            Shizuku.bindUserService(userServiceArgs, connection);
        } catch (Throwable t) {
            binding = false;
            lastError = "bind_service: " + t;
        }
        notifyUi();
    }

    public void startExploit(int passes) {
        int clamped = passes < 1 ? 1 : Math.min(passes, 8);
        pendingPasses = clamped;
        rootAchieved = false;
        failed = false;
        quarantined = false;
        stage1Done = false;
        stage2Started = false;
        attempt = -1;
        phaseLine = "Waiting for engine service";
        lastError = null;
        starting = false;
        socketHolderActive = false;

        if (service == null) {
            startRequested = true;
            ensureBound();
            notifyUi();
            return;
        }
        if (running && isServiceBusy()) return;
        performStart();
    }

    public void setSelectedMethod(String methodId) {
        selectedMethodId = RootMethod.fromId(methodId).id;
    }

    private boolean isServiceBusy() {
        try {
            return service != null && service.isRunning();
        } catch (Throwable t) {
            return false;
        }
    }

    private void performStart() {
        final IRebirthService current = service;
        if (current == null || starting) return;
        starting = true;
        startedOrStarting = true;
        DeviceProfile profile = DeviceProfile.current();
        final String methodId = RootMethod.fromId(selectedMethodId).id;
        logText = "";
        rootAchieved = false;
        failed = false;
        quarantined = false;
        stage1Done = false;
        stage2Started = false;
        attempt = -1;
        phaseLine = "Installing engine";
        socketHolderActive = false;
        notifyUi();

        io.execute(() -> {
            String error = null;
            boolean actuallyStarted = false;
            try {
                if (current.isPwnStageAlive()) {
                    error = "Previous attempt is still running — reboot required";
                } else if (profile == null) {
                    error = "No root profile for this device/kernel";
                } else if (!profile.supportsMethod(methodId)) {
                    error = "This root method is not enabled for this device/kernel";
                } else {
                    installAsset(current, profile.exploitAssetForMethod(methodId),
                            EXPLOIT_PATH);
                    installAsset(current, "root_payload", PAYLOAD_PATH);
                    installAsset(current, "rebirth_su", SU_HELPER_PATH);
                    installAsset(current, "socket_holder", SOCKET_HOLDER_PATH);
                    actuallyStarted = current.startExploit(
                            EXPLOIT_PATH, PAYLOAD_PATH, pendingPasses, methodId);
                    if (!actuallyStarted) error = "Engine refused to start";
                }
            } catch (Throwable t) {
                error = "Install/start failed: " + t;
            }
            final String finalError = error;
            final boolean started = actuallyStarted;
            main.post(() -> {
                starting = false;
                startedOrStarting = started;
                lastError = finalError;
                if (!started) {
                    failed = true;
                    phaseLine = finalError != null ? finalError : "Engine start failed";
                } else {
                    running = true;
                    phaseLine = "Exploit running";
                }
                startPolling();
                notifyUi();
            });
        });
    }

    private void installAsset(IRebirthService current, String assetName, String path)
            throws Exception {
        AssetManager assets = app.getAssets();
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        try (InputStream in = assets.open(assetName)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) > 0) all.write(buffer, 0, read);
        }
        byte[] bytes = all.toByteArray();
        int offset = 0;
        while (offset < bytes.length) {
            int count = Math.min(CHUNK_SIZE, bytes.length - offset);
            byte[] chunk = Arrays.copyOfRange(bytes, offset, offset + count);
            boolean last = offset + count >= bytes.length;
            if (!current.writeFile(path, offset, chunk, last)) {
                throw new IOException("writeFile failed at " + offset + " for " + path);
            }
            offset += count;
        }
    }

    public void startFromBoot(int passes) {
        pendingPasses = passes < 1 ? 1 : Math.min(passes, 8);
        startRequested = true;
        main.post(() -> {
            if (hasShizukuPermission()) ensureBound();
        });
    }

    public void startPolling() {
        if (pollingActive) return;
        pollingActive = true;
        main.post(pollRunnable);
    }

    private void refreshState() {
        pollOnce();
    }

    private void pollOnce() {
        final IRebirthService current = service;
        if (current == null || !pollInFlight.compareAndSet(false, true)) return;
        io.execute(() -> {
            try {
                final String newLog = current.getLog();
                final boolean nowRunning = current.isRunning();
                final int nowExit = current.getExitCode();
                final boolean nowKsu = current.isKernelSuLoaded();
                final String newIdentity = identity.isEmpty() ? current.getIdentity() : identity;
                final String holderMarker = current.readMarker(SOCKET_HOLDER_ACTIVE_PATH);
                final boolean nowHolderActive = holderMarker != null && !holderMarker.trim().isEmpty();
                main.post(() -> {
                    boolean changed = nowRunning != running || nowExit != exitCode
                            || nowKsu != ksuLoaded
                            || nowHolderActive != socketHolderActive;
                    if (!newLog.equals(logText)) {
                        logText = newLog;
                        changed = true;
                        analyzeLog();
                    }
                    if (newIdentity != null && !newIdentity.equals(identity)) {
                        identity = newIdentity;
                        changed = true;
                    }
                    running = nowRunning;
                    exitCode = nowExit;
                    ksuLoaded = nowKsu;
                    socketHolderActive = nowHolderActive;
                    if (changed) notifyUi();
                    pollInFlight.set(false);
                });
            } catch (Throwable t) {
                lastError = "poll: " + t;
                pollInFlight.set(false);
                notifyUi();
            }
        });
    }

    private static final Pattern ATTEMPT_PATTERN = Pattern.compile("STEP attempt=(\\d+)");

    private void analyzeLog() {
        String text = logText;
        boolean method466 = RootMethod.CVE_2026_143466.id.equals(selectedMethodId);
        rootAchieved = text.contains("PWN_SUCCESS");
        quarantined = text.contains("QUARANTINE")
                || text.contains("STAGEA_INVALID")
                || text.contains("STAGEA_POST_FAILED");
        boolean method466Failed = method466
                && (text.contains("cred/slide leak failed")
                || text.contains("bad slide")
                || text.contains("bad mapping")
                || text.contains("map failed")
                || text.contains("no cred")
                || text.contains("cap write missed all pages")
                || text.contains("selinux write did not land")
                || text.contains("ptrace handoff failed"));
        failed = !rootAchieved && (text.contains("STEP_ALL_FAILED")
                || text.contains("PWN_FAILED") || quarantined || method466Failed);
        stage1Done = text.contains("STAGEA_READY");

        int rootIndex = text.lastIndexOf("STEP_ROOT");
        stage2Started = false;
        if (rootIndex >= 0) {
            int lineEnd = text.indexOf('\n', rootIndex);
            String line = lineEnd < 0 ? text.substring(rootIndex)
                    : text.substring(rootIndex, lineEnd);
            stage2Started = line.contains("stage=2");
            phaseLine = line.trim();
        }

        Matcher matcher = ATTEMPT_PATTERN.matcher(text);
        int lastAttempt = -1;
        while (matcher.find()) {
            try {
                lastAttempt = Integer.parseInt(matcher.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        attempt = lastAttempt;

        if (rootAchieved) {
            phaseLine = "Root achieved";
        } else if (failed) {
            phaseLine = "Exploit failed";
        } else if (method466) {
            if (text.contains("[SAFE] ptrace handoff")) phaseLine = "Root handoff";
            else if (text.contains("[SAFE] cap_eff=")) phaseLine = "Capability write";
            else if (text.contains("[SAFE] candidate pages")) phaseLine = "Writing capabilities";
            else if (text.contains("[S] mapped=")) phaseLine = "Socket mapping";
            else if (text.contains("[S] cred=")) phaseLine = "Credential / KASLR leak";
            else if (startedOrStarting && text.trim().isEmpty()) phaseLine = "Exploit starting";
        } else if (quarantined) {
            phaseLine = "Quarantined — reboot required";
        } else if (text.contains("STEP_ALL_FAILED")) {
            phaseLine = "No root in this schedule";
        } else if (text.contains("PWN_FAILED")) {
            phaseLine = "Post-root stage failed";
        } else if (stage2Started) {
            phaseLine = "Stage 2 — waiting for second root";
        } else if (stage1Done) {
            phaseLine = "Stage 1 complete — searching stage 2";
        } else if (text.contains("STEP_ROOT")) {
            phaseLine = "Stage 1 — racing for credential leak";
        } else if (startedOrStarting && text.trim().isEmpty()) {
            phaseLine = "Exploit starting";
        }
    }

    public String getLog() { return logText; }
    public boolean isRunning() { return running; }
    public boolean isStarting() { return starting || startRequested; }
    public boolean isRootAchieved() { return rootAchieved; }
    public boolean isFailed() { return failed; }
    public boolean isQuarantined() { return quarantined; }
    public boolean isStage1Done() { return stage1Done; }
    public boolean isStage2Started() { return stage2Started; }
    public int getAttempt() { return attempt; }
    public int getExitCode() { return exitCode; }
    public String getPhaseLine() { return phaseLine; }
    public String getLastError() { return lastError; }
    public String getIdentity() { return identity; }

    public int getPwnPid() {
        final IRebirthService current = service;
        if (current == null) return -1;
        try {
            return current.getPwnPid();
        } catch (Throwable t) {
            return -1;
        }
    }

    public boolean isSocketHolderActive() { return socketHolderActive; }
    public boolean hasService() { return service != null; }
    public boolean isBinding() { return binding; }
    public int getPendingPasses() { return pendingPasses; }

    public void installEngineFilesOnly() {
        final IRebirthService current = service;
        if (current == null) {
            diagnosticsText = "Engine service is not connected yet.";
            notifyUi();
            return;
        }
        if (prepareRunning || starting) return;
        prepareRunning = true;
        DeviceProfile profile = DeviceProfile.current();
        diagnosticsText = "Installing bundled engine files…";
        notifyUi();
        io.execute(() -> {
            String result;
            try {
                String methodId = RootMethod.fromId(selectedMethodId).id;
                String asset = profile == null ? null
                        : profile.exploitAssetForMethod(methodId);
                if (profile == null || asset == null || asset.isEmpty()) {
                    result = "No enabled exploit profile for this device/kernel; pwn_stage was not installed.";
                } else {
                    installAsset(current, asset, EXPLOIT_PATH);
                    installAsset(current, "root_payload", PAYLOAD_PATH);
                    installAsset(current, "rebirth_su", SU_HELPER_PATH);
                    installAsset(current, "socket_holder", SOCKET_HOLDER_PATH);
                    result = "Installed " + profile.id + " / "
                            + RootMethod.fromId(methodId).shortName
                            + ", root payload and SU helper under /data/local/tmp.\n" +
                            "Run checks to verify permissions.";
                }
            } catch (Throwable t) {
                result = "Install failed: " + t;
            }
            final String text = result;
            main.post(() -> {
                prepareRunning = false;
                diagnosticsText = text;
                notifyUi();
            });
        });
    }

    public boolean isPrepareRunning() { return prepareRunning; }

    public boolean installSuHelperBlocking() {
        final IRebirthService current = service;
        if (current == null) return false;
        try {
            installAsset(current, "rebirth_su", SU_HELPER_PATH);
            return true;
        } catch (Throwable t) {
            lastError = "su helper install: " + t;
            return false;
        }
    }

    public String runSuCommandBlocking(String command) {
        final IRebirthService current = service;
        if (current == null) return "SU_ERROR: engine service not connected";
        try {
            return current.runSuCommand(command);
        } catch (Throwable t) {
            return "SU_ERROR: " + t;
        }
    }
    public String runShellCommandBlocking(String command) {
        final IRebirthService current = service;
        if (current == null) return "SHELL_ERROR: engine service not connected";
        try {
            return current.runShellCommand(command);
        } catch (Throwable t) {
            return "SHELL_ERROR: " + t;
        }
    }

    public boolean isKernelSuLoaded() { return ksuLoaded; }
    public boolean isPwnStageAlive() {
        IRebirthService current = service;
        if (current == null) return false;
        try {
            return current.isPwnStageAlive();
        } catch (Throwable t) {
            return false;
        }
    }
    public float getLoad1() {
        IRebirthService current = service;
        if (current == null) return -1f;
        try {
            return current.getLoad1();
        } catch (Throwable t) {
            return -1f;
        }
    }

    public void runDiagnostics() {
        final IRebirthService current = service;
        if (current == null) {
            diagnosticsText = "Engine service is not connected yet.";
            notifyUi();
            return;
        }
        if (diagnosticsRunning) return;
        diagnosticsRunning = true;
        diagnosticsText = "Running shell checks…";
        notifyUi();
        io.execute(() -> {
            String text;
            try {
                text = current.getDiagnostics();
            } catch (Throwable t) {
                text = "Diagnostics failed: " + t;
            }
            final String result = text;
            main.post(() -> {
                diagnosticsRunning = false;
                diagnosticsText = result;
                notifyUi();
            });
        });
    }

    public String getDiagnosticsText() { return diagnosticsText; }
    public boolean isDiagnosticsRunning() { return diagnosticsRunning; }

    public void rebootDevice() {
        final IRebirthService current = service;
        if (current == null) return;
        io.execute(() -> {
            try {
                current.rebootDevice();
            } catch (Throwable ignored) {
            }
        });
    }
}

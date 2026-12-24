package com.rebirthroot;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.Editable;
import android.text.TextUtils;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.rebirthroot.databinding.ActivityMainBinding;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {

    private static final int PASSES = 8;
    private static final long MIN_BOOT_AGE_MS = 120_000L;
    private static final String REPO_URL = "https://github.com/xplicit-dev/RebirthRoot";

    private static final String EXPLOIT_SCRIPT_143204 =
            "# RebirthRoot engine — CVE-2026-143204\n" +
            "$ export REBIRTH_PASSES=" + PASSES + "\n" +
            "$ export REBIRTH_PAYLOAD_PATH=/data/local/tmp/rebirthroot/root_payload\n" +
            "$ export REBIRTH_MARKER_PATH=/data/local/tmp/ROOTED_FLAG\n" +
            "$ export REBIRTH_EXIT_ON_FAIL=1\n" +
            "$ /data/local/tmp/rebirthroot/pwn_stage\n\n";
    private static final String EXPLOIT_SCRIPT_143466 =
            "# RebirthRoot engine — CVE-2026-143466\n" +
            "$ export UAR466_SAFE_WAIT_MAP=1\n" +
            "$ export UAR466_PAYLOAD_PATH=/data/local/tmp/rebirthroot/root_payload\n" +
            "$ /data/local/tmp/rebirthroot/pwn_stage\n\n";

    private ActivityMainBinding b;
    private EngineManager engine;
    private SharedPreferences prefs;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService rootProbeExecutor = Executors.newSingleThreadExecutor();
    private boolean rootDetected;
    private boolean rootProbeStarted;
    private boolean rootProbeInFlight;
    private long lastRootProbeAt;
    private String rootStatusDetail = "Detecting root status";
    private boolean rootProbeActive;
    private boolean rebootRequested;
    private boolean failedThisBoot;
    private final Runnable rootProbeTicker = new Runnable() {
        @Override
        public void run() {
            if (!rootProbeActive) return;
            if (!runActive && b.homeContainer.getVisibility() == View.VISIBLE) {
                requestRootStatusProbe();
            }
            main.postDelayed(this, 2500);
        }
    };

    private final ExecutorService readinessExecutor = Executors.newSingleThreadExecutor();
    private final Runnable readinessTicker = new Runnable() {
        @Override
        public void run() {
            if (!readinessActive) return;
            if (!runActive && b.homeContainer.getVisibility() == View.VISIBLE) {
                requestReadinessCheck();
            }
            main.postDelayed(this, 1500);
        }
    };
    private boolean readinessActive;
    private boolean readinessInFlight;
    private boolean readinessChecked;
    private float load1 = -1f;
    private boolean pwnStageAlive;
    private boolean readyToExploit;
    private String readinessMessage = "Checking phone readiness…";
    private final ExecutorService rootTerminalExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService socketHolderExecutor = Executors.newSingleThreadExecutor();
    private final StringBuilder rootTerminalBuffer = new StringBuilder();
    private String rootTerminalDraft = "";
    private boolean rootTerminalWatcherGuard;
    private boolean rootTerminalBusy;
    private boolean rootTerminalScrollPending;
    private boolean rootTerminalKeyboardWanted;
    private final Runnable rootTerminalDraftRender = () -> {
        if (b != null) renderRootTerminal();
    };
    private boolean reducingLoad;
    private boolean handoffInProgress;
    private boolean socketHolderRequestInFlight;
    private boolean surveyRunning;

    private String suManagerId = "auto";
    private String suCustomPackage = "";
    private String resolvedManagerPackage;
    private RootMethod rootMethod = RootMethod.DEFAULT;

    private final StringBuilder terminalBuffer = new StringBuilder();
    private String lastEngineLog = "";
    private boolean runActive;
    private boolean runDone;
    private boolean runSuccess;

    private boolean diagnosticsRequested;
    private String selinuxState = "—";
    private AlertDialog suPickerDialog;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        ViewCompat.setOnApplyWindowInsetsListener(b.getRoot(), (view, windowInsets) -> {
            Insets insets = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout()
                    | WindowInsetsCompat.Type.ime());
            view.setPadding(insets.left, insets.top, insets.right, insets.bottom);
            return windowInsets;
        });

        prefs = getSharedPreferences("rebirth", MODE_PRIVATE);
        long failedBootWall = prefs.getLong("failed_boot_wall", Long.MIN_VALUE);
        if (failedBootWall != Long.MIN_VALUE) {
            long nowBootWall = System.currentTimeMillis() - SystemClock.elapsedRealtime();
            if (Math.abs(nowBootWall - failedBootWall) < 5000L) {
                failedThisBoot = true;
            } else {
                prefs.edit().remove("failed_boot_wall").apply();
            }
        }
        suManagerId = prefs.getString("su_manager", "auto");
        if (SuManagerSupport.indexOf(suManagerId) == 0 && !"auto".equals(suManagerId)) {
            suManagerId = "auto";
        }
        suCustomPackage = prefs.getString("su_custom_package", "");
        rootMethod = RootMethod.fromId(
                prefs.getString("root_method", RootMethod.DEFAULT.id));

        engine = EngineManager.get(this);
        setupDevice();
        setupSuManagerUi();
        setupRootMethodUi();
        engine.setSelectedMethod(rootMethod.id);
        setupActions();
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (b.terminalContainer.getVisibility() == View.VISIBLE
                        || b.rootTerminalContainer.getVisibility() == View.VISIBLE) {
                    showHome();
                } else {
                    finish();
                }
            }
        });

        engine.setListener(this::onEngineUpdate);
        renderAll();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (b != null) {
            renderAll();
            rootProbeActive = true;
            main.removeCallbacks(rootProbeTicker);
            main.post(rootProbeTicker);
            readinessActive = true;
            main.removeCallbacks(readinessTicker);
            main.post(readinessTicker);
        }
    }

    @Override
    protected void onPause() {
        rootProbeActive = false;
        main.removeCallbacks(rootProbeTicker);
        readinessActive = false;
        main.removeCallbacks(readinessTicker);
        super.onPause();
    }

    private void setupDevice() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String deviceName = model;
        if (!manufacturer.isEmpty() && !model.toLowerCase().startsWith(manufacturer.toLowerCase())) {
            deviceName = manufacturer + " " + model;
        }
        b.deviceModel.setText(deviceName.isEmpty() ? "—" : deviceName);
        b.deviceAndroid.setText(Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        String kernel = System.getProperty("os.version");
        b.deviceKernel.setText(kernel == null || kernel.isEmpty() ? "—" : kernel);
        b.deviceAbi.setText(Build.SUPPORTED_ABIS.length == 0 ? "—" : Build.SUPPORTED_ABIS[0]);
        b.deviceSelinux.setText(selinuxState);
    }

    private void renderDeviceProfile() {
        DeviceProfile profile = DeviceProfile.current();
        int green = ContextCompat.getColor(this, R.color.success_green);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int primary = ContextCompat.getColor(this, R.color.text_primary);
        b.deviceProfile.setTextColor(primary);
        if (profile == null) {
            b.deviceProfile.setText("Unsupported kernel");
            b.deviceProfile.setTextColor(red);
            b.deviceProfileDetail.setText("No profile matches this device and kernel.");
        } else if (!profile.hasExploitProfile()) {
            b.deviceProfile.setText(profile.label + " · survey only");
            b.deviceProfileDetail.setText("Profile recognized; root support is not enabled in this build.");
        } else {
            b.deviceProfile.setText(profile.label);
            b.deviceProfile.setTextColor(green);
            b.deviceProfileDetail.setText("Device and kernel profile matched.");
        }
    }

    private void collectDeviceSurvey() {
        if (surveyRunning) return;
        surveyRunning = true;
        b.btnDeviceSurvey.setEnabled(false);
        b.btnDeviceSurvey.setText("Collecting…");
        final String command =
                "echo '## id'; id; " +
                "echo '## selinux'; getenforce; " +
                "echo '## uname'; uname -a; " +
                "echo '## version'; cat /proc/version; " +
                "echo '## cmdline'; cat /proc/cmdline 2>&1; " +
                "echo '## sysctls'; for f in /proc/sys/kernel/io_uring_disabled " +
                "/proc/sys/kernel/kptr_restrict /proc/sys/kernel/randomize_va_space " +
                "/proc/sys/kernel/unprivileged_userns_clone /proc/sys/net/core/optmem_max " +
                "/proc/sys/kernel/yama/ptrace_scope; do printf '%s=' \"$f\"; " +
                "cat \"$f\" 2>&1; done; " +
                "echo '## status'; grep -E '^(Uid|Gid|Groups|CapEff|Seccomp):' /proc/self/status; " +
                "echo '## cpu features'; grep -m1 '^Features' /proc/cpuinfo; " +
                "echo '## slabinfo'; grep -E '^(skbuff_fclone_cache|skbuff_head_cache|" +
                "kmalloc-(1k|2k|512|256)) ' /proc/slabinfo 2>&1; " +
                "echo '## btf'; wc -c /sys/kernel/btf/vmlinux 2>&1; " +
                "sha256sum /sys/kernel/btf/vmlinux 2>&1; " +
                "echo '## kallsyms'; head -3 /proc/kallsyms; " +
                "echo '## boot'; getprop ro.boot.verifiedbootstate; " +
                "getprop ro.boot.flash.locked; " +
                "echo '## binaries'; ls -lZ /system/bin/ueventd /system/bin/su 2>&1";
        readinessExecutor.execute(() -> {
            StringBuilder out = new StringBuilder();
            out.append("RebirthRoot device survey\n");
            out.append("timestamp=").append(new java.util.Date()).append('\n');
            out.append("app=").append(BuildConfig.VERSION_NAME)
                    .append(" (").append(BuildConfig.VERSION_CODE).append(")\n");
            out.append("manufacturer=").append(Build.MANUFACTURER).append('\n');
            out.append("device=").append(Build.DEVICE).append('\n');
            out.append("model=").append(Build.MODEL).append('\n');
            out.append("product=").append(Build.PRODUCT).append('\n');
            out.append("display=").append(Build.DISPLAY).append('\n');
            out.append("fingerprint=").append(Build.FINGERPRINT).append('\n');
            out.append("hardware=").append(Build.HARDWARE).append('\n');
            out.append("board=").append(Build.BOARD).append('\n');
            out.append("android=").append(Build.VERSION.RELEASE)
                    .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
            out.append("security_patch=").append(Build.VERSION.SECURITY_PATCH).append('\n');
            out.append("abi=").append(TextUtils.join(",", Build.SUPPORTED_ABIS)).append('\n');
            out.append("java_os_version=").append(System.getProperty("os.version")).append('\n');
            DeviceProfile profile = DeviceProfile.current();
            out.append("profile=").append(profile == null ? "none" : profile.id).append('\n');
            out.append("profile_exploit_enabled=")
                    .append(profile != null && profile.hasExploitProfile()).append('\n');
            out.append("\n# shell via Shizuku\n");
            if (engine.hasService()) {
                out.append(engine.runShellCommandBlocking(command));
            } else {
                out.append("engine_service=unavailable; start Shizuku and allow RebirthRoot access, then retry.\n");
            }
            final String text = out.toString();
            main.post(() -> {
                if (b == null) return;
                surveyRunning = false;
                b.btnDeviceSurvey.setEnabled(true);
                b.btnDeviceSurvey.setText("Copy device survey");
                showSurveyDialog(text);
            });
        });
    }

    private void showSurveyDialog(String text) {
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("RebirthRoot device survey")
                .setMessage(text)
                .setNegativeButton("Close", null)
                .setPositiveButton("Copy", (d, which) -> {
                    ClipboardManager clipboard =
                            (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(ClipData.newPlainText(
                                "RebirthRoot device survey", text));
                        Toast.makeText(this, "Device survey copied", Toast.LENGTH_SHORT).show();
                    }
                })
                .create();
        dialog.show();
        TextView message = dialog.findViewById(android.R.id.message);
        if (message != null) message.setTextIsSelectable(true);
    }

    private void setupSuManagerUi() {
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_item, SuManagerSupport.LABELS);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        b.spinnerSuManager.setAdapter(adapter);
        b.spinnerSuManager.setSelection(SuManagerSupport.indexOf(suManagerId), false);
        updateCustomRowVisibility();

        b.spinnerSuManager.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                String selected = SuManagerSupport.idAt(position);
                if (!selected.equals(suManagerId)) {
                    suManagerId = selected;
                    prefs.edit().putString("su_manager", selected).apply();
                    renderAll();
                    if ("other".equals(selected)) showSuAppPicker();
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
    }

    private void setupRootMethodUi() {
        b.spinnerRootMethod.setAdapter(new RootMethodAdapter());
        b.spinnerRootMethod.setSelection(RootMethod.indexOf(rootMethod.id), false);
        b.spinnerRootMethod.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (runActive) return;
                RootMethod selected = RootMethod.ALL[position];
                if (selected == rootMethod) return;
                rootMethod = selected;
                prefs.edit().putString("root_method", selected.id).apply();
                engine.setSelectedMethod(selected.id);
                readinessChecked = false;
                requestReadinessCheck();
                renderAll();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
    }

    private void renderRootMethodCard() {
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int green = ContextCompat.getColor(this, R.color.success_green);
        b.methodDescription.setText(rootMethod.description);
        b.methodDescription.setTextColor(rootMethod.requiresBootSettle ? neutral : green);
        b.spinnerRootMethod.setEnabled(!runActive);
        int wanted = RootMethod.indexOf(rootMethod.id);
        if (b.spinnerRootMethod.getSelectedItemPosition() != wanted) {
            b.spinnerRootMethod.setSelection(wanted, false);
        }
    }

    private void setupActions() {
        b.btnShizukuAccess.setOnClickListener(v -> handleShizukuAccess());
        b.btnSuPick.setOnClickListener(v -> showSuAppPicker());
        b.suCustomRow.setOnClickListener(v -> showSuAppPicker());
        b.btnExploit.setOnClickListener(v -> handleExploitClick());
        b.btnExploitAnyway.setOnClickListener(v -> confirmExploitAnyway());
        b.btnReduceLoad.setOnClickListener(v -> reduceCpuLoad());
        b.btnHandoffRoot.setOnClickListener(v -> assignRootToManager());
        b.btnSocketHolder.setOnClickListener(v -> requestSocketHolder());
        b.btnTerminalBack.setOnClickListener(v -> showHome());
        b.btnDone.setOnClickListener(v -> {
            runDone = false;
            runSuccess = false;
            showHome();
        });
        b.btnCopyLogs.setOnClickListener(v -> copyTerminalLog());
        b.btnUnrootReboot.setOnClickListener(v -> confirmUnrootAndReboot());
        b.headerGithub.setOnClickListener(v -> openUrl(REPO_URL));
        b.btnAboutGithub.setOnClickListener(v ->
                openUrl(REPO_URL));
        b.btnDeviceSurvey.setOnClickListener(v -> collectDeviceSurvey());
        b.aboutRepoText.setOnClickListener(v ->
                openUrl(REPO_URL));
        b.tabHome.setOnClickListener(v -> {
            if (b.terminalContainer.getVisibility() == View.VISIBLE
                    || b.rootTerminalContainer.getVisibility() == View.VISIBLE) {
                showHome();
            }
        });
        b.tabRootTerminal.setOnClickListener(v -> showRootTerminal());
        b.rootTerminalTyping.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                if (rootTerminalWatcherGuard) return;
                rootTerminalDraft = s.toString();
                main.removeCallbacks(rootTerminalDraftRender);
                main.postDelayed(rootTerminalDraftRender, 40);
            }
        });
        b.rootTerminalTyping.setOnEditorActionListener((v, actionId, event) -> {
            submitRootTerminalLine();
            return true;
        });
        b.rootTerminalTyping.setOnKeyListener((v, keyCode, event) -> {
            if (event.getAction() == KeyEvent.ACTION_DOWN
                    && (keyCode == KeyEvent.KEYCODE_ENTER
                    || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)) {
                submitRootTerminalLine();
                return true;
            }
            return false;
        });
        b.rootTerminalLog.setOnClickListener(v -> focusRootTerminalInput());
        b.rootTerminalLog.setTextIsSelectable(false);
        b.rootTerminalLog.setOnLongClickListener(v -> {
            copyRootTerminalLog();
            return true;
        });
        b.rootTerminalScroll.setOnClickListener(v -> focusRootTerminalInput());
        // The keyboard resizes the window; follow the prompt back to the bottom.
        b.rootTerminalScroll.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
                    if ((bottom - top) != (oldBottom - oldTop)) scrollRootTerminalToBottom();
                });
        b.btnCmdId.setOnClickListener(v -> runRootCommand("id"));
        b.btnCmdGetprop.setOnClickListener(v -> runRootCommand(
                "getprop ro.product.model; getprop ro.build.fingerprint"));
        b.btnCmdGetenforce.setOnClickListener(v -> runRootCommand("getenforce"));
        b.btnCmdUname.setOnClickListener(v -> runRootCommand("uname -a"));
        b.btnCmdBootState.setOnClickListener(v -> runRootCommand(
                "getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked"));
        b.btnCmdClear.setOnClickListener(v -> clearRootTerminal());
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Throwable t) {
            Toast.makeText(this, "No browser available", Toast.LENGTH_SHORT).show();
        }
    }

    private void updateCustomRowVisibility() {
        b.suCustomRow.setVisibility("other".equals(suManagerId) ? View.VISIBLE : View.GONE);
    }

    private void handleShizukuAccess() {
        if (!engine.hasShizukuBinder()) {
            if (!engine.isShizukuInstalled()) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW,
                            Uri.parse("https://shizuku.rikka.app/download/")));
                } catch (Throwable t) {
                    Toast.makeText(this, "Shizuku is not installed", Toast.LENGTH_SHORT).show();
                }
                return;
            }
            Intent launch = getPackageManager()
                    .getLaunchIntentForPackage("moe.shizuku.privileged.api");
            if (launch != null) {
                startActivity(launch);
            } else {
                Toast.makeText(this, "Open Shizuku to start its service", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        if (!engine.hasShizukuPermission()) {
            engine.requestShizukuPermission();
            return;
        }
        if (!engine.hasService()) {
            engine.ensureBound();
        }
    }

    private void handleExploitClick() {
        if (runActive || runDone) {
            showTerminal();
            return;
        }
        if (!readyToExploit) {
            renderExploitReadiness();
            Toast.makeText(this, readinessMessage, Toast.LENGTH_SHORT).show();
            return;
        }
        if (!engine.hasService()) {
            Toast.makeText(this, "Allow Shizuku access first", Toast.LENGTH_SHORT).show();
            return;
        }
        beginRun();
    }

    private void beginRun() {
        DeviceProfile profile = DeviceProfile.current();
        if (profile == null || !profile.supportsMethod(rootMethod.id)) {
            Toast.makeText(this, "Selected root method is not enabled for this device",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        runActive = true;
        runDone = false;
        runSuccess = false;
        lastEngineLog = "";
        terminalBuffer.setLength(0);
        resolvedManagerPackage = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);

        terminalBuffer.append(buildDeviceLogHeader());
        terminalBuffer.append(rootMethod == RootMethod.CVE_2026_143466
                ? EXPLOIT_SCRIPT_143466 : EXPLOIT_SCRIPT_143204);
        terminalBuffer.append("# SU manager: ")
                .append(resolvedManagerPackage == null ? "none detected" : resolvedManagerPackage)
                .append("\n");

        b.terminalResult.setVisibility(View.GONE);
        b.btnCopyLogs.setVisibility(View.GONE);
        b.btnDone.setVisibility(View.GONE);
        b.terminalStatus.setText("Starting");
        updateTerminalText(true);
        showTerminal();
        engine.setSelectedMethod(rootMethod.id);
        engine.startExploit(PASSES);
        renderAll();
    }

    private String buildDeviceLogHeader() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String device = model;
        if (!manufacturer.isEmpty()
                && !model.toLowerCase(Locale.ROOT).startsWith(manufacturer.toLowerCase(Locale.ROOT))) {
            device = manufacturer + " " + model;
        }
        String abi = Build.SUPPORTED_ABIS.length == 0 ? "—" : Build.SUPPORTED_ABIS[0];
        String manager = resolvedManagerPackage == null ? "none selected"
                : SuManagerSupport.packageLabel(resolvedManagerPackage)
                + " (" + resolvedManagerPackage + ")";
        return "# RebirthRoot device info\n" +
                "# Model: " + device + "\n" +
                "# Android: " + Build.VERSION.RELEASE
                + " (API " + Build.VERSION.SDK_INT + ")\n" +
                "# Kernel: " + System.getProperty("os.version") + "\n" +
                "# Method: " + rootMethod.shortName + " — " + rootMethod.tagline + "\n" +
                "# ABI: " + abi + "\n" +
                "# SELinux: " + selinuxState + "\n" +
                "# SU manager: " + manager + "\n" +
                "# App version: " + BuildConfig.VERSION_NAME
                + " (" + BuildConfig.VERSION_CODE + ")\n\n";
    }

    private void onEngineUpdate() {
        if (b == null) return;

        String log = engine.getLog();
        if (runActive && !log.equals(lastEngineLog)) {
            if (log.startsWith(lastEngineLog)) {
                String delta = log.substring(lastEngineLog.length());
                if (!delta.isEmpty()) appendTerminal(delta);
            } else {
                appendTerminal(log);
            }
            lastEngineLog = log;
            updateTerminalText(true);
        }

        if (!engine.hasService()) diagnosticsRequested = false;
        if (engine.hasService() && !diagnosticsRequested) {
            diagnosticsRequested = true;
            engine.runDiagnostics();
        }
        String diagnostics = engine.getDiagnosticsText();
        if (diagnostics != null) {
            if (diagnostics.contains("Permissive")) {
                selinuxState = "Permissive";
            } else if (diagnostics.contains("Enforcing")) {
                selinuxState = "Enforcing";
            }
        }

        if (runActive && !runDone) {
            if (engine.isRootAchieved()) {
                // The SU-manager handoff is manual: the user taps "Assign root" on Home.
                if (resolvedManagerPackage == null) {
                    appendTerminal("\n# No SU manager selected — root only.\n");
                } else {
                    appendTerminal("\n# Root session is live. Handoff is manual —"
                            + " tap \"Assign root\" on Home to hand it to "
                            + resolvedManagerPackage + ".\n");
                }
                completeRun(true);
            } else if (engine.isFailed()
                    || (engine.getExitCode() != Integer.MIN_VALUE
                    && !engine.isStarting() && !engine.isRunning())) {
                String error = engine.getLastError();
                if (error != null && !error.isEmpty()) appendTerminal("\n# " + error + "\n");
                String phase = engine.getPhaseLine();
                if (phase != null && !phase.isEmpty()) appendTerminal("# " + phase + "\n");
                appendTerminal("\n# Exploit failed.\n");
                completeRun(false);
            }
        }

        renderAll();
    }

    private static String prefixScript(String script) {
        StringBuilder out = new StringBuilder();
        for (String line : script.split("\n")) {
            if (line.isEmpty()) continue;
            out.append("$ ").append(line).append('\n');
        }
        return out.toString();
    }

    private void completeRun(boolean success) {
        if (runDone) return;
        runDone = true;
        runActive = false;
        runSuccess = success;
        if (success) {
            appendTerminal("\n# Root successful.\n");
            failedThisBoot = false;
            prefs.edit().remove("failed_boot_wall").apply();
            rootProbeStarted = true;
            rootDetected = true;
            rootStatusDetail = engine.isKernelSuLoaded()
                    ? "KernelSU active" : "Root shell available";
            // The SELinux write succeeded before PWN_SUCCESS; refresh the
            // diagnostics-backed label so the Device info card does not keep
            // the pre-root "Enforcing" value.
            selinuxState = "Permissive";
            diagnosticsRequested = false;
            engine.runDiagnostics();
        } else {
            failedThisBoot = true;
            prefs.edit().putLong("failed_boot_wall",
                    System.currentTimeMillis() - SystemClock.elapsedRealtime()).apply();
        }
        b.terminalResult.setText(success ? "Success" : "Failed");
        b.terminalResult.setTextColor(ContextCompat.getColor(this,
                success ? R.color.success_green : R.color.nothing_red_bright));
        b.terminalResult.setVisibility(View.VISIBLE);
        b.btnCopyLogs.setVisibility(View.VISIBLE);
        b.btnDone.setVisibility(success ? View.VISIBLE : View.GONE);
        b.terminalStatus.setText(success ? "Success" : "Failed");
        updateTerminalText(true);
        renderAll();
    }

    private void renderAll() {
        if (b == null) return;
        renderDeviceProfile();
        renderTabs();
        renderRootStatusCard();
        renderRootMethodCard();
        renderShizukuState();
        renderSuStatus();
        renderCustomManagerRow();
        if (b.homeContainer.getVisibility() == View.VISIBLE) {
            renderExploitReadiness();
            renderExploitButton();
            renderHandoffCard();
            renderSteps();
            renderSocketHolderCard();
        }
        renderTerminalStatus();
        b.deviceSelinux.setText(selinuxState);
    }

    private void confirmUnrootAndReboot() {
        new AlertDialog.Builder(this)
                .setTitle("Unroot & reboot?")
                .setMessage("Reboot the phone and clear the in-memory root, loaded KernelSU module and permissive SELinux state.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Unroot & Reboot", (dialog, which) -> performUnrootAndReboot())
                .show();
    }

    private void performUnrootAndReboot() {
        if (rebootRequested) return;
        rebootRequested = true;
        b.btnUnrootReboot.setEnabled(false);
        b.btnUnrootReboot.setText("Rebooting…");
        Toast.makeText(this, "Rebooting to clear root…", Toast.LENGTH_SHORT).show();
        engine.rebootDevice();
    }

    private void renderRootStatusCard() {
        if (!rootProbeStarted) {
            b.rootStatusTitle.setText("Checking…");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
            b.rootStatusDetail.setText("Detecting root status");
        } else if (rootDetected) {
            b.rootStatusTitle.setText("Rooted");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.success_green));
            b.rootStatusDetail.setText(rootStatusDetail);
        } else {
            b.rootStatusTitle.setText("Not rooted");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
            b.rootStatusDetail.setText("No active root session");
        }
        int dotColor = !rootProbeStarted ? R.color.text_muted
                : rootDetected ? R.color.success_green : R.color.text_muted;
        b.statusDot.setBackgroundTintList(
                ColorStateList.valueOf(ContextCompat.getColor(this, dotColor)));
        b.btnUnrootReboot.setVisibility(rootDetected ? View.VISIBLE : View.GONE);
        if (rootDetected && !rebootRequested) {
            b.btnUnrootReboot.setEnabled(true);
            b.btnUnrootReboot.setText("Unroot & Reboot");
        }
    }

    private void requestRootStatusProbe() {
        long now = SystemClock.uptimeMillis();
        if (rootProbeInFlight || now - lastRootProbeAt < 1200) return;
        lastRootProbeAt = now;
        rootProbeInFlight = true;
        rootProbeExecutor.execute(() -> {
            boolean shell = SuManagerSupport.probeRootShell();
            boolean ksu = engine.isKernelSuLoaded();
            boolean rooted = shell || ksu;
            String detail = shell ? "Root shell available"
                    : ksu ? "KernelSU active" : "No active root session";
            main.post(() -> {
                rootProbeInFlight = false;
                boolean changed = !rootProbeStarted || rooted != rootDetected
                        || !detail.equals(rootStatusDetail);
                rootProbeStarted = true;
                rootDetected = rooted;
                rootStatusDetail = detail;
                if (changed && b != null) renderAll();
            });
        });
    }

    private void renderShizukuState() {
        boolean service = engine.hasService();
        boolean binder = engine.hasShizukuBinder();
        boolean permission = engine.hasShizukuPermission();

        if (service) {
            int uid = engine.getShizukuUid();
            String identity = uid == 0 ? "root" : uid == 2000 ? "ADB shell" : "uid " + uid;
            b.shizukuStatus.setText("Connected  •  " + identity);
            b.btnShizukuAccess.setVisibility(View.GONE);
        } else if (!binder) {
            if (!engine.isShizukuInstalled()) {
                b.shizukuStatus.setText("Not installed");
                b.btnShizukuAccess.setText("Install");
            } else {
                b.shizukuStatus.setText("Not running");
                b.btnShizukuAccess.setText("Open");
            }
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        } else if (!permission) {
            b.shizukuStatus.setText("Permission required");
            b.btnShizukuAccess.setText("Allow");
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        } else {
            b.shizukuStatus.setText(engine.isBinding() ? "Connecting…" : "Service not connected");
            b.btnShizukuAccess.setText("Connect");
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        }
    }

    private void renderSuStatus() {
        String label = SuManagerSupport.labelOf(suManagerId);
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        String status;
        if ("auto".equals(suManagerId)) {
            status = pkg == null ? "No supported manager detected"
                    : "Detected: " + SuManagerSupport.packageLabel(pkg) + " (" + pkg + ")";
        } else if ("other".equals(suManagerId)) {
            if (suCustomPackage.isEmpty()) {
                status = "No app selected";
            } else if (!SuManagerSupport.isValidPackageName(suCustomPackage)) {
                status = "Invalid app selection";
            } else if (!SuManagerSupport.isInstalled(this, suCustomPackage)) {
                status = "Not installed: " + suCustomPackage;
            } else {
                status = "Selected: " + SuManagerSupport.appLabel(this, suCustomPackage);
            }
        } else {
            status = pkg == null ? label + " is not installed"
                    : "Selected: " + SuManagerSupport.packageLabel(pkg);
        }
        if (engine.isKernelSuLoaded()) status += "  •  KernelSU active";
        b.suStatusText.setText(status);
    }

    private void renderCustomManagerRow() {
        if (!"other".equals(suManagerId)) {
            b.suCustomRow.setVisibility(View.GONE);
            return;
        }
        b.suCustomRow.setVisibility(View.VISIBLE);
        int muted = ContextCompat.getColor(this, R.color.text_muted);
        if (suCustomPackage.isEmpty()) {
            b.suCustomIcon.setImageResource(R.drawable.ic_flame);
            b.suCustomIcon.setImageTintList(ColorStateList.valueOf(muted));
            b.suCustomName.setText("No app selected");
            b.suCustomPackageText.setText("Choose an installed app");
            b.btnSuPick.setText("Choose app");
            return;
        }
        try {
            PackageManager pm = getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(suCustomPackage, 0);
            CharSequence label = ai.loadLabel(pm);
            b.suCustomIcon.setImageDrawable(ai.loadIcon(pm));
            b.suCustomIcon.setImageTintList(null);
            b.suCustomName.setText(label == null || label.length() == 0
                    ? suCustomPackage : label.toString());
            b.suCustomPackageText.setText(suCustomPackage);
        } catch (Throwable t) {
            b.suCustomIcon.setImageResource(R.drawable.ic_flame);
            b.suCustomIcon.setImageTintList(ColorStateList.valueOf(muted));
            b.suCustomName.setText("App not installed");
            b.suCustomPackageText.setText(suCustomPackage);
        }
        b.btnSuPick.setText("Change");
    }

    private void showSuAppPicker() {
        if (suPickerDialog != null && suPickerDialog.isShowing()) return;
        View content = LayoutInflater.from(this).inflate(R.layout.dialog_su_app_picker, null);
        EditText search = content.findViewById(R.id.appPickerSearch);
        ListView list = content.findViewById(R.id.appPickerList);
        SuAppPickerAdapter adapter = new SuAppPickerAdapter(loadInstalledApps());
        list.setAdapter(adapter);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                adapter.filter(s.toString());
            }
        });

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Select SU manager")
                .setView(content)
                .setNegativeButton("Cancel", null)
                .create();
        list.setOnItemClickListener((parent, view, position, id) -> {
            AppEntry entry = adapter.getItem(position);
            dialog.dismiss();
            selectCustomManager(entry.info.packageName);
        });
        dialog.setOnDismissListener(d -> {
            if (suPickerDialog == dialog) suPickerDialog = null;
        });
        suPickerDialog = dialog;
        dialog.show();
        Window window = dialog.getWindow();
        if (window != null) {
            int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.92f);
            window.setLayout(width, WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    private List<AppEntry> loadInstalledApps() {
        PackageManager pm = getPackageManager();
        List<AppEntry> entries = new ArrayList<>();
        for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
            if (getPackageName().equals(ai.packageName)) continue;
            CharSequence label = ai.loadLabel(pm);
            String text = label == null ? "" : label.toString().trim();
            if (text.isEmpty()) text = ai.packageName;
            entries.add(new AppEntry(ai, text));
        }
        Collator collator = Collator.getInstance(Locale.getDefault());
        Collections.sort(entries, (a, b) -> collator.compare(a.label, b.label));
        return entries;
    }

    private void selectCustomManager(String pkg) {
        suManagerId = "other";
        suCustomPackage = pkg;
        prefs.edit().putString("su_manager", "other")
                .putString("su_custom_package", pkg).apply();
        int otherIndex = SuManagerSupport.indexOf("other");
        if (b.spinnerSuManager.getSelectedItemPosition() != otherIndex) {
            b.spinnerSuManager.setSelection(otherIndex, false);
        }
        renderAll();
    }

    private void requestReadinessCheck() {
        if (readinessInFlight) return;
        readinessInFlight = true;
        final boolean haveService = engine.hasService();
        final boolean checkPwn = engine.hasService() && !rootDetected;
        readinessExecutor.execute(() -> {
            float load = haveService ? engine.getLoad1() : -1f;
            boolean pwnAlive = checkPwn && engine.isPwnStageAlive();
            main.post(() -> {
                readinessInFlight = false;
                load1 = load;
                pwnStageAlive = pwnAlive;
                readinessChecked = true;
                if (b != null && readinessActive) {
                    renderExploitReadiness();
                    renderExploitButton();
                }
            });
        });
    }

    private void renderExploitReadiness() {
        int green = ContextCompat.getColor(this, R.color.success_green);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int primary = ContextCompat.getColor(this, R.color.text_primary);
        DeviceProfile profile = DeviceProfile.current();
        boolean waitGated = rootMethod.requiresBootSettle;
        // Methods with no readiness gate should not show a "No wait required"
        // card at all. Hidden cards are skipped by renderSteps() numbering.
        b.readinessCard.setVisibility(
                rootDetected || !rootMethod.requiresBootSettle
                        ? View.GONE : View.VISIBLE);
        boolean ready = false;
        int color = neutral;
        String message = "Checking phone readiness…";
        String detail = waitGated
                ? "Reading boot time and CPU load…"
                : "No boot wait time and no CPU-load gate for this method.";
        float limit = cpuLoadLimit();
        long bootSeconds = Math.min(SystemClock.elapsedRealtime() / 1000L,
                MIN_BOOT_AGE_MS / 1000L);
        String loadText = load1 < 0f ? "—" : String.format(Locale.US, "%.1f", load1);
        if (waitGated) {
            b.readinessBootValue.setText(bootSeconds + "s");
            b.readinessBootValue.setTextColor(bootSeconds >= 120 ? green : primary);
            b.readinessBootSub.setText("120s required");
            b.readinessCpuValue.setText(loadText);
            b.readinessCpuValue.setTextColor(load1 < 0f ? primary
                    : (load1 > limit ? red : green));
            b.readinessCpuSub.setText(String.format(Locale.US, "limit %.1f", limit));
        } else {
            b.readinessBootValue.setText("No wait");
            b.readinessBootValue.setTextColor(green);
            b.readinessBootSub.setText("starts immediately");
            b.readinessCpuValue.setText("No gate");
            b.readinessCpuValue.setTextColor(green);
            b.readinessCpuSub.setText("load is not checked");
        }
        if (rootDetected) {
            message = "Already rooted";
            detail = "A root session is active. Use Unroot & Reboot to start over.";
            color = green;
        } else if (profile == null) {
            message = "No root profile";
            detail = "This device and kernel are not supported by this app build.";
            color = red;
        } else if (!profile.supportsMethod(rootMethod.id)) {
            message = "Method unavailable";
            detail = profile.label + " does not support " + rootMethod.shortName
                    + " in this build.";
            color = red;
        } else if (runActive) {
            message = "Exploit running";
            detail = "Keep the phone idle until the attempt completes.";
        } else if (runDone && !runSuccess) {
            message = "Reboot required";
            detail = "The last attempt failed. Reboot before trying again.";
            color = red;
        } else if (failedThisBoot) {
            message = "Reboot required";
            detail = "A previous attempt failed on this boot. Reboot before trying again.";
            color = red;
        } else if (!readinessChecked) {
            message = "Checking phone readiness…";
            detail = waitGated
                    ? "Reading boot time and CPU load…"
                    : "No boot wait time and no CPU-load gate for this method.";
        } else if (pwnStageAlive) {
            message = "Reboot required";
            detail = "A previous exploit process is still running. Reboot before trying again.";
            color = red;
        } else if (!engine.hasService()) {
            message = "Shizuku not connected";
            detail = "Start Shizuku with ADB and allow RebirthRoot access.";
        } else if (!rootProbeStarted) {
            message = "Checking phone readiness…";
            detail = "Detecting the current root state.";
        } else if (waitGated && SystemClock.elapsedRealtime() < MIN_BOOT_AGE_MS) {
            message = "Waiting for boot to settle";
            detail = "Android is completing post-boot work. Exploit will enable when the settle period ends.";
        } else if (waitGated && load1 < 0f) {
            message = "CPU load unavailable";
            detail = "Could not read CPU load through Shizuku. Check the connection.";
        } else if (waitGated && load1 > limit) {
            message = "Waiting for CPU load to settle";
            detail = "CPU load is above the recommended limit.";
        } else {
            message = "Ready to exploit";
            detail = waitGated
                    ? "Device is idle. Tap Exploit and leave the phone untouched."
                    : "No wait required. Tap Exploit to run " + rootMethod.shortName + ".";
            color = green;
            ready = true;
        }
        readyToExploit = ready;
        readinessMessage = message;
        b.exploitReadiness.setText(message);
        b.exploitReadiness.setTextColor(color);
        b.exploitReadinessDetail.setText(detail);
    }

    private void confirmExploitAnyway() {
        if (!rootMethod.requiresBootSettle) {
            beginRun();
            return;
        }
        float limit = cpuLoadLimit();
        long bootSeconds = Math.min(SystemClock.elapsedRealtime() / 1000L,
                MIN_BOOT_AGE_MS / 1000L);
        String loadText = load1 < 0f
                ? "unavailable"
                : String.format(Locale.US, "%.1f (limit %.1f)", load1, limit);
        String message = "The recommended readiness checks have not passed yet.\n\n" +
                "Recommended before starting:\n" +
                "• Wait 120 s after boot.\n" +
                "• CPU load at or below " + String.format(Locale.US, "%.1f", limit) + ".\n" +
                "• Keep Shizuku connected and the phone idle during the run.\n\n" +
                "Current:\n" +
                "• Boot settle: " + bootSeconds + " / 120 s\n" +
                "• CPU load: " + loadText + "\n\n" +
                "This root method is timing-sensitive. Higher CPU load and a busy boot reduce the chance of success. Starting now may fail and require a reboot.";
        new AlertDialog.Builder(this)
                .setTitle("Exploit anyway?")
                .setMessage(message)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Exploit anyway", (dialog, which) -> beginRun())
                .show();
    }

    private void reduceCpuLoad() {
        if (reducingLoad) return;
        reducingLoad = true;
        b.btnReduceLoad.setEnabled(false);
        b.btnReduceLoad.setText("Reducing…");
        readinessExecutor.execute(() -> {
            String result;
            try {
                result = engine.runShellCommandBlocking(
                        "n=0; for p in $(pm list packages -3 | cut -d: -f2); do " +
                        "case \"$p\" in moe.shizuku.privileged.api|com.rebirthroot) continue;; esac; " +
                        "am kill \"$p\" >/dev/null 2>&1 && n=$((n+1)); done; " +
                        "echo background_requests=$n");
            } catch (Throwable t) {
                result = "SHELL_ERROR: " + t;
            }
            final String out = result;
            main.post(() -> {
                reducingLoad = false;
                b.btnReduceLoad.setText("Reduce CPU load");
                String toast = out != null && out.contains("background_requests=")
                        ? "Background apps stopped. CPU load is rechecked automatically."
                        : "Could not reduce CPU load: " + (out == null ? "unknown" : out.trim());
                Toast.makeText(this, toast, Toast.LENGTH_LONG).show();
                requestReadinessCheck();
                renderExploitButton();
            });
        });
    }

    private void renderExploitButton() {
        boolean viewing = runActive || runDone;
        boolean active = viewing || readyToExploit;
        // Once root is live there is nothing left to exploit, so the whole step goes away.
        // While a run is open the button stays as the way back into its log.
        b.stepExploitCard.setVisibility(!rootDetected || viewing ? View.VISIBLE : View.GONE);
        b.btnExploit.setEnabled(active);
        b.btnExploit.setText(viewing ? "View Terminal" : "Exploit");
        b.btnExploit.setBackgroundTintList(ColorStateList.valueOf(ContextCompat.getColor(this,
                active ? R.color.nothing_red : R.color.surface_high)));
        b.btnExploit.setTextColor(ContextCompat.getColor(this,
                active ? R.color.white : R.color.text_secondary));
        b.btnExploit.setStrokeWidth(active ? 0 : dp(1.5f));
        b.btnExploit.setStrokeColor(ColorStateList.valueOf(ContextCompat.getColor(this,
                active ? R.color.nothing_red : R.color.stroke)));
        DeviceProfile profile = DeviceProfile.current();
        boolean canExploitAnyway = rootMethod.requiresBootSettle
                && readinessChecked && !readyToExploit
                && !rootDetected && !runActive && !runDone && !failedThisBoot
                && !pwnStageAlive && engine.hasService() && rootProbeStarted
                && profile != null && profile.supportsMethod(rootMethod.id);
        b.btnExploitAnyway.setVisibility(canExploitAnyway ? View.VISIBLE : View.GONE);
        b.btnExploitAnyway.setEnabled(canExploitAnyway);
        // Killing background apps only helps once the boot settle wait is over and CPU
        // load is the thing holding the run back.
        boolean loadIsBlocking = rootMethod.requiresBootSettle
                && SystemClock.elapsedRealtime() >= MIN_BOOT_AGE_MS
                && load1 > cpuLoadLimit();
        boolean canReduceLoad = canExploitAnyway && loadIsBlocking;
        b.btnReduceLoad.setVisibility(canReduceLoad ? View.VISIBLE : View.GONE);
        b.btnReduceLoad.setEnabled(canReduceLoad && !reducingLoad);
        if (!reducingLoad) b.btnReduceLoad.setText("Reduce CPU load");
    }

    private static float cpuLoadLimitFor(int cores) {
        return Math.max(2f, cores * 0.5f);
    }

    private float cpuLoadLimit() {
        return cpuLoadLimitFor(Runtime.getRuntime().availableProcessors());
    }

    private int dp(float value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics()));
    }

    /**
     * Paints the guided-flow badges. Steps that are finished show a green check, the first
     * unfinished step is highlighted in red, and later steps stay dim. Numbers are assigned
     * over the visible steps only, so hiding a step never leaves a gap in the sequence.
     */
    private void renderSteps() {
        boolean shizukuDone = engine.hasService();
        boolean readyDone = rootDetected || readyToExploit;
        boolean exploitDone = rootDetected;
        boolean handoffDone = rootDetected && engine.isKernelSuLoaded();
        DeviceProfile profile = DeviceProfile.current();
        boolean exploitAllowed = profile != null && profile.supportsMethod(rootMethod.id);
        boolean waitGated = rootMethod.requiresBootSettle;
        String profileState = profile == null ? "Unsupported" : "Unavailable";
        b.step2Title.setText(waitGated ? "Device readiness" : "No wait required");
        b.step3Title.setText("Run " + rootMethod.shortName);

        boolean readyVisible = b.readinessCard.getVisibility() == View.VISIBLE;
        boolean exploitVisible = b.stepExploitCard.getVisibility() == View.VISIBLE;

        int[] number = new int[1];
        applyStep(b.step1Badge, b.step1State, number, true, shizukuDone, !shizukuDone,
                shizukuDone ? "Connected" : "Needed");
        applyStep(b.step2Badge, b.step2State, number, readyVisible, readyDone,
                shizukuDone && !readyDone && exploitAllowed,
                readyDone ? (waitGated ? "Ready" : "No wait") : (!exploitAllowed ? profileState
                        : (readinessChecked ? "Waiting" : "Checking…")));
        applyStep(b.step3Badge, b.step3State, number, exploitVisible, exploitDone,
                readyDone && !exploitDone && exploitAllowed,
                exploitDone ? "Rooted" : (!exploitAllowed ? profileState
                        : (runActive ? "Running" : "Waiting")));
        applyStep(b.step4Badge, b.step4State, number, true, handoffDone,
                exploitDone && !handoffDone,
                handoffDone ? "Assigned" : (rootDetected ? "Ready" : "Waiting"));
    }

    private void applyStep(TextView badge, TextView state, int[] number,
                           boolean visible, boolean done, boolean active, String stateText) {
        if (visible) number[0]++;
        badge.setText(done ? "✓" : String.valueOf(number[0]));
        int badgeBg;
        int badgeText;
        int stateColor;
        if (done) {
            badgeBg = R.drawable.bg_step_done;
            badgeText = R.color.success_green;
            stateColor = R.color.success_green;
        } else if (active) {
            badgeBg = R.drawable.bg_step_active;
            badgeText = R.color.white;
            stateColor = R.color.text_secondary;
        } else {
            badgeBg = R.drawable.bg_step_idle;
            badgeText = R.color.text_muted;
            stateColor = R.color.text_muted;
        }
        badge.setBackgroundResource(badgeBg);
        badge.setTextColor(ContextCompat.getColor(this, badgeText));
        state.setText(stateText);
        state.setTextColor(ContextCompat.getColor(this, stateColor));
    }

    private void renderSocketHolderCard() {
        boolean show = rootDetected
                && RootMethod.CVE_2026_143466.id.equals(rootMethod.id);
        b.socketHolderCard.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) {
            socketHolderRequestInFlight = false;
            return;
        }
        boolean active = engine.isSocketHolderActive();
        if (active) {
            b.socketHolderStatus.setText("Root-owned holder active");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.success_green));
            b.socketHolderDetail.setText("The trigger sockets are held by a uid 0 process. Keep the holder alive until reboot; do not kill it.");
            b.btnSocketHolder.setText("Root-owned holder active");
            b.btnSocketHolder.setEnabled(false);
        } else if (socketHolderRequestInFlight) {
            b.socketHolderStatus.setText("Moving trigger sockets…");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
            b.socketHolderDetail.setText("Starting the root-owned holder and duplicating the open trigger-socket file descriptors.");
            b.btnSocketHolder.setText("Moving…");
            b.btnSocketHolder.setEnabled(false);
        } else {
            b.socketHolderStatus.setText("Trigger sockets are not held");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
            b.socketHolderDetail.setText("Stopping Shizuku or turning off USB debugging while root is active can panic the phone. Move the trigger sockets first if you need to do that.");
            b.btnSocketHolder.setText("Move the open trigger sockets to a root-owned holder");
            b.btnSocketHolder.setEnabled(true);
        }
    }

    private void requestSocketHolder() {
        if (socketHolderRequestInFlight || engine.isSocketHolderActive()) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        socketHolderRequestInFlight = true;
        renderAll();
        socketHolderExecutor.execute(() -> {
            int pid = engine.getPwnPid();
            String result = pid > 1
                    ? runTerminalCommand(EngineManager.SOCKET_HOLDER_PATH + " " + pid)
                    : "ENGINE_PID_NOT_FOUND";
            boolean launched = pid > 1 && !isTerminalTransportDead(result);
            boolean active = false;
            if (launched) {
                for (int i = 0; i < 60; i++) {
                    if (engine.isSocketHolderActive()) { active = true; break; }
                    try { Thread.sleep(100); } catch (InterruptedException ignored) { }
                }
            }
            final boolean nowActive = active || engine.isSocketHolderActive();
            final boolean launchOk = launched;
            main.post(() -> {
                socketHolderRequestInFlight = false;
                if (nowActive) {
                    Toast.makeText(this, "Trigger sockets are now held by a uid 0 process.", Toast.LENGTH_SHORT).show();
                } else {
                    Toast.makeText(this, launchOk
                                    ? "Holder did not start — check the root transport"
                                    : "Could not reach the running engine", Toast.LENGTH_LONG).show();
                }
                renderAll();
            });
        });
    }

    private void renderHandoffCard() {
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        String label = pkg == null ? "No SU manager selected"
                : SuManagerSupport.packageLabel(pkg);
        boolean loaded = engine.isKernelSuLoaded();
        String status;
        String detail;
        boolean canAssign = false;
        if (handoffInProgress) {
            status = "Assigning root…";
            detail = "Running the SU-manager handoff for " + label + ".";
        } else if (pkg == null) {
            status = "No SU manager installed";
            detail = "Select an installed manager in the SU manager card.";
        } else if (!rootDetected) {
            status = "Root required";
            detail = "Run Exploit first, then assign the root session to " + label + ".";
        } else if (loaded) {
            status = "Root assigned";
            detail = label + " is managing the active root session.";
        } else {
            status = "Root ready to assign";
            detail = "Assign the active root session to " + label + ".";
            canAssign = true;
        }
        b.handoffStatus.setText(status);
        b.handoffDetail.setText(detail);
        b.btnHandoffRoot.setText(handoffInProgress ? "Assigning…" : "Assign root");
        b.btnHandoffRoot.setEnabled(canAssign && !handoffInProgress);
    }

    private void assignRootToManager() {
        if (handoffInProgress) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        final String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        if (pkg == null) {
            Toast.makeText(this, "Select an installed SU manager first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (engine.isKernelSuLoaded()) return;
        final String label = SuManagerSupport.packageLabel(pkg);
        handoffInProgress = true;
        renderHandoffCard();

        new Thread(() -> {
            String result = "";
            String suResult = "";
            try {
                if (!engine.installSuHelperBlocking()) {
                    result = "REBIRTH_SU_HELPER_FAILED\n";
                } else {
                    String script = SuManagerSupport.buildLoadScript(pkg);
                    for (int attempt = 0; attempt < 3; attempt++) {
                        result = SuManagerSupport.runRootScript(script, 30_000);
                        if (result.contains("REBIRTH_SU_LOADED")
                                || result.contains("REBIRTH_SU_NO_LIB")
                                || result.contains("REBIRTH_SU_HELPER_FAILED")
                                || result.contains("__REBIRTH_SU_END__")) break;
                        try { Thread.sleep(500); } catch (InterruptedException ignored) {}
                    }
                }
                boolean allowShell = result.contains("REBIRTH_SU_ALLOW_SHELL=--allow-shell");
                boolean loaded = result.contains("REBIRTH_SU_LOADED");
                if (loaded && allowShell) {
                    for (int attempt = 0; attempt < 20; attempt++) {
                        suResult = engine.runSuCommandBlocking("setenforce 0; getenforce; id");
                        if (suResult.contains("uid=0")) break;
                        try { Thread.sleep(1000); } catch (InterruptedException ignored) {}
                    }
                }
            } catch (Throwable t) {
                result = result + "\nREBIRTH_SU_ERROR: " + t;
            }
            final String out = result;
            final String su = suResult;
            main.post(() -> {
                handoffInProgress = false;
                if (su.contains("Permissive")) selinuxState = "Permissive";
                else if (su.contains("Enforcing")) selinuxState = "Enforcing";
                String toast;
                if (out.contains("REBIRTH_SU_LOADED")) {
                    toast = "Root assigned to " + label;
                } else if (out.contains("REBIRTH_SU_NO_LIB")) {
                    toast = "Handoff failed: libksud.so not found";
                } else if (out.contains("REBIRTH_SU_HELPER_FAILED")) {
                    toast = "Handoff failed: SU helper install failed";
                } else {
                    toast = "Handoff failed: manager did not load";
                }
                Toast.makeText(this, toast, Toast.LENGTH_LONG).show();
                requestRootStatusProbe();
                renderAll();
            });
        }, "rebirth-manual-handoff").start();
    }

    private void renderTerminalStatus() {
        if (b.terminalContainer.getVisibility() != View.VISIBLE) return;
        int green = ContextCompat.getColor(this, R.color.success_green);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        if (runDone) {
            b.terminalStatus.setText(runSuccess ? "Success" : "Failed");
            b.terminalStatus.setTextColor(runSuccess ? green : red);
        } else if (engine.isRootAchieved()) {
            b.terminalStatus.setText("Rooted");
            b.terminalStatus.setTextColor(green);
        } else if (engine.isFailed()) {
            b.terminalStatus.setText("Failed");
            b.terminalStatus.setTextColor(red);
        } else if (engine.isStarting()) {
            b.terminalStatus.setText("Starting");
            b.terminalStatus.setTextColor(neutral);
        } else if (engine.isRunning()) {
            int attempt = engine.getAttempt();
            b.terminalStatus.setText(attempt >= 0 ? "pwn_stage · " + attempt : "pwn_stage");
            b.terminalStatus.setTextColor(neutral);
        } else {
            b.terminalStatus.setText(runActive ? "Running" : "");
            b.terminalStatus.setTextColor(neutral);
        }
    }

    private void showTerminal() {
        b.homeContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.GONE);
        b.terminalContainer.setVisibility(View.VISIBLE);
        b.bottomTabs.setVisibility(View.GONE);
        renderTerminalStatus();
    }

    private void showHome() {
        hideKeyboard();
        b.terminalContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.GONE);
        b.homeContainer.setVisibility(View.VISIBLE);
        renderAll();
    }

    private void showRootTerminal() {
        if (!rootDetected) return;
        hideKeyboard();
        b.homeContainer.setVisibility(View.GONE);
        b.terminalContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.VISIBLE);
        if (rootTerminalBuffer.length() == 0) {
            rootTerminalBuffer.append("RebirthRoot root terminal\n");
            rootTerminalBuffer.append(engine.isKernelSuLoaded()
                    ? "# uid 0 via /system/bin/su — managed root session.\n"
                    : "# uid 0 via 127.0.0.1:14444 — in-memory root shell.\n");
            rootTerminalBuffer.append("# Tap the terminal and type. Quick commands are above.\n\n$ ");
        }
        renderRootTerminal();
        renderTabs();
    }

    private void renderTabs() {
        if (b.rootTerminalContainer.getVisibility() == View.VISIBLE && !rootDetected) {
            hideKeyboard();
            b.rootTerminalContainer.setVisibility(View.GONE);
            b.homeContainer.setVisibility(View.VISIBLE);
        }
        // Until root is active, Home is the only tab, so the whole bar is hidden.
        boolean exploitLogOpen = b.terminalContainer.getVisibility() == View.VISIBLE;
        b.bottomTabs.setVisibility(rootDetected && !exploitLogOpen ? View.VISIBLE : View.GONE);
        b.tabRootTerminal.setVisibility(rootDetected ? View.VISIBLE : View.GONE);
        boolean rootOpen = b.rootTerminalContainer.getVisibility() == View.VISIBLE;
        b.tabHome.setTextColor(ContextCompat.getColor(this,
                rootOpen ? R.color.text_secondary : R.color.nothing_red_bright));
        b.tabRootTerminal.setTextColor(ContextCompat.getColor(this,
                rootOpen ? R.color.nothing_red_bright : R.color.text_secondary));
        b.tabHome.setTypeface(null, rootOpen ? Typeface.NORMAL : Typeface.BOLD);
        b.tabRootTerminal.setTypeface(null, rootOpen ? Typeface.BOLD : Typeface.NORMAL);
    }

    private void hideKeyboard() {
        rootTerminalKeyboardWanted = false;
        View focus = getCurrentFocus();
        if (focus == null) return;
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(focus.getWindowToken(), 0);
    }

    private void focusRootTerminalInput() {
        rootTerminalKeyboardWanted = true;
        b.rootTerminalTyping.requestFocus();
        InputMethodManager imm = (InputMethodManager)
                getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(b.rootTerminalTyping, InputMethodManager.SHOW_IMPLICIT);
    }

    /** Keeps the caret in the hidden input after a command, so typing continues immediately. */
    private void restoreRootTerminalInput() {
        if (!rootTerminalKeyboardWanted) return;
        if (b.rootTerminalContainer.getVisibility() != View.VISIBLE) return;
        focusRootTerminalInput();
    }

    private void renderRootTerminal() {
        String display = rootTerminalBuffer.toString();
        if (!rootTerminalBusy || !rootTerminalDraft.isEmpty()) {
            display = display + rootTerminalDraft + "▌";
        }
        boolean hadFocus = b.rootTerminalTyping.hasFocus();
        b.rootTerminalLog.setText(display);
        // The log TextView is selectable (focusable), so a re-render can pull focus
        // away from the hidden input and drop the keyboard. Put it back.
        if (hadFocus && !b.rootTerminalTyping.hasFocus()) {
            b.rootTerminalTyping.requestFocus();
        }
        scrollRootTerminalToBottom();
    }

    /**
     * Scrolls the root terminal to the newest prompt. Runs on the next pre-draw so the
     * log has been measured with the new text; ScrollView.fullScroll() is avoided on
     * purpose because it moves focus to the selectable log view.
     */
    private void scrollRootTerminalToBottom() {
        final ScrollView scroll = b.rootTerminalScroll;
        if (rootTerminalScrollPending) return;
        rootTerminalScrollPending = true;
        scroll.getViewTreeObserver().addOnPreDrawListener(
                new ViewTreeObserver.OnPreDrawListener() {
                    @Override
                    public boolean onPreDraw() {
                        scroll.getViewTreeObserver().removeOnPreDrawListener(this);
                        rootTerminalScrollPending = false;
                        View child = scroll.getChildCount() > 0 ? scroll.getChildAt(0) : null;
                        if (child == null) return true;
                        int visible = scroll.getHeight()
                                - scroll.getPaddingTop() - scroll.getPaddingBottom();
                        int target = child.getBottom() - visible;
                        scroll.scrollTo(0, Math.max(0, target));
                        return true;
                    }
                });
        scroll.invalidate();
    }

    private void clearRootTerminalDraft() {
        main.removeCallbacks(rootTerminalDraftRender);
        rootTerminalWatcherGuard = true;
        b.rootTerminalTyping.setText("");
        rootTerminalWatcherGuard = false;
        rootTerminalDraft = "";
    }

    private void submitRootTerminalLine() {
        if (rootTerminalBusy) return;
        final String cmd = rootTerminalDraft.trim();
        if (cmd.isEmpty()) return;
        if (!rootDetected) {
            Toast.makeText(this, "Root is not active", Toast.LENGTH_SHORT).show();
            return;
        }
        if (cmd.length() > 4096) {
            Toast.makeText(this, "Command is too long", Toast.LENGTH_SHORT).show();
            return;
        }
        clearRootTerminalDraft();
        rootTerminalKeyboardWanted = true;
        executeRootCommand(cmd);
    }

    private void runRootCommand(String command) {
        if (!rootDetected) {
            Toast.makeText(this, "Root is not active", Toast.LENGTH_SHORT).show();
            return;
        }
        if (rootTerminalBusy) {
            Toast.makeText(this, "A command is still running", Toast.LENGTH_SHORT).show();
            return;
        }
        final String cmd = command == null ? "" : command.trim();
        if (cmd.isEmpty()) return;
        if (cmd.length() > 4096) {
            Toast.makeText(this, "Command is too long", Toast.LENGTH_SHORT).show();
            return;
        }
        clearRootTerminalDraft();
        executeRootCommand(cmd);
    }

    private void setRootTerminalControlsEnabled(boolean enabled) {
        b.btnCmdId.setEnabled(enabled);
        b.btnCmdGetprop.setEnabled(enabled);
        b.btnCmdGetenforce.setEnabled(enabled);
        b.btnCmdUname.setEnabled(enabled);
        b.btnCmdBootState.setEnabled(enabled);
        b.btnCmdClear.setEnabled(enabled);
    }

    private void executeRootCommand(final String cmd) {
        if (isClearCommand(cmd)) {
            clearRootTerminal();
            restoreRootTerminalInput();
            return;
        }
        rootTerminalBusy = true;
        setRootTerminalControlsEnabled(false);
        rootTerminalBuffer.append(cmd).append('\n');
        if (rootTerminalBuffer.length() > 200_000) {
            rootTerminalBuffer.delete(0, rootTerminalBuffer.length() - 200_000);
        }
        renderRootTerminal();
        rootTerminalExecutor.execute(() -> {
            String out;
            try {
                out = runTerminalCommand(cmd);
            } catch (Throwable t) {
                out = "Error: " + t + "\n";
            }
            final String output = out.replace("__REBIRTH_SU_END__", "");
            main.post(() -> {
                if (!output.isEmpty()) {
                    rootTerminalBuffer.append(output);
                    if (!output.endsWith("\n")) rootTerminalBuffer.append('\n');
                }
                rootTerminalBuffer.append("$ ");
                if (rootTerminalBuffer.length() > 200_000) {
                    rootTerminalBuffer.delete(0, rootTerminalBuffer.length() - 200_000);
                }
                rootTerminalBusy = false;
                setRootTerminalControlsEnabled(true);
                renderRootTerminal();
                restoreRootTerminalInput();
            });
        });
    }

    /**
     * Runs one terminal command as root over whichever transport is alive.
     *
     * <p>The exploit's in-memory listener on 127.0.0.1:14444 does not outlive the SU-manager
     * handoff (and dies with the payload process), but once a manager owns the session
     * /system/bin/su works through the Shizuku service. Prefer whichever matches the current
     * state and fall back to the other, so the terminal keeps working either way.
     */
    private String runTerminalCommand(String cmd) {
        boolean suFirst = engine.isKernelSuLoaded();
        String out = suFirst ? runViaSu(cmd) : runViaSocket(cmd);
        if (isTerminalTransportDead(out)) {
            String fallback = suFirst ? runViaSocket(cmd) : runViaSu(cmd);
            if (!isTerminalTransportDead(fallback)) {
                return fallback;
            }
            return "No root transport available.\n"
                    + "# The in-memory root shell is gone and /system/bin/su did not answer.\n"
                    + "# Run Exploit again to start a new root session.\n";
        }
        return out;
    }

    private String runViaSocket(String cmd) {
        setRootTerminalTransport("local shell");
        return SuManagerSupport.runRootScript(cmd, 8000);
    }

    private String runViaSu(String cmd) {
        setRootTerminalTransport("su");
        String raw = engine.runSuCommandBlocking(cmd);
        if (raw == null) return "SU_ERROR: no response";
        if (!raw.startsWith("SU_RC=")) return raw;
        int newline = raw.indexOf('\n');
        String rc = newline < 0 ? raw.substring(6) : raw.substring(6, newline);
        String body = newline < 0 ? "" : raw.substring(newline + 1);
        if (!"0".equals(rc.trim())) {
            if (!body.isEmpty() && !body.endsWith("\n")) body += "\n";
            body += "# exit " + rc.trim() + "\n";
        }
        return body;
    }

    private static boolean isTerminalTransportDead(String out) {
        if (out == null) return true;
        return out.contains("REBIRTH_SU_CLIENT_ERROR")
                || out.contains("SU_ERROR:")
                || out.contains("SU_TIMEOUT")
                || out.contains("engine service not connected");
    }

    private void setRootTerminalTransport(String transport) {
        main.post(() -> {
            if (b != null) b.rootTerminalStatus.setText("uid 0 · " + transport);
        });
    }

    /** "clear" (and "cls") wipe the log instead of being handed to the shell. */
    private boolean isClearCommand(String cmd) {
        String c = cmd.trim().toLowerCase(Locale.US);
        return c.equals("clear") || c.equals("cls");
    }

    private void clearRootTerminal() {
        if (rootTerminalBusy) return;
        rootTerminalBuffer.setLength(0);
        rootTerminalBuffer.append("RebirthRoot root terminal\n# cleared\n\n$ ");
        clearRootTerminalDraft();
        renderRootTerminal();
    }

    private void appendTerminal(String text) {
        if (text == null || text.isEmpty()) return;
        terminalBuffer.append(text);
        if (terminalBuffer.length() > 600_000) {
            terminalBuffer.delete(0, terminalBuffer.length() - 600_000);
        }
    }

    private void updateTerminalText(boolean scroll) {
        CharSequence colored = colorizeTerminal(terminalBuffer.toString());
        b.terminalLog.setText(colored);
        if (scroll) {
            b.terminalScroll.post(() -> b.terminalScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private CharSequence colorizeTerminal(String text) {
        SpannableStringBuilder ssb = new SpannableStringBuilder(text);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int green = ContextCompat.getColor(this, R.color.success_green);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int start = 0;
        while (start < text.length()) {
            int end = text.indexOf('\n', start);
            if (end < 0) end = text.length();
            String line = text.substring(start, end);
            if (line.contains("PWN_SUCCESS") || line.contains("REBIRTH_SU_LOADED")
                    || line.contains("Root successful") || line.contains("SU manager loaded.")) {
                ssb.setSpan(new StyleSpan(Typeface.BOLD), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                ssb.setSpan(new ForegroundColorSpan(green), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else if (line.startsWith("$ ") || line.startsWith("# ")) {
                ssb.setSpan(new ForegroundColorSpan(neutral), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else if (line.contains("FAILED") || line.contains("ERROR")
                    || line.contains("QUARANTINE") || line.contains("Aborted")) {
                ssb.setSpan(new ForegroundColorSpan(red), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            start = end + 1;
        }
        return ssb;
    }

    private void copyRootTerminalLog() {
        String text = rootTerminalBuffer.toString();
        if (text.isEmpty()) return;
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) return;
        clipboard.setPrimaryClip(ClipData.newPlainText("RebirthRoot terminal", text));
        Toast.makeText(this, "Terminal output copied", Toast.LENGTH_SHORT).show();
    }

    private void copyTerminalLog() {
        String text = terminalBuffer.toString();
        if (!text.startsWith("# RebirthRoot device info")) {
            text = buildDeviceLogHeader() + text;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("RebirthRoot log", text));
            Toast.makeText(this, "Logs copied", Toast.LENGTH_SHORT).show();
        }
    }
    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private static final class AppEntry {
        final ApplicationInfo info;
        final String label;

        AppEntry(ApplicationInfo info, String label) {
            this.info = info;
            this.label = label;
        }
    }

    private final class SuAppPickerAdapter extends BaseAdapter {
        private final List<AppEntry> all = new ArrayList<>();
        private final List<AppEntry> shown = new ArrayList<>();
        SuAppPickerAdapter(List<AppEntry> entries) {
            all.addAll(entries);
            shown.addAll(entries);
        }

        void filter(String query) {
            String q = query == null ? "" : query.trim().toLowerCase(Locale.getDefault());
            shown.clear();
            if (q.isEmpty()) {
                shown.addAll(all);
            } else {
                for (AppEntry entry : all) {
                    if (entry.label.toLowerCase(Locale.getDefault()).contains(q)
                            || entry.info.packageName.toLowerCase(Locale.ROOT).contains(q)) {
                        shown.add(entry);
                    }
                }
            }
            notifyDataSetChanged();
        }

        @Override public int getCount() { return shown.size(); }
        @Override public AppEntry getItem(int position) { return shown.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            AppEntry entry = getItem(position);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(4), dp(8), dp(4), dp(8));
            row.setMinimumHeight(dp(56));
            TypedValue tv = new TypedValue();
            getTheme().resolveAttribute(android.R.attr.selectableItemBackground, tv, true);
            if (tv.resourceId != 0) row.setBackgroundResource(tv.resourceId);

            ImageView icon = new ImageView(MainActivity.this);
            icon.setLayoutParams(new LinearLayout.LayoutParams(dp(38), dp(38)));
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            icon.setImageDrawable(entry.info.loadIcon(getPackageManager()));
            row.addView(icon);

            LinearLayout texts = new LinearLayout(MainActivity.this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            texts.setPadding(dp(12), 0, 0, 0);

            TextView name = new TextView(MainActivity.this);
            name.setText(entry.label);
            name.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_primary));
            name.setTextSize(15);
            name.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            name.setSingleLine(true);
            name.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(name);

            TextView pkg = new TextView(MainActivity.this);
            pkg.setText(entry.info.packageName);
            pkg.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_secondary));
            pkg.setTextSize(11);
            pkg.setSingleLine(true);
            pkg.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(pkg);
            row.addView(texts);
            return row;
        }
    }

    private final class RootMethodAdapter extends BaseAdapter {
        @Override public int getCount() { return RootMethod.ALL.length; }
        @Override public RootMethod getItem(int position) { return RootMethod.ALL[position]; }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            RootMethod method = getItem(position);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(4), dp(5), dp(4), dp(5));
            row.setMinimumHeight(dp(44));

            TextView title = new TextView(MainActivity.this);
            title.setText(method.shortName);
            title.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_primary));
            title.setTextSize(14);
            title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            title.setSingleLine(true);
            title.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(title);

            TextView tagline = new TextView(MainActivity.this);
            tagline.setText(method.tagline);
            tagline.setTextColor(ContextCompat.getColor(MainActivity.this,
                    R.color.text_secondary));
            tagline.setTextSize(11);
            tagline.setSingleLine(true);
            tagline.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(tagline);
            return row;
        }
    }

}

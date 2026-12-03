package ca.quantify.android;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.os.PersistableBundle;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import ca.quantify.core.QuantifyVerifier;
import ca.quantify.core.Snapshot;
import ca.quantify.core.VerificationPolicy;
import ca.quantify.core.VerificationReport;

/** Single-file inspection UI. No installation, network access or persistent enrollment. */
public final class MainActivity extends Activity {
    private static final int PICK_APK = 1001;
    private static final int BACKGROUND = Color.rgb(10, 16, 25);
    private static final int PANEL = Color.rgb(18, 29, 43);
    private static final int FOREGROUND = Color.rgb(234, 240, 248);
    private static final int MUTED = Color.rgb(168, 182, 201);
    private static final int ACCENT = Color.rgb(108, 229, 216);
    private static final int MAX_DISPLAY_CHARS = 65_536;
    private static final int MAX_CLIPBOARD_CHARS = 131_072;
    private static final int MAX_SUMMARY_CHARS = 8_192;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean destroyed = new AtomicBoolean(false);
    private EditText classicalPin;
    private EditText pqPin;
    private Button chooseButton;
    private Button verifyButton;
    private Button clearButton;
    private Button copyButton;
    private ProgressBar progress;
    private TextView status;
    private TextView summary;
    private TextView reportView;
    private TextView fileStatus;
    private Uri selectedUri;
    private String currentReport;
    private VerificationJob currentJob;
    private long generation;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        if (savedInstanceState != null) {
            status.setText("Session reset. Choose the APK and enter expected fingerprints again.");
        }
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BACKGROUND);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });

        LinearLayout content = column();
        content.setPadding(dp(22), dp(28), dp(22), dp(32));
        scroll.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView eyebrow = text("APK SIGNATURE INSPECTION", 11, ACCENT);
        eyebrow.setLetterSpacing(0.12f);
        add(content, eyebrow, 0);
        TextView title = text("Quantify", 36, FOREGROUND);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        add(content, title, 8);
        add(content, text("Check the signatures. Identify the signer.", 17, FOREGROUND), 8);
        add(content, text("Inspect one APK on this device. Quantify checks supported hybrid signatures "
                + "and compares their signers with fingerprints you provide. It does not install the app.",
                14, MUTED), 10);

        LinearLayout fileCard = card();
        add(fileCard, heading("1  Choose an APK"), 0);
        add(fileCard, text("One file, up to 64 MiB. The contents determine what can be verified.",
                13, MUTED), 8);
        chooseButton = button("Choose APK", false);
        chooseButton.setOnClickListener(view -> chooseApk());
        add(fileCard, chooseButton, 14);
        fileStatus = text("No file selected", 13, MUTED);
        add(fileCard, fileStatus, 8);
        add(content, fileCard, 24);

        LinearLayout identityCard = card();
        add(identityCard, heading("2  Expected publisher fingerprints"), 0);
        add(identityCard, text("Use the SHA-256 fingerprint of each signing certificate from an "
                + "independent trusted source. Both fields are optional for inspection. Leaving either "
                + "blank keeps publisher trust unenrolled; an APK never enrolls its own keys.",
                13, MUTED), 8);
        add(identityCard, text("Classical certificate SHA-256", 13, FOREGROUND), 16);
        classicalPin = fingerprintField();
        add(identityCard, classicalPin, 6);
        add(identityCard, text("Post-quantum certificate SHA-256", 13, FOREGROUND), 14);
        pqPin = fingerprintField();
        add(identityCard, pqPin, 6);
        add(content, identityCard, 16);

        verifyButton = button("Verify selected APK", true);
        verifyButton.setEnabled(false);
        verifyButton.setOnClickListener(view -> startVerification());
        add(content, verifyButton, 20);

        progress = new ProgressBar(this);
        progress.setIndeterminateTintList(ColorStateList.valueOf(ACCENT));
        progress.setVisibility(View.GONE);
        LinearLayout.LayoutParams progressParams = new LinearLayout.LayoutParams(dp(28), dp(28));
        progressParams.topMargin = dp(14);
        content.addView(progress, progressParams);
        status = text("Ready when you are.", 14, MUTED);
        add(content, status, 12);

        LinearLayout resultCard = card();
        add(resultCard, heading("Inspection result"), 0);
        summary = text("No verification has run.", 15, FOREGROUND);
        summary.setTextIsSelectable(true);
        add(resultCard, summary, 12);
        reportView = text("", 12, MUTED);
        reportView.setTypeface(Typeface.MONOSPACE);
        reportView.setTextIsSelectable(true);
        reportView.setVisibility(View.GONE);
        add(resultCard, reportView, 16);
        add(content, resultCard, 20);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        clearButton = button("Clear result", false);
        clearButton.setOnClickListener(view -> clearOrCancel());
        copyButton = button("Copy report", false);
        copyButton.setEnabled(false);
        copyButton.setOnClickListener(view -> copyReport());
        LinearLayout.LayoutParams first = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        first.setMarginEnd(dp(6));
        actions.addView(clearButton, first);
        LinearLayout.LayoutParams second = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        second.setMarginStart(dp(6));
        actions.addView(copyButton, second);
        add(content, actions, 14);

        add(content, text("A valid signature does not establish that an app is safe. This result covers "
                + "only the selected APK, not a complete split installation or future updates.",
                12, MUTED), 22);
        add(content, text("Quantify has no network permission. Your file provider may retrieve a remote "
                + "file. Inputs and results are not saved; reopening or rotating this screen resets the session.",
                12, MUTED), 10);

        TextWatcher invalidateResult = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence value, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence value, int start, int before, int count) {
                if (currentReport != null) {
                    resetReport("Fingerprints changed. Verify again to apply them.");
                }
            }
            @Override public void afterTextChanged(Editable value) { }
        };
        classicalPin.addTextChangedListener(invalidateResult);
        pqPin.addTextChangedListener(invalidateResult);
        setContentView(scroll);
    }

    private void chooseApk() {
        if (currentJob != null) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[] {
                "application/vnd.android.package-archive", "application/octet-stream", "application/zip"
        });
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        try {
            startActivityForResult(intent, PICK_APK);
        } catch (ActivityNotFoundException unavailable) {
            status.setText("No document picker is available on this device.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK_APK || resultCode != RESULT_OK || data == null) return;
        if (data.getClipData() != null && data.getClipData().getItemCount() != 1) {
            status.setText("Choose one APK at a time.");
            return;
        }
        Uri candidate = data.getData();
        if (candidate == null || !"content".equals(candidate.getScheme())) {
            status.setText("Choose a readable file through the Android document picker.");
            return;
        }
        selectedUri = candidate;
        fileStatus.setText("One file selected. Ready to inspect.");
        verifyButton.setEnabled(true);
        resetReport("File selected. Enter expected fingerprints if available, then verify.");
    }

    private void startVerification() {
        if (selectedUri == null || currentJob != null || destroyed.get()) return;
        final VerificationPolicy policy;
        try {
            policy = new VerificationPolicy(classicalPin.getText().toString().trim(),
                    pqPin.getText().toString().trim());
        } catch (IllegalArgumentException invalidPin) {
            resetReport("Invalid expected fingerprint. Use a SHA-256 certificate fingerprint "
                    + "with 64 hexadecimal characters, or leave the field empty.");
            return;
        }
        final Uri source = selectedUri;
        final long taskGeneration = ++generation;
        final VerificationJob job = new VerificationJob();
        currentJob = job;
        resetReport("Copying and verifying the selected APK…");
        setBusy(true);
        job.future = executor.submit(() -> verifyInBackground(source, policy, job, taskGeneration));
    }

    private void verifyInBackground(Uri source, VerificationPolicy policy,
                                    VerificationJob job, long taskGeneration) {
        File snapshot = null;
        try {
            if (job.cancelled.get() || destroyed.get()) return;
            ParcelFileDescriptor descriptor = getContentResolver()
                    .openFileDescriptor(source, "r", job.cancellationSignal);
            if (descriptor == null) throw new IOException("Document provider returned no file");
            try (InputStream input = new ParcelFileDescriptor.AutoCloseInputStream(descriptor)) {
                job.input.set(input);
                if (job.cancelled.get() || destroyed.get()) return;
                File cache = getCacheDir();
                if (cache == null) throw new IOException("Private cache is unavailable");
                File snapshotDirectory = new File(cache, "snapshots");
                if (!snapshotDirectory.isDirectory() && !snapshotDirectory.mkdirs()) {
                    throw new IOException("Private snapshot directory is unavailable");
                }
                snapshot = Snapshot.copy(input, snapshotDirectory);
            } finally {
                job.input.set(null);
            }
            if (job.cancelled.get() || destroyed.get() || Thread.currentThread().isInterrupted()) return;
            VerificationReport report = QuantifyVerifier.verify(snapshot, policy);
            String reportJson = report.toJson();
            String reportSummary = report.summary();
            postIfCurrent(job, taskGeneration, () -> {
                currentJob = null;
                setBusy(false);
                currentReport = reportJson;
                summary.setText(bounded(reportSummary, MAX_SUMMARY_CHARS));
                String display = reportJson;
                if (reportJson.length() <= MAX_DISPLAY_CHARS) {
                    try {
                        display = new JSONObject(reportJson).toString(2);
                    } catch (JSONException nonObject) {
                        // Preserve the exact core report if it cannot be pretty-printed.
                    }
                }
                reportView.setText(bounded(display, MAX_DISPLAY_CHARS));
                reportView.setVisibility(View.VISIBLE);
                copyButton.setEnabled(reportJson.length() <= MAX_CLIPBOARD_CHARS);
                status.setText(reportJson.length() > MAX_CLIPBOARD_CHARS
                        ? "Inspection complete. Report is too large for clipboard transfer."
                        : "Inspection complete. Read the signature and publisher results separately.");
            });
        } catch (Exception failure) {
            if (!job.cancelled.get() && !destroyed.get()) {
                postIfCurrent(job, taskGeneration, () -> {
                    currentJob = null;
                    setBusy(false);
                    resetReport("Inspection did not complete. No verification result was issued. "
                            + "Check that the file is readable and within the 64 MiB limit. "
                            + "Error type: " + failure.getClass().getSimpleName());
                });
            }
        } finally {
            if (snapshot != null && snapshot.exists()) {
                // This is cache cleanup, not a secure-erasure guarantee.
                snapshot.delete();
            }
        }
    }

    private void postIfCurrent(VerificationJob job, long taskGeneration, Runnable update) {
        if (destroyed.get() || job.cancelled.get()) return;
        runOnUiThread(() -> {
            if (!destroyed.get() && !job.cancelled.get()
                    && generation == taskGeneration && currentJob == job) {
                update.run();
            }
        });
    }

    private void clearOrCancel() {
        VerificationJob job = currentJob;
        if (job != null) {
            ++generation;
            currentJob = null;
            job.cancel();
            setBusy(false);
            resetReport("Verification cancelled. No result was issued.");
        } else {
            resetReport("Result cleared. Choose a file or verify the current selection again.");
        }
    }

    private void setBusy(boolean busy) {
        chooseButton.setEnabled(!busy);
        verifyButton.setEnabled(!busy && selectedUri != null);
        classicalPin.setEnabled(!busy);
        pqPin.setEnabled(!busy);
        progress.setVisibility(busy ? View.VISIBLE : View.GONE);
        clearButton.setText(busy ? "Cancel check" : "Clear result");
        if (busy) copyButton.setEnabled(false);
    }

    private void resetReport(String message) {
        currentReport = null;
        summary.setText("No verification result for the current inputs.");
        reportView.setText("");
        reportView.setVisibility(View.GONE);
        copyButton.setEnabled(false);
        status.setText(message);
    }

    private void copyReport() {
        if (currentReport == null || currentReport.length() > MAX_CLIPBOARD_CHARS) return;
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            status.setText("Clipboard is unavailable.");
            return;
        }
        try {
            ClipData clip = ClipData.newPlainText("Quantify inspection report", currentReport);
            if (Build.VERSION.SDK_INT >= 33) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
            }
            clipboard.setPrimaryClip(clip);
            Toast.makeText(this, "Report copied", Toast.LENGTH_SHORT).show();
        } catch (RuntimeException unavailable) {
            status.setText("The report could not be copied to the clipboard.");
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("session_reset", true);
    }

    @Override
    protected void onDestroy() {
        destroyed.set(true);
        ++generation;
        if (currentJob != null) {
            currentJob.cancel();
            currentJob = null;
        }
        executor.shutdownNow();
        currentReport = null;
        selectedUri = null;
        super.onDestroy();
    }

    private EditText fingerprintField() {
        EditText field = new EditText(this);
        field.setTextColor(FOREGROUND);
        field.setHintTextColor(MUTED);
        field.setTextSize(13);
        field.setTypeface(Typeface.MONOSPACE);
        field.setHint("64 hexadecimal characters; optional");
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        field.setMinLines(2);
        field.setMaxLines(3);
        field.setFilters(new InputFilter[] { new InputFilter.LengthFilter(256) });
        field.setSaveEnabled(false);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setBackground(rounded(BACKGROUND, 8, Color.rgb(43, 61, 80)));
        return field;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setSaveEnabled(false);
        return layout;
    }

    private LinearLayout card() {
        LinearLayout layout = column();
        layout.setPadding(dp(16), dp(17), dp(16), dp(17));
        layout.setBackground(rounded(PANEL, 14, Color.rgb(32, 47, 65)));
        return layout;
    }

    private TextView heading(String value) {
        TextView view = text(value, 16, FOREGROUND);
        view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return view;
    }

    private TextView text(String value, int size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setLineSpacing(dp(3), 1f);
        view.setSaveEnabled(false);
        return view;
    }

    private Button button(String value, boolean primary) {
        Button button = new Button(this);
        button.setText(value);
        button.setAllCaps(false);
        button.setTextSize(14);
        button.setMinHeight(dp(48));
        button.setPadding(dp(12), dp(10), dp(12), dp(10));
        int enabled = primary ? BACKGROUND : FOREGROUND;
        button.setTextColor(new ColorStateList(
                new int[][] { new int[] { -android.R.attr.state_enabled }, new int[] {} },
                new int[] { Color.rgb(108, 123, 139), enabled }));
        button.setBackgroundTintList(new ColorStateList(
                new int[][] { new int[] { -android.R.attr.state_enabled }, new int[] {} },
                new int[] { Color.rgb(28, 40, 55), primary ? ACCENT : Color.rgb(36, 52, 71) }));
        button.setFilterTouchesWhenObscured(true);
        return button;
    }

    private GradientDrawable rounded(int color, int radius, int stroke) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(radius));
        shape.setStroke(dp(1), stroke);
        return shape;
    }

    private void add(LinearLayout parent, View child, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(topMargin);
        parent.addView(child, params);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String bounded(String value, int limit) {
        if (value == null) return "No detail supplied by the verifier.";
        if (value.length() <= limit) return value;
        return value.substring(0, limit) + "\n\n[Display truncated; the verification outcome is above.]";
    }

    private static final class VerificationJob {
        final CancellationSignal cancellationSignal = new CancellationSignal();
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final AtomicReference<InputStream> input = new AtomicReference<>();
        volatile Future<?> future;

        void cancel() {
            cancelled.set(true);
            cancellationSignal.cancel();
            InputStream activeInput = input.getAndSet(null);
            if (activeInput != null) {
                try {
                    activeInput.close();
                } catch (IOException ignored) {
                    // The worker owns final cleanup; cancellation never produces success.
                }
            }
            if (future != null) future.cancel(true);
        }
    }
}

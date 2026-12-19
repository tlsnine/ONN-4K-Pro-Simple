package com.f01.poc;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.TextView;

/**
 * On-screen confirmation activity for the stage-3 SSM ROP proof.
 *
 * Same fully-qualified class name as the F-01 activity so the existing JNI
 * symbol Java_com_f01_poc_MainActivity_runPoc and libf01poc.so work unchanged.
 * This source is compiled into its own classes.dex (the original f01
 * classes.dex is not modified).
 *
 * The native call (runPoc) blocks while the ROP executes (up to ~30 s while the
 * client waits for system_control to restart), so it runs on a background
 * thread.  The result is shown full-screen with large text:
 *   green  "FIX APPLIED SUCCESSFULLY / ROP_PROOF_OK" when the report contains
 *          SSM_ROP_MARKER + ok=1 + ROP_PROOF_OK;
 *   red    "FAILED" plus the report tail otherwise.
 */
public class MainActivity extends Activity {
    private static final String TAG = "F01POC";
    private static final String INITIAL_TEXT = "SSM ROP PoC\nrunning...";

    static {
        System.loadLibrary("f01poc");
    }

    private static native String runPoc();

    private TextView output;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN,
                WindowManager.LayoutParams.FLAG_FULLSCREEN);

        output = new TextView(this);
        output.setText(INITIAL_TEXT);
        output.setTextSize(54f);
        output.setTextColor(Color.WHITE);
        output.setGravity(Gravity.CENTER);
        output.setBackgroundColor(Color.BLACK);
        output.setPadding(48, 48, 48, 48);
        output.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(output);

        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                String report;
                try {
                    report = runPoc();
                } catch (Throwable t) {
                    report = "SSM_POC native call failed: " + Log.getStackTraceString(t);
                }
                if (report == null) {
                    report = "";
                }
                Log.i(TAG, report);

                final String finalReport = report;
                final boolean success = finalReport.contains("SSM_ROP_MARKER")
                        && finalReport.contains("ok=1")
                        && finalReport.contains("ROP_PROOF_OK");

                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (success) {
                            output.setTextSize(54f);
                            output.setTextColor(Color.rgb(0x00, 0xFF, 0x00));
                            output.setText("FIX APPLIED SUCCESSFULLY\n\nROP_PROOF_OK\n\n"
                                    + "(SSM_ROP_MARKER ok=1)");
                        } else {
                            output.setTextSize(14f);
                            output.setTextColor(Color.RED);
                            String tail = finalReport;
                            if (tail.length() > 1500) {
                                tail = tail.substring(tail.length() - 1500);
                            }
                            output.setText("FAILED\n\n" + tail);
                        }
                    }
                });
            }
        }, "ssm-rop-worker");
        worker.setDaemon(true);
        worker.start();
    }
}
package com.nba2k20.embed;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.database.Cursor;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MainActivity extends Activity {
    private static final int REQ_CLEAN = 1, REQ_HOOK = 2, REQ_SAVE = 3;
    private Uri cleanUri, hookUri;
    private byte[] result;
    private TextView logView, cleanLbl, hookLbl;
    private Button embedBtn;

    @Override protected void onCreate(Bundle s) {
        super.onCreate(s);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        Button b1 = new Button(this); b1.setText("1. Pick clean opt lib (.so or .zip)");
        cleanLbl = new TextView(this); cleanLbl.setText("not selected");
        Button b2 = new Button(this); b2.setText("2. Pick hook lib (libgfxhook.so)");
        hookLbl = new TextView(this); hookLbl.setText("not selected");
        embedBtn = new Button(this); embedBtn.setText("3. Embed hook into clean lib"); embedBtn.setEnabled(false);
        logView = new TextView(this); logView.setTextIsSelectable(true);
        ScrollView sv = new ScrollView(this); sv.addView(logView);

        b1.setOnClickListener(v -> pick(REQ_CLEAN));
        b2.setOnClickListener(v -> pick(REQ_HOOK));
        embedBtn.setOnClickListener(v -> runEmbed());
        root.addView(b1); root.addView(cleanLbl); root.addView(b2); root.addView(hookLbl);
        root.addView(embedBtn); root.addView(sv, new LinearLayout.LayoutParams(-1, 0, 1f));
        setContentView(root);
    }

    private void pick(int req) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        startActivityForResult(i, req);
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        Uri u = data.getData();
        if (req == REQ_CLEAN) { cleanUri = u; cleanLbl.setText(name(u)); }
        else if (req == REQ_HOOK) { hookUri = u; hookLbl.setText(name(u)); }
        else if (req == REQ_SAVE) { save(u); }
        embedBtn.setEnabled(cleanUri != null && hookUri != null);
    }

    private String name(Uri u) {
        try (Cursor c = getContentResolver().query(u, null, null, null, null)) {
            if (c != null && c.moveToFirst()) return c.getString(c.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME));
        } catch (Exception ignored) {}
        return u.getLastPathSegment();
    }

    private void log(String m) { runOnUiThread(() -> logView.append(m + "\n")); }

    private void runEmbed() {
        embedBtn.setEnabled(false); logView.setText(""); result = null;
        new Thread(() -> {
            try {
                byte[] clean = readSo(cleanUri), hook = readSo(hookUri);
                log("read " + clean.length + " + " + hook.length + " bytes");
                result = ElfEmbedder.embed(clean, hook, this::log);
                runOnUiThread(() -> {
                    Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "libnba2k20_clean_opt.so");
                    startActivityForResult(i, REQ_SAVE);
                });
            } catch (Throwable t) {
                log("ERROR: " + t);
                runOnUiThread(() -> embedBtn.setEnabled(true));
            }
        }).start();
    }

    private void save(Uri u) {
        new Thread(() -> {
            try (OutputStream o = getContentResolver().openOutputStream(u, "wt")) {
                o.write(result); o.flush();
                log("saved " + result.length + " bytes. Replace the game's lib with it; libgfxhook.so is no longer needed.");
            } catch (Throwable t) { log("SAVE ERROR: " + t); }
            runOnUiThread(() -> embedBtn.setEnabled(true));
        }).start();
    }

    private byte[] readSo(Uri u) throws Exception {
        try (InputStream in = new java.io.BufferedInputStream(getContentResolver().openInputStream(u), 1 << 16)) {
            in.mark(4); byte[] m = new byte[4]; int n = in.read(m); in.reset();
            if (n == 4 && m[0] == 'P' && m[1] == 'K') {
                ZipInputStream z = new ZipInputStream(in);
                for (ZipEntry e; (e = z.getNextEntry()) != null; )
                    if (e.getName().endsWith(".so")) { log("using " + e.getName() + " from zip"); return drain(z); }
                throw new Exception("no .so inside zip");
            }
            return drain(in);
        }
    }

    private static byte[] drain(InputStream in) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream(1 << 24); byte[] buf = new byte[1 << 16];
        for (int r; (r = in.read(buf)) > 0; ) bo.write(buf, 0, r);
        return bo.toByteArray();
    }
    }

package com.dsh.temprootprobe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.concurrent.Executors;
import java.util.zip.GZIPInputStream;

public class MainActivity extends Activity {

    private TextView outView;
    private String report = "";

    private static final String[] SU_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/system/sbin/su", "/su/bin/su",
            "/sbin/su", "/vendor/bin/su", "/product/bin/su", "/data/adb/magisk/magisk64",
            "/data/adb/magisk/magisk32", "/data/adb/ksu/bin/ksud"
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFF0E1116);
        int pad = dp(14);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("临时 Root 可行性探测");
        title.setTextColor(0xFFEAF2F8);
        title.setTextSize(19f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("只读检测，不改动系统。点下方按钮复制结果发回给 Bot。");
        sub.setTextColor(0xFF8FA3B5);
        sub.setTextSize(12f);
        root.addView(sub);

        Button copyBtn = new Button(this);
        copyBtn.setText("复制全部结果");
        copyBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("temprootprobe", report));
            }
            copyBtn.setText("已复制");
        });
        root.addView(copyBtn);

        ScrollView sv = new ScrollView(this);
        outView = new TextView(this);
        outView.setTypeface(Typeface.MONOSPACE);
        outView.setTextColor(0xFFCDE1F0);
        outView.setTextSize(11.5f);
        outView.setTextIsSelectable(true);
        outView.setText("探测中…");
        sv.addView(outView);
        root.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        Executors.newSingleThreadExecutor().execute(() -> {
            final String r = probe();
            new Handler(Looper.getMainLooper()).post(() -> {
                report = r;
                outView.setText(r);
            });
        });
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private String probe() {
        StringBuilder s = new StringBuilder();

        s.append("=== 设备 ===\n");
        line(s, "厂商/型号", Build.MANUFACTURER + " " + Build.MODEL);
        line(s, "代号/主板", Build.DEVICE + " / " + Build.BOARD);
        line(s, "Android", Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        line(s, "安全补丁", Build.VERSION.SECURITY_PATCH);
        line(s, "构建号", Build.DISPLAY);
        line(s, "构建类型", Build.TYPE + " tags=" + Build.TAGS);
        line(s, "内核", run("uname", "-r"));
        line(s, "SoC", prop("ro.soc.model"));
        line(s, "ABI", Build.SUPPORTED_ABIS[0]);

        s.append("\n=== 解锁 / 校验 ===\n");
        line(s, "flash.locked", prop("ro.boot.flash.locked") + "   (1=锁着 0=已解锁)");
        line(s, "vbmeta.device_state", prop("ro.boot.vbmeta.device_state"));
        line(s, "verifiedbootstate", prop("ro.boot.verifiedbootstate"));
        line(s, "veritymode", prop("ro.boot.veritymode"));
        line(s, "ro.debuggable", prop("ro.debuggable"));
        line(s, "ro.secure", prop("ro.secure"));
        line(s, "ro.adb.secure", prop("ro.adb.secure"));

        s.append("\n=== su / root 痕迹 ===\n");
        boolean found = false;
        for (String p : SU_PATHS) {
            if (new File(p).exists()) {
                s.append("  存在 ").append(p).append("\n");
                found = true;
            }
        }
        if (!found) {
            s.append("  未发现 su / magisk 二进制\n");
        }
        s.append("  本进程 uid=").append(android.os.Process.myUid()).append("\n");

        s.append("\n=== 内核防御面 ===\n");
        line(s, "SELinux", selinuxState());
        line(s, "kptr_restrict", str(readFile("/proc/sys/kernel/kptr_restrict")));
        line(s, "userns_clone", str(readFile("/proc/sys/kernel/unprivileged_userns_clone")));
        line(s, "unpriv_bpf_disabled", str(readFile("/proc/sys/kernel/unprivileged_bpf_disabled")));
        line(s, "perf_event_paranoid", str(readFile("/proc/sys/kernel/perf_event_paranoid")));
        line(s, "core_pattern", str(readFile("/proc/sys/kernel/core_pattern")));

        s.append("\n=== 关键内核编译项 ===\n");
        String cfg = readGz("/proc/config.gz");
        if (cfg == null) {
            s.append("  /proc/config.gz 不可读（多数机型如此）\n");
        } else {
            String[] keys = {"CONFIG_STATIC_USERMODEHELPER", "CONFIG_USER_NS", "CONFIG_BPF_UNPRIV_DEFAULT_OFF",
                    "CONFIG_RANDOMIZE_BASE", "CONFIG_CFI_CLANG", "CONFIG_SECURITY_SELINUX", "CONFIG_KALLSYMS"};
            for (String k : keys) {
                s.append("  ").append(cfgLine(cfg, k)).append("\n");
            }
        }

        s.append("\n=== 结论 ===\n");
        String locked = prop("ro.boot.flash.locked");
        if ("1".equals(locked)) {
            s.append("  路线A(fastboot boot)：flash.locked=1，BL 锁着 → 需 PC 端实测，预期被拒\n");
        } else if ("0".equals(locked)) {
            s.append("  路线A：flash.locked=0 → 已解锁，fastboot boot 可用\n");
        } else {
            s.append("  路线A：未读到 flash.locked\n");
        }
        String spl = Build.VERSION.SECURITY_PATCH;
        if (spl != null && spl.length() >= 7 && spl.compareTo("2025-01-01") < 0) {
            s.append("  路线B(内核 LPE)：补丁 ").append(spl).append(" → 之后公开的 5.15 提权未回补，有候选窗口\n");
        } else {
            s.append("  路线B：补丁 ").append(spl).append(" → 需逐条比对 5.15 修复记录\n");
        }
        s.append("  下一步：把这段结果复制发回 Bot，或在 PC 上跑 temp_root_probe.sh --boot-img\n");
        return s.toString();
    }

    private String selinuxState() {
        String v = readFile("/sys/fs/selinux/enforce");
        if (v != null && v.trim().length() > 0) {
            return "1".equals(v.trim()) ? "Enforcing" : "Permissive";
        }
        return run("getenforce");
    }

    private static String str(String v) {
        return v == null ? "(不可读)" : v.trim();
    }

    private static void line(StringBuilder s, String k, String v) {
        s.append("  ").append(pad(k, 26)).append(" ").append(v == null ? "" : v).append("\n");
    }

    private static String pad(String s, int n) {
        StringBuilder b = new StringBuilder(s);
        while (b.length() < n) {
            b.append(' ');
        }
        return b.toString();
    }

    private static String cfgLine(String cfg, String key) {
        int start = 0;
        while (true) {
            int i = cfg.indexOf(key, start);
            if (i < 0) {
                return key + " 未找到";
            }
            if (i == 0 || cfg.charAt(i - 1) == '\n') {
                int end = cfg.indexOf('\n', i);
                if (end < 0) {
                    end = cfg.length();
                }
                String ln = cfg.substring(i, end);
                int eq = ln.indexOf('=');
                if (eq > 0 && ln.substring(0, eq).equals(key)) {
                    return ln;
                }
            }
            start = i + key.length();
        }
    }

    private String prop(String key) {
        return run("getprop", key);
    }

    private String readFile(String path) {
        File f = new File(path);
        if (!f.exists() || !f.canRead()) {
            return null;
        }
        try (InputStream in = new FileInputStream(f)) {
            return drain(in, 64 * 1024);
        } catch (Throwable t) {
            return null;
        }
    }

    private String readGz(String path) {
        File f = new File(path);
        if (!f.exists() || !f.canRead()) {
            return null;
        }
        try (InputStream in = new GZIPInputStream(new BufferedInputStream(new FileInputStream(f)))) {
            return drain(in, 512 * 1024);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String drain(InputStream in, int limit) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        try {
            while ((n = in.read(buf)) != -1 && bos.size() < limit) {
                bos.write(buf, 0, Math.min(n, limit - bos.size()));
            }
        } catch (Throwable t) {
            // ignore
        }
        return new String(bos.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
    }

    private String run(String... cmd) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            p = pb.start();
            InputStream in = p.getInputStream();
            String out = drain(in, 64 * 1024);
            p.waitFor();
            in.close();
            return out.trim();
        } catch (Throwable t) {
            return "ERR(" + t.getClass().getSimpleName() + ")";
        } finally {
            if (p != null) {
                p.destroy();
            }
        }
    }
}

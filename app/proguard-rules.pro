# Release ProGuard/R8 rules for QALQON.

# Preserve source file names and line numbers so crash stack traces can be
# deobfuscated with mapping.txt (bundled automatically in Android App Bundles).
-keepattributes SourceFile,LineNumberTable

# Enums serialized by .name and parsed with valueOf(...) in SharedPreferences JSON.
-keep enum uz.qalqon.app.security.Verdict { *; }
-keep enum uz.qalqon.app.security.ScanCoverage { *; }
-keep enum uz.qalqon.app.ai.SensitivityProfile { *; }
-keep enum uz.qalqon.app.ai.RiskVerdict { *; }

# Keep WorkManager Worker class names and constructors so periodic/enqueued work
# persisted in androidx.work.workdb stays compatible across installs and upgrades.
-keep class uz.qalqon.app.security.ManualScanWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class uz.qalqon.app.security.AppScanWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class uz.qalqon.app.updates.AllowlistUpdateWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# ONNX Runtime JNI bindings for offline FUSION-3 phishing classifier
-keep class ai.onnxruntime.** { *; }
-dontwarn ai.onnxruntime.**

# 南门DNS R8 规则（4.0.1 起启用 minify）
#
# 面已核实：Rust JNI 只有单向导出（Java_com_namu_dns_NativeCore_nativeXxx），
# 无 FindClass/GetMethodID 反向回调；无 Class.forName/getIdentifier 反射；
# 序列化走 kotlinx.serialization（30 个 @Serializable）；
# WorkManager 三个 Worker 由默认 WorkerFactory 反射实例化。

# ── JNI ──────────────────────────────────────────────
# Rust 侧符号按「包名+类名+方法名」硬编码，改名即断链。
-keep class com.namu.dns.NativeCore { *; }

# ── kotlinx.serialization（官方推荐规则）──────────────
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.namu.dns.**$$serializer { *; }
-keepclassmembers class com.namu.dns.** {
    *** Companion;
}
-keepclasseswithmembers class com.namu.dns.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# ── WorkManager：默认 WorkerFactory 按类名反射构造 ─────
-keep class com.namu.dns.RuleUpdateWorker { <init>(...); }
-keep class com.namu.dns.ModuleUpdateWorker { <init>(...); }
-keep class com.namu.dns.SubscriptionUpdateWorker { <init>(...); }

# ── 诊断与日志可读性 ──────────────────────────────────
# 崩溃栈保留源文件与行号（配合 mapping.txt 还原）。
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Deterministic ProGuard configuration for the jdec public reproducible corpus.
-dontnote
-dontwarn
-dontoptimize
-overloadaggressively
-allowaccessmodification
-repackageclasses 'o'
-keepattributes *Annotation*

-keep public class io.jdec.corpus.PublicApi {
    public static <methods>;
}

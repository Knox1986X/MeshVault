-keepattributes Signature,InnerClasses,EnclosingMethod,RuntimeVisibleAnnotations,AnnotationDefault
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * extends com.sun.jna.Structure$ByValue { *; }
-keep class * extends com.sun.jna.Structure$ByReference { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    <fields>;
    <init>(...);
}
-keep interface com.sun.jna.** { *; }
-keep class uniffi.meshvault_ffi.** { *; }
-keep interface uniffi.meshvault_ffi.** { *; }
-keep class androidx.documentfile.** { *; }
-keep class ai.meshvault.passkey.** { *; }
-keep class ai.meshvault.autofill.** { *; }
-dontwarn java.awt.**
-dontwarn javax.naming.**
-dontwarn com.sun.jna.**

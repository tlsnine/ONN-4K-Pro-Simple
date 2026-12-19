// JNI entry point for the APK variant.
//
// The APK reuses the already-built classes.dex from poc_f01 (class
// com.f01.poc.MainActivity, which calls System.loadLibrary("f01poc") and
// declares `private static native String runPoc()`), so the exported symbol
// must remain Java_com_f01_poc_MainActivity_runPoc and the packed library
// file is named libf01poc.so (copied from the chosen libssmpoc-*.so).

#include <jni.h>
#include <cstddef>

extern "C" int ssm_run(char* out, size_t cap);

extern "C" JNIEXPORT jstring JNICALL
Java_com_f01_poc_MainActivity_runPoc(JNIEnv* env, jclass /*clazz*/) {
    char buf[16384];
    ssm_run(buf, sizeof(buf));
    return env->NewStringUTF(buf);
}
/*
 * Minimal stand-in for the platform's private libdl_android.so.
 *
 * libvndksupport.so (pulled in by libhidlbase) links against the vendor-only
 * libdl_android and needs exactly one symbol from it. An app namespace cannot
 * load the real library (it depends on the dynamic linker itself), so this
 * stub provides the symbol. The PoC never takes the passthrough-HAL path, so
 * returning "no exported namespace" is behaviourally correct here.
 */
void* android_get_exported_namespace(const char* name, const char** realpath) {
    (void)name;
    if (realpath != 0) {
        *realpath = 0;
    }
    return 0;
}
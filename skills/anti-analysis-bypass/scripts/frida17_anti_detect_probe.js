/**
 * Frida 16 & Frida 17 Non-Destructive Anti-Analysis & Environment Check Probe
 * Logs which native threads (`pthread_create`), `/proc/self/*` paths (`openat`),
 * and system properties (`__system_property_get`) are inspected before crash/exit.
 *
 * Usage (Authorized Security Testing Only):
 *   frida -U -f com.example.app -l frida17_anti_detect_probe.js
 */
"use strict";

const SUSPICIOUS_PATH_KEYWORDS = [
  "/proc/self/maps",
  "/proc/self/status",
  "/proc/self/task",
  "/proc/self/fd",
  "/proc/net/tcp",
  "frida",
  "gum-js",
  "magisk",
  "zygisk",
  "kernelsu",
  "/sbin/su",
  "/system/xbin/su",
];

function isAppModule(mod) {
  if (!mod) return false;
  return mod.path.startsWith("/data/app/") || mod.path.startsWith("/data/data/") || mod.path.includes("/private/var/containers/");
}

function probePthreadCreate() {
  const libc = Process.findModuleByName("libc.so") || Process.findModuleByName("libsystem_pthread.dylib");
  if (!libc) return;
  const pthreadCreate = libc.findExportByName("pthread_create");
  if (!pthreadCreate) return;

  Interceptor.attach(pthreadCreate, {
    onEnter(args) {
      const startRoutine = args[2];
      const mod = Process.findModuleByAddress(startRoutine);
      if (isAppModule(mod)) {
        const offset = startRoutine.sub(mod.base);
        console.log(`[ThreadSpawn] ${mod.name}!${offset} (entry=${startRoutine})`);
      }
    },
  });
}

function probeOpenat() {
  const libc = Process.findModuleByName("libc.so");
  if (!libc) return;
  const openat = libc.findExportByName("openat");
  if (!openat) return;

  Interceptor.attach(openat, {
    onEnter(args) {
      const pathPtr = args[1];
      if (pathPtr.isNull()) return;
      const p = pathPtr.readUtf8String();
      if (!p) return;
      for (let i = 0; i < SUSPICIOUS_PATH_KEYWORDS.length; i++) {
        if (p.toLowerCase().includes(SUSPICIOUS_PATH_KEYWORDS[i])) {
          const caller = Process.findModuleByAddress(this.returnAddress);
          const callerTag = caller ? `${caller.name}!${this.returnAddress.sub(caller.base)}` : String(this.returnAddress);
          console.log(`[FileCheck] openat("${p}") from ${callerTag}`);
          break;
        }
      }
    },
  });
}

function probeSystemProperties() {
  const libc = Process.findModuleByName("libc.so");
  if (!libc) return;
  const propGet = libc.findExportByName("__system_property_get");
  if (!propGet) return;

  Interceptor.attach(propGet, {
    onEnter(args) {
      this.key = args[0].isNull() ? "" : args[0].readCString();
    },
    onLeave() {
      if (
        this.key &&
        (this.key.includes("ro.debuggable") ||
          this.key.includes("ro.secure") ||
          this.key.includes("verifiedbootstate") ||
          this.key.includes("qemu"))
      ) {
        console.log(`[PropCheck] __system_property_get("${this.key}")`);
      }
    },
  });
}

setImmediate(() => {
  probePthreadCreate();
  probeOpenat();
  probeSystemProperties();
  console.log("[+] Anti-analysis diagnostic probe active (logging pthread_create, openat, __system_property_get)");
});

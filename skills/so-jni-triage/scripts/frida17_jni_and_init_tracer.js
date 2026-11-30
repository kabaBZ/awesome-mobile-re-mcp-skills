/**
 * Frida 16 & Frida 17 Android Native JNI `RegisterNatives` & `dlopen` Offset Resolver
 * Prints exact IDA Pro / Ghidra static offsets (`module!0xOFFSET`) for dynamic JNI methods.
 *
 * Usage:
 *   frida -U -f com.example.app -l frida17_jni_and_init_tracer.js
 */
"use strict";

const TARGET_SO_FILTER = ""; // e.g. "libencrypt.so" (empty = log all non-system SOs)

function isSystemModule(modPath) {
  return (
    modPath.startsWith("/system/") ||
    modPath.startsWith("/apex/") ||
    modPath.startsWith("/vendor/")
  );
}

function installRegisterNativesHook() {
  const artMod = Process.findModuleByName("libart.so");
  if (!artMod) {
    console.log("[!] libart.so not found");
    return;
  }

  let regNativesAddr = null;
  const symbols = artMod.enumerateSymbols();
  for (let i = 0; i < symbols.length; i++) {
    const name = symbols[i].name;
    if (name.includes("RegisterNatives") && !name.includes("CheckJNI")) {
      regNativesAddr = symbols[i].address;
      break;
    }
  }

  if (!regNativesAddr) {
    console.log("[!] RegisterNatives symbol not found in libart.so");
    return;
  }

  console.log(`[+] Hooking libart.so!RegisterNatives @ ${regNativesAddr}`);
  Interceptor.attach(regNativesAddr, {
    onEnter(args) {
      const env = Java.vm.tryGetEnv();
      const className = env ? env.getClassName(args[1]) : "<unknown>";
      const methodsPtr = args[2];
      const methodCount = args[3].toInt32();
      const pSize = Process.pointerSize;

      for (let i = 0; i < methodCount; i++) {
        const entry = methodsPtr.add(i * pSize * 3);
        const namePtr = entry.readPointer();
        const sigPtr = entry.add(pSize).readPointer();
        const fnPtr = entry.add(pSize * 2).readPointer();

        const mod = Process.findModuleByAddress(fnPtr);
        if (!mod || isSystemModule(mod.path)) continue;
        if (TARGET_SO_FILTER && !mod.name.includes(TARGET_SO_FILTER)) continue;

        const name = namePtr.isNull() ? "?" : namePtr.readCString();
        const sig = sigPtr.isNull() ? "?" : sigPtr.readCString();
        const staticOffset = fnPtr.sub(mod.base);
        console.log(`[JNI] ${className}.${name}${sig} => ${mod.name}!${staticOffset} (runtime=${fnPtr})`);
      }
    },
  });
}

function watchDlopen() {
  const libc = Process.getModuleByName("libc.so");
  const dlopenExt =
    Process.findModuleByName("libdl.so")?.findExportByName("android_dlopen_ext") ||
    libc.findExportByName("dlopen");

  if (!dlopenExt) return;
  Interceptor.attach(dlopenExt, {
    onEnter(args) {
      this.libPath = args[0].isNull() ? "" : args[0].readUtf8String();
    },
    onLeave() {
      if (this.libPath && (!TARGET_SO_FILTER || this.libPath.includes(TARGET_SO_FILTER))) {
        if (!isSystemModule(this.libPath)) {
          const baseName = this.libPath.split("/").pop();
          const mod = Process.findModuleByName(baseName);
          if (mod) {
            console.log(`[dlopen] Loaded ${mod.name} @ base=${mod.base} (size=0x${mod.size.toString(16)})`);
          }
        }
      }
    },
  });
}

setImmediate(() => {
  watchDlopen();
  installRegisterNativesHook();
});

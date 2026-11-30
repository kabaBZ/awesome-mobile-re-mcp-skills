/**
 * Frida 16 & Frida 17 Compatible Android Instrumentation Swiss-Army Template
 * Strictly uses NativePointer instance methods (zero removed `Memory.*` calls).
 *
 * Usage:
 *   frida -U -f com.example.app -l frida17_android_swiss_army.js
 */
"use strict";

function bytesToHex(javaByteArray) {
  if (!javaByteArray) return "null";
  const u8 = Java.array("byte", javaByteArray);
  const hex = [];
  for (let i = 0; i < u8.length; i++) {
    hex.push(((u8[i] & 0xff) >>> 0).toString(16).padStart(2, "0"));
  }
  return hex.join("");
}

function findClassWithFallback(className, callback) {
  Java.perform(() => {
    try {
      callback(Java.use(className));
      return;
    } catch (_) {
      // Fallback: enumerate secondary DexClassLoaders / InMemoryDexClassLoaders
      let found = false;
      Java.enumerateClassLoaders({
        onMatch(loader) {
          if (found) return;
          try {
            if (loader.findClass(className)) {
              Java.classFactory.loader = loader;
              console.log(`[+] Switched active ClassLoader for ${className}: ${loader}`);
              found = true;
              callback(Java.use(className));
            }
          } catch (_e) {}
        },
        onComplete() {
          if (!found) {
            console.log(`[!] Class not loaded yet: ${className}`);
          }
        },
      });
    }
  });
}

function hookAllOverloads(className, methodName, printStack) {
  findClassWithFallback(className, (Target) => {
    const Throwable = Java.use("java.lang.Throwable");
    const Log = Java.use("android.util.Log");

    if (!Target[methodName]) {
      console.log(`[!] Method ${methodName} not found on ${className}`);
      return;
    }

    const overloads = Target[methodName].overloads;
    overloads.forEach((ov, idx) => {
      const argTypes = ov.argumentTypes.map((t) => t.className);
      console.log(`[+] Hooking ${className}.${methodName}(${argTypes.join(", ")}) [#${idx}]`);

      ov.implementation = function (...args) {
        const renderedArgs = args.map((val, i) => {
          if (val === null || val === undefined) return `arg${i}=null`;
          if (argTypes[i] === "[B") return `arg${i}(hex)=${bytesToHex(val)}`;
          return `arg${i}=${val}`;
        });

        const ret = ov.apply(this, args);
        const retRendered = ov.returnType.className === "[B" ? bytesToHex(ret) : String(ret);
        console.log(`\n[*] ${className}.${methodName}(${renderedArgs.join(", ")}) => ${retRendered}`);
        if (printStack) {
          console.log(Log.getStackTraceString(Throwable.$new()));
        }
        return ret;
      };
    });
  });
}

function bypassProxyAndVpnChecks() {
  Java.perform(() => {
    const System = Java.use("java.lang.System");
    const getProp = System.getProperty.overload("java.lang.String");
    getProp.implementation = function (key) {
      if (key === "http.proxyHost" || key === "http.proxyPort" || key === "https.proxyHost" || key === "https.proxyPort") {
        console.log(`[ProxyBypass] Hid System.getProperty("${key}")`);
        return null;
      }
      return getProp.call(this, key);
    };

    const NetworkCapabilities = Java.use("android.net.NetworkCapabilities");
    const hasTransport = NetworkCapabilities.hasTransport.overload("int");
    hasTransport.implementation = function (transportType) {
      // TRANSPORT_VPN == 4
      if (transportType === 4) {
        return false;
      }
      return hasTransport.call(this, transportType);
    };
    console.log("[+] Installed System proxy & VPN capability diagnostic bypass");
  });
}

rpc.exports = {
  hookAllOverloads,
  bypassProxyAndVpnChecks,
};

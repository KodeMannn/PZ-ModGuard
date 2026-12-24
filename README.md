# PZ-ModGuard 🛡️
**Advanced Java & Binary Mod Security Guard for Project Zomboid (Build 42)**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Discord](https://img.shields.io/badge/Discord-Join%20Community-5865F2?logo=discord&logoColor=white)](https://discord.gg/5rmsnwMPez)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20SteamOS-blue.svg)]()
[![Game](https://img.shields.io/badge/Project%20Zomboid-Build%2042-darkgreen.svg)](https://projectzomboid.com/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)]()
[![AI Assisted](https://img.shields.io/badge/Coded%20with-Google%20Gemini-8E75C2?logo=google&logoColor=white)]()
[![AI Assisted](https://img.shields.io/badge/Coded%20with-Claude%20Code-D97757?logo=claude&logoColor=white)]()

**PZ-ModGuard** is a fast, standalone, pre-launch security scanner engineered to protect Project Zomboid players from malicious Java mods, trojan droppers, and credential stealers. 

Starting in Build 42, Project Zomboid mods can execute compiled Java bytecode (`.jar` / `.class`) and native agents. Because traditional antivirus programs (like Windows Defender) scan Windows `.exe`/`.dll` binaries and are mostly blind to Java bytecode constant pools, **PZ-ModGuard** fills the gap with an in-memory JVM Constant Pool parser and heuristic threat detection engine.

> [!IMPORTANT]
> **Security Disclaimer & Limitation of Liability:**  
> PZ-ModGuard is an independent, community-developed security analysis tool provided on an **"AS IS"** basis without warranties of any kind. While it uses in-memory JVM constant pool parsing and heuristic pattern matching to detect known trojans and dangerous APIs, **no automated security scanner can guarantee 100% threat detection**. Malicious actors may develop novel evasion techniques or zero-day exploits. You install and execute third-party mods entirely at your own risk. The author(s) and contributor(s) disclaim all liability for any damages, compromised accounts, or data loss. See [Disclaimer & Limitation of Liability](#-disclaimer--limitation-of-liability) below for full details.
> 
> *Note: This project was developed and coded with the assistance of Google Gemini and Claude Code.*

---

## ⚡ Quick Start

### 🪟 Windows
1. **Download**: Grab [`PZ-ModGuard-Windows.zip`](https://github.com/KodeMannn/PZ-ModGuard/releases/latest) (contains `PZ-ModGuard.bat` and `PZ-ModGuard.ps1`, zero dependencies) and extract both files into the same folder.
2. **Run**: Double-click `PZ-ModGuard.bat` anywhere on your computer (desktop, workshop folder, or downloads).
3. **Choose Profile**: Press **[ENTER]** for the default **Quick Scan** (~1.5s), or select **[2] Full Deep Scan** to include the core game engine.
4. **Play Safe**: Review the color-coded report before launching Project Zomboid.
5. **Optional, recommended**: Run it again and choose **[6] Auto-Scan Setup** to scan automatically every time you start Project Zomboid from Steam ([details](#-scan-automatically-before-every-launch-steam)).

### 🐧 Linux & SteamOS (Steam Deck)
1. **Download**: Grab [`pz-modguard.sh`](https://github.com/KodeMannn/PZ-ModGuard/releases/latest) and [`pz_modguard.py`](https://github.com/KodeMannn/PZ-ModGuard/releases/latest), or download the `.tar.gz` bundle from releases.
2. **Run**: Open a terminal in the folder and run:
   ```bash
   chmod +x pz-modguard.sh pz_modguard.py
   ./pz-modguard.sh
   ```
   *(Or double-click `pz-modguard.sh` in your desktop file manager / Steam Deck Desktop Mode).*
3. **Choose Profile**: Press **[ENTER]** for **Quick Scan** or select **[2] Full Deep Scan**.
4. **Optional, recommended**: Run it again and choose **[6] Auto-Scan Setup** to scan automatically every time you start Project Zomboid from Steam ([details](#-scan-automatically-before-every-launch-steam)).

> **Zero Dependencies:** Requires no `pip`, no Node.js, and no external packages. Runs out-of-the-box on Windows 10 & 11 via a clean `PZ-ModGuard.bat` launcher invoking `PZ-ModGuard.ps1` directly with `-File` (no `Invoke-Expression`), and on Linux/SteamOS via Python 3's built-in standard library (pre-installed on SteamOS and all standard Linux distros).

---

### 🔁 Scan Automatically Before Every Launch (Steam)
Run PZ-ModGuard and choose **[6] Auto-Scan Setup**. It:
1. Copies the scanner to a fixed folder (`%LOCALAPPDATA%\PZ-ModGuard` on Windows, `~/.local/share/pz-modguard` on Linux), so you can delete the download afterwards.
2. Offers to close Steam (Steam overwrites its settings when it exits).
3. Adds the scan to Project Zomboid's **Launch Options** in every Steam account on the PC that has played the game, keeping any options you already had (such as ZombieBuddy's `-agentlib:zbNative --`). A backup of each changed file is saved as `localconfig.vdf.pzmg-backup`.

**[7] Remove Auto-Scan** takes it out again. To set it up by hand instead, put this in front of your Launch Options (**Properties → General → Launch Options**):

| Platform | Launch Options |
| :--- | :--- |
| Windows | `"C:\path\to\PZ-ModGuard.bat" --launch %command%` |
| Linux / Steam Deck | `/path/to/pz-modguard.sh --launch %command%` |

Each launch runs a Quick Scan first. Only a clean result starts the game directly. If anything is found (warnings or critical threats), or the scan could not finish, the game does **not** start until you confirm. Anything other than Yes cancels the launch. On Linux that question is a `zenity` dialog. Without `zenity` the launch is blocked and the reason is written to Steam's log. The report is saved next to the script.

---

## 🚀 Scan Profiles & Automation

PZ-ModGuard features 5 selectable scan profiles and 2 Steam automation tools:

| Profile / Option | Target Coverage | Typical Duration | Best For |
| :--- | :--- | :--- | :--- |
| **`[1] Quick Scan`** *(Default)* | Steam Workshop mods, Local user mods, Launcher config | **~1.5 seconds** | Daily check after subscribing to new mods |
| **`[2] Full Deep Scan`** | Base engine (`projectzomboid.jar`), Workshop, Loose overrides, Game root | **~6 seconds** | Initial setup or after installing engine-level mods |
| **`[3] Base Engine Only`** | Dedicated `projectzomboid.jar` integrity audit & Game Root | **~4.5 seconds** | Verifying game engine integrity without scanning mods |
| **`[4] Custom Target`** | Any specific mod folder or `.jar` file (supports drag-and-drop) | **< 1 second** | Testing an individual mod from NexusMods/Discord |
| **`[5] Custom Game Dir`** | Point directly to any GOG, standalone, server, or custom folder | **~5 seconds** | GOG Galaxy, DRM-free copies, or dedicated servers |
| **`[6] Auto-Scan Setup`** | Configures Steam Launch Options for all local Steam accounts | **Instant** | Scanning mods automatically before every game launch |
| **`[7] Remove Auto-Scan`** | Removes PZ-ModGuard from Steam Launch Options | **Instant** | Reverting Steam launch options back to original state |
| **`[8] User Exceptions`** | Manage trusted SHA-256 exceptions (view, add, remove) | **Instant** | Suppressing known benign warnings (e.g. LLM mods) |

---

## 🔍 Key Features

* **⚡ Ultra-Fast Multi-Core Aho-Corasick Engine (v3.0.0):** Windows (`PZ-ModGuard.ps1`) compiles a zero-backtracking C# **Aho-Corasick** multi-pattern byte automaton with `Parallel.ForEach` scanning across all CPU cores (~6.9s cold, **~0.8s warm** Quick Scan). Python (`pz_modguard.py`) uses C-level raw-byte scanning with `ThreadPoolExecutor` (~1.7s warm Quick Scan). Repeat Quick Scans verify every file's exact **SHA-256** against a rules-fingerprinted cache (`pzmg_scan_cache.json`) — any 1-bit change or rule update triggers a full rescan automatically. Full Deep Scan (`[2]`) and `--no-cache` always scan from scratch.
* **🎮 Deep Base Engine Audit (`projectzomboid.jar`):** Audits all 23,800+ core game engine classes for trojans and backdoors without triggering false alarms on official engine code, while identifying 3rd-party injected mod packages (such as ZombieBuddy).
* **🌐 Universal Platform & GOG Support:** Full compatibility with:
  * **Steam Workshop** (`steamapps/workshop/content/108600`) across all drives (`C:`, `D:`, `E:`, external NVMe SSDs).
  * **GOG Galaxy & Standalone Installers** (`C:\GOG Games\Project Zomboid`, GOG registry keys, and custom drives).
  * **Portable Drop-in Execution:** Running `PZ-ModGuard.bat` directly from inside any game folder instantly recognizes it as the game root.
  * **Interactive Fallback:** Never crashes or aborts if installed in an unusual path—prompts for folder drag-and-drop.
  * **Local User Mods** (`%USERPROFILE%/Zomboid/mods` and `<GameRoot>/mods`).
* **⚙️ Launcher Integrity, Steam Launch Options & DLL Side-Load Check (v3.0.0):** Inspects `ProjectZomboid64.json`/`ProjectZomboid32.json`, launcher scripts (`.bat`/`.sh`), Steam `localconfig.vdf` Launch Options (read-only), global Java environment variables (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`), and non-JRE game subfolders (catching DLL side-loading). Flags unauthorized `-agentlib:`/`-agentpath:`/`-javaagent:`, `-Xbootclasspath`, `--patch-module`/`-Xpatch:`, `-XX:OnError=`/`-XX:OnOutOfMemoryError=`, `-Djava.system.class.loader=`, `-Djavax.net.ssl.trustStore=`, suspicious `-Djava.library.path=`, and classpath directory escapes.
* **🔬 High-Precision JVM Bytecode Parser:** Parses each class file's constant pool (`0xCAFEBABE`) and resolves every method / field reference to `owner.member` (e.g. `java/lang/ProcessBuilder.start`). Tier 1 checks string literals; Tier 2 checks exact references, plus names used through reflection (`defineClass`). Malformed, corrupted, or encrypted class files are flagged.
* **🎯 3-Tier Threat Engine:**
  * **Tier 1 (CRITICAL - Red):** Active malicious payloads (Discord webhooks, Telegram bots, token grabbers, shell invocation like `cmd.exe`/`powershell.exe`, Linux reverse shells, droppers like `curl`/`certutil`, and rogue `.exe`/`.dll`/`.vbs`/`.sh` files).
  * **Tier 2 (WARNING - Yellow):** Evasion and dropper patterns (in-memory classloaders like `ClassLoader.defineClass` used by modular trojans such as Fractureiser, string encryption ciphers like `javax.crypto.Cipher`, and raw TCP sockets).
  * **Tier 3 (CLEAN - Green):** Audited game reflection, rendering hooks, and math libraries.
* **🛡️ Workshop-Scoped Whitelisting:** Whitelist rules are `(Workshop ID | ClassPath | Pattern)`. Trust comes from the Steam Workshop item a file lives in, which a mod cannot fake, not from folder, file or class names. Copies in the game folder are trusted only when byte-identical to the Workshop file, or (for class overrides) when they match the SHA-256 in the installing mod's manifest. Tier 1 hits are never blanket-whitelisted.
* **📦 Full Surface Coverage (Java, Native Binaries & Lua):** Inspects `.jar` packages (including nested jars and embedded native binaries), loose `.class` files in the game folder (they load ahead of `projectzomboid.jar`, checked against install manifests such as *PZ_Optimization*'s `pzopt-installed.txt`), native binaries / scripts, and mod `.lua` / `.lbc` Lua bytecode files.
* **🧬 Magic-Byte Disguised Payload Detection (v2.9.0):** Inspects actual file header magic bytes (`0xCAFEBABE`, PE `MZ`+`PE\0\0`, ELF `\x7fELF`, Mach-O, and ZIP `PK\x03\x04`) inside archives and `.bin` files so malware disguised as `.png`, `.dat`, or `.bin` cannot evade inspection.
* **🔍 Native Binary Deep Payload Inspection (v2.9.0):** Scans both standalone native frameworks (`.dll`/`.so`/`.dylib`) and embedded native binaries across ASCII and UTF-16LE encodings for exfiltration URLs, credential paths, and dangerous Win32 injection/network APIs (`URLDownloadToFile`, `WinHttpOpen`, `CryptUnprotectData`, `CreateRemoteThread`, `ShellExecute`).
* **🔁 Automatic Pre-Launch Steam Scanning:** Launches game through `--launch %command%`. Automatically audits mods prior to launch; clean launches proceed instantly, while threats or unmanaged overrides halt launch until reviewed.
* **📊 Visual UX & Progress Bar:** Profile selector menu, live ASCII percentage progress bar, Windows notification bar integration, and persistent terminal output.
* **📝 Automated Audit Logs:** Automatically saves a timestamped scan report to `pz_mod_scan_report.txt` for easy review or sharing.

---

## 🛡️ Threat Detection Matrix

| Threat Category | Example Signatures Detected | Severity |
| :--- | :--- | :--- |
| **Discord Webhooks / Exfiltration** | `discord.com/api/webhooks`, `discordapp.com/api/webhooks`, `api.telegram.org`, `pastebin.com/raw`, `iplogger`, `grabify` | **CRITICAL** |
| **Command Execution & Shells** | `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `/bin/bash -i`, `/bin/sh -i`, `nc -e`, `/dev/tcp/` | **CRITICAL** |
| **Payload Droppers & Downloaders** | `certutil`, `bitsadmin`, `curl.exe` | **CRITICAL** |
| **Info & Token Stealers** | Windows `\AppData\Roaming\discord`, Chrome User Data, Firefox profiles; Linux `.config/discord`, `.mozilla/firefox`, `.config/google-chrome` | **CRITICAL** |
| **Persistence Mechanisms** | Windows `\Microsoft\Windows\Start Menu\Programs\Startup` | **CRITICAL** |
| **Unauthorized Native Binaries & Side-Loads** | Unwhitelisted `.exe`, `.dll`, `.so` (incl. `.so.*`), `.dylib`, `.sys`, `.cpl`, `.pif`, `.lnk`, `.reg`, `.chm`, `.scf`, `.msix`, `.vbs`, `.bat`, `.cmd`, `.ps1`, `.psm1`, `.sh` in mod folders, game root, or game subfolders | **CRITICAL** |
| **Unauthorized JVM Agents & Overrides** | Unapproved `-agentlib:`, `-agentpath:`, `-javaagent:`, or `-Xbootclasspath` in launcher JSON, `.bat`/`.sh` scripts, or environment variables (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`) | **CRITICAL** |
| **Tampered Game Folder Overrides** | Loose `.class` files in game directory with SHA-256 hash mismatches against mod install manifests (`pzopt-installed.txt`) | **CRITICAL** |
| **Corrupt / Disguised Bytecode** | Malformed constant pools, truncated `.class` files, or non-class payloads claiming `0xCAFEBABE` | **WARNING** |
| **Compromised Known Frameworks & Dev Scripts (v3.0.0)** | Continuous Tier 1/API scanning of all known native frameworks, embedded DLLs/EXEs inside JARs, whitelisted binaries, and dev/install scripts (never blindly skipped) | **CRITICAL** |
| **Launcher `mainClass` Hijacking** | Modified `mainClass` entrypoint in `ProjectZomboid64.json` / `ProjectZomboid32.json` | **CRITICAL** |
| **Lua Script Exfiltration & Escapes (v3.0.0)** | Mod `.lua` scripts (including `.lua` hidden inside JARs) containing webhooks, C2 relays, LOLBins, stealers, `os.execute`, `io.popen`, `package.loadlib`, `loadstring(`, `string.dump`, `debug.getregistry`, `debug.sethook`, `ffi.cdef`, `ffi.load`, `socket.http`, `ssl.https` (raw or `\xHH`/`\NNN` escaped) | **CRITICAL** |
| **Precompiled Lua Bytecode (`.lbc`)** | Compiled Lua bytecode (`\x1bLua` header or `.lbc` files) hiding script source code | **WARNING** |
| **Disguised Archive Payloads** | Java `.class` (`0xCAFEBABE`), native PE/ELF/Mach-O binaries, or nested ZIPs disguised with fake extensions (`.png`, `.dat`, `.bin`) | **WARNING / CRITICAL** |
| **Native Loading & FFI (JNI/JNA/LWJGL)** | `System.load`, `System.loadLibrary`, `Runtime.load*`, JNA `Native.load*` / `Function.getFunction`, LWJGL `Library.loadNative`, Java 21+ `Linker.nativeLinker` | **WARNING** |
| **Bytecode Process & Shell Spawning** | `ProcessBuilder.start`, `Runtime.exec`, `Desktop.open` / `browse` / `edit`, `ScriptEngine.eval`, JNDI `InitialContext.lookup` | **WARNING** |
| **Network & Engine Exfiltration APIs** | `HttpClient.send*`, `URL.openConnection` / `openStream`, NIO `SocketChannel` / `DatagramChannel`, plus bundled `okhttp3/OkHttpClient.newCall` and `org/javacord` builders | **WARNING** |
| **In-Memory Droppers & Self-Attach** | `URLClassLoader.<init>`, `defineClass`, `defineHiddenClass`, `VirtualMachine.attach`, `Instrumentation.redefineClasses` / `retransformClasses`, `sun/misc/Unsafe` | **WARNING** |
| **Obfuscated Ciphers / Encryption** | `javax/crypto/Cipher.init`, `SecretKeySpec` | **WARNING** |
| **Base64 / Annotation / Escape Obfuscation (v3.0.0)** | Base64-encoded Tier 1 payloads in Java literals, webhooks hidden in `@Annotation` UTF-8 entries, escaped slashes (`\/`), and Lua `\xHH` / `\NNN` escape-obfuscated payloads | **CRITICAL** |
| **ZIP Slip & Archive Bombs (v3.0.0)** | Path traversal entries (`../`, `..\`, leading `/`, drive letters) inside `.jar`/`.zip`, nesting > depth 5, and entries > 512 MB | **CRITICAL / WARNING** |
| **Expanded Stealers, LOLBins & C2 Relays (v3.0.0)** | `Network/Cookies`, `key4.db`, `logins.json`, Electrum/Exodus/MetaMask/Phantom, `Telegram Desktop/tdata`, `.kdbx`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.git-credentials`, `ssfn`, `lsass.exe`, `Add-MpPreference`, `DisableRealtimeMonitoring`, `vssadmin delete`, `bcdedit /set`, `frombase64string`, `invoke-expression`, `downloadstring`, `ngrok`, `trycloudflare`, `interact.sh`, `oastify.com`, `pixeldrain.com/api`, `paste.ee/r/` | **CRITICAL** |
| **Screen Capture, Clipboard, RMI & FFI Bypass (v3.0.0)** | `URLClassLoader.newInstance`, `Robot.createScreenCapture`, `Toolkit.getSystemClipboard`, `NativeLibrary.getInstance`, `SymbolLookup.libraryLookup`, `ToolProvider.getSystemJavaCompiler`, `Naming.lookup`, `LocateRegistry.getRegistry`, `Advapi32Util`, `defineHiddenClassWithClassData` | **WARNING** |
| **Raw Network Sockets** | `java/net/Socket.<init>`, `java/net/ServerSocket.<init>`, `java/net/DatagramSocket.<init>` | **WARNING** |

---

## ℹ️ Pre-Audited Frameworks & Benign Mods

The following mods have been inspected and classified for specific, legitimate framework operations:
* **PZ3D** (`3807334881`): Uses a native C++ loader (`pz3dLoader.dll`), dynamic bytecode injection (`ByteBuddy`), and `SelfUpdater.class` (`ProcessBuilder`). Classified as a **Known Native Framework**; deeply audited for 0 hostile malware/stealers.
* **ZombieBuddy** (`3619862853` & `3807686870`): Uses ByteBuddy agent attachment (`ProcessBuilder`), native hook agent (`zbNative.dll`), and bundled cryptography libraries (`org.bouncycastle.*`).
* **Discord Rich Presence** (`3785376350` / `ZomboidRichPresence`): Connects to the local Discord desktop application via local IPC sockets (`LinuxIPC.class -> Socket`) to display game status on Discord.
* **Viewpoint** (`3809306528`): Uses `ProcessBuilder` in `GpuBusy.class` to query `typeperf.exe` for GPU metrics, tests Shenandoah GC support in `Collector.class`, queries Windows hardware telemetry with `Library.loadNative` via PDH (`WindowsCounters.class`) and DXGI (`WindowsMemory.class`), binds official FMOD and Valve Steam Audio HRTF spatializer plugins via `Library.loadNative` (`Fmod.class`, `SteamAudio.class`), downloads official signed vendor upscaler and audio libraries with user consent and SHA-256 validation (`Download$Http.class`), and hosts an internal modular addon loader with bytecode verification and safety scanning (`viewpoint/addons/*`).
* **PZ_Optimization** (`3805285544`): In-game settings menu buttons use helper calls to `powershell.exe` for game restart and backup restoration, benchmark reporting uses `ProcessBuilder` (`BenchSystem.class` for CPU hardware specs and `BenchResults.class` to display generated benchmark HTML reports in the system browser). Manual installer (`install.ps1`/`install.sh`) and uninstaller helper scripts (`Uninstall-PZ-Optimization.cmd`/`.bat`/`uninstall.sh`) are classified as harmless install/dev artifacts.
* **CarPhysicsImproved** (`3796880595`): Non-executing internal developer build scripts (`build.ps1`/`test.ps1`) left in `media\src\` are classified as harmless dev artifacts.
* **Viewpoint: True Weathers & Lighting** (`3813908957`): Non-executing internal developer build scripts (`build.ps1`/`build.sh`) left in `42\src\` are classified as harmless dev artifacts.
* **Bandits Week One** (`3403180543`): Non-executing developer asset-generation scripts (`script.ps1` for texture renaming and `makesoundfile.ps1`/`makesoundtable.ps1` for radio sound script generation) left in `common\media\` are classified as harmless dev artifacts.
* **Viewpoint: 3D Working TVs & Radios** (`3821610732`): Uses `ProcessBuilder` in `TVEngineLauncher.class` to launch the native video decoding engine (`tv_engine.bin` with bundled FFmpeg/shared memory), in `TVManager.class` to resolve playlists with `yt-dlp`, and in `TVLocalVideos.class` to probe local video tracks via verified `ffmpeg`, open the selected video folder (`explorer.exe`/Finder/`xdg-open`), and launch a native Windows `FolderBrowserDialog` via `powershell.exe` when choosing a local videos folder. Uses `URL.openConnection` in `TVManager.class` to query standard oEmbed video title APIs (`youtube.com/oembed` and `noembed.com/embed`). All native player binaries are verified against internal SHA-256 hashes before launch.
* **DeadWorks Vehicle Framework** (`3825724093`): Built-in co-op host helper (`Launcher.class`) invokes `ProcessBuilder` to launch the local `GameServer` child process with `-javaagent:ZombieBuddy.jar` so host multiplayer servers load vehicle interior physics and sync hooks.
* **Nomad Grid RV** (`3820158673`): Built-in co-op host helper (`HostLauncher.class`) invokes `ProcessBuilder` to launch the local `GameServer` child process with `-javaagent:ZombieBuddy.jar` so host multiplayer servers load the `GridRVHost.jar` server authority backend.
* **Project Viewpoint - Isometric No More** (`3819166046`): Uses ZombieBuddy's instrumentation agent (`me.zed_0xff.zombie_buddy.Loader.g_instrumentation`) in `NativeMenuSafety.class` to retransform `ISWorldObjectContextMenuLogic`, installing null safety around context menu texture lookups (`trygetTexture`) and burnt-floor menus in 3D first/third-person viewpoint to prevent crashes.
* **Viewpoint Isometric Plus & 3D** (`3842962628`): Uses `ClassLoader.getSystemResource("viewpoint/FP.class")`, `URL.openConnection()` (cast to `JarURLConnection`), and `getJarFileURL().openStream()` in `vpiso/Main.class` strictly to compute the local `Viewpoint.jar` SHA-256 hash for version compatibility verification (zero network I/O).
* **Better Car Physics** (`2909035179`): Manual-install `.class` overrides (`BaseVehicle.class`, `CarController.class`, `CarController$ClientControls.class`) copied into the game folder without an install manifest are verified by SHA-256 against the subscribed Workshop copy and still fully scanned for malicious bytecode.
* **Last Ones Standing - The 1993 Survivors** (`3830310103`): Optional offline voice helper (`LOS_Voice.ps1`) uses Windows `System.Speech.Recognition` for push-to-talk NPC orders; `LOSJava.jar` uses `powershell.exe` in `Speak.class` for a hardcoded `System.Speech.Synthesis.SpeechSynthesizer` offline TTS loop, JNA `Native.load("user32")` in `Listen.class` for `GetAsyncKeyState` push-to-talk key polling, and bundled Alpha Cephei Vosk/MinGW DLLs (`libvosk.dll`, `libstdc++-6.dll`, `libgcc_s_seh-1.dll`, `libwinpthread-1.dll`) with zero network calls or danger API hits.
* **ALife AI Commander** (`3850347827`): Optional manual AI bridge helper scripts (`Start-AI-Bridge.cmd`, `Start-AI-Bridge.ps1`) download Python `3.14.9` embeddable strictly from `python.org` with SHA-256 verification and launch the local `ai_bridge.py` service for user-configured LLM APIs (`localhost:11434`, Groq, Gemini).
* **ALife Voices** (`3825569951`): Uses `HttpClient.sendAsync` in `Providers.class` and `Tts$VoiceStudio.class` solely to communicate with local/user-configured AI dialogue and TTS providers (`127.0.0.1:1234`, `127.0.0.1:3900`, Player2, OpenAI, Anthropic, ElevenLabs).
* **KAVDS** (`3851900291` / `KAVDS.jar`): Uses Java Panama FFI (`Linker.nativeLinker`, `SymbolLookup.libraryLookup`) to bind stock `fmod.dll`/`fmodstudio.dll` for cabin audio muffling (`s.class`), optional external KAVDS native vehicle physics (`y$a.class`), and stock `steam_api64.dll` for Steam screenshots (`bb.class`). Uses `ProcessBuilder.start` to open the screenshot folder in `explorer.exe` (`ar.class`) or invoke optional external `kavds-photolab.exe` (`av.class`), and a loopback-only `DatagramSocket` (`127.0.0.1:47800`) in `aT.class` for steering wheel/FFB telemetry with optional external `KAVDS.exe`. (Unbundled external executables are not included in the Workshop item and are outside this audit.)
* **LivingNPC** (`3820700754`): Uses ZombieBuddy's instrumentation in `HostLaunch.class` (`LivingNPCChildVisual.jar`) to pass `-agentlib:zbNative` when starting a Co-op `GameServer` (`ProcessBuilder`) and in `CompanionFearPatch.class` to filter friendly recruited NPC companions from triggering zombie panic in `IsoPlayer.updateLOS`. Includes optional manual launcher/stopper scripts (`Start-Player2Chat-Release.cmd`, `Stop-Player2Chat-Release.cmd`, `Start-Player2Bridge.ps1`, `Stop-Player2Bridge.ps1`) for its localhost Player2 AI companion bridge (`127.0.0.1`).
* **PZO Engine Optimizer** (`prop11/PZO-Launcher`): Optimization engine and launcher framework (`PZOptimEngine.jar`, plus legacy `pzo_native64.dll` / `libpzo_native64.so` native agent). Uses `com/pzoptimizer/PZOEntrypoint` (verified only when `PZOptimEngine.jar` is on `classpath`), JRE agent self-attachment (`AgentSelfLoader.class`), Java FFM bindings to stock Windows DLLs (`WinApi.class`), hidden-class JIT/call stubs (`FastJavaCalls.class`, `LuaJit.class`), `reg.exe` discrete GPU preference helper (`GpuPreference.class`), `wevtutil`/Explorer crash diagnostics (`WindowsCrashEvents.class`, `ReportBundle.class`), PowerShell foreground dialogs (`UpdateDialog.class`, `CrashWindow.class`), and official GitHub release/compatibility lookups (`UpdateChecker.class`, `RemoteCompatList.class`). Classified as a **Known Native Framework**; deeply audited for 0 hostile malware/stealers.

> **Continuous Security Guarantee:** Pre-audited frameworks are **never** given a blind bypass. Every single `.class` file inside them is continuously scanned for Tier 1 hostile malware signatures (webhooks, stealers, droppers). If a known framework is ever tampered with or compromised, ModGuard will immediately raise a critical threat alarm.

---

## 🔐 User-Defined SHA-256 Exceptions (v2.8.0)

Some advanced or niche mods legitimately make external connections or use elevated Java capabilities. A prime example is **Project Remnants**, which uses Java's HTTP client (`HttpClient.send`) to communicate with an external Large Language Model (LLM) server.

Instead of permanently turning off warnings or whitelisting mods by name (which malware could easily impersonate), PZ-ModGuard features **Cryptographic SHA-256 Exception Pinning**:

1. **Cryptographic Integrity**: When you approve a warning as trusted, PZ-ModGuard pins the exact SHA-256 cryptographic checksum of that container or class bytecode in `pzmg_exceptions.json`.
2. **Automatic Invalidation on Update**: As long as the file's SHA-256 hash remains unchanged, warnings are suppressed and marked `[USER EXCEPTION] (SHA-256 verified)`. If the mod author publishes an update on Steam Workshop, or if any byte in the file is modified or tampered with, the exception **automatically expires**, and PZ-ModGuard alerts you with an expiration notice.
3. **Interactive 1-Click Prompt**: If any interactive scan detects warnings, PZ-ModGuard asks:
   ```
   Would you like to save any detected warning(s) as a trusted SHA-256 exception? [Y/N]
   ```
   Selecting `Y` lets you approve the warning in a single keystroke.
4. **Dedicated Management Menu `[8]`**: From the main menu, press `[8]` at any time to:
   - List all active exceptions with target names, class entries, API patterns, and SHA-256 hashes.
   - Manually exempt a file by entering its path or dragging-and-dropping it into the window.
   - Remove individual exceptions or clear all.
5. **Tier 1 Critical Safeguard**: To prevent accidental bypasses of real threats, wildcard `pattern = "*"` exceptions will **never** suppress a Tier 1 Critical threat (Discord webhooks, reverse shells, token stealers).

Stored location:
- **Windows**: `%LOCALAPPDATA%\PZ-ModGuard\pzmg_exceptions.json`
- **Linux / SteamOS**: `~/.local/share/pz-modguard/pzmg_exceptions.json`
- **Portable**: Automatically checks `./pzmg_exceptions.json` in the scanner's folder.

---

## 💬 Community & Discord

Have questions, feedback, or want to discuss Project Zomboid Java modding security?
Join our community on Discord:

👉 **[Join our Discord Server](https://discord.gg/5rmsnwMPez)**

---

## 🤝 Contributing & False Positives

If a legitimate mod triggers a false positive notice, please [open an issue](https://github.com/KodeMannn/PZ-ModGuard/issues) or reach out on [Discord](https://discord.gg/5rmsnwMPez) with:
1. The Mod Name and Steam Workshop ID.
2. The relevant lines from your `pz_mod_scan_report.txt`.

Pull requests to improve detection heuristics or performance are welcome!

---

## ⚠️ Disclaimer & Limitation of Liability

**Please read this disclaimer carefully before using PZ-ModGuard.**

1. **No Guarantee of Absolute Security**:  
   PZ-ModGuard utilizes heuristic pattern matching, constant pool bytecode parsing, and known signature analysis. While highly effective at identifying known credential stealers, remote shells, webhooks, and unauthorized native binaries, **no security software can guarantee the detection of all threats, zero-day vulnerabilities, novel packing methods, or advanced obfuscation techniques**. A "CLEAN" scan result indicates that no known signatures or suspicious API patterns were flagged; it does **not** constitute an absolute guarantee or formal certification that a file is completely harmless or bug-free.

2. **Assumption of Risk**:  
   You acknowledge and agree that downloading, installing, and executing third-party Project Zomboid mods carries inherent risks. You assume full and sole responsibility for your use of this tool, your modding environment, and any third-party software you choose to run.

3. **Limitation of Liability**:  
   To the maximum extent permitted by applicable law, the author (`KodeMannn`), contributors, and associated parties shall **not be liable** for any direct, indirect, incidental, consequential, special, exemplary, or punitive damages (including, but not limited to, loss of data, loss of profits, system corruption, compromised user accounts, game bans, or hardware failure) arising out of or in connection with the use of, or inability to use, PZ-ModGuard or any third-party mod scanned by it.

4. **Non-Affiliation**:  
   PZ-ModGuard is an independent open-source project and is not affiliated with, endorsed by, sponsored by, or associated in any way with **The Indie Stone** (developers of Project Zomboid) or **Valve Corporation** (Steam). All trademarks, logos, and brand names are the property of their respective owners.

---

## 📄 License

Distributed under the [MIT License](LICENSE). Copyright (c) 2026 KodeMannn.

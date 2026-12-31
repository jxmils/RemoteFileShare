# RemoteFileShare

[Download RemoteFileShare.exe for Windows x64](https://github.com/jxmils/RemoteFileShare/releases/latest/download/RemoteFileShare.exe) · [Releases and checksums](https://github.com/jxmils/RemoteFileShare/releases)

Back up one folder from a Mac or Linux machine to a Windows laptop over a trusted local network. Windows initiates the connection. It needs no SMB share, inbound Windows service or installer. The application does not use GitHub to transport files, pair devices or store settings.

## Windows

1. Open the executable on a network shared with the Mac. This build is unsigned. On managed equipment, use it only if permitted by your IT policy.
2. Start sharing on the Mac and open its pairing window. Enter the six digits in the Windows app. Leave the IP field empty for discovery. If broadcasts are blocked, enter the IPv4 address shown with the code.
3. Optionally choose where to create `RemoteFileShare-Backups`. Click **Pair and Back Up**. Open **Open Backup Folder** after completion to check a few files.
4. Keep the app open for hourly backups, or clear the checkbox to run once. On later launches, leave the code blank and click **Back Up Now**. If the Mac changes address, update the address field.

The default folder is `%USERPROFILE%\RemoteFileShare-Backups`. Pairing keys and settings are in `%LOCALAPPDATA%\RemoteFileShare`. Keep these private and outside all backup locations. Use a separate backup folder per source.

## Mac or Linux

Build the CLI as shown below. Use the Wi-Fi IPv4 address of the source machine and a dedicated source folder. On a Mac with Wi-Fi on en0, run these commands from the project directory.

```sh
IP=$(ipconfig getifaddr en0)
mkdir -p "$HOME/ToBackup"
mkdir -m 700 -p "$HOME/.rfs-device"
./build/rfs serve "$IP" 47474 "$HOME/ToBackup" "$HOME/.rfs-device"
```

In a second terminal, open pairing only when ready to connect a device.

```sh
./build/rfs offer "$(ipconfig getifaddr en0)" 47474 "$HOME/.rfs-device"
```

Keep the code private. A code lasts five minutes, five connection attempts or one successful pairing, whichever comes first. A successful pairing replaces the previous peer for new connections. Stop the server to end active sessions. Restart it with a fresh device directory to reset trust completely.

For a CLI receiver, run `rfs join auto 47474 DEVICE_DIR` and enter the code when prompted. Then run `rfs pull MAC_IPV4 47474 DESTINATION DEVICE_DIR [REPEAT_SECONDS]`. The data service uses TCP 47474. Pairing uses TCP 47475 and local discovery uses UDP 47475 while the pairing window is open. Keep these ports off the public internet. Network isolation can prevent access even when both devices use the same Wi-Fi.

## What gets backed up

- Files go into `current/`. Before replacement the old file is saved under `versions/<Unix microseconds>/`. Source deletions leave the last copy in place. History and stale partial files have no automatic expiry.
- The receiver verifies the SHA-256 digest before renaming a staged file into place. Interrupted transfers resume at the last saved byte for the same content. A failed digest check discards that partial file and fails the pass. Retry to download a clean copy.
- Transfers stream in 1 MiB chunks with up to 256 file descriptions per round trip. Both devices hash existing files every pass. Changed files transfer in full unless resuming.
- Only regular files and their relative paths are included. Empty directories, symlinks, ownership, timestamps, extended attributes and permissions are omitted. Use Windows-compatible names and avoid case collisions.
- The server skips `.git`, `.venv`, `node_modules`, `__pycache__`, `.DS_Store` and `.rfs-lock`. Append exact names to the serve command for additional exclusions. Other hidden files are included.
- Restore by copying files from `current` or `versions` to a separate folder. Test restores before relying on a backup. Files are independent, so stop writers before backing up datasets that require consistency.

## Security and limitations

Each device creates its own EC key locally. Pairing uses Mbed TLS's experimental EC J-PAKE cipher suite for a short authenticated exchange of public certificates. The app never sends the pairing code as plaintext or transfers private keys. Discovery is unauthenticated and provides an address hint only. Backups use OpenSSL TLS 1.3 with mutual certificate verification and explicit peer pins. Device certificates last 730 days. Use fresh device directories to renew them.

Anyone with the active code can attempt pairing. Close the pairing window when unattended. Trust both devices and protect their local folders. The app does not encrypt files at rest. It supports one receiver at a time. This implementation has not undergone an independent security audit.

## Build

Use CMake 3.20+, a C++20 compiler and OpenSSL 3. CMake downloads the pinned Mbed TLS release and checks its SHA-256 digest. Tests use Python 3, Bash and the OpenSSL CLI to generate disposable fixtures.

```sh
# macOS with Homebrew
brew install cmake openssl@3
export OPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
# On Linux with OpenSSL development headers start here
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_USE_STATIC_LIBS=TRUE
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

For Windows use Visual Studio 2022 with C++ tools and vcpkg. Set VCPKG_ROOT to your vcpkg folder.

```powershell
& "$env:VCPKG_ROOT\vcpkg.exe" install openssl:x64-windows-static
cmake -S . -B build -A x64 "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release --parallel
```

The Windows app is in `build\Release\RemoteFileShare.exe`. See [third-party notices](THIRD-PARTY.txt).

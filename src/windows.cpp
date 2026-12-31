#include "backup.hpp"
#include "resource.h"
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wrl/client.h>
#include <future>
#include <atomic>
#include <sstream>

#ifdef _MSC_VER
#pragma comment(                                                                                        \
    linker,                                                                                             \
    "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#endif

namespace {
using Microsoft::WRL::ComPtr;
using namespace std::chrono_literals;
using std::wstring;
constexpr UINT_PTR checkWorker = 1, nextBackup = 2;
struct Result {
    string host;
    wstring message;
    bool paired = false;
};
struct Window {
    fs::path settings, dest;
    bool paired = false, checkOnly = false;
    std::atomic<bool> transferring{false};
    std::future<Result> job;
};
Window ui;

fs::path knownFolder(REFKNOWNFOLDERID id) {
    PWSTR name = nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &name)), "Cannot locate the Windows profile");
    fs::path path(name);
    CoTaskMemFree(name);
    return path;
}

string load(const fs::path &file) {
    string value;
    std::ifstream in(file);
    if (in)
        std::getline(in, value);
    return value;
}
void save(const fs::path &file, const string &text) {
    auto tmp = file;
    tmp += ".new";
    std::ofstream out(tmp);
    out << text << '\n';
    out.close();
    require(bool(out), "Cannot save settings in the Windows profile");
    fs::rename(tmp, file);
}
wstring wide(const string &text) {
    int n = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, nullptr, 0);
    if (!n)
        return L"Check the backup folder and Wi-Fi connection.";
    wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, out.data(), n);
    out.resize(n - 1);
    return out;
}

void choose(HWND h) {
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(
            CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))))
        return;
    dlg->SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dlg->SetTitle(L"Select where to create RemoteFileShare-Backups");
    ComPtr<IShellItem> item;
    PWSTR name = nullptr;
    if (SUCCEEDED(dlg->Show(h)) && SUCCEEDED(dlg->GetResult(&item)) &&
        SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &name))) {
        ui.dest = fs::path(name) / L"RemoteFileShare-Backups";
        CoTaskMemFree(name);
        SetDlgItemTextW(h, DEST_FIELD, ui.dest.c_str());
        KillTimer(h, nextBackup);
        SetDlgItemTextW(h, STATUS_TEXT, L"Start a backup to use this destination.");
    }
}

void controls(HWND h, bool enabled) {
    for (int id : {PIN_FIELD, HOST_FIELD, BROWSE_DEST, IDOK, HOURLY, SHOW_FOLDER})
        EnableWindow(GetDlgItem(h, id), enabled);
    if (enabled) {
        SetDlgItemTextW(h, IDOK, ui.paired ? L"Back Up Now" : L"Pair and Back Up");
        if (ui.paired)
            SetDlgItemTextW(
                h, INSTRUCTION,
                L"Paired. Leave the code blank for backups. Enter a new code only to pair again.");
    } else
        SetDlgItemTextW(h, IDOK, L"Working...");
}

Result run(string host, string pin, fs::path dest, fs::path settings, bool paired) {
    Result result{host, L"", paired};
    try {
        auto keys = settings / L"device";
        fs::create_directories(settings);
        if (!pin.empty()) {
            result.host = pairing::join(host, pairing::port, keys, pin);
            result.paired = true;
        }
        ui.transferring = true;
        save(settings / L"address.txt", result.host);
        save(settings / L"destination.txt", utf8(dest));
        auto stats = backupOnce(result.host, dest, keys);
        SYSTEMTIME now{};
        GetLocalTime(&now);
        wchar_t time[32]{};
        GetTimeFormatW(LOCALE_USER_DEFAULT, TIME_NOSECONDS, &now, nullptr, time, 32);
        std::wostringstream line;
        line << L"Backup complete at " << time << L". " << stats.copied << L" copied, "
             << stats.unchanged << L" unchanged.\r\n"
             << stats.bytes << L" bytes transferred.";
        result.message = line.str();
    } catch (const std::exception &e) {
        result.message = wide(e.what());
        if (result.paired && !ui.transferring)
            result.host = load(settings / L"address.txt");
    }
    return result;
}

void start(HWND h) {
    if (ui.job.valid())
        return;
    KillTimer(h, nextBackup);
    char code[8]{}, ip[32]{};
    GetDlgItemTextA(h, PIN_FIELD, code, sizeof code);
    GetDlgItemTextA(h, HOST_FIELD, ip, sizeof ip);
    if ((!ui.paired || *code) && string(code).size() != 6) {
        SetDlgItemTextW(h, STATUS_TEXT, L"Enter the six digits shown on your Mac.");
        SetFocus(GetDlgItem(h, PIN_FIELD));
        return;
    }
    if (!*code && !*ip) {
        SetDlgItemTextW(h, STATUS_TEXT, L"Enter the Mac Wi-Fi address or a new pairing code.");
        return;
    }
    SetDlgItemTextW(h, PIN_FIELD, L"");
    controls(h, false);
    ui.transferring = false;
    SetDlgItemTextW(h, STATUS_TEXT, *code ? L"Finding your Mac and pairing..." : L"Connecting...");
    ui.job =
        std::async(std::launch::async, run, string(ip), string(code), ui.dest, ui.settings, ui.paired);
    SecureZeroMemory(code, sizeof code);
    SetTimer(h, checkWorker, 200, nullptr);
}

INT_PTR CALLBACK dialog(HWND h, UINT message, WPARAM w, LPARAM) try {
    switch (message) {
    case WM_INITDIALOG: {
        SendDlgItemMessage(h, PIN_FIELD, EM_SETLIMITTEXT, 6, 0);
        SendDlgItemMessage(h, HOST_FIELD, EM_SETLIMITTEXT, 15, 0);
        if (ui.checkOnly) {
            EndDialog(h,
                      GetDlgItem(h, PIN_FIELD) && GetDlgItem(h, IDOK) && GetDlgItem(h, HOURLY) ? 0 : 1);
            return TRUE;
        }
        ui.settings = knownFolder(FOLDERID_LocalAppData) / L"RemoteFileShare";
        auto saved = load(ui.settings / L"destination.txt");
        ui.dest =
            saved.empty() ? knownFolder(FOLDERID_Profile) / L"RemoteFileShare-Backups" : pathOf(saved);
        auto host = load(ui.settings / L"address.txt");
        ui.paired = fs::exists(ui.settings / L"device/peer.pem");
        if (ui.paired) {
            SetDlgItemTextA(h, HOST_FIELD, host.c_str());
            SetDlgItemTextW(h, STATUS_TEXT, L"Ready. Click Back Up Now to start.");
        }
        SetDlgItemTextW(h, DEST_FIELD, ui.dest.c_str());
        CheckDlgButton(h, HOURLY, BST_CHECKED);
        controls(h, true);
        SetFocus(GetDlgItem(h, ui.paired ? IDOK : PIN_FIELD));
        return FALSE;
    }
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case IDOK:
            start(h);
            return TRUE;
        case BROWSE_DEST:
            choose(h);
            return TRUE;
        case SHOW_FOLDER: {
            auto path = ui.dest / L"current";
            if (fs::is_directory(path))
                ShellExecuteW(h, L"open", path.c_str(), nullptr, nullptr, SW_SHOW);
            else
                SetDlgItemTextW(h, STATUS_TEXT,
                                L"The backup folder will appear after the first connection.");
            return TRUE;
        }
        case HOURLY:
            if (!IsDlgButtonChecked(h, HOURLY))
                KillTimer(h, nextBackup);
            else if (ui.paired)
                SetTimer(h, nextBackup, 3600000, nullptr);
            return TRUE;
        case IDCANCEL:
            SendMessage(h, WM_CLOSE, 0, 0);
            return TRUE;
        }
        break;
    case WM_TIMER:
        if (w == nextBackup) {
            start(h);
            return TRUE;
        }
        if (w == checkWorker && ui.job.valid()) {
            if (ui.job.wait_for(0ms) != std::future_status::ready) {
                if (ui.transferring)
                    SetDlgItemTextW(h, STATUS_TEXT,
                                    L"Checking files and backing up changes. Keep both devices awake.");
                return TRUE;
            }
            KillTimer(h, checkWorker);
            auto result = ui.job.get();
            ui.paired = result.paired;
            SetDlgItemTextW(h, STATUS_TEXT, result.message.c_str());
            SetDlgItemTextA(h, HOST_FIELD, result.host.c_str());
            controls(h, true);
            if (ui.paired && IsDlgButtonChecked(h, HOURLY))
                SetTimer(h, nextBackup, 3600000, nullptr);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        if (ui.job.valid()) {
            if (MessageBoxW(h, L"Stop this backup and exit? Partial files can resume next time.",
                            L"RemoteFileShare", MB_YESNO | MB_ICONQUESTION) == IDYES)
                ExitProcess(0);
        } else
            EndDialog(h, 0);
        return TRUE;
    }
    return FALSE;
} catch (const std::exception &e) {
    MessageBoxW(h, wide(e.what()).c_str(), L"RemoteFileShare", MB_ICONERROR);
    EndDialog(h, 1);
    return TRUE;
}
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR command, int) {
    SetProcessDPIAware();
    ui.checkOnly = wstring(command) == L"--check-ui";
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
        return 1;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)))
        return 1;
    HANDLE owner = CreateMutexW(nullptr, FALSE, L"Local\\RemoteFileShare.Window.v2");
    if (!ui.checkOnly && owner && GetLastError() == ERROR_ALREADY_EXISTS) {
        MessageBoxW(nullptr, L"RemoteFileShare is already open.", L"RemoteFileShare", MB_OK);
        return 0;
    }
    auto result = DialogBoxParamW(instance, MAKEINTRESOURCEW(MAIN_WINDOW), nullptr, dialog, 0);
    if (owner)
        CloseHandle(owner);
    CoUninitialize();
    WSACleanup();
    return static_cast<int>(result);
}

#include "settings_launcher.h"

#include <Windows.h>
#include <exdisp.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <shldisp.h>
#include <shlobj.h>
#include <filesystem>
#include <vector>

#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")

namespace
{
constexpr wchar_t kSettingsWindowClass[] = L"MetasequoiaImeSettingsWindow";
constexpr wchar_t kEmojiPanelWindowClass[] = L"msimeui.EmojiPanel";
constexpr wchar_t kKeyboardPanelWindowClass[] = L"msimeui.KeyboardDemo";
constexpr wchar_t kHandwritingPanelWindowClass[] = L"msimeui.HandwritingDemo";
constexpr UINT kActivateSettings = WM_APP + 1;
constexpr UINT kOpenSettingsAbout = WM_APP + 2;
constexpr UINT kQuitSettings = WM_APP + 5;
constexpr UINT kOpenSettingsVoice = WM_APP + 7;

bool IsCurrentProcessPrivileged()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return true;

    bool privileged = false;
    DWORD ui_access = 0;
    DWORD size = sizeof(ui_access);
    if (GetTokenInformation(token, TokenUIAccess, &ui_access, sizeof(ui_access), &size) && ui_access != 0)
        privileged = true;
    if (!privileged)
    {
        TOKEN_ELEVATION elevation{};
        size = sizeof(elevation);
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
            elevation.TokenIsElevated != 0)
            privileged = true;
    }
    if (!privileged)
    {
        DWORD needed = 0;
        GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
        if (needed != 0)
        {
            std::vector<BYTE> buffer(needed);
            if (GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), needed, &needed))
            {
                PSID label_sid = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(buffer.data())->Label.Sid;
                const PUCHAR count = label_sid ? GetSidSubAuthorityCount(label_sid) : nullptr;
                if (count && *count > 0 &&
                    *GetSidSubAuthority(label_sid, static_cast<DWORD>(*count - 1)) >= SECURITY_MANDATORY_HIGH_RID)
                    privileged = true;
            }
        }
    }
    CloseHandle(token);
    return privileged;
}

// 经非提权桌面外壳（explorer.exe）启动设置窗口，避免 MetasequoiaImeServer.exe 的
// uiAccess=true 令牌继承到设置进程及其打开的浏览器/文件夹/安装程序。
bool LaunchViaDesktopShell(const wchar_t *file, const wchar_t *parameters, const wchar_t *directory)
{
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    IShellWindows *shell_windows = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&shell_windows))) ||
        !shell_windows)
    {
        if (SUCCEEDED(com))
            CoUninitialize();
        return false;
    }

    bool launched = false;
    VARIANT empty{};
    VariantInit(&empty);
    long hwnd = 0;
    IDispatch *desktop_dispatch = nullptr;
    const HRESULT found =
        shell_windows->FindWindowSW(&empty, &empty, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &desktop_dispatch);
    if (SUCCEEDED(found) && desktop_dispatch)
    {
        IServiceProvider *service_provider = nullptr;
        if (SUCCEEDED(desktop_dispatch->QueryInterface(IID_PPV_ARGS(&service_provider))) && service_provider)
        {
            IShellBrowser *shell_browser = nullptr;
            if (SUCCEEDED(service_provider->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&shell_browser))) &&
                shell_browser)
            {
                IShellView *shell_view = nullptr;
                if (SUCCEEDED(shell_browser->QueryActiveShellView(&shell_view)) && shell_view)
                {
                    IDispatch *bg_dispatch = nullptr;
                    if (SUCCEEDED(shell_view->GetItemObject(SVGIO_BACKGROUND, IID_PPV_ARGS(&bg_dispatch))) &&
                        bg_dispatch)
                    {
                        IShellFolderViewDual *folder_view = nullptr;
                        if (SUCCEEDED(bg_dispatch->QueryInterface(IID_PPV_ARGS(&folder_view))) && folder_view)
                        {
                            IDispatch *app_dispatch = nullptr;
                            if (SUCCEEDED(folder_view->get_Application(&app_dispatch)) && app_dispatch)
                            {
                                IShellDispatch2 *shell_dispatch = nullptr;
                                if (SUCCEEDED(app_dispatch->QueryInterface(IID_PPV_ARGS(&shell_dispatch))) &&
                                    shell_dispatch)
                                {
                                    BSTR bstr_file = SysAllocString(file);
                                    VARIANT var_args{};
                                    VARIANT var_dir{};
                                    VARIANT var_verb{};
                                    VARIANT var_show{};
                                    VariantInit(&var_args);
                                    VariantInit(&var_dir);
                                    VariantInit(&var_verb);
                                    VariantInit(&var_show);
                                    if (parameters && *parameters != L'\0')
                                    {
                                        var_args.vt = VT_BSTR;
                                        var_args.bstrVal = SysAllocString(parameters);
                                    }
                                    if (directory && *directory != L'\0')
                                    {
                                        var_dir.vt = VT_BSTR;
                                        var_dir.bstrVal = SysAllocString(directory);
                                    }
                                    var_verb.vt = VT_BSTR;
                                    var_verb.bstrVal = SysAllocString(L"open");
                                    var_show.vt = VT_I4;
                                    var_show.lVal = SW_SHOWNORMAL;
                                    const bool args_ok = !(parameters && *parameters != L'\0') || var_args.bstrVal;
                                    const bool dir_ok = !(directory && *directory != L'\0') || var_dir.bstrVal;
                                    if (bstr_file && var_verb.bstrVal && args_ok && dir_ok)
                                    {
                                        launched = SUCCEEDED(shell_dispatch->ShellExecute(bstr_file, var_args, var_dir,
                                                                                          var_verb, var_show));
                                    }
                                    SysFreeString(bstr_file);
                                    VariantClear(&var_args);
                                    VariantClear(&var_dir);
                                    VariantClear(&var_verb);
                                    VariantClear(&var_show);
                                    shell_dispatch->Release();
                                }
                                app_dispatch->Release();
                            }
                            folder_view->Release();
                        }
                        bg_dispatch->Release();
                    }
                    shell_view->Release();
                }
                shell_browser->Release();
            }
            service_provider->Release();
        }
        desktop_dispatch->Release();
    }
    shell_windows->Release();
    if (SUCCEEDED(com))
        CoUninitialize();
    return launched;
}

bool OpenSiblingApplication(const wchar_t *executable_name, const wchar_t *window_class, bool de_elevate = false)
{
    if (window_class)
    {
        if (const HWND existing_window = FindWindowW(window_class, nullptr))
        {
            ShowWindow(existing_window, SW_SHOWNORMAL);
            return SetForegroundWindow(existing_window) != FALSE;
        }
    }

    std::wstring module_path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, module_path.data(), static_cast<DWORD>(module_path.size()));
    if (length == 0 || length >= module_path.size())
    {
        return false;
    }
    module_path.resize(length);

    const std::filesystem::path application_path = std::filesystem::path(module_path).parent_path() / executable_name;
    const std::wstring directory = application_path.parent_path().wstring();
    if (de_elevate)
    {
        if (LaunchViaDesktopShell(application_path.c_str(), nullptr, directory.c_str()))
        {
            return true;
        }
        if (IsCurrentProcessPrivileged())
        {
            return false;
        }
    }
    const HINSTANCE result =
        ShellExecuteW(nullptr, L"open", application_path.c_str(), nullptr, directory.c_str(), SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

bool CloseApplication(const wchar_t *window_class)
{
    const HWND application_window = FindWindowW(window_class, nullptr);
    return !application_window || PostMessageW(application_window, WM_CLOSE, 0, 0) != FALSE;
}

// 设置窗口被关闭后只是隐藏，进程会再留一段时间。重新打开必须把消息投给它自己处理，
// 不能在这边直接 ShowWindow：那样它的延迟退出定时器不会取消，窗口会在用户面前被销毁，
// 而且 SW_SHOWNORMAL 还会把之前最大化的窗口还原掉。
bool ActivateSettingsWindow(HWND window, UINT message)
{
    PostMessageW(window, message, 0, 0);
    SetForegroundWindow(window);
    return true;
}
} // namespace

bool OpenSettingsApplication()
{
    if (const HWND existing_window = FindWindowW(kSettingsWindowClass, nullptr))
        return ActivateSettingsWindow(existing_window, kActivateSettings);

    return OpenSiblingApplication(L"MetasequoiaImeSettings.exe", nullptr, true);
}

// 打开设置并停在某一页：已在运行就投对应消息，否则带参数启动（参数与消息由 settings_app.cpp 解释）。
static bool OpenSettingsSection(UINT message, const wchar_t *argument)
{
    if (const HWND existing_window = FindWindowW(kSettingsWindowClass, nullptr))
        return ActivateSettingsWindow(existing_window, message);

    std::wstring module_path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, module_path.data(), static_cast<DWORD>(module_path.size()));
    if (length == 0 || length >= module_path.size())
        return false;
    module_path.resize(length);

    const std::filesystem::path application_path =
        std::filesystem::path(module_path).parent_path() / L"MetasequoiaImeSettings.exe";
    const std::wstring directory = application_path.parent_path().wstring();
    if (LaunchViaDesktopShell(application_path.c_str(), argument, directory.c_str()))
        return true;
    if (IsCurrentProcessPrivileged())
        return false;
    const HINSTANCE result =
        ShellExecuteW(nullptr, L"open", application_path.c_str(), argument, directory.c_str(), SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

bool OpenSettingsAboutApplication()
{
    return OpenSettingsSection(kOpenSettingsAbout, L"--about");
}

bool OpenSettingsVoiceApplication()
{
    return OpenSettingsSection(kOpenSettingsVoice, L"--voice");
}

// 这是真正要求退出的通道（Server 自己也要终止），所以发 kQuitSettings 而不是 WM_CLOSE
// ——后者现在只把窗口隐藏起来，会把设置进程留在 Server 之后。
bool CloseSettingsApplication()
{
    const HWND application_window = FindWindowW(kSettingsWindowClass, nullptr);
    return !application_window || PostMessageW(application_window, kQuitSettings, 0, 0) != FALSE;
}

bool OpenEmojiPanelApplication()
{
    return OpenSiblingApplication(L"MetasequoiaImeEmojiPanel.exe", kEmojiPanelWindowClass);
}

bool CloseEmojiPanelApplication()
{
    return CloseApplication(kEmojiPanelWindowClass);
}

bool OpenKeyboardPanelApplication()
{
    return OpenSiblingApplication(L"MetasequoiaImeKeyboardPanel.exe", kKeyboardPanelWindowClass);
}

bool CloseKeyboardPanelApplication()
{
    return CloseApplication(kKeyboardPanelWindowClass);
}

bool OpenHandwritingPanelApplication()
{
    return OpenSiblingApplication(L"MetasequoiaImeHandwritingPanel.exe", kHandwritingPanelWindowClass);
}

bool CloseHandwritingPanelApplication()
{
    return CloseApplication(kHandwritingPanelWindowClass);
}

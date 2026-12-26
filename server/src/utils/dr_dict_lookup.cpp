#include "utils/dr_dict_lookup.h"

#include "utils/dr_dict_lookup_policy.h"

#include <exdisp.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <shldisp.h>
#include <shlobj.h>

#include <thread>
#include <utility>
#include <vector>

namespace DrDictLookup
{
namespace
{
bool IsCurrentProcessPrivileged()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return true;
    }

    bool privileged = false;
    DWORD ui_access = 0;
    DWORD size = sizeof(ui_access);
    if (GetTokenInformation(token, TokenUIAccess, &ui_access, sizeof(ui_access), &size) && ui_access != 0)
    {
        privileged = true;
    }
    if (!privileged)
    {
        TOKEN_ELEVATION elevation{};
        size = sizeof(elevation);
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
            elevation.TokenIsElevated != 0)
        {
            privileged = true;
        }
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
                {
                    privileged = true;
                }
            }
        }
    }
    CloseHandle(token);
    return privileged;
}

// 经非提权桌面外壳（explorer.exe）拉起外部程序，避免 uiAccess 或高完整性令牌被传递到
// 可由 HKCU\App Paths 指定的第三方可执行文件。
bool LaunchViaDesktopShell(const wchar_t *file, const wchar_t *parameters)
{
    IShellWindows *shell_windows = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&shell_windows))) ||
        !shell_windows)
    {
        return false;
    }

    bool launched = false;
    VARIANT empty{};
    VariantInit(&empty);
    long hwnd = 0;
    IDispatch *desktop_dispatch = nullptr;
    if (SUCCEEDED(shell_windows->FindWindowSW(&empty, &empty, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH,
                                              &desktop_dispatch)) &&
        desktop_dispatch)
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
                                    var_args.vt = VT_BSTR;
                                    var_args.bstrVal = SysAllocString(parameters);
                                    var_verb.vt = VT_BSTR;
                                    var_verb.bstrVal = SysAllocString(L"open");
                                    var_show.vt = VT_I4;
                                    var_show.lVal = SW_SHOWNORMAL;
                                    if (bstr_file && var_args.bstrVal && var_verb.bstrVal)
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
    return launched;
}

// 做法与 DR Reader 的「查词典」一致（dr-reader app/src/application.cpp 的 lookup_in_dr_dict）：
// 已运行的 DR Dict 经 WM_COPYDATA 交给它的弹窗宿主；否则用 --lookup 启动它。
void Lookup(const std::wstring &word, const Placement &placement)
{
    if (HWND popup = FindWindowW(kPopupWindowClass, nullptr))
    {
        DWORD process = 0;
        GetWindowThreadProcessId(popup, &process);
        // 弹窗要拿到焦点：前台进程（候选右键时就是本进程，快捷键时是 TSF 所在的宿主，TSF 那边也放行了一次）
        // 才有资格放行。
        if (process != 0)
            AllowSetForegroundWindow(process);
        const std::string payload = BuildCopyDataPayload(word, placement);
        COPYDATASTRUCT data{static_cast<ULONG_PTR>(kLookupRequest), static_cast<DWORD>(payload.size()),
                            const_cast<char *>(payload.data())};
        DWORD_PTR handled = 0;
        if (SendMessageTimeoutW(popup, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&data), SMTO_ABORTIFHUNG, 3000,
                                &handled) &&
            handled)
        {
            return;
        }
    }

    // ShellExecuteEx 要求调用线程初始化 COM（App Paths 解析、关联程序都可能走 shell 扩展）。
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const std::wstring arguments = BuildLaunchArguments(word, placement);
    if (!LaunchViaDesktopShell(kExecutable, arguments.c_str()) && !IsCurrentProcessPrivileged())
    {
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
        info.lpVerb = L"open";
        info.lpFile = kExecutable;
        info.lpParameters = arguments.c_str();
        info.nShow = SW_SHOWNORMAL;
        // 没装或从没运行过 DR Dict 时 App Paths 里没有登记，这里静默失败：设置页的说明已经写明要先运行一次。
        (void)ShellExecuteExW(&info);
    }
    if (SUCCEEDED(com))
        CoUninitialize();
}

void LookupAsync(std::wstring word, Placement placement)
{
    word = NormalizeWord(word);
    if (word.empty())
        return;
    try
    {
        std::thread([word = std::move(word), placement = std::move(placement)]() { Lookup(word, placement); }).detach();
    }
    catch (...)
    {
        // 起不了线程就放弃这一次查询，不能让异常落到窗口过程或按键工作线程里。
    }
}
} // namespace

void LookupAtPointer(std::wstring word, POINT at)
{
    Placement placement;
    placement.x = at.x;
    placement.y = at.y;
    LookupAsync(std::move(word), std::move(placement));
}

void LookupFromKeyboard(std::wstring word, std::optional<RECT> caret)
{
    Placement placement;
    placement.keyboard = true;
    if (caret)
    {
        placement.caret = CaretRect{caret->left, caret->top, caret->right, caret->bottom};
        // 旧版 DR Dict 不认 caret，只按 x/y 开：给它光标行的左下角，也比鼠标位置接近。
        placement.x = caret->left;
        placement.y = caret->bottom;
    }
    else
    {
        POINT at{};
        GetCursorPos(&at);
        placement.x = at.x;
        placement.y = at.y;
    }
    LookupAsync(std::move(word), std::move(placement));
}
} // namespace DrDictLookup

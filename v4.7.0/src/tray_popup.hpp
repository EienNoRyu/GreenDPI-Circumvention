#pragma once
// tray_popup.hpp — Glossy, Colorful GDI+ System Tray Control Center for GreenTunnel Engine Service (Service 1)
// & 100% Per-Process Exclusion Manager (Windows Explorer-style Ctrl+A, Ctrl+Click, Shift+Click, Checkboxes).
// ALWAYS targets Service 1 (GreenTunnel Engine Service), NEVER Service 2 (Permanent Adapter Keeper).

#ifdef _WIN32

#include <atomic>
#include <filesystem>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <windows.h>
#include <commctrl.h>
#include <gdiplus.h>

#include "config.hpp"
#include "gui_renderer.hpp"
#include "nssm_manager.hpp"
#include "process_excluder.hpp"
#include "trace_logger.hpp"

namespace sgr {

class TrayControlPopup {
public:
    enum class SvcState { STOPPED, RUNNING, RESTARTING, STARTING, STOPPING };

    static constexpr int POP_W = 430;
    static constexpr int POP_H = 540;
    static constexpr UINT WM_POP_SVC_DONE = WM_APP + 20;
    static constexpr UINT_PTR TIMER_SVC_POLL = 99;
    static constexpr int ID_LV_PROCS = 4101;

    enum BtnId {
        BTN_NONE = 0,
        BTN_CLOSE = 1,
        BTN_REFRESH,
        BTN_OPEN_GUI,
        BTN_EXCLUDE,
        BTN_START,
        BTN_STOP,
        BTN_RESTART,
    };

    struct BtnRect {
        int id;
        RECT rc;
        bool enabled;
    };

    void init(HINSTANCE hInst, HWND owner_hwnd,
              const std::filesystem::path& app_dir,
              const std::filesystem::path& exe_path,
              AppConfig* cfg,
              std::function<void()> on_open_gui,
              std::function<void()> on_exclusions_changed,
              std::function<void()> on_stop_local_gui_engine) {
        hInst_ = hInst;
        owner_ = owner_hwnd;
        app_dir_ = app_dir;
        exe_path_ = exe_path;
        cfg_ = cfg;
        on_open_gui_ = std::move(on_open_gui);
        on_exclusions_changed_ = std::move(on_exclusions_changed);
        on_stop_local_gui_engine_ = std::move(on_stop_local_gui_engine);

        WNDCLASSW wc{};
        wc.lpfnWndProc = &TrayControlPopup::StaticWndProc;
        wc.hInstance = hInst_;
        wc.lpszClassName = L"GreenTunnelTrayPopupWnd";
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        RegisterClassW(&wc);

        hwnd_ = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            wc.lpszClassName, L"GreenTunnel Service & Exclusion Control",
            WS_POPUP | WS_CLIPCHILDREN,
            0, 0, POP_W, POP_H,
            owner_, nullptr, hInst_, this);

        // Windows 11 rounded corners + shadow
        HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
        if (hDwm) {
            using FnDwm = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
            auto fn = reinterpret_cast<FnDwm>(GetProcAddress(hDwm, "DwmSetWindowAttribute"));
            if (fn) {
                BOOL dark = TRUE;
                DWORD corner = 2 /*DWMWCP_ROUND*/;
                fn(hwnd_, 20, &dark, sizeof(dark));
                fn(hwnd_, 33, &corner, sizeof(corner));
            }
            FreeLibrary(hDwm);
        }

        font_lv_ = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

        // Native SysListView32 for exact Windows Explorer multi-selection:
        // Ctrl+A, Ctrl+Click, Shift+Click, and Checkboxes — Process Names ONLY (no header, no extra columns)!
        lv_ = CreateWindowExW(
            0, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SHOWSELALWAYS,
            16, 86, POP_W - 32, 344,
            hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_LV_PROCS)), hInst_, nullptr);

        ListView_SetExtendedListViewStyle(lv_, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        ListView_SetBkColor(lv_, RGB(15, 21, 32));
        ListView_SetTextBkColor(lv_, RGB(15, 21, 32));
        ListView_SetTextColor(lv_, RGB(226, 232, 240));
        SendMessageW(lv_, WM_SETFONT, reinterpret_cast<WPARAM>(font_lv_), TRUE);

        LVCOLUMNW col{};
        col.mask = LVCF_WIDTH;
        col.cx = POP_W - 58;
        ListView_InsertColumn(lv_, 0, &col);

        // Subclass ListView to handle Ctrl+A (Select All), Space (toggle check on all selected), and Esc (close)
        SetWindowLongPtrW(lv_, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
        orig_lv_proc_ = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(lv_, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&TrayControlPopup::ListViewSubProc)));

        SetTimer(hwnd_, TIMER_SVC_POLL, 1000, nullptr);
        poll_service_status();
    }

    void toggle_visible() {
        if (!hwnd_) return;
        if (IsWindowVisible(hwnd_)) {
            ShowWindow(hwnd_, SW_HIDE);
            return;
        }
        show_near_tray();
    }

    void show_near_tray() {
        if (!hwnd_) return;
        poll_service_status();
        refresh_process_list();

        RECT wa{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        int x = wa.right - POP_W - 14;
        int y = wa.bottom - POP_H - 14;
        if (x < wa.left + 8) x = wa.left + 8;
        if (y < wa.top + 8)  y = wa.top + 8;

        SetWindowPos(hwnd_, HWND_TOPMOST, x, y, POP_W, POP_H, SWP_SHOWWINDOW);
        SetForegroundWindow(hwnd_);
        SetFocus(lv_);
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void hide() {
        if (hwnd_) ShowWindow(hwnd_, SW_HIDE);
    }

    void destroy() {
        if (hwnd_) {
            KillTimer(hwnd_, TIMER_SVC_POLL);
            DestroyWindow(hwnd_);
            hwnd_ = nullptr;
        }
        if (font_lv_) { DeleteObject(font_lv_); font_lv_ = nullptr; }
    }

    SvcState current_state() const { return state_.load(); }

    void poll_service_status() {
        if (busy_.load() || !cfg_) return;
        const std::string& sname = cfg_->service_name;
        SvcState st = query_scm_state(sname);
        if (st != state_.load()) {
            state_.store(st);
            if (hwnd_ && IsWindowVisible(hwnd_)) InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }

private:
    static SvcState query_scm_state(const std::string& svc_name) {
        if (svc_name.empty()) return SvcState::STOPPED;
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return SvcState::STOPPED;
        std::wstring ws(svc_name.begin(), svc_name.end());
        SC_HANDLE svc = OpenServiceW(scm, ws.c_str(), SERVICE_QUERY_STATUS);
        SvcState out = SvcState::STOPPED;
        if (svc) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                     reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                if (ssp.dwCurrentState == SERVICE_RUNNING) out = SvcState::RUNNING;
                else if (ssp.dwCurrentState == SERVICE_START_PENDING) out = SvcState::STARTING;
                else if (ssp.dwCurrentState == SERVICE_STOP_PENDING) out = SvcState::STOPPING;
                else out = SvcState::STOPPED;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        return out;
    }

    static std::wstring to_w(const std::string& s) {
        if (s.empty()) return L"";
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
        std::wstring w(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
        return w;
    }

    void refresh_process_list() {
        if (!lv_) return;
        SendMessageW(lv_, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(lv_);
        procs_ = ProcessExcluder::enumerate_running_process_names();

        for (size_t i = 0; i < procs_.size(); ++i) {
            std::wstring wname = to_w(procs_[i]);
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = wname.data();
            ListView_InsertItem(lv_, &item);
            if (ProcessExcluder::instance().is_excluded(procs_[i])) {
                ListView_SetCheckState(lv_, static_cast<int>(i), TRUE);
            }
        }
        SendMessageW(lv_, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(lv_, nullptr, TRUE);
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void apply_exclude_action() {
        if (!lv_) return;
        std::vector<std::string> chosen;
        std::set<size_t> seen;
        int count = ListView_GetItemCount(lv_);

        // Collect ALL checked items AND ALL highlighted/selected items (Ctrl+A / Ctrl+Click / Shift+Click)
        for (int i = 0; i < count && static_cast<size_t>(i) < procs_.size(); ++i) {
            bool checked = ListView_GetCheckState(lv_, i) != FALSE;
            bool selected = (ListView_GetItemState(lv_, i, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            if (checked || selected) {
                if (seen.insert(static_cast<size_t>(i)).second) {
                    chosen.push_back(procs_[static_cast<size_t>(i)]);
                }
            }
        }

        // Sync: every checked item becomes excluded, unchecked items that were previously excluded are un-excluded;
        // if user only highlighted items (via Ctrl+A/Ctrl+Click/Shift+Click) without checking, mark them excluded!
        std::vector<std::string> to_add, to_remove;
        for (int i = 0; i < count && static_cast<size_t>(i) < procs_.size(); ++i) {
            bool checked = ListView_GetCheckState(lv_, i) != FALSE;
            bool selected = (ListView_GetItemState(lv_, i, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            bool was_excl = ProcessExcluder::instance().is_excluded(procs_[static_cast<size_t>(i)]);
            if (checked || selected) {
                to_add.push_back(procs_[static_cast<size_t>(i)]);
                ListView_SetCheckState(lv_, i, TRUE);
            } else if (was_excl) {
                to_remove.push_back(procs_[static_cast<size_t>(i)]);
            }
        }
        if (!to_add.empty()) ProcessExcluder::instance().add_exclusions(to_add);
        if (!to_remove.empty()) ProcessExcluder::instance().remove_exclusions(to_remove);

        status_msg_ = L"Updated exclusions (" + std::to_wstring(ProcessExcluder::instance().excluded_count()) + L" active)";
        if (on_exclusions_changed_) on_exclusions_changed_();
        InvalidateRect(lv_, nullptr, TRUE);
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void trigger_service_op(BtnId op) {
        if (busy_.load() || !cfg_) return;
        auto nssm = NssmManager::find_nssm(app_dir_);
        if (nssm.empty()) {
            status_msg_ = L"nssm.exe missing in bin\\";
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }

        busy_.store(true);
        if (op == BTN_RESTART) {
            state_.store(SvcState::RESTARTING);
            status_msg_ = L"Restarting GreenTunnel Engine Service...";
        } else if (op == BTN_START) {
            state_.store(SvcState::STARTING);
            status_msg_ = L"Starting GreenTunnel Engine Service...";
        } else if (op == BTN_STOP) {
            state_.store(SvcState::STOPPING);
            status_msg_ = L"Stopping GreenTunnel Engine Service...";
        }
        InvalidateRect(hwnd_, nullptr, FALSE);

        std::string sname = cfg_->service_name;
        std::string sdisp = cfg_->service_display;
        std::string sstart = cfg_->service_startup;
        auto app_dir = app_dir_;
        auto exe_path = exe_path_;
        HWND hw = hwnd_;

        std::thread([this, op, nssm, sname, sdisp, sstart, app_dir, exe_path, hw]() {
            if (op == BTN_START || op == BTN_RESTART) {
                if (on_stop_local_gui_engine_) on_stop_local_gui_engine_();
                // Auto-install Engine Service if not yet installed
                SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
                bool exists = false;
                if (scm) {
                    std::wstring ws(sname.begin(), sname.end());
                    SC_HANDLE svc = OpenServiceW(scm, ws.c_str(), SERVICE_QUERY_STATUS);
                    if (svc) { exists = true; CloseServiceHandle(svc); }
                    CloseServiceHandle(scm);
                }
                if (!exists) {
                    NssmManager::install(app_dir, exe_path, sname, sdisp, sstart, "--headless");
                }
            }
            if (op == BTN_START)        NssmManager::run_nssm(nssm, "start \"" + sname + "\"");
            else if (op == BTN_STOP)    NssmManager::run_nssm(nssm, "stop \"" + sname + "\"");
            else if (op == BTN_RESTART) NssmManager::run_nssm(nssm, "restart \"" + sname + "\"");

            Sleep(400);
            SvcState final_st = query_scm_state(sname);
            state_.store(final_st);
            busy_.store(false);
            if (hw) PostMessageW(hw, WM_POP_SVC_DONE, 0, 0);
        }).detach();
    }

    static void draw_colored_pill(Gdiplus::Graphics& g, float x, float y, float w, float h,
                                  const wchar_t* label, Gdiplus::Color top_c, Gdiplus::Color bot_c,
                                  Gdiplus::Color rim_c, Gdiplus::Color txt_c, bool enabled, bool hovered) {
        using namespace Gdiplus;
        GraphicsPath bp;
        ui::add_round_rect(bp, x, y, w, h, 9.0f);
        if (!enabled) {
            SolidBrush db(ui::rgba(28, 35, 48, 200));
            g.FillPath(&db, &bp);
            Pen dr(ui::rgba(52, 63, 82, 120), 1.0f);
            g.DrawPath(&dr, &bp);
            FontFamily ff(L"Segoe UI");
            Font f(&ff, 8.8f, FontStyleBold, UnitPoint);
            SolidBrush tb(ui::rgba(92, 104, 126, 175));
            StringFormat sf; sf.SetAlignment(StringAlignmentCenter); sf.SetLineAlignment(StringAlignmentCenter);
            g.DrawString(label, -1, &f, RectF(x, y, w, h), &sf, &tb);
            return;
        }
        Color c1 = hovered ? Color(255, std::min(255, top_c.GetR() + 20), std::min(255, top_c.GetG() + 20), std::min(255, top_c.GetB() + 20)) : top_c;
        LinearGradientBrush bg(PointF(x, y), PointF(x, y + h), c1, bot_c);
        g.FillPath(&bg, &bp);
        // Gloss top highlight
        GraphicsPath sh;
        ui::add_round_rect(sh, x + 1, y + 1, w - 2, h * 0.45f, 8.0f);
        LinearGradientBrush sb(PointF(x, y), PointF(x, y + h * 0.45f), ui::rgba(255, 255, 255, 55), ui::rgba(255, 255, 255, 0));
        g.FillPath(&sb, &sh);
        Pen rim(rim_c, 1.0f);
        g.DrawPath(&rim, &bp);

        FontFamily ff(L"Segoe UI");
        Font f(&ff, 8.8f, FontStyleBold, UnitPoint);
        SolidBrush tb(txt_c);
        StringFormat sf; sf.SetAlignment(StringAlignmentCenter); sf.SetLineAlignment(StringAlignmentCenter);
        g.DrawString(label, -1, &f, RectF(x, y, w, h), &sf, &tb);
    }

    void render(HDC hdc) {
        using namespace Gdiplus;
        HDC memDC = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, POP_W, POP_H);
        HGDIOBJ old = SelectObject(memDC, bmp);

        Graphics g(memDC);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
        btns_.clear();

        // Background gradient + luminous glass rim
        LinearGradientBrush bg(PointF(0, 0), PointF(0, static_cast<float>(POP_H)),
                               ui::rgba(15, 22, 34, 255), ui::rgba(10, 14, 22, 255));
        g.FillRectangle(&bg, 0, 0, POP_W, POP_H);

        // Top ambient emerald glow accent
        LinearGradientBrush glow(PointF(0, 0), PointF(static_cast<float>(POP_W), 0),
                                 ui::rgba(16, 185, 129, 180), ui::rgba(56, 189, 248, 180));
        g.FillRectangle(&glow, 0, 0, POP_W, 3);

        Pen border(ui::rgba(52, 74, 106, 200), 1.5f);
        g.DrawRectangle(&border, 0.5f, 0.5f, POP_W - 1.0f, POP_H - 1.0f);

        // Header Title + Live Engine Service Status Pill
        SvcState st = state_.load();
        bool is_running = (st == SvcState::RUNNING);
        bool is_stopped = (st == SvcState::STOPPED);
        bool is_restarting = (st == SvcState::RESTARTING);
        bool is_busy = busy_.load() || is_restarting || st == SvcState::STARTING || st == SvcState::STOPPING;

        FontFamily ff(L"Segoe UI");
        Font ft(&ff, 10.8f, FontStyleBold, UnitPoint);
        SolidBrush wb(ui::rgba(241, 245, 249, 255));
        g.DrawString(L"GreenTunnel Engine Control", -1, &ft, PointF(16.0f, 14.0f), &wb);

        // Header quick buttons: Open Studio, Refresh, Close
        draw_colored_pill(g, 260, 12, 74, 24, L"Studio",
                          ui::rgba(32, 45, 66, 255), ui::rgba(22, 31, 46, 255),
                          ui::rgba(74, 96, 128, 170), ui::rgba(226, 232, 240, 245), true, hover_ == BTN_OPEN_GUI);
        btns_.push_back({BTN_OPEN_GUI, RECT{260, 12, 334, 36}, true});

        draw_colored_pill(g, 340, 12, 44, 24, L"\u21BB",
                          ui::rgba(32, 45, 66, 255), ui::rgba(22, 31, 46, 255),
                          ui::rgba(74, 96, 128, 170), ui::rgba(110, 231, 183, 255), true, hover_ == BTN_REFRESH);
        btns_.push_back({BTN_REFRESH, RECT{340, 12, 384, 36}, true});

        draw_colored_pill(g, 390, 12, 26, 24, L"\u00D7",
                          ui::rgba(68, 30, 42, 255), ui::rgba(46, 20, 30, 255),
                          ui::rgba(244, 63, 94, 150), ui::rgba(253, 164, 175, 255), true, hover_ == BTN_CLOSE);
        btns_.push_back({BTN_CLOSE, RECT{390, 12, 416, 36}, true});

        // Row 2: Engine Service Status Badge + Process/Excluded Summary
        const wchar_t* st_lbl = is_running ? L"Engine Service: RUNNING"
                              : (is_restarting ? L"Engine Service: RESTARTING..."
                              : (st == SvcState::STARTING ? L"Engine Service: STARTING..."
                              : (st == SvcState::STOPPING ? L"Engine Service: STOPPING..."
                              : L"Engine Service: STOPPED")));
        ui::draw_status_pill(g, 16, 48, 210, 26, st_lbl, is_running, is_restarting);

        Font fsub(&ff, 8.2f, FontStyleRegular, UnitPoint);
        SolidBrush mb(ui::rgba(148, 163, 184, 235));
        std::wstring cnt = std::to_wstring(procs_.size()) + L" processes \u00B7 " +
                           std::to_wstring(ProcessExcluder::instance().excluded_count()) + L" excluded";
        g.DrawString(cnt.c_str(), -1, &fsub, PointF(236.0f, 54.0f), &mb);

        // Border around ListView
        Pen lv_rim(ui::rgba(52, 72, 102, 190), 1.0f);
        g.DrawRectangle(&lv_rim, 15.0f, 85.0f, POP_W - 30.0f, 346.0f);

        // Status feedback line
        if (!status_msg_.empty()) {
            SolidBrush sbr(ui::rgba(110, 231, 183, 230));
            g.DrawString(status_msg_.c_str(), -1, &fsub, PointF(16.0f, 438.0f), &sbr);
        } else {
            g.DrawString(L"Ctrl+A / Ctrl+Click / Shift+Click / Checkboxes to select processes",
                         -1, &fsub, PointF(16.0f, 438.0f), &mb);
        }

        // Bottom Action Bar — Row 1: Exclude (full-width vibrant cyan/emerald button)
        draw_colored_pill(g, 16, 460, POP_W - 32, 32, L"Exclude Selected / Checked Processes",
                          ui::rgba(14, 165, 233, 255), ui::rgba(2, 132, 199, 255),
                          ui::rgba(125, 211, 252, 180), ui::rgba(248, 250, 252, 255),
                          true, hover_ == BTN_EXCLUDE);
        btns_.push_back({BTN_EXCLUDE, RECT{16, 460, POP_W - 16, 492}, true});

        // Bottom Action Bar — Row 2: Start Service | Stop Service | Restart Service
        // Exact button rules:
        // - If STOPPED: Restart is greyed out, Stop is greyed out, Start is enabled.
        // - If RUNNING: Start is greyed out, Stop & Restart are enabled.
        // - If RESTARTING (or busy): Start, Stop, and Restart are ALL greyed out!
        bool can_start   = is_stopped && !is_busy;
        bool can_stop    = is_running && !is_busy;
        bool can_restart = is_running && !is_busy;

        float bw = (POP_W - 32 - 16) / 3.0f;
        float bx1 = 16.0f;
        float bx2 = bx1 + bw + 8.0f;
        float bx3 = bx2 + bw + 8.0f;

        draw_colored_pill(g, bx1, 498, bw, 32, L"Start Service",
                          ui::rgba(16, 185, 129, 255), ui::rgba(5, 150, 105, 255),
                          ui::rgba(110, 231, 183, 180), ui::rgba(7, 24, 18, 255),
                          can_start, hover_ == BTN_START);
        btns_.push_back({BTN_START, RECT{static_cast<int>(bx1), 498, static_cast<int>(bx1 + bw), 530}, can_start});

        draw_colored_pill(g, bx2, 498, bw, 32, L"Stop Service",
                          ui::rgba(244, 63, 94, 255), ui::rgba(190, 18, 60, 255),
                          ui::rgba(253, 164, 175, 180), ui::rgba(255, 241, 242, 255),
                          can_stop, hover_ == BTN_STOP);
        btns_.push_back({BTN_STOP, RECT{static_cast<int>(bx2), 498, static_cast<int>(bx2 + bw), 530}, can_stop});

        draw_colored_pill(g, bx3, 498, bw, 32, is_restarting ? L"Restarting..." : L"Restart Service",
                          ui::rgba(245, 158, 11, 255), ui::rgba(217, 119, 6, 255),
                          ui::rgba(253, 230, 138, 180), ui::rgba(28, 20, 4, 255),
                          can_restart, hover_ == BTN_RESTART);
        btns_.push_back({BTN_RESTART, RECT{static_cast<int>(bx3), 498, static_cast<int>(bx3 + bw), 530}, can_restart});

        BitBlt(hdc, 0, 0, POP_W, POP_H, memDC, 0, 0, SRCCOPY);
        SelectObject(memDC, old);
        DeleteObject(bmp);
        DeleteDC(memDC);
    }

    static LRESULT CALLBACK ListViewSubProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
        auto* self = reinterpret_cast<TrayControlPopup*>(GetWindowLongPtrW(hw, GWLP_USERDATA));
        if (self && msg == WM_KEYDOWN) {
            if (wp == 'A' && (GetKeyState(VK_CONTROL) & 0x8000)) {
                ListView_SetItemState(hw, -1, LVIS_SELECTED, LVIS_SELECTED);
                return 0;
            }
            if (wp == VK_SPACE) {
                int focus = ListView_GetNextItem(hw, -1, LVNI_FOCUSED);
                if (focus >= 0) {
                    BOOL next_chk = !ListView_GetCheckState(hw, focus);
                    int idx = -1;
                    while ((idx = ListView_GetNextItem(hw, idx, LVNI_SELECTED)) != -1) {
                        ListView_SetCheckState(hw, idx, next_chk);
                    }
                    return 0;
                }
            }
            if (wp == VK_ESCAPE) {
                self->hide();
                return 0;
            }
        }
        return CallWindowProcW(self ? self->orig_lv_proc_ : DefWindowProcW, hw, msg, wp, lp);
    }

    static LRESULT CALLBACK StaticWndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
        TrayControlPopup* self = nullptr;
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            self = reinterpret_cast<TrayControlPopup*>(cs->lpCreateParams);
            SetWindowLongPtrW(hw, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        } else {
            self = reinterpret_cast<TrayControlPopup*>(GetWindowLongPtrW(hw, GWLP_USERDATA));
        }
        if (self) return self->handle_msg(hw, msg, wp, lp);
        return DefWindowProcW(hw, msg, wp, lp);
    }

    LRESULT handle_msg(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
            case WM_ERASEBKGND: return 1;
            case WM_PAINT: {
                PAINTSTRUCT ps{};
                HDC hdc = BeginPaint(hw, &ps);
                render(hdc);
                EndPaint(hw, &ps);
                return 0;
            }
            case WM_TIMER:
                if (wp == TIMER_SVC_POLL) poll_service_status();
                return 0;
            case WM_POP_SVC_DONE:
                status_msg_ = (state_.load() == SvcState::RUNNING)
                    ? L"GreenTunnel Engine Service is RUNNING"
                    : L"GreenTunnel Engine Service is STOPPED";
                InvalidateRect(hw, nullptr, FALSE);
                return 0;
            case WM_NOTIFY: {
                auto* nm = reinterpret_cast<NMHDR*>(lp);
                if (nm->idFrom == ID_LV_PROCS && nm->code == NM_CUSTOMDRAW) {
                    auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                    if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                    if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                        size_t idx = static_cast<size_t>(cd->nmcd.dwItemSpec);
                        if (idx < procs_.size() && ProcessExcluder::instance().is_excluded(procs_[idx])) {
                            cd->clrText = RGB(110, 231, 183);
                            cd->clrTextBk = RGB(16, 44, 42);
                        } else {
                            cd->clrText = RGB(226, 232, 240);
                            cd->clrTextBk = (idx % 2 == 0) ? RGB(15, 21, 32) : RGB(19, 26, 39);
                        }
                        return CDRF_NEWFONT;
                    }
                }
                return 0;
            }
            case WM_MOUSEMOVE: {
                int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
                int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
                int nh = BTN_NONE;
                for (const auto& b : btns_) {
                    if (b.enabled && mx >= b.rc.left && mx <= b.rc.right && my >= b.rc.top && my <= b.rc.bottom) {
                        nh = b.id; break;
                    }
                }
                if (nh != hover_) { hover_ = nh; InvalidateRect(hw, nullptr, FALSE); }
                SetCursor(LoadCursorW(nullptr, nh != BTN_NONE ? IDC_HAND : IDC_ARROW));
                return 0;
            }
            case WM_LBUTTONUP: {
                int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
                int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
                for (const auto& b : btns_) {
                    if (b.enabled && mx >= b.rc.left && mx <= b.rc.right && my >= b.rc.top && my <= b.rc.bottom) {
                        if (b.id == BTN_CLOSE) hide();
                        else if (b.id == BTN_REFRESH) { poll_service_status(); refresh_process_list(); }
                        else if (b.id == BTN_OPEN_GUI) { hide(); if (on_open_gui_) on_open_gui_(); }
                        else if (b.id == BTN_EXCLUDE) apply_exclude_action();
                        else if (b.id == BTN_START || b.id == BTN_STOP || b.id == BTN_RESTART) {
                            trigger_service_op(static_cast<BtnId>(b.id));
                        }
                        return 0;
                    }
                }
                return 0;
            }
            case WM_KEYDOWN:
                if (wp == VK_ESCAPE) { hide(); return 0; }
                break;
        }
        return DefWindowProcW(hw, msg, wp, lp);
    }

    HINSTANCE hInst_ = nullptr;
    HWND owner_ = nullptr;
    HWND hwnd_ = nullptr;
    HWND lv_ = nullptr;
    HFONT font_lv_ = nullptr;
    WNDPROC orig_lv_proc_ = nullptr;
    std::filesystem::path app_dir_;
    std::filesystem::path exe_path_;
    AppConfig* cfg_ = nullptr;
    std::function<void()> on_open_gui_;
    std::function<void()> on_exclusions_changed_;
    std::function<void()> on_stop_local_gui_engine_;

    std::vector<std::string> procs_;
    std::vector<BtnRect> btns_;
    int hover_ = BTN_NONE;
    std::wstring status_msg_;
    std::atomic<SvcState> state_{SvcState::STOPPED};
    std::atomic<bool> busy_{false};
};

}  // namespace sgr
#endif

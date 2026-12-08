#pragma once
// gui_renderer.hpp — GDI+ Double-Buffered Glossy Glassmorphic UI Renderer for GreenTunnel Studio C++ v4.0.
// Uses only built-in Windows gdiplus.dll (zero external runtime DLLs).

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#include <windows.h>
#include <gdiplus.h>

namespace sgr::ui {

using namespace Gdiplus;

// Modern Obsidian + Emerald Glass Palette
inline Color rgba(BYTE r, BYTE g, BYTE b, BYTE a = 255) { return Color(a, r, g, b); }

constexpr COLORREF REF_CANVAS   = RGB(10, 14, 21);
constexpr COLORREF REF_SIDEBAR  = RGB(15, 20, 30);
constexpr COLORREF REF_CARD     = RGB(19, 26, 38);
constexpr COLORREF REF_INPUT    = RGB(26, 35, 50);
constexpr COLORREF REF_TEXT     = RGB(234, 240, 248);
constexpr COLORREF REF_MUTED    = RGB(138, 152, 174);

inline void add_round_rect(GraphicsPath& p, float x, float y, float w, float h, float r) {
    float d = r * 2.0f;
    if (d > w) d = w;
    if (d > h) d = h;
    p.AddArc(x, y, d, d, 180.0f, 90.0f);
    p.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    p.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    p.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    p.CloseFigure();
}

inline void draw_glass_card(Graphics& g, float x, float y, float w, float h, const wchar_t* title) {
    // Soft outer drop shadow
    {
        GraphicsPath sp;
        add_round_rect(sp, x + 1, y + 3, w, h, 14.0f);
        SolidBrush sb(rgba(0, 0, 0, 95));
        g.FillPath(&sb, &sp);
    }
    // Card body gradient (subtle glossy top-to-bottom depth)
    GraphicsPath cp;
    add_round_rect(cp, x, y, w, h, 14.0f);
    LinearGradientBrush bg(PointF(x, y), PointF(x, y + h), rgba(24, 33, 48, 255), rgba(16, 22, 33, 255));
    g.FillPath(&bg, &cp);

    // Subtle glossy top specular sheen
    {
        GraphicsPath gp;
        add_round_rect(gp, x + 1, y + 1, w - 2, 36.0f, 13.0f);
        LinearGradientBrush sheen(PointF(x, y), PointF(x, y + 36.0f), rgba(255, 255, 255, 16), rgba(255, 255, 255, 0));
        g.FillPath(&sheen, &gp);
    }

    // Crisp translucent glass border
    Pen rim(rgba(52, 72, 102, 165), 1.0f);
    g.DrawPath(&rim, &cp);

    // Card section header
    if (title && *title) {
        FontFamily ff(L"Segoe UI");
        Font f(&ff, 9.0f, FontStyleBold, UnitPoint);
        SolidBrush tb(rgba(110, 231, 183, 225));
        g.DrawString(title, -1, &f, PointF(x + 18.0f, y + 13.0f), &tb);

        Pen div(rgba(45, 62, 88, 120), 1.0f);
        g.DrawLine(&div, x + 18.0f, y + 34.0f, x + w - 18.0f, y + 34.0f);
    }
}

inline void draw_power_orb(Graphics& g, float cx, float cy, float r, bool is_on, bool hovered) {
    // Outer ambient radial halo
    float halo_r = r + (is_on ? 30.0f : 16.0f);
    GraphicsPath hp;
    hp.AddEllipse(cx - halo_r, cy - halo_r, halo_r * 2.0f, halo_r * 2.0f);
    PathGradientBrush halo(&hp);
    halo.SetCenterPoint(PointF(cx, cy));
    if (is_on) {
        halo.SetCenterColor(rgba(16, 185, 129, hovered ? 145 : 115));
        Color surr = rgba(16, 185, 129, 0);
        int cnt = 1;
        halo.SetSurroundColors(&surr, &cnt);
    } else {
        halo.SetCenterColor(rgba(71, 85, 105, hovered ? 95 : 55));
        Color surr = rgba(71, 85, 105, 0);
        int cnt = 1;
        halo.SetSurroundColors(&surr, &cnt);
    }
    g.FillPath(&halo, &hp);

    // Outer luminous ring
    Pen ring(is_on ? rgba(52, 211, 153, hovered ? 255 : 225) : rgba(100, 116, 139, hovered ? 210 : 140), 3.0f);
    g.DrawEllipse(&ring, cx - r, cy - r, r * 2.0f, r * 2.0f);

    // Inner glossy orb fill
    float ir = r - 7.0f;
    LinearGradientBrush orb_bg(
        PointF(cx, cy - ir), PointF(cx, cy + ir),
        is_on ? rgba(16, 94, 68, 255) : rgba(32, 42, 58, 255),
        is_on ? rgba(8, 42, 34, 255)  : rgba(18, 24, 35, 255));
    g.FillEllipse(&orb_bg, cx - ir, cy - ir, ir * 2.0f, ir * 2.0f);

    // Top glass crescent highlight
    GraphicsPath gloss;
    gloss.AddEllipse(cx - ir * 0.72f, cy - ir * 0.88f, ir * 1.44f, ir * 0.85f);
    LinearGradientBrush gb(
        PointF(cx, cy - ir * 0.88f), PointF(cx, cy),
        rgba(255, 255, 255, is_on ? 68 : 40), rgba(255, 255, 255, 0));
    g.FillPath(&gb, &gloss);

    // GreenTunnel iconic arch/tunnel glyph in center
    float aw = 22.0f, ah = 26.0f;
    GraphicsPath arch;
    arch.AddArc(cx - aw, cy - ah + 2.0f, aw * 2.0f, aw * 2.0f, 180.0f, 180.0f);
    arch.AddLine(cx + aw, cy + 2.0f, cx + aw, cy + ah - 4.0f);
    arch.AddLine(cx + aw, cy + ah - 4.0f, cx + 10.0f, cy + ah - 4.0f);
    arch.AddLine(cx + 10.0f, cy + ah - 4.0f, cx + 10.0f, cy + 6.0f);
    arch.AddArc(cx - 10.0f, cy - 4.0f, 20.0f, 20.0f, 0.0f, -180.0f);
    arch.AddLine(cx - 10.0f, cy + 6.0f, cx - 10.0f, cy + ah - 4.0f);
    arch.AddLine(cx - 10.0f, cy + ah - 4.0f, cx - aw, cy + ah - 4.0f);
    arch.CloseFigure();

    LinearGradientBrush glyph_br(
        PointF(cx, cy - ah), PointF(cx, cy + ah),
        is_on ? rgba(110, 231, 183, 255) : rgba(148, 163, 184, 220),
        is_on ? rgba(16, 185, 129, 255)  : rgba(100, 116, 139, 190));
    g.FillPath(&glyph_br, &arch);
}

inline void draw_toggle_switch(Graphics& g, float x, float y, bool on, bool hovered,
                               const wchar_t* title, const wchar_t* subtitle = nullptr) {
    float tw = 44.0f, th = 24.0f;
    GraphicsPath tp;
    add_round_rect(tp, x, y, tw, th, th / 2.0f);

    LinearGradientBrush tbg(
        PointF(x, y), PointF(x, y + th),
        on ? (hovered ? rgba(52, 211, 153, 255) : rgba(16, 185, 129, 255))
           : (hovered ? rgba(62, 76, 98, 255)   : rgba(44, 56, 74, 255)),
        on ? rgba(5, 150, 105, 255) : rgba(30, 39, 54, 255));
    g.FillPath(&tbg, &tp);

    Pen trim(on ? rgba(110, 231, 183, 180) : rgba(82, 98, 124, 150), 1.0f);
    g.DrawPath(&trim, &tp);

    // Knob
    float kr = 9.0f;
    float kx = on ? (x + tw - 3.0f - kr * 2.0f) : (x + 3.0f);
    float ky = y + 3.0f;
    SolidBrush ksh(rgba(0, 0, 0, 80));
    g.FillEllipse(&ksh, kx, ky + 1.2f, kr * 2.0f, kr * 2.0f);
    SolidBrush kb(rgba(248, 250, 252, 255));
    g.FillEllipse(&kb, kx, ky, kr * 2.0f, kr * 2.0f);

    if (title && *title) {
        FontFamily ff(L"Segoe UI");
        Font ft(&ff, 9.5f, FontStyleBold, UnitPoint);
        SolidBrush tb(rgba(234, 240, 248, 255));
        float ty = subtitle ? (y - 2.0f) : (y + 3.0f);
        g.DrawString(title, -1, &ft, PointF(x + tw + 12.0f, ty), &tb);
        if (subtitle && *subtitle) {
            Font fs(&ff, 8.2f, FontStyleRegular, UnitPoint);
            SolidBrush sb(rgba(138, 152, 174, 230));
            g.DrawString(subtitle, -1, &fs, PointF(x + tw + 12.0f, ty + 16.0f), &sb);
        }
    }
}

inline void draw_pill_button(Graphics& g, float x, float y, float w, float h, const wchar_t* label,
                             bool primary, bool hovered, bool active_nav = false) {
    GraphicsPath bp;
    add_round_rect(bp, x, y, w, h, 10.0f);

    if (primary) {
        LinearGradientBrush bg(
            PointF(x, y), PointF(x, y + h),
            hovered ? rgba(52, 211, 153, 255) : rgba(16, 185, 129, 255),
            hovered ? rgba(16, 185, 129, 255) : rgba(5, 130, 92, 255));
        g.FillPath(&bg, &bp);
        Pen rim(rgba(167, 243, 208, 160), 1.0f);
        g.DrawPath(&rim, &bp);
    } else if (active_nav) {
        LinearGradientBrush bg(
            PointF(x, y), PointF(x + w, y),
            rgba(16, 185, 129, 48), rgba(56, 189, 248, 28));
        g.FillPath(&bg, &bp);
        Pen rim(rgba(52, 211, 153, 175), 1.0f);
        g.DrawPath(&rim, &bp);
        // Left emerald accent bar
        SolidBrush bar(rgba(52, 211, 153, 255));
        g.FillRectangle(&bar, x + 2.0f, y + 8.0f, 3.5f, h - 16.0f);
    } else {
        LinearGradientBrush bg(
            PointF(x, y), PointF(x, y + h),
            hovered ? rgba(42, 54, 74, 255) : rgba(28, 37, 52, 255),
            hovered ? rgba(30, 40, 56, 255) : rgba(21, 28, 41, 255));
        g.FillPath(&bg, &bp);
        Pen rim(hovered ? rgba(94, 118, 152, 180) : rgba(51, 65, 88, 140), 1.0f);
        g.DrawPath(&rim, &bp);
    }

    FontFamily ff(L"Segoe UI");
    Font f(&ff, 9.5f, (primary || active_nav) ? FontStyleBold : FontStyleBold, UnitPoint);
    SolidBrush tb(primary ? rgba(7, 24, 18, 255) : (active_nav ? rgba(167, 243, 208, 255) : rgba(226, 232, 240, 240)));
    StringFormat sf;
    sf.SetAlignment(StringAlignmentCenter);
    sf.SetLineAlignment(StringAlignmentCenter);
    RectF rf(x, y, w, h);
    g.DrawString(label, -1, &f, rf, &sf, &tb);
}

inline void draw_status_pill(Graphics& g, float x, float y, float w, float h,
                             const wchar_t* text, bool active, bool cyan = false) {
    GraphicsPath pp;
    add_round_rect(pp, x, y, w, h, h / 2.0f);
    SolidBrush bg(active ? (cyan ? rgba(14, 116, 144, 55) : rgba(16, 185, 129, 45)) : rgba(30, 41, 59, 140));
    g.FillPath(&bg, &pp);
    Pen rim(active ? (cyan ? rgba(56, 189, 248, 150) : rgba(52, 211, 153, 150)) : rgba(71, 85, 105, 110), 1.0f);
    g.DrawPath(&rim, &pp);

    SolidBrush dot(active ? (cyan ? rgba(56, 189, 248, 255) : rgba(52, 211, 153, 255)) : rgba(100, 116, 139, 200));
    g.FillEllipse(&dot, x + 10.0f, y + (h - 7.0f) / 2.0f, 7.0f, 7.0f);

    FontFamily ff(L"Segoe UI");
    Font f(&ff, 8.2f, FontStyleBold, UnitPoint);
    SolidBrush tb(active ? rgba(226, 245, 238, 245) : rgba(148, 163, 184, 210));
    g.DrawString(text, -1, &f, PointF(x + 22.0f, y + 4.0f), &tb);
}

inline std::wstring format_bytes_w(uint64_t b) {
    wchar_t buf[32];
    if (b < 1024) std::swprintf(buf, 32, L"%llu B", static_cast<unsigned long long>(b));
    else if (b < 1024ULL * 1024ULL) std::swprintf(buf, 32, L"%.1f KB", b / 1024.0);
    else if (b < 1024ULL * 1024ULL * 1024ULL) std::swprintf(buf, 32, L"%.1f MB", b / (1024.0 * 1024.0));
    else std::swprintf(buf, 32, L"%.2f GB", b / (1024.0 * 1024.0 * 1024.0));
    return buf;
}

}  // namespace sgr::ui
#endif

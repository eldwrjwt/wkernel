// A window of one color, which goes to the next with each press of Space and each left click:
// blue, green, red, and blue again. It is large enough to be in the middle of the screen. A host
// that shows the screen can measure with it how long a key takes to become a picture.
#include <windows.h>

static const COLORREF colors[] = {RGB(0x20, 0x40, 0xF0), RGB(0x20, 0xF0, 0x40), RGB(0xF0, 0x30, 0x20)};
static HBRUSH brushes[3];
static int now;

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    // A key that is held says so in bit 30.
    if (m == WM_LBUTTONDOWN || (m == WM_KEYDOWN && a == VK_SPACE && !(b >> 30 & 1))) {
        now = (now + 1) % 3;
        InvalidateRect(w, NULL, FALSE);
        // At once, and not when there is nothing else to do.
        UpdateWindow(w);
        return 0;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        FillRect(dc, &p.rcPaint, brushes[now]);
        EndPaint(w, &p);
        return 0;
    }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(w, m, a, b);
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE none, LPSTR line, int show) {
    (void)none, (void)line, (void)show;
    SetProcessDPIAware();
    for (int i = 0; i < 3; i++) brushes[i] = CreateSolidBrush(colors[i]);
    WNDCLASSW c = {.lpfnWndProc = proc, .hInstance = h, .hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), .lpszClassName = L"colors"};
    RegisterClassW(&c);
    int width = GetSystemMetrics(SM_CXSCREEN), height = GetSystemMetrics(SM_CYSCREEN);
    HWND w = CreateWindowExW(WS_EX_TOPMOST, L"colors", L"Colors", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             width / 8, height / 8, width * 3 / 4, height * 3 / 4, NULL, NULL, h, NULL);
    if (!w) return 1;
    SetForegroundWindow(w);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}

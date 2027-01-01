// A service that runs a program in a pseudo console on the terminal wkernel was started from.
//
//   terminal.exe COLUMNS ROWS COMMAND...
//
// It passes the host's terminal on as it is: from then on the console host reads and writes it.
#include <stddef.h>
#include <stdint.h>

typedef void *HANDLE;
typedef uint32_t DWORD;
typedef uint16_t WCHAR;
typedef struct { uint16_t len, max; uint32_t pad; const WCHAR *buf; } STRING;
typedef struct { DWORD len; HANDLE root; const STRING *name; DWORD flags; void *sd, *qos; } ATTRIBUTES;
typedef struct { DWORD type, state, accepted, exit, specific, checkpoint, hint; } STATUS;
typedef struct { const WCHAR *name; void (*main)(DWORD, WCHAR **); } ENTRY;
typedef struct {
    DWORD cb;
    void *reserved, *desktop, *title;
    DWORD x, y, w, h, columns, rows, fill, flags;
    uint16_t show, cb2;
    void *reserved2;
    HANDLE in, out, err;
    void *list;
} STARTUP;
typedef struct { HANDLE process, thread; DWORD pid, tid; } INFORMATION;

#define API __declspec(dllimport)
API WCHAR *GetCommandLineW(void);
API HANDLE RegisterServiceCtrlHandlerExW(const WCHAR *, DWORD (*)(DWORD, DWORD, void *, void *), void *);
API int SetServiceStatus(HANDLE, STATUS *);
API int StartServiceCtrlDispatcherW(const ENTRY *);
API int32_t CreatePseudoConsole(DWORD size, HANDLE in, HANDLE out, DWORD flags, HANDLE *);
API void ClosePseudoConsole(HANDLE);
API int32_t ReleasePseudoConsole(HANDLE);
API int InitializeProcThreadAttributeList(void *, DWORD, DWORD, size_t *);
API int UpdateProcThreadAttribute(void *, DWORD, size_t, void *, size_t, void *, size_t *);
API int CreateProcessW(const WCHAR *, WCHAR *, void *, void *, int, DWORD, void *, const WCHAR *, STARTUP *, INFORMATION *);
API DWORD WaitForSingleObject(HANDLE, DWORD);
API int DuplicateHandle(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, int, DWORD);
API DWORD GetLastError(void);
API int32_t NtOpenFile(HANDLE *, DWORD, ATTRIBUTES *, uint64_t *, DWORD, DWORD);
API int32_t NtShutdownSystem(int);
API DWORD DbgPrint(const char *, ...);

static const WCHAR NAME[] = u"wkterminal";

static HANDLE host(const WCHAR *path, DWORD access) {
    size_t n = 0;
    while (path[n]) n++;
    STRING s = {n * 2, n * 2, 0, path};
    ATTRIBUTES a = {sizeof a, 0, &s, 0, 0, 0};
    uint64_t iosb[2];
    HANDLE h = 0;
    int32_t status = NtOpenFile(&h, access | 0x100000, &a, iosb, 3, 0x20);
    if (status < 0) DbgPrint("terminal: cannot open the host's terminal: %x\n", status);
    return h;
}

static WCHAR *word(WCHAR *p) {
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    return p;
}

static DWORD number(const WCHAR *p) {
    DWORD v = 0;
    while (*p >= '0' && *p <= '9') v = v * 10 + *p++ - '0';
    return v;
}

static void run(void) {
    WCHAR *columns = word(GetCommandLineW()), *rows = word(columns), *command = word(rows);
    HANDLE console = 0;
    int32_t r = CreatePseudoConsole(number(columns) | number(rows) << 16, host(u"\\Device\\HostInput", 1),
                                    host(u"\\Device\\HostOutput", 2), 0, &console);
    if (r < 0) {
        DbgPrint("terminal: no pseudo console: %x\n", r);
        return;
    }
    static uint64_t list[32];
    size_t size = sizeof list;
    static STARTUP s;
    s.cb = sizeof s;
    s.list = list;
    INFORMATION i;
    if (!InitializeProcThreadAttributeList(list, 1, 0, &size)
        || !UpdateProcThreadAttribute(list, 0, 0x20016, console, sizeof console, 0, 0)
        || !CreateProcessW(0, command, 0, 0, 0, 0x80000, 0, u"C:\\", &s, &i)) {
        DbgPrint("terminal: cannot start the program: %d\n", GetLastError());
        return;
    }
    WaitForSingleObject(i.process, ~0u);
    // Released, the console host shows what is left and ends once no program uses it. Closing ends
    // it at once. The third handle of a pseudo console is the host's process.
    ReleasePseudoConsole(console);
    WaitForSingleObject(((HANDLE *)console)[2], 5000);
    ClosePseudoConsole(console);
}

static DWORD control(DWORD code, DWORD type, void *data, void *context) {
    return 0;
}

static void service(DWORD argc, WCHAR **argv) {
    STATUS s = {0x10, 4};
    SetServiceStatus(RegisterServiceCtrlHandlerExW(NAME, control, 0), &s);
    run();
    NtShutdownSystem(2);
}

int start(void) {
    static const ENTRY table[2] = {{NAME, service}};
    return !StartServiceCtrlDispatcherW(table);
}

#include <windows.h>
#include <cstdio>

FILE* logFile = nullptr;

typedef HANDLE(WINAPI* CreateFileA_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE(WINAPI* CreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);

CreateFileA_t OrigCreateFileA = nullptr;
CreateFileW_t OrigCreateFileW = nullptr;

HANDLE WINAPI HookCreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    if (logFile && lpFileName) {
        fprintf(logFile, "[A] %s\n", lpFileName);
        fflush(logFile);
    }
    return OrigCreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

HANDLE WINAPI HookCreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    if (logFile && lpFileName) {
        fprintf(logFile, "[W] %ls\n", lpFileName);
        fflush(logFile);
    }
    return OrigCreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

void PatchIAT() {
    HMODULE hMod = GetModuleHandleA(NULL);
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hMod;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)hMod + dos->e_lfanew);
    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)hMod +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

    while (imp->Name) {
        if (_stricmp((char*)((BYTE*)hMod + imp->Name), "kernel32.dll") == 0) {
            PIMAGE_THUNK_DATA origThunk = (PIMAGE_THUNK_DATA)((BYTE*)hMod + imp->OriginalFirstThunk);
            PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE*)hMod + imp->FirstThunk);
            while (origThunk->u1.AddressOfData) {
                if (!(origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    PIMAGE_IMPORT_BY_NAME import = (PIMAGE_IMPORT_BY_NAME)((BYTE*)hMod + origThunk->u1.AddressOfData);
                    if (strcmp((char*)import->Name, "CreateFileA") == 0) {
                        DWORD oldProtect;
                        VirtualProtect(&thunk->u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProtect);
                        OrigCreateFileA = (CreateFileA_t)thunk->u1.Function;
                        thunk->u1.Function = (DWORD)HookCreateFileA;
                        VirtualProtect(&thunk->u1.Function, sizeof(DWORD), oldProtect, &oldProtect);
                    } else if (strcmp((char*)import->Name, "CreateFileW") == 0) {
                        DWORD oldProtect;
                        VirtualProtect(&thunk->u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProtect);
                        OrigCreateFileW = (CreateFileW_t)thunk->u1.Function;
                        thunk->u1.Function = (DWORD)HookCreateFileW;
                        VirtualProtect(&thunk->u1.Function, sizeof(DWORD), oldProtect, &oldProtect);
                    }
                }
                origThunk++;
                thunk++;
            }
            return;
        }
        imp++;
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        fopen_s(&logFile, "nfsu2_files.log", "w");
        if (logFile) {
            fprintf(logFile, "=== INICIO DE REGISTRO DE ARCHIVOS NFSU2 ===\n");
            fflush(logFile);
        }
        PatchIAT();
    }
    return TRUE;
}

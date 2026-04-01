#include <windows.h>
#include <winternl.h>

#include "nt_backend.h"

#ifndef ARRAYSIZE
    #define ARRAYSIZE(A) (sizeof(A) / sizeof((A)[0]))
#endif

#define MH_THREAD_BASIC_INFORMATION_CLASS ((THREADINFOCLASS)0)
#define MH_VIEW_SHARE 1

typedef NTSTATUS (NTAPI *PFN_MH_NTOPENSECTION)(
    PHANDLE,
    ACCESS_MASK,
    POBJECT_ATTRIBUTES);

typedef NTSTATUS (NTAPI *PFN_MH_NTMAPVIEWOFSECTION)(
    HANDLE,
    HANDLE,
    PVOID *,
    ULONG_PTR,
    SIZE_T,
    PLARGE_INTEGER,
    PSIZE_T,
    ULONG,
    ULONG,
    ULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTUNMAPVIEWOFSECTION)(
    HANDLE,
    PVOID);

typedef NTSTATUS (NTAPI *PFN_MH_NTCLOSE)(
    HANDLE);

typedef NTSTATUS (NTAPI *PFN_MH_NTALLOCATEVIRTUALMEMORY)(
    HANDLE,
    PVOID *,
    ULONG_PTR,
    PSIZE_T,
    ULONG,
    ULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTFREEVIRTUALMEMORY)(
    HANDLE,
    PVOID *,
    PSIZE_T,
    ULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTPROTECTVIRTUALMEMORY)(
    HANDLE,
    PVOID *,
    PSIZE_T,
    ULONG,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTREADVIRTUALMEMORY)(
    HANDLE,
    PVOID,
    PVOID,
    SIZE_T,
    PSIZE_T);

typedef NTSTATUS (NTAPI *PFN_MH_NTWRITEVIRTUALMEMORY)(
    HANDLE,
    PVOID,
    PVOID,
    SIZE_T,
    PSIZE_T);

typedef NTSTATUS (NTAPI *PFN_MH_NTQUERYVIRTUALMEMORY)(
    HANDLE,
    PVOID,
    ULONG,
    PVOID,
    SIZE_T,
    PSIZE_T);

typedef NTSTATUS (NTAPI *PFN_MH_NTFLUSHINSTRUCTIONCACHE)(
    HANDLE,
    PVOID,
    SIZE_T);

typedef NTSTATUS (NTAPI *PFN_MH_NTDELAYEXECUTION)(
    BOOLEAN,
    PLARGE_INTEGER);

typedef NTSTATUS (NTAPI *PFN_MH_NTQUERYSYSTEMINFORMATION)(
    SYSTEM_INFORMATION_CLASS,
    PVOID,
    ULONG,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTQUERYINFORMATIONPROCESS)(
    HANDLE,
    PROCESSINFOCLASS,
    PVOID,
    ULONG,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTQUERYINFORMATIONTHREAD)(
    HANDLE,
    THREADINFOCLASS,
    PVOID,
    ULONG,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTOPENTHREAD)(
    PHANDLE,
    ACCESS_MASK,
    POBJECT_ATTRIBUTES,
    CLIENT_ID *);

typedef NTSTATUS (NTAPI *PFN_MH_NTSUSPENDTHREAD)(
    HANDLE,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTRESUMETHREAD)(
    HANDLE,
    PULONG);

typedef NTSTATUS (NTAPI *PFN_MH_NTGETCONTEXTTHREAD)(
    HANDLE,
    PCONTEXT);

typedef NTSTATUS (NTAPI *PFN_MH_NTSETCONTEXTTHREAD)(
    HANDLE,
    PCONTEXT);

extern NTSTATUS NTAPI MhBootstrapNtOpenSection(
    PHANDLE SectionHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes);

extern NTSTATUS NTAPI MhBootstrapNtMapViewOfSection(
    HANDLE SectionHandle,
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    ULONG_PTR ZeroBits,
    SIZE_T CommitSize,
    PLARGE_INTEGER SectionOffset,
    PSIZE_T ViewSize,
    ULONG InheritDisposition,
    ULONG AllocationType,
    ULONG Win32Protect);

extern NTSTATUS NTAPI MhBootstrapNtUnmapViewOfSection(
    HANDLE ProcessHandle,
    PVOID BaseAddress);

extern NTSTATUS NTAPI MhBootstrapNtClose(
    HANDLE Handle);

typedef struct _MH_NATIVE_DISPATCH
{
    LPVOID pNtdllView;
    PFN_MH_NTALLOCATEVIRTUALMEMORY NtAllocateVirtualMemory;
    PFN_MH_NTFREEVIRTUALMEMORY NtFreeVirtualMemory;
    PFN_MH_NTPROTECTVIRTUALMEMORY NtProtectVirtualMemory;
    PFN_MH_NTREADVIRTUALMEMORY NtReadVirtualMemory;
    PFN_MH_NTWRITEVIRTUALMEMORY NtWriteVirtualMemory;
    PFN_MH_NTQUERYVIRTUALMEMORY NtQueryVirtualMemory;
    PFN_MH_NTFLUSHINSTRUCTIONCACHE NtFlushInstructionCache;
    PFN_MH_NTDELAYEXECUTION NtDelayExecution;
    PFN_MH_NTQUERYSYSTEMINFORMATION NtQuerySystemInformation;
    PFN_MH_NTQUERYINFORMATIONPROCESS NtQueryInformationProcess;
    PFN_MH_NTQUERYINFORMATIONTHREAD NtQueryInformationThread;
    PFN_MH_NTOPENTHREAD NtOpenThread;
    PFN_MH_NTSUSPENDTHREAD NtSuspendThread;
    PFN_MH_NTRESUMETHREAD NtResumeThread;
    PFN_MH_NTGETCONTEXTTHREAD NtGetContextThread;
    PFN_MH_NTSETCONTEXTTHREAD NtSetContextThread;
    PFN_MH_NTCLOSE NtClose;
    PFN_MH_NTUNMAPVIEWOFSECTION NtUnmapViewOfSection;
} MH_NATIVE_DISPATCH;

static MH_NATIVE_DISPATCH g_nt;

static VOID InitializeUnicodeString(PUNICODE_STRING pString, PWSTR pBuffer)
{
    SIZE_T len = 0;

    while (pBuffer[len] != L'\0')
        ++len;

    pString->Length = (USHORT)(len * sizeof(WCHAR));
    pString->MaximumLength = (USHORT)(pString->Length + sizeof(WCHAR));
    pString->Buffer = pBuffer;
}

static BOOL IsSupportedBuild(VOID)
{
    const volatile BYTE *sharedUserData = (const volatile BYTE *)0x000000007FFE0000ULL;
    const ULONG buildNumber = *(const volatile ULONG *)(sharedUserData + 0x260);
    const USHORT nativeArch = *(const volatile USHORT *)(sharedUserData + 0x26A);
    const ULONG majorVersion = *(const volatile ULONG *)(sharedUserData + 0x26C);
    const ULONG minorVersion = *(const volatile ULONG *)(sharedUserData + 0x270);

    return
        majorVersion == MH_NT_TARGET_MAJOR_VERSION &&
        minorVersion == MH_NT_TARGET_MINOR_VERSION &&
        buildNumber == MH_NT_TARGET_BUILD_NUMBER &&
        nativeArch == PROCESSOR_ARCHITECTURE_AMD64;
}

static LPCWSTR GetBaseNamePtr(LPCWSTR pPath)
{
    LPCWSTR pBaseName = pPath;

    while (*pPath != L'\0')
    {
        if (*pPath == L'\\' || *pPath == L'/')
            pBaseName = pPath + 1;

        ++pPath;
    }

    return pBaseName;
}

static BOOL EqualsWideInsensitive(LPCWSTR pLeft, LPCWSTR pRight)
{
    WCHAR left;
    WCHAR right;

    while (*pLeft != L'\0' && *pRight != L'\0')
    {
        left = *pLeft;
        right = *pRight;

        if (left >= L'A' && left <= L'Z')
            left = (WCHAR)(left - L'A' + L'a');

        if (right >= L'A' && right <= L'Z')
            right = (WCHAR)(right - L'A' + L'a');

        if (left != right)
            return FALSE;

        ++pLeft;
        ++pRight;
    }

    return *pLeft == L'\0' && *pRight == L'\0';
}

static LPVOID ResolveExportByNameInternal(LPVOID pModule, LPCSTR pszProcName, UINT depth)
{
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pModule;
    PIMAGE_NT_HEADERS pNt;
    PIMAGE_EXPORT_DIRECTORY pExports;
    DWORD *pFunctions;
    DWORD *pNames;
    WORD *pOrdinals;
    DWORD i;

    if (pDos == NULL || pDos->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;

    pNt = (PIMAGE_NT_HEADERS)((LPBYTE)pModule + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;

    if (pNt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return NULL;

    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress == 0)
        return NULL;

    pExports = (PIMAGE_EXPORT_DIRECTORY)((LPBYTE)pModule
        + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    pFunctions = (DWORD *)((LPBYTE)pModule + pExports->AddressOfFunctions);
    pNames = (DWORD *)((LPBYTE)pModule + pExports->AddressOfNames);
    pOrdinals = (WORD *)((LPBYTE)pModule + pExports->AddressOfNameOrdinals);

    for (i = 0; i < pExports->NumberOfNames; ++i)
    {
        LPCSTR pName = (LPCSTR)((LPBYTE)pModule + pNames[i]);
        SIZE_T j = 0;

        while (pName[j] != '\0' && pszProcName[j] != '\0' && pName[j] == pszProcName[j])
            ++j;

        if (pName[j] == '\0' && pszProcName[j] == '\0')
        {
            WORD ordinal = pOrdinals[i];
            DWORD rva = pFunctions[ordinal];
            DWORD exportRva = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            DWORD exportSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

            if (rva >= exportRva && rva < exportRva + exportSize)
            {
                LPCSTR pForwarder = (LPCSTR)((LPBYTE)pModule + rva);
                CHAR forwardedModule[64];
                CHAR forwardedProc[128];
                WCHAR forwardedModuleWide[64];
                SIZE_T moduleLen = 0;
                SIZE_T procLen = 0;
                SIZE_T k;
                LPVOID pForwardModule;

                if (depth >= 4)
                    return NULL;

                while (pForwarder[moduleLen] != '\0' && pForwarder[moduleLen] != '.')
                    ++moduleLen;

                if (pForwarder[moduleLen] != '.')
                    return NULL;

                if (moduleLen == 0 || moduleLen + 5 >= ARRAYSIZE(forwardedModule))
                    return NULL;

                for (k = 0; k < moduleLen; ++k)
                {
                    forwardedModule[k] = pForwarder[k];
                }
                forwardedModule[moduleLen] = '\0';

                if (moduleLen <= 4
                    || forwardedModule[moduleLen - 4] != '.'
                    || ((forwardedModule[moduleLen - 3] | 0x20) != 'd')
                    || ((forwardedModule[moduleLen - 2] | 0x20) != 'l')
                    || ((forwardedModule[moduleLen - 1] | 0x20) != 'l'))
                {
                    forwardedModule[moduleLen] = '.';
                    forwardedModule[moduleLen + 1] = 'd';
                    forwardedModule[moduleLen + 2] = 'l';
                    forwardedModule[moduleLen + 3] = 'l';
                    forwardedModule[moduleLen + 4] = '\0';
                }

                for (k = 0; forwardedModule[k] != '\0' && k + 1 < ARRAYSIZE(forwardedModuleWide); ++k)
                    forwardedModuleWide[k] = (WCHAR)(BYTE)forwardedModule[k];
                forwardedModuleWide[k] = L'\0';

                pForwarder += moduleLen + 1;
                if (*pForwarder == '#')
                    return NULL;

                while (pForwarder[procLen] != '\0' && procLen + 1 < ARRAYSIZE(forwardedProc))
                {
                    forwardedProc[procLen] = pForwarder[procLen];
                    ++procLen;
                }
                forwardedProc[procLen] = '\0';

                pForwardModule = MhNtFindModuleBase(forwardedModuleWide);
                if (pForwardModule == NULL)
                    return NULL;

                return ResolveExportByNameInternal(pForwardModule, forwardedProc, depth + 1);
            }

            return (LPBYTE)pModule + rva;
        }
    }

    return NULL;
}

static BOOL ResolveCleanExports(VOID)
{
    static const LPCSTR kRequiredExports[] =
    {
        "NtAllocateVirtualMemory",
        "NtFreeVirtualMemory",
        "NtProtectVirtualMemory",
        "NtReadVirtualMemory",
        "NtWriteVirtualMemory",
        "NtQueryVirtualMemory",
        "NtFlushInstructionCache",
        "NtDelayExecution",
        "NtQuerySystemInformation",
        "NtQueryInformationProcess",
        "NtQueryInformationThread",
        "NtOpenThread",
        "NtSuspendThread",
        "NtResumeThread",
        "NtGetContextThread",
        "NtSetContextThread",
        "NtClose",
        "NtUnmapViewOfSection"
    };

    SIZE_T i;
    LPVOID pResolved[ARRAYSIZE(kRequiredExports)];

    for (i = 0; i < ARRAYSIZE(kRequiredExports); ++i)
    {
        pResolved[i] = ResolveExportByNameInternal(g_nt.pNtdllView, kRequiredExports[i], 0);
        if (pResolved[i] == NULL)
            return FALSE;
    }

    g_nt.NtAllocateVirtualMemory = (PFN_MH_NTALLOCATEVIRTUALMEMORY)pResolved[0];
    g_nt.NtFreeVirtualMemory = (PFN_MH_NTFREEVIRTUALMEMORY)pResolved[1];
    g_nt.NtProtectVirtualMemory = (PFN_MH_NTPROTECTVIRTUALMEMORY)pResolved[2];
    g_nt.NtReadVirtualMemory = (PFN_MH_NTREADVIRTUALMEMORY)pResolved[3];
    g_nt.NtWriteVirtualMemory = (PFN_MH_NTWRITEVIRTUALMEMORY)pResolved[4];
    g_nt.NtQueryVirtualMemory = (PFN_MH_NTQUERYVIRTUALMEMORY)pResolved[5];
    g_nt.NtFlushInstructionCache = (PFN_MH_NTFLUSHINSTRUCTIONCACHE)pResolved[6];
    g_nt.NtDelayExecution = (PFN_MH_NTDELAYEXECUTION)pResolved[7];
    g_nt.NtQuerySystemInformation = (PFN_MH_NTQUERYSYSTEMINFORMATION)pResolved[8];
    g_nt.NtQueryInformationProcess = (PFN_MH_NTQUERYINFORMATIONPROCESS)pResolved[9];
    g_nt.NtQueryInformationThread = (PFN_MH_NTQUERYINFORMATIONTHREAD)pResolved[10];
    g_nt.NtOpenThread = (PFN_MH_NTOPENTHREAD)pResolved[11];
    g_nt.NtSuspendThread = (PFN_MH_NTSUSPENDTHREAD)pResolved[12];
    g_nt.NtResumeThread = (PFN_MH_NTRESUMETHREAD)pResolved[13];
    g_nt.NtGetContextThread = (PFN_MH_NTGETCONTEXTTHREAD)pResolved[14];
    g_nt.NtSetContextThread = (PFN_MH_NTSETCONTEXTTHREAD)pResolved[15];
    g_nt.NtClose = (PFN_MH_NTCLOSE)pResolved[16];
    g_nt.NtUnmapViewOfSection = (PFN_MH_NTUNMAPVIEWOFSECTION)pResolved[17];

    return TRUE;
}

static BOOL MapCleanNtdll(VOID)
{
    static WCHAR s_ntdllSectionName[] = L"\\KnownDlls\\ntdll.dll";
    HANDLE hSection = NULL;
    UNICODE_STRING sectionName;
    OBJECT_ATTRIBUTES objectAttributes;
    SIZE_T viewSize = 0;
    NTSTATUS status;
    LPVOID pView = NULL;

    InitializeUnicodeString(&sectionName, s_ntdllSectionName);
    InitializeObjectAttributes(&objectAttributes, &sectionName, OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = MhBootstrapNtOpenSection(
        &hSection,
        SECTION_MAP_READ | SECTION_MAP_EXECUTE,
        &objectAttributes);
    if (!NT_SUCCESS(status))
        return FALSE;

    status = MhBootstrapNtMapViewOfSection(
        hSection,
        MH_CURRENT_PROCESS,
        &pView,
        0,
        0,
        NULL,
        &viewSize,
        MH_VIEW_SHARE,
        0,
        PAGE_EXECUTE_READ);

    MhBootstrapNtClose(hSection);

    if (!NT_SUCCESS(status))
        return FALSE;

    g_nt.pNtdllView = pView;
    return TRUE;
}

BOOL MhNtInitializeBackend(VOID)
{
    ZeroMemory(&g_nt, sizeof(g_nt));

    if (!IsSupportedBuild())
        return FALSE;

    if (!MapCleanNtdll())
        return FALSE;

    if (!ResolveCleanExports())
    {
        MhBootstrapNtUnmapViewOfSection(MH_CURRENT_PROCESS, g_nt.pNtdllView);
        ZeroMemory(&g_nt, sizeof(g_nt));
        return FALSE;
    }

    return TRUE;
}

VOID MhNtUninitializeBackend(VOID)
{
    if (g_nt.pNtdllView != NULL)
    {
        MhBootstrapNtUnmapViewOfSection(MH_CURRENT_PROCESS, g_nt.pNtdllView);
        ZeroMemory(&g_nt, sizeof(g_nt));
    }
}

BOOL MhNtIsBackendReady(VOID)
{
    return g_nt.pNtdllView != NULL;
}

DWORD MhNtCurrentProcessId(VOID)
{
    PROCESS_BASIC_INFORMATION info;
    ULONG returnLength = 0;
    NTSTATUS status;

    status = MhNtQueryInformationProcess(
        MH_CURRENT_PROCESS,
        ProcessBasicInformation,
        &info,
        (ULONG)sizeof(info),
        &returnLength);
    if (!NT_SUCCESS(status))
        return 0;

    return HandleToULong((HANDLE)info.UniqueProcessId);
}

DWORD MhNtCurrentThreadId(VOID)
{
    MH_THREAD_BASIC_INFORMATION info;
    ULONG returnLength = 0;
    NTSTATUS status;

    status = MhNtQueryInformationThread(
        MH_CURRENT_THREAD,
        MH_THREAD_BASIC_INFORMATION_CLASS,
        &info,
        (ULONG)sizeof(info),
        &returnLength);
    if (!NT_SUCCESS(status))
        return 0;

    return HandleToULong(info.ClientId.UniqueThread);
}

LPVOID MhNtFindModuleBase(LPCWSTR pszModule)
{
    PPEB_LDR_DATA pLdrData;
    LIST_ENTRY *pHead;
    LIST_ENTRY *pEntry;

    if (pszModule == NULL)
        return NULL;

    pLdrData = NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    if (pLdrData == NULL)
        return NULL;

    pHead = &pLdrData->InMemoryOrderModuleList;
    for (pEntry = pHead->Flink; pEntry != pHead; pEntry = pEntry->Flink)
    {
        PLDR_DATA_TABLE_ENTRY pModuleEntry =
            CONTAINING_RECORD(pEntry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        LPCWSTR pBaseName;

        if (pModuleEntry->FullDllName.Buffer == NULL)
            continue;

        pBaseName = GetBaseNamePtr(pModuleEntry->FullDllName.Buffer);
        if (EqualsWideInsensitive(pBaseName, pszModule))
            return pModuleEntry->DllBase;
    }

    return NULL;
}

LPVOID MhNtFindExportByName(LPVOID pModule, LPCSTR pszProcName)
{
    return ResolveExportByNameInternal(pModule, pszProcName, 0);
}

NTSTATUS MhNtAllocateVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect)
{
    return g_nt.NtAllocateVirtualMemory(
        ProcessHandle,
        BaseAddress,
        ZeroBits,
        RegionSize,
        AllocationType,
        Protect);
}

NTSTATUS MhNtFreeVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    PSIZE_T RegionSize,
    ULONG FreeType)
{
    return g_nt.NtFreeVirtualMemory(
        ProcessHandle,
        BaseAddress,
        RegionSize,
        FreeType);
}

NTSTATUS MhNtProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect)
{
    return g_nt.NtProtectVirtualMemory(
        ProcessHandle,
        BaseAddress,
        RegionSize,
        NewProtect,
        OldProtect);
}

NTSTATUS MhNtQueryVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    ULONG MemoryInformationClass,
    PVOID MemoryInformation,
    SIZE_T MemoryInformationLength,
    PSIZE_T ReturnLength)
{
    return g_nt.NtQueryVirtualMemory(
        ProcessHandle,
        BaseAddress,
        MemoryInformationClass,
        MemoryInformation,
        MemoryInformationLength,
        ReturnLength);
}

NTSTATUS MhNtReadVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize,
    PSIZE_T NumberOfBytesRead)
{
    return g_nt.NtReadVirtualMemory(
        ProcessHandle,
        BaseAddress,
        Buffer,
        BufferSize,
        NumberOfBytesRead);
}

NTSTATUS MhNtWriteVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize,
    PSIZE_T NumberOfBytesWritten)
{
    return g_nt.NtWriteVirtualMemory(
        ProcessHandle,
        BaseAddress,
        Buffer,
        BufferSize,
        NumberOfBytesWritten);
}

NTSTATUS MhNtFlushInstructionCache(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    SIZE_T Length)
{
    return g_nt.NtFlushInstructionCache(ProcessHandle, BaseAddress, Length);
}

NTSTATUS MhNtDelayExecution(
    BOOLEAN Alertable,
    PLARGE_INTEGER DelayInterval)
{
    return g_nt.NtDelayExecution(Alertable, DelayInterval);
}

NTSTATUS MhNtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength)
{
    return g_nt.NtQuerySystemInformation(
        SystemInformationClass,
        SystemInformation,
        SystemInformationLength,
        ReturnLength);
}

NTSTATUS MhNtQueryInformationProcess(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength)
{
    return g_nt.NtQueryInformationProcess(
        ProcessHandle,
        ProcessInformationClass,
        ProcessInformation,
        ProcessInformationLength,
        ReturnLength);
}

NTSTATUS MhNtQueryInformationThread(
    HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength)
{
    return g_nt.NtQueryInformationThread(
        ThreadHandle,
        ThreadInformationClass,
        ThreadInformation,
        ThreadInformationLength,
        ReturnLength);
}

NTSTATUS MhNtOpenThread(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    CLIENT_ID *ClientId)
{
    return g_nt.NtOpenThread(
        ThreadHandle,
        DesiredAccess,
        ObjectAttributes,
        ClientId);
}

NTSTATUS MhNtSuspendThread(
    HANDLE ThreadHandle,
    PULONG PreviousSuspendCount)
{
    return g_nt.NtSuspendThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS MhNtResumeThread(
    HANDLE ThreadHandle,
    PULONG PreviousSuspendCount)
{
    return g_nt.NtResumeThread(ThreadHandle, PreviousSuspendCount);
}

NTSTATUS MhNtGetContextThread(
    HANDLE ThreadHandle,
    PCONTEXT ThreadContext)
{
    return g_nt.NtGetContextThread(ThreadHandle, ThreadContext);
}

NTSTATUS MhNtSetContextThread(
    HANDLE ThreadHandle,
    PCONTEXT ThreadContext)
{
    return g_nt.NtSetContextThread(ThreadHandle, ThreadContext);
}

NTSTATUS MhNtClose(HANDLE Handle)
{
    return g_nt.NtClose(Handle);
}

BOOL MhReadMemory(
    LPCVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize)
{
    SIZE_T bytesRead = 0;

    if (BufferSize == 0)
        return TRUE;

    return NT_SUCCESS(MhNtReadVirtualMemory(
        MH_CURRENT_PROCESS,
        (PVOID)BaseAddress,
        Buffer,
        BufferSize,
        &bytesRead)) && bytesRead == BufferSize;
}

BOOL MhWriteMemory(
    PVOID BaseAddress,
    LPCVOID Buffer,
    SIZE_T BufferSize)
{
    SIZE_T bytesWritten = 0;

    if (BufferSize == 0)
        return TRUE;

    return NT_SUCCESS(MhNtWriteVirtualMemory(
        MH_CURRENT_PROCESS,
        BaseAddress,
        (PVOID)Buffer,
        BufferSize,
        &bytesWritten)) && bytesWritten == BufferSize;
}

BOOL MhFillMemory(
    PVOID BaseAddress,
    UINT8 Value,
    SIZE_T BufferSize)
{
    UINT8 chunk[64];
    SIZE_T offset = 0;
    SIZE_T i;

    if (BufferSize == 0)
        return TRUE;

    for (i = 0; i < ARRAYSIZE(chunk); ++i)
        chunk[i] = Value;

    while (offset < BufferSize)
    {
        SIZE_T writeSize = BufferSize - offset;
        if (writeSize > sizeof(chunk))
            writeSize = sizeof(chunk);

        if (!MhWriteMemory((LPBYTE)BaseAddress + offset, chunk, writeSize))
            return FALSE;

        offset += writeSize;
    }

    return TRUE;
}

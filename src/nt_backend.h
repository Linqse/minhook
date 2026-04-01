#pragma once

#if !(defined(_M_X64) || defined(__x86_64__))
#error MinHook clean-syscall backend supports only native x64.
#endif

#include <windows.h>
#include <winternl.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define MH_NT_TARGET_MAJOR_VERSION 10u
#define MH_NT_TARGET_MINOR_VERSION 0u
#define MH_NT_TARGET_BUILD_NUMBER  26200u

#define MH_SYSTEM_SUPPORTED 1u

#define MH_STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)

#define MH_CURRENT_PROCESS ((HANDLE)(LONG_PTR)-1)
#define MH_CURRENT_THREAD  ((HANDLE)(LONG_PTR)-2)

typedef struct _MH_SYSTEM_BASIC_INFORMATION
{
    ULONG Reserved;
    ULONG TimerResolution;
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress;
    ULONG_PTR MaximumUserModeAddress;
    ULONG_PTR ActiveProcessorsAffinityMask;
    CCHAR NumberOfProcessors;
} MH_SYSTEM_BASIC_INFORMATION, *PMH_SYSTEM_BASIC_INFORMATION;

typedef struct _MH_THREAD_BASIC_INFORMATION
{
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    ULONG_PTR AffinityMask;
    KPRIORITY Priority;
    KPRIORITY BasePriority;
} MH_THREAD_BASIC_INFORMATION, *PMH_THREAD_BASIC_INFORMATION;

BOOL MhNtInitializeBackend(VOID);
VOID MhNtUninitializeBackend(VOID);
BOOL MhNtIsBackendReady(VOID);

DWORD MhNtCurrentProcessId(VOID);
DWORD MhNtCurrentThreadId(VOID);

LPVOID MhNtFindModuleBase(LPCWSTR pszModule);
LPVOID MhNtFindExportByName(LPVOID pModule, LPCSTR pszProcName);

NTSTATUS MhNtAllocateVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect);

NTSTATUS MhNtFreeVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    PSIZE_T RegionSize,
    ULONG FreeType);

NTSTATUS MhNtProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect);

NTSTATUS MhNtReadVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize,
    PSIZE_T NumberOfBytesRead);

NTSTATUS MhNtWriteVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize,
    PSIZE_T NumberOfBytesWritten);

NTSTATUS MhNtQueryVirtualMemory(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    ULONG MemoryInformationClass,
    PVOID MemoryInformation,
    SIZE_T MemoryInformationLength,
    PSIZE_T ReturnLength);

NTSTATUS MhNtFlushInstructionCache(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    SIZE_T Length);

NTSTATUS MhNtDelayExecution(
    BOOLEAN Alertable,
    PLARGE_INTEGER DelayInterval);

NTSTATUS MhNtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

NTSTATUS MhNtQueryInformationProcess(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

NTSTATUS MhNtQueryInformationThread(
    HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength);

NTSTATUS MhNtOpenThread(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    CLIENT_ID *ClientId);

NTSTATUS MhNtSuspendThread(
    HANDLE ThreadHandle,
    PULONG PreviousSuspendCount);

NTSTATUS MhNtResumeThread(
    HANDLE ThreadHandle,
    PULONG PreviousSuspendCount);

NTSTATUS MhNtGetContextThread(
    HANDLE ThreadHandle,
    PCONTEXT ThreadContext);

NTSTATUS MhNtSetContextThread(
    HANDLE ThreadHandle,
    PCONTEXT ThreadContext);

NTSTATUS MhNtClose(HANDLE Handle);

BOOL MhReadMemory(
    LPCVOID BaseAddress,
    PVOID Buffer,
    SIZE_T BufferSize);

BOOL MhWriteMemory(
    PVOID BaseAddress,
    LPCVOID Buffer,
    SIZE_T BufferSize);

BOOL MhFillMemory(
    PVOID BaseAddress,
    UINT8 Value,
    SIZE_T BufferSize);

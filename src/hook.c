/*
 *  MinHook - The Minimalistic API Hooking Library for x64/x86
 *  Copyright (C) 2009-2017 Tsuda Kageyu.
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions
 *  are met:
 *
 *   1. Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *   2. Redistributions in binary form must reproduce the above copyright
 *      notice, this list of conditions and the following disclaimer in the
 *      documentation and/or other materials provided with the distribution.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 *  "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 *  TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 *  PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER
 *  OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 *  EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 *  PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 *  PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 *  LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 *  NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 *  SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <windows.h>
#include <limits.h>

#include "../include/MinHook.h"
#include "buffer.h"
#include "nt_backend.h"
#include "trampoline.h"

#ifndef ARRAYSIZE
    #define ARRAYSIZE(A) (sizeof(A)/sizeof((A)[0]))
#endif

// Initial capacity of the HOOK_ENTRY buffer.
#define INITIAL_HOOK_CAPACITY   32

// Initial capacity of the thread IDs buffer.
#define INITIAL_THREAD_CAPACITY 128

// Special hook position values.
#define INVALID_HOOK_POS UINT_MAX
#define ALL_HOOKS_POS    UINT_MAX

// Freeze() action argument defines.
#define ACTION_DISABLE      0
#define ACTION_ENABLE       1
#define ACTION_APPLY_QUEUED 2

// Thread access rights for suspending/resuming threads.
#define THREAD_ACCESS \
    (THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION | THREAD_SET_CONTEXT)

// Hook information.
typedef struct _HOOK_ENTRY
{
    LPVOID pTarget;             // Address of the target function.
    LPVOID pDetour;             // Address of the detour or relay function.
    LPVOID pTrampoline;         // Address of the trampoline function.
    UINT8  backup[8];           // Original prologue of the target function.

    UINT8  patchAbove  : 1;     // Uses the hot patch area.
    UINT8  isEnabled   : 1;     // Enabled.
    UINT8  queueEnable : 1;     // Queued for enabling/disabling when != isEnabled.

    UINT   nIP : 4;             // Count of the instruction boundaries.
    UINT8  oldIPs[8];           // Instruction boundaries of the target function.
    UINT8  newIPs[8];           // Instruction boundaries of the trampoline function.
} HOOK_ENTRY, *PHOOK_ENTRY;

// Suspended threads for Freeze()/Unfreeze().
typedef struct _FROZEN_THREADS
{
    LPDWORD pItems;         // Data heap
    UINT    capacity;       // Size of allocated data heap, items
    UINT    size;           // Actual number of data items
} FROZEN_THREADS, *PFROZEN_THREADS;

//-------------------------------------------------------------------------
// Global Variables:
//-------------------------------------------------------------------------

// Spin lock flag for EnterSpinLock()/LeaveSpinLock().
static volatile LONG g_isLocked = FALSE;

// Initialization state.
static BOOL g_isInitialized = FALSE;

// Hook entries.
static struct
{
    PHOOK_ENTRY pItems;     // Data heap
    UINT        capacity;   // Size of allocated data heap, items
    UINT        size;       // Actual number of data items
} g_hooks;

//-------------------------------------------------------------------------
static LPVOID AllocPlainBuffer(SIZE_T size)
{
    LPVOID pBuffer = NULL;
    SIZE_T regionSize = size;

    if (!NT_SUCCESS(MhNtAllocateVirtualMemory(
        MH_CURRENT_PROCESS,
        &pBuffer,
        0,
        &regionSize,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE)))
    {
        return NULL;
    }

    return pBuffer;
}

//-------------------------------------------------------------------------
static VOID FreePlainBuffer(LPVOID pBuffer)
{
    if (pBuffer != NULL)
    {
        SIZE_T regionSize = 0;
        MhNtFreeVirtualMemory(MH_CURRENT_PROCESS, &pBuffer, &regionSize, MEM_RELEASE);
    }
}

//-------------------------------------------------------------------------
static LPVOID ResizePlainBuffer(LPVOID pOldBuffer, SIZE_T oldSize, SIZE_T newSize)
{
    LPVOID pNewBuffer;
    SIZE_T copySize;

    if (newSize == 0)
    {
        FreePlainBuffer(pOldBuffer);
        return NULL;
    }

    pNewBuffer = AllocPlainBuffer(newSize);
    if (pNewBuffer == NULL)
        return NULL;

    copySize = oldSize < newSize ? oldSize : newSize;
    if (pOldBuffer != NULL && copySize != 0)
    {
        if (!MhReadMemory(pOldBuffer, pNewBuffer, copySize))
        {
            FreePlainBuffer(pNewBuffer);
            return NULL;
        }
    }

    FreePlainBuffer(pOldBuffer);
    return pNewBuffer;
}

//-------------------------------------------------------------------------
// Returns INVALID_HOOK_POS if not found.
static UINT FindHookEntry(LPVOID pTarget)
{
    UINT i;
    for (i = 0; i < g_hooks.size; ++i)
    {
        if ((ULONG_PTR)pTarget == (ULONG_PTR)g_hooks.pItems[i].pTarget)
            return i;
    }

    return INVALID_HOOK_POS;
}

//-------------------------------------------------------------------------
static PHOOK_ENTRY AddHookEntry()
{
    if (g_hooks.pItems == NULL)
    {
        g_hooks.capacity = INITIAL_HOOK_CAPACITY;
        g_hooks.pItems = (PHOOK_ENTRY)AllocPlainBuffer(g_hooks.capacity * sizeof(HOOK_ENTRY));
        if (g_hooks.pItems == NULL)
            return NULL;
    }
    else if (g_hooks.size >= g_hooks.capacity)
    {
        PHOOK_ENTRY p = (PHOOK_ENTRY)ResizePlainBuffer(
            g_hooks.pItems,
            g_hooks.capacity * sizeof(HOOK_ENTRY),
            (g_hooks.capacity * 2) * sizeof(HOOK_ENTRY));
        if (p == NULL)
            return NULL;

        g_hooks.capacity *= 2;
        g_hooks.pItems = p;
    }

    return &g_hooks.pItems[g_hooks.size++];
}

//-------------------------------------------------------------------------
static VOID DeleteHookEntry(UINT pos)
{
    if (pos < g_hooks.size - 1)
        g_hooks.pItems[pos] = g_hooks.pItems[g_hooks.size - 1];

    g_hooks.size--;
}

//-------------------------------------------------------------------------
static DWORD_PTR FindOldIP(PHOOK_ENTRY pHook, DWORD_PTR ip)
{
    UINT i;

    if (pHook->patchAbove && ip == ((DWORD_PTR)pHook->pTarget - sizeof(JMP_REL)))
        return (DWORD_PTR)pHook->pTarget;

    for (i = 0; i < pHook->nIP; ++i)
    {
        if (ip == ((DWORD_PTR)pHook->pTrampoline + pHook->newIPs[i]))
            return (DWORD_PTR)pHook->pTarget + pHook->oldIPs[i];
    }

#if defined(_M_X64) || defined(__x86_64__)
    // Check relay function.
    if (ip == (DWORD_PTR)pHook->pDetour)
        return (DWORD_PTR)pHook->pTarget;
#endif

    return 0;
}

//-------------------------------------------------------------------------
static DWORD_PTR FindNewIP(PHOOK_ENTRY pHook, DWORD_PTR ip)
{
    UINT i;
    for (i = 0; i < pHook->nIP; ++i)
    {
        if (ip == ((DWORD_PTR)pHook->pTarget + pHook->oldIPs[i]))
            return (DWORD_PTR)pHook->pTrampoline + pHook->newIPs[i];
    }

    return 0;
}

//-------------------------------------------------------------------------
static VOID ProcessThreadIPs(HANDLE hThread, UINT pos, UINT action)
{
    // If the thread suspended in the overwritten area,
    // move IP to the proper address.

    CONTEXT c;
#if defined(_M_X64) || defined(__x86_64__)
    DWORD64 *pIP = &c.Rip;
#else
    DWORD   *pIP = &c.Eip;
#endif
    UINT count;

    c.ContextFlags = CONTEXT_CONTROL;
    if (!NT_SUCCESS(MhNtGetContextThread(hThread, &c)))
        return;

    if (pos == ALL_HOOKS_POS)
    {
        pos = 0;
        count = g_hooks.size;
    }
    else
    {
        count = pos + 1;
    }

    for (; pos < count; ++pos)
    {
        PHOOK_ENTRY pHook = &g_hooks.pItems[pos];
        BOOL        enable;
        DWORD_PTR   ip;

        switch (action)
        {
        case ACTION_DISABLE:
            enable = FALSE;
            break;

        case ACTION_ENABLE:
            enable = TRUE;
            break;

        default: // ACTION_APPLY_QUEUED
            enable = pHook->queueEnable;
            break;
        }
        if (pHook->isEnabled == enable)
            continue;

        if (enable)
            ip = FindNewIP(pHook, *pIP);
        else
            ip = FindOldIP(pHook, *pIP);

        if (ip != 0)
        {
            *pIP = ip;
            MhNtSetContextThread(hThread, &c);
        }
    }
}

//-------------------------------------------------------------------------
static BOOL EnumerateThreads(PFROZEN_THREADS pThreads)
{
    BOOL succeeded = FALSE;
    DWORD processId = MhNtCurrentProcessId();
    DWORD currentThreadId = MhNtCurrentThreadId();
    ULONG querySize = 0x10000;
    LPVOID pInfo = NULL;

    while (!succeeded)
    {
        ULONG returnLength = 0;
        NTSTATUS status;

        pInfo = AllocPlainBuffer(querySize);
        if (pInfo == NULL)
            break;

        status = MhNtQuerySystemInformation(
            SystemProcessInformation,
            pInfo,
            querySize,
            &returnLength);
        if (status == MH_STATUS_INFO_LENGTH_MISMATCH)
        {
            FreePlainBuffer(pInfo);
            pInfo = NULL;
            querySize = returnLength != 0 ? returnLength + 0x1000 : querySize * 2;
            continue;
        }

        if (!NT_SUCCESS(status))
            break;

        succeeded = TRUE;
    }

    if (succeeded)
    {
        PSYSTEM_PROCESS_INFORMATION pProcess =
            (PSYSTEM_PROCESS_INFORMATION)pInfo;

        while (TRUE)
        {
            if (HandleToULong(pProcess->UniqueProcessId) == processId)
            {
                PSYSTEM_THREAD_INFORMATION pThread =
                    (PSYSTEM_THREAD_INFORMATION)(pProcess + 1);
                ULONG i;

                for (i = 0; i < pProcess->NumberOfThreads; ++i)
                {
                    DWORD threadId = HandleToULong(pThread[i].ClientId.UniqueThread);

                    if (threadId != currentThreadId)
                    {
                        if (pThreads->pItems == NULL)
                        {
                            pThreads->capacity = INITIAL_THREAD_CAPACITY;
                            pThreads->pItems = (LPDWORD)AllocPlainBuffer(
                                pThreads->capacity * sizeof(DWORD));
                            if (pThreads->pItems == NULL)
                            {
                                succeeded = FALSE;
                                break;
                            }
                        }
                        else if (pThreads->size >= pThreads->capacity)
                        {
                            LPDWORD p;
                            p = (LPDWORD)ResizePlainBuffer(
                                pThreads->pItems,
                                pThreads->capacity * sizeof(DWORD),
                                (pThreads->capacity * 2) * sizeof(DWORD));
                            if (p == NULL)
                            {
                                succeeded = FALSE;
                                break;
                            }

                            pThreads->capacity *= 2;
                            pThreads->pItems = p;
                        }

                        pThreads->pItems[pThreads->size++] = threadId;
                    }
                }

                break;
            }

            if (pProcess->NextEntryOffset == 0)
                break;

            pProcess = (PSYSTEM_PROCESS_INFORMATION)((LPBYTE)pProcess + pProcess->NextEntryOffset);
        }
    }

    FreePlainBuffer(pInfo);

    if (!succeeded)
    {
        FreePlainBuffer(pThreads->pItems);
        pThreads->pItems = NULL;
        pThreads->capacity = 0;
        pThreads->size = 0;
    }

    return succeeded;
}

//-------------------------------------------------------------------------
static MH_STATUS Freeze(PFROZEN_THREADS pThreads, UINT pos, UINT action)
{
    MH_STATUS status = MH_OK;

    pThreads->pItems   = NULL;
    pThreads->capacity = 0;
    pThreads->size     = 0;
    if (!EnumerateThreads(pThreads))
    {
        status = MH_ERROR_MEMORY_ALLOC;
    }
    else if (pThreads->pItems != NULL)
    {
        UINT i;
        for (i = 0; i < pThreads->size; ++i)
        {
            HANDLE hThread = NULL;
            BOOL suspended = FALSE;
            CLIENT_ID clientId;
            OBJECT_ATTRIBUTES objectAttributes;

            clientId.UniqueProcess = NULL;
            clientId.UniqueThread = ULongToHandle(pThreads->pItems[i]);
            InitializeObjectAttributes(&objectAttributes, NULL, 0, NULL, NULL);

            if (NT_SUCCESS(MhNtOpenThread(
                &hThread,
                THREAD_ACCESS,
                &objectAttributes,
                &clientId)))
            {
                if (NT_SUCCESS(MhNtSuspendThread(hThread, NULL)))
                {
                    suspended = TRUE;
                    ProcessThreadIPs(hThread, pos, action);
                }
                MhNtClose(hThread);
            }

            if (!suspended)
            {
                // Mark thread as not suspended, so it's not resumed later on.
                pThreads->pItems[i] = 0;
            }
        }
    }

    return status;
}

//-------------------------------------------------------------------------
static VOID Unfreeze(PFROZEN_THREADS pThreads)
{
    if (pThreads->pItems != NULL)
    {
        UINT i;
        for (i = 0; i < pThreads->size; ++i)
        {
            DWORD threadId = pThreads->pItems[i];
            if (threadId != 0)
            {
                HANDLE hThread = NULL;
                CLIENT_ID clientId;
                OBJECT_ATTRIBUTES objectAttributes;

                clientId.UniqueProcess = NULL;
                clientId.UniqueThread = ULongToHandle(threadId);
                InitializeObjectAttributes(&objectAttributes, NULL, 0, NULL, NULL);

                if (NT_SUCCESS(MhNtOpenThread(
                    &hThread,
                    THREAD_ACCESS,
                    &objectAttributes,
                    &clientId)))
                {
                    MhNtResumeThread(hThread, NULL);
                    MhNtClose(hThread);
                }
            }
        }

        FreePlainBuffer(pThreads->pItems);
    }
}

//-------------------------------------------------------------------------
static MH_STATUS EnableHookLL(UINT pos, BOOL enable)
{
    PHOOK_ENTRY pHook = &g_hooks.pItems[pos];
    DWORD  oldProtect;
    SIZE_T patchSize    = sizeof(JMP_REL);
    LPBYTE pPatchTarget = (LPBYTE)pHook->pTarget;
    PVOID  pProtectBase;
    SIZE_T protectSize;

    if (pHook->patchAbove)
    {
        pPatchTarget -= sizeof(JMP_REL);
        patchSize    += sizeof(JMP_REL_SHORT);
    }

    pProtectBase = pPatchTarget;
    protectSize = patchSize;
    if (!NT_SUCCESS(MhNtProtectVirtualMemory(
        MH_CURRENT_PROCESS,
        &pProtectBase,
        &protectSize,
        PAGE_EXECUTE_READWRITE,
        &oldProtect)))
    {
        return MH_ERROR_MEMORY_PROTECT;
    }

    if (enable)
    {
        JMP_REL jmpInstruction;

        jmpInstruction.opcode = 0xE9;
        jmpInstruction.operand = (INT32)((LPBYTE)pHook->pDetour - (pPatchTarget + sizeof(JMP_REL)));

        if (!MhWriteMemory(pPatchTarget, &jmpInstruction, sizeof(jmpInstruction)))
        {
            pProtectBase = pPatchTarget;
            protectSize = patchSize;
            MhNtProtectVirtualMemory(
                MH_CURRENT_PROCESS,
                &pProtectBase,
                &protectSize,
                oldProtect,
                &oldProtect);
            return MH_ERROR_MEMORY_PROTECT;
        }

        if (pHook->patchAbove)
        {
            JMP_REL_SHORT shortJmpInstruction;

            shortJmpInstruction.opcode = 0xEB;
            shortJmpInstruction.operand = (INT8)(0 - (sizeof(JMP_REL_SHORT) + sizeof(JMP_REL)));

            if (!MhWriteMemory(pHook->pTarget, &shortJmpInstruction, sizeof(shortJmpInstruction)))
            {
                pProtectBase = pPatchTarget;
                protectSize = patchSize;
                MhNtProtectVirtualMemory(
                    MH_CURRENT_PROCESS,
                    &pProtectBase,
                    &protectSize,
                    oldProtect,
                    &oldProtect);
                return MH_ERROR_MEMORY_PROTECT;
            }
        }
    }
    else
    {
        if (pHook->patchAbove)
        {
            if (!MhWriteMemory(
                pPatchTarget,
                pHook->backup,
                sizeof(JMP_REL) + sizeof(JMP_REL_SHORT)))
            {
                pProtectBase = pPatchTarget;
                protectSize = patchSize;
                MhNtProtectVirtualMemory(
                    MH_CURRENT_PROCESS,
                    &pProtectBase,
                    &protectSize,
                    oldProtect,
                    &oldProtect);
                return MH_ERROR_MEMORY_PROTECT;
            }
        }
        else
        {
            if (!MhWriteMemory(pPatchTarget, pHook->backup, sizeof(JMP_REL)))
            {
                pProtectBase = pPatchTarget;
                protectSize = patchSize;
                MhNtProtectVirtualMemory(
                    MH_CURRENT_PROCESS,
                    &pProtectBase,
                    &protectSize,
                    oldProtect,
                    &oldProtect);
                return MH_ERROR_MEMORY_PROTECT;
            }
        }
    }

    pProtectBase = pPatchTarget;
    protectSize = patchSize;
    MhNtProtectVirtualMemory(
        MH_CURRENT_PROCESS,
        &pProtectBase,
        &protectSize,
        oldProtect,
        &oldProtect);

    // Just-in-case measure.
    MhNtFlushInstructionCache(MH_CURRENT_PROCESS, pPatchTarget, patchSize);

    pHook->isEnabled   = enable;
    pHook->queueEnable = enable;

    return MH_OK;
}

//-------------------------------------------------------------------------
static MH_STATUS EnableAllHooksLL(BOOL enable)
{
    MH_STATUS status = MH_OK;
    UINT i, first = INVALID_HOOK_POS;

    for (i = 0; i < g_hooks.size; ++i)
    {
        if (g_hooks.pItems[i].isEnabled != enable)
        {
            first = i;
            break;
        }
    }

    if (first != INVALID_HOOK_POS)
    {
        FROZEN_THREADS threads;
        status = Freeze(&threads, ALL_HOOKS_POS, enable ? ACTION_ENABLE : ACTION_DISABLE);
        if (status == MH_OK)
        {
            for (i = first; i < g_hooks.size; ++i)
            {
                if (g_hooks.pItems[i].isEnabled != enable)
                {
                    status = EnableHookLL(i, enable);
                    if (status != MH_OK)
                        break;
                }
            }

            Unfreeze(&threads);
        }
    }

    return status;
}

//-------------------------------------------------------------------------
static VOID EnterSpinLock(VOID)
{
    SIZE_T spinCount = 0;

    // Wait until the flag is FALSE.
    while (InterlockedCompareExchange(&g_isLocked, TRUE, FALSE) != FALSE)
    {
        // No need to generate a memory barrier here, since InterlockedCompareExchange()
        // generates a full memory barrier itself.

        // Prevent the loop from being too busy.
        if (spinCount < 32)
        {
            YieldProcessor();
        }
        else
        {
            if (MhNtIsBackendReady())
            {
                LARGE_INTEGER delay;
                delay.QuadPart = -10000;
                MhNtDelayExecution(FALSE, &delay);
            }
            else
            {
                YieldProcessor();
            }
        }

        spinCount++;
    }
}

//-------------------------------------------------------------------------
static VOID LeaveSpinLock(VOID)
{
    // No need to generate a memory barrier here, since InterlockedExchange()
    // generates a full memory barrier itself.

    InterlockedExchange(&g_isLocked, FALSE);
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_Initialize(VOID)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (!g_isInitialized)
    {
        if (MhNtInitializeBackend())
        {
            // Initialize the internal function buffer.
            if (InitializeBuffer())
            {
                g_isInitialized = TRUE;
            }
            else
            {
                MhNtUninitializeBackend();
                status = MH_ERROR_MEMORY_ALLOC;
            }
        }
        else
        {
            status = MH_ERROR_MEMORY_ALLOC;
        }
    }
    else
    {
        status = MH_ERROR_ALREADY_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_Uninitialize(VOID)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (g_isInitialized)
    {
        status = EnableAllHooksLL(FALSE);
        if (status == MH_OK)
        {
            // Free the internal function buffer.

            UninitializeBuffer();

            FreePlainBuffer(g_hooks.pItems);
            MhNtUninitializeBackend();

            g_isInitialized = FALSE;

            g_hooks.pItems   = NULL;
            g_hooks.capacity = 0;
            g_hooks.size     = 0;
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_CreateHook(LPVOID pTarget, LPVOID pDetour, LPVOID *ppOriginal)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (g_isInitialized)
    {
        if (IsExecutableAddress(pTarget) && IsExecutableAddress(pDetour))
        {
            UINT pos = FindHookEntry(pTarget);
            if (pos == INVALID_HOOK_POS)
            {
                LPVOID pBuffer = AllocateBuffer(pTarget);
                if (pBuffer != NULL)
                {
                    TRAMPOLINE ct;

                    ct.pTarget     = pTarget;
                    ct.pDetour     = pDetour;
                    ct.pTrampoline = pBuffer;
                    if (CreateTrampolineFunction(&ct))
                    {
                        PHOOK_ENTRY pHook = AddHookEntry();
                        if (pHook != NULL)
                        {
                            pHook->pTarget     = ct.pTarget;
#if defined(_M_X64) || defined(__x86_64__)
                            pHook->pDetour     = ct.pRelay;
#else
                            pHook->pDetour     = ct.pDetour;
#endif
                            pHook->pTrampoline = ct.pTrampoline;
                            pHook->patchAbove  = ct.patchAbove;
                            pHook->isEnabled   = FALSE;
                            pHook->queueEnable = FALSE;
                            pHook->nIP         = ct.nIP;
                            if (!MhWriteMemory(pHook->oldIPs, ct.oldIPs, ARRAYSIZE(ct.oldIPs))
                                || !MhWriteMemory(pHook->newIPs, ct.newIPs, ARRAYSIZE(ct.newIPs)))
                            {
                                status = MH_UNKNOWN;
                            }

                            // Back up the target function.
                            if (status == MH_OK && ct.patchAbove)
                            {
                                if (!MhReadMemory(
                                    (LPBYTE)pTarget - sizeof(JMP_REL),
                                    pHook->backup,
                                    sizeof(JMP_REL) + sizeof(JMP_REL_SHORT)))
                                {
                                    status = MH_ERROR_MEMORY_PROTECT;
                                }
                            }
                            else if (status == MH_OK)
                            {
                                if (!MhReadMemory(pTarget, pHook->backup, sizeof(JMP_REL)))
                                    status = MH_ERROR_MEMORY_PROTECT;
                            }

                            if (status == MH_OK && ppOriginal != NULL)
                                *ppOriginal = pHook->pTrampoline;
                        }
                        else
                        {
                            status = MH_ERROR_MEMORY_ALLOC;
                        }
                    }
                    else
                    {
                        status = MH_ERROR_UNSUPPORTED_FUNCTION;
                    }

                    if (status != MH_OK)
                    {
                        FreeBuffer(pBuffer);
                    }
                }
                else
                {
                    status = MH_ERROR_MEMORY_ALLOC;
                }
            }
            else
            {
                status = MH_ERROR_ALREADY_CREATED;
            }
        }
        else
        {
            status = MH_ERROR_NOT_EXECUTABLE;
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_RemoveHook(LPVOID pTarget)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (g_isInitialized)
    {
        UINT pos = FindHookEntry(pTarget);
        if (pos != INVALID_HOOK_POS)
        {
            if (g_hooks.pItems[pos].isEnabled)
            {
                FROZEN_THREADS threads;
                status = Freeze(&threads, pos, ACTION_DISABLE);
                if (status == MH_OK)
                {
                    status = EnableHookLL(pos, FALSE);

                    Unfreeze(&threads);
                }
            }

            if (status == MH_OK)
            {
                FreeBuffer(g_hooks.pItems[pos].pTrampoline);
                DeleteHookEntry(pos);
            }
        }
        else
        {
            status = MH_ERROR_NOT_CREATED;
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
static MH_STATUS EnableHook(LPVOID pTarget, BOOL enable)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (g_isInitialized)
    {
        if (pTarget == MH_ALL_HOOKS)
        {
            status = EnableAllHooksLL(enable);
        }
        else
        {
            UINT pos = FindHookEntry(pTarget);
            if (pos != INVALID_HOOK_POS)
            {
                if (g_hooks.pItems[pos].isEnabled != enable)
                {
                    FROZEN_THREADS threads;
                    status = Freeze(&threads, pos, ACTION_ENABLE);
                    if (status == MH_OK)
                    {
                        status = EnableHookLL(pos, enable);

                        Unfreeze(&threads);
                    }
                }
                else
                {
                    status = enable ? MH_ERROR_ENABLED : MH_ERROR_DISABLED;
                }
            }
            else
            {
                status = MH_ERROR_NOT_CREATED;
            }
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_EnableHook(LPVOID pTarget)
{
    return EnableHook(pTarget, TRUE);
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_DisableHook(LPVOID pTarget)
{
    return EnableHook(pTarget, FALSE);
}

//-------------------------------------------------------------------------
static MH_STATUS QueueHook(LPVOID pTarget, BOOL queueEnable)
{
    MH_STATUS status = MH_OK;

    EnterSpinLock();

    if (g_isInitialized)
    {
        if (pTarget == MH_ALL_HOOKS)
        {
            UINT i;
            for (i = 0; i < g_hooks.size; ++i)
                g_hooks.pItems[i].queueEnable = queueEnable;
        }
        else
        {
            UINT pos = FindHookEntry(pTarget);
            if (pos != INVALID_HOOK_POS)
            {
                g_hooks.pItems[pos].queueEnable = queueEnable;
            }
            else
            {
                status = MH_ERROR_NOT_CREATED;
            }
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_QueueEnableHook(LPVOID pTarget)
{
    return QueueHook(pTarget, TRUE);
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_QueueDisableHook(LPVOID pTarget)
{
    return QueueHook(pTarget, FALSE);
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_ApplyQueued(VOID)
{
    MH_STATUS status = MH_OK;
    UINT i, first = INVALID_HOOK_POS;

    EnterSpinLock();

    if (g_isInitialized)
    {
        for (i = 0; i < g_hooks.size; ++i)
        {
            if (g_hooks.pItems[i].isEnabled != g_hooks.pItems[i].queueEnable)
            {
                first = i;
                break;
            }
        }

        if (first != INVALID_HOOK_POS)
        {
            FROZEN_THREADS threads;
            status = Freeze(&threads, ALL_HOOKS_POS, ACTION_APPLY_QUEUED);
            if (status == MH_OK)
            {
                for (i = first; i < g_hooks.size; ++i)
                {
                    PHOOK_ENTRY pHook = &g_hooks.pItems[i];
                    if (pHook->isEnabled != pHook->queueEnable)
                    {
                        status = EnableHookLL(i, pHook->queueEnable);
                        if (status != MH_OK)
                            break;
                    }
                }

                Unfreeze(&threads);
            }
        }
    }
    else
    {
        status = MH_ERROR_NOT_INITIALIZED;
    }

    LeaveSpinLock();

    return status;
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_CreateHookApiEx(
    LPCWSTR pszModule, LPCSTR pszProcName, LPVOID pDetour,
    LPVOID *ppOriginal, LPVOID *ppTarget)
{
    LPVOID pModule;
    LPVOID pTarget;

    pModule = MhNtFindModuleBase(pszModule);
    if (pModule == NULL)
        return MH_ERROR_MODULE_NOT_FOUND;

    pTarget = MhNtFindExportByName(pModule, pszProcName);
    if (pTarget == NULL)
        return MH_ERROR_FUNCTION_NOT_FOUND;

    if (ppTarget != NULL)
        *ppTarget = pTarget;

    return MH_CreateHook(pTarget, pDetour, ppOriginal);
}

//-------------------------------------------------------------------------
MH_STATUS WINAPI MH_CreateHookApi(
    LPCWSTR pszModule, LPCSTR pszProcName, LPVOID pDetour, LPVOID *ppOriginal)
{
    return MH_CreateHookApiEx(pszModule, pszProcName, pDetour, ppOriginal, NULL);
}

//-------------------------------------------------------------------------
const char *WINAPI MH_StatusToString(MH_STATUS status)
{
#define MH_ST2STR(x)    \
    case x:             \
        return #x;

    switch (status) {
        MH_ST2STR(MH_UNKNOWN)
        MH_ST2STR(MH_OK)
        MH_ST2STR(MH_ERROR_ALREADY_INITIALIZED)
        MH_ST2STR(MH_ERROR_NOT_INITIALIZED)
        MH_ST2STR(MH_ERROR_ALREADY_CREATED)
        MH_ST2STR(MH_ERROR_NOT_CREATED)
        MH_ST2STR(MH_ERROR_ENABLED)
        MH_ST2STR(MH_ERROR_DISABLED)
        MH_ST2STR(MH_ERROR_NOT_EXECUTABLE)
        MH_ST2STR(MH_ERROR_UNSUPPORTED_FUNCTION)
        MH_ST2STR(MH_ERROR_MEMORY_ALLOC)
        MH_ST2STR(MH_ERROR_MEMORY_PROTECT)
        MH_ST2STR(MH_ERROR_MODULE_NOT_FOUND)
        MH_ST2STR(MH_ERROR_FUNCTION_NOT_FOUND)
    }

#undef MH_ST2STR

    return "(unknown)";
}

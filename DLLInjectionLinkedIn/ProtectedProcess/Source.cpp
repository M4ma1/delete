#include <Windows.h>
#include <winerror.h>
#include <stdio.h>

// -----------------------------------------------------------------------
// Метод 1: защита через UpdateProcThreadAttribute
// PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON
//
// Суть: процесс нельзя применить эту политику к самому себе через
// SetProcessMitigationPolicy *до* его старта. Поэтому процесс проверяет,
// был ли он запущен с флагом STOP_ARG. Если нет — он порождает дочернюю
// копию самого себя уже с нужной митигацией, а сам завершается.
// -----------------------------------------------------------------------

#define LOCAL_BLOCKDLLPOLICY
#ifdef LOCAL_BLOCKDLLPOLICY
#define STOP_ARG "protected"
#endif

// -----------------------------------------------------------------------
// CreateProcessWithBlockDllPolicy
// Запускает lpProcessPath с политикой блокировки не-Microsoft DLL.
// Возвращает PID, хендл процесса и хендл потока через OUT-параметры.
// -----------------------------------------------------------------------
BOOL CreateProcessWithBlockDllPolicy(
    IN  LPSTR   lpProcessPath,
    OUT DWORD*  dwProcessId,
    OUT HANDLE* hProcess,
    OUT HANDLE* hThread)
{
    STARTUPINFOEXA          SiEx      = { 0 };
    PROCESS_INFORMATION     Pi        = { 0 };
    SIZE_T                  sAttrSize = NULL;

    if (lpProcessPath == NULL)
        return FALSE;

    RtlSecureZeroMemory(&SiEx, sizeof(STARTUPINFOEXA));
    RtlSecureZeroMemory(&Pi,   sizeof(PROCESS_INFORMATION));

    SiEx.StartupInfo.cb      = sizeof(STARTUPINFOEXA);
    SiEx.StartupInfo.dwFlags = EXTENDED_STARTUPINFO_PRESENT;

    // Шаг 1: узнаём нужный размер буфера для списка атрибутов
    InitializeProcThreadAttributeList(NULL, 1, NULL, &sAttrSize);

    LPPROC_THREAD_ATTRIBUTE_LIST pAttrBuf =
        (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, sAttrSize);

    // Шаг 2: инициализируем список атрибутов
    if (!InitializeProcThreadAttributeList(pAttrBuf, 1, NULL, &sAttrSize)) {
        printf("[!] InitializeProcThreadAttributeList Failed With Error : %d\n",
               GetLastError());
        HeapFree(GetProcessHeap(), 0, pAttrBuf);
        return FALSE;
    }

    // Шаг 3: устанавливаем политику блокировки не-Microsoft DLL
    DWORD64 dwPolicy =
        PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON;

    if (!UpdateProcThreadAttribute(
            pAttrBuf, NULL,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &dwPolicy, sizeof(DWORD64),
            NULL, NULL))
    {
        printf("[!] UpdateProcThreadAttribute Failed With Error : %d\n",
               GetLastError());
        DeleteProcThreadAttributeList(pAttrBuf);
        HeapFree(GetProcessHeap(), 0, pAttrBuf);
        return FALSE;
    }

    SiEx.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)pAttrBuf;

    // Шаг 4: запускаем процесс с расширенными атрибутами
    if (!CreateProcessA(
            NULL,
            lpProcessPath,
            NULL,
            NULL,
            FALSE,
            EXTENDED_STARTUPINFO_PRESENT,
            NULL,
            NULL,
            &SiEx.StartupInfo,
            &Pi))
    {
        printf("[!] CreateProcessA Failed With Error : %d\n", GetLastError());
        DeleteProcThreadAttributeList(pAttrBuf);
        HeapFree(GetProcessHeap(), 0, pAttrBuf);
        return FALSE;
    }

    *dwProcessId = Pi.dwProcessId;
    *hProcess    = Pi.hProcess;
    *hThread     = Pi.hThread;

    DeleteProcThreadAttributeList(pAttrBuf);
    HeapFree(GetProcessHeap(), 0, pAttrBuf);

    if (*dwProcessId != NULL && *hProcess != NULL && *hThread != NULL)
        return TRUE;
    else
        return FALSE;
}

// -----------------------------------------------------------------------
// main
// -----------------------------------------------------------------------
int main(int argc, char* argv[])
{
    DWORD  dwProcessId = NULL;
    HANDLE hProcess    = NULL;
    HANDLE hThread     = NULL;

#ifdef LOCAL_BLOCKDLLPOLICY

    // Если STOP_ARG присутствует — процесс уже защищён, выполняем работу
    if (argc == 2 && strcmp(argv[1], STOP_ARG) == 0)
    {
        printf("[+] Process Is Now Protected With The Block Dll Policy\n");
        printf("[+] PID: %lu\n", GetCurrentProcessId());
        printf("[+] Counting (try to inject a DLL now)...\n\n");

        // --- Основная полезная нагрузка (бывший TargetProcess) ---
        int i = 0;
        while (TRUE)
        {
            printf("Processing - %d\n", i++);
            Sleep(1000);
        }
    }
    else
    {
        // STOP_ARG отсутствует — перезапускаем себя с митигацией
        printf("[!] Local Process Is Not Protected With The Block Dll Policy\n");

        // Получаем путь до текущего исполняемого файла
        CHAR pcFilename[MAX_PATH * 2];
        if (!GetModuleFileNameA(NULL, (LPSTR)&pcFilename, MAX_PATH * 2)) {
            printf("[!] GetModuleFileNameA Failed With Error : %d\n",
                   GetLastError());
            return -1;
        }

        // Формируем командную строку: "<путь>" STOP_ARG
        DWORD dwBufferSize = (DWORD)(lstrlenA(pcFilename) +
                                     lstrlenA(STOP_ARG) + 0xFF);
        CHAR* pcBuffer = (CHAR*)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, dwBufferSize);
        if (!pcBuffer)
            return -1;

        sprintf_s(pcBuffer, dwBufferSize, "%s %s", pcFilename, STOP_ARG);

        // Запускаем защищённый дочерний процесс
        if (!CreateProcessWithBlockDllPolicy(
                pcBuffer, &dwProcessId, &hProcess, &hThread))
        {
            HeapFree(GetProcessHeap(), 0, pcBuffer);
            return -1;
        }

        HeapFree(GetProcessHeap(), 0, pcBuffer);
        printf("[i] Protected process created with PID %lu\n", dwProcessId);
        printf("[i] This unprotected parent is now exiting.\n");
    }

#endif // LOCAL_BLOCKDLLPOLICY

    return 0;
}

# MinHook Syscall Fork

Форк оригинального [MinHook](https://github.com/TsudaKageyu/minhook), переделанный под `native x64 Windows` и backend на `Native API/syscall`.

Проект сохраняет знакомый публичный API MinHook (`MH_Initialize`, `MH_CreateHook`, `MH_EnableHook` и т.д.), но внутренняя реализация заметно отличается от upstream:

- библиотека работает только на `x64`;
- backend инициализируется через собственный `ntdll`-маршрут;
- часть критичных операций уходит с Win32 API на `Nt*` вызовы;
- для базового bootstrap используются прямые `syscall`-обертки в `src/nt_bootstrap_x64.asm`.

## Что изменено относительно MinHook

- Добавлен `nt_backend`, который поднимает clean-view `ntdll` и резолвит нужные `Nt*` экспорты из него.
- Операции памяти, работы с потоками и контекстом переведены на Native API слой (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtWriteVirtualMemory`, `NtSuspendThread`, `NtGetContextThread` и другие).
- Bootstrap для `NtOpenSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection` и `NtClose` выполнен через прямой `syscall`.
- Ветка явно ограничена `native x64` окружением и не предназначена для `x86`.

## Ограничения

- Поддерживается только `native x64 Windows`.
- CMake-сборка в текущем виде требует `MSVC` и `MASM`.
- В коде есть жесткая проверка версии системы в `src/nt_backend.h`: `10.0.26200`.
- Если backend не может подтвердить совместимость ОС или инициализировать clean `ntdll`, `MH_Initialize()` завершится ошибкой.

Это не универсальная drop-in замена для всех версий Windows, а специализированный форк под конкретный syscall/native сценарий.

## Структура репозитория

- `include/MinHook.h` — публичный API.
- `src/hook.c` — основная логика hook/unhook.
- `src/nt_backend.c` / `src/nt_backend.h` — syscall/native backend.
- `src/nt_bootstrap_x64.asm` — минимальный bootstrap на прямых `syscall`.
- `src/trampoline.c` — построение trampoline.
- `build/VC*` и `build/MinGW` — сохраненные project files и build-скрипты.
- `CMakeLists.txt` — актуальная CMake-конфигурация для этой ветки.

## Сборка

Рекомендуемый вариант: отдельная out-of-tree сборка.

```powershell
cmake -S . -B build/local -A x64
cmake --build build/local --config Release
```

Что важно:

- собирать нужно на `x64 Windows`;
- для CMake-конфигурации нужен `MSVC`, потому что используется `ASM_MASM`;
- каталоги локальной сборки вроде `build/local`, `build/codex-x64` и другие сгенерированные output-директории должны оставаться вне git.

## Использование

Снаружи библиотека остается максимально близкой к обычному MinHook:

```c
#include <windows.h>
#include "MinHook.h"

MH_STATUS status = MH_Initialize();
if (status == MH_OK)
{
    status = MH_CreateHook(target, detour, &original);
    if (status == MH_OK)
        status = MH_EnableHook(target);
}
```

Если вы уже работали с MinHook, менять вызывающий код почти не придется. Основные отличия находятся внутри backend и требований к окружению.

## Зачем этот fork

Этот репозиторий нужен не как очередное зеркало upstream, а как отдельная ветка MinHook с syscall/native реализацией, где:

- минимизируется зависимость от привычного Win32 пути;
- контроль над низкоуровневыми операциями вынесен на `Nt*` слой;
- поведение библиотеки привязано к конкретной x64-конфигурации Windows.

## Лицензия и авторство

Основа проекта — оригинальный MinHook авторства Tsuda Kageyu. Условия лицензии сохранены в [LICENSE.txt](LICENSE.txt), список авторов — в [AUTHORS.txt](AUTHORS.txt).

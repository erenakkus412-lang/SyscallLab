#include "CETEnumSpoofer.hpp"
#include "IndirectSyscall.hpp"
#include <cstdarg>
#include <vector>
#include <windows.h>

namespace SyscallLab::CETEnum {

    // Veri yapısını dışarı taşıdık ki hem Callback hem Invoke görebilsin
    struct CallData {
        DWORD ssn;
        PVOID gadget;
        std::vector<ULONG_PTR> args;
        NTSTATUS result;
    };

    // Thread Pool Callback fonksiyonu (3. parametre eklendi)
    static VOID NTAPI WorkerCallback(PTP_CALLBACK_INSTANCE Instance, PVOID Context, PTP_WORK Work) {
        CallData* data = static_cast<CallData*>(Context);
        auto& p = data->args;

        // Thread Pool içinden Indirect Syscall'u çağırıyoruz
        data->result = IndirectSyscall::Invoke(
            data->ssn, data->gadget, (DWORD)p.size(),
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10]);
    }

    bool Initialize() {
        return true;
    }

    NTSTATUS Invoke(DWORD ssn, PVOID syscallGadget, DWORD argCount, ...) {
        if (!ssn || !syscallGadget) return (NTSTATUS)0xC000000D; // STATUS_INVALID_PARAMETER

        // Argümanları topla
        va_list args;
        va_start(args, argCount);
        std::vector<ULONG_PTR> v;
        for (DWORD i = 0; i < argCount; ++i) v.push_back(va_arg(args, ULONG_PTR));
        va_end(args);
        while (v.size() < 11) v.push_back(0);

        // Thread Pool iş verisi (Aynı struct'ı kullanıyoruz)
        CallData data = { ssn, syscallGadget, v, (NTSTATUS)0xC0000001 };

        // Windows Thread Pool API'sini kullanarak işi meşru bir thread'e devret
        PTP_WORK work = CreateThreadpoolWork(WorkerCallback, &data, nullptr);
        if (!work) return (NTSTATUS)0xC0000001; // STATUS_UNSUCCESSFUL

        SubmitThreadpoolWork(work);
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        CloseThreadpoolWork(work);

        return data.result;
    }
}
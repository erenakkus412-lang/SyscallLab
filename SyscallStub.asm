; ============================================================
;  SyscallStub.asm - MASM x64
;  NTSTATUS DoIndirectSyscall(
;     DWORD ssn, PVOID gadget,
;     ULONG_PTR a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
;
;  Cagri (fastcall): RCX=ssn, RDX=gadget, R8=a1, R9=a2
;                    [rsp+0x28]=a3, [rsp+0x30]=a4, [rsp+0x38]=a5... [rsp+0x68]=a11
;
;  Hedef (syscall convention): R10=a1, RDX=a2, R8=a3, R9=a4
;                              [rsp+0x28]=a5, [rsp+0x30]=a6 ... [rsp+0x58]=a11
;
;  Tum argumanlar 2 slot (16 byte) asagi kaymali.
;  Kaydirma yukaridan asagiya dogru yapilmali (yoksa overwrite).
; ============================================================

.code

DoIndirectSyscall PROC FRAME
    .endprolog

    mov     r11, rdx                ; r11 = gadget
    mov     eax, ecx                ; eax = ssn

    ; --- Register argumanlarini syscall convention'a tasi ---
    mov     r10, r8                 ; a1 -> R10
    mov     rdx, r9                 ; a2 -> RDX
    mov     r8,  qword ptr [rsp+28h]; a3 -> R8
    mov     r9,  qword ptr [rsp+30h]; a4 -> R9

    ; --- Stack argumanlarini yukaridan asagiya kaydir (a5..a11) ---
    mov     rcx, qword ptr [rsp+38h]
    mov     qword ptr [rsp+28h], rcx    ; a5 -> [rsp+0x28]
    mov     rcx, qword ptr [rsp+40h]
    mov     qword ptr [rsp+30h], rcx    ; a6 -> [rsp+0x30]
    mov     rcx, qword ptr [rsp+48h]
    mov     qword ptr [rsp+38h], rcx    ; a7
    mov     rcx, qword ptr [rsp+50h]
    mov     qword ptr [rsp+40h], rcx    ; a8
    mov     rcx, qword ptr [rsp+58h]
    mov     qword ptr [rsp+48h], rcx    ; a9
    mov     rcx, qword ptr [rsp+60h]
    mov     qword ptr [rsp+50h], rcx    ; a10
    mov     rcx, qword ptr [rsp+68h]
    mov     qword ptr [rsp+58h], rcx    ; a11

    ; --- ntdll icindeki syscall;ret gadget'ina atla ---
    ; Gadget 'syscall' calistirir, 'ret' ile cagirana doner
    jmp     r11

DoIndirectSyscall ENDP

END
; ============================================================
;  CETStub.asm - MASM x64
;  CET (Shadow Stack) uyumlu syscall stub'i
;
;  NTSTATUS DoCETSafeSyscall(ssn, gadget, a1..a11)
;
;  Cagri (fastcall): RCX=ssn, RDX=gadget, R8=a1, R9=a2
;                    [rsp+0x28]=a3, [rsp+0x30]=a4 ... [rsp+0x68]=a11
;
;  Hedef (syscall convention): R10=a1, RDX=a2, R8=a3, R9=a4
;                              [rsp+0x28]=a5 ... [rsp+0x58]=a11
; ============================================================

EXTERN g_CETSavedRsp:QWORD
EXTERN g_CETSavedRet:QWORD

.code

DoCETSafeSyscall PROC FRAME
    .endprolog

    ; --- Orijinal baglami sakla ---
    mov     qword ptr [g_CETSavedRsp], rsp
    mov     rax, qword ptr [rsp]            ; orijinal return adresi
    mov     qword ptr [g_CETSavedRet], rax

    ; --- Parametreleri al ---
    mov     r11, rdx                        ; r11 = syscall;ret gadget
    mov     eax, ecx                        ; eax = SSN

    ; --- Syscall argumanlarini hazirla ---
    mov     r10, r8                         ; a1 -> R10
    mov     rdx, r9                         ; a2 -> RDX
    mov     r8,  qword ptr [rsp+28h]        ; a3 -> R8
    mov     r9,  qword ptr [rsp+30h]        ; a4 -> R9

    ; a5..a11 -> syscall yiginina kaydir
    mov     rcx, qword ptr [rsp+38h]
    mov     qword ptr [rsp+28h], rcx        ; a5
    mov     rcx, qword ptr [rsp+40h]
    mov     qword ptr [rsp+30h], rcx        ; a6
    mov     rcx, qword ptr [rsp+48h]
    mov     qword ptr [rsp+38h], rcx        ; a7
    mov     rcx, qword ptr [rsp+50h]
    mov     qword ptr [rsp+40h], rcx        ; a8
    mov     rcx, qword ptr [rsp+58h]
    mov     qword ptr [rsp+48h], rcx        ; a9
    mov     rcx, qword ptr [rsp+60h]
    mov     qword ptr [rsp+50h], rcx        ; a10
    mov     rcx, qword ptr [rsp+68h]
    mov     qword ptr [rsp+58h], rcx        ; a11

    ; --- Golge yigin isaretcisini senkronize et ---
    ; MASM hata verdigi icin dogrudan opcode yaziyoruz (db):
    ; rdsspq rcx    -> F3 0F 1E C9
    ; incsspq rcx,1 -> F3 0F AE E9 01
    db 0F3h, 0Fh, 01Eh, 0C9h, 0F3h, 0Fh, 0AEh, 0E9h, 01h

    ; --- [rsp]'yi CETCleanup adresiyle degistir ---
    ; 'syscall; ret' gadget'indaki 'ret', [rsp]'deki adrese doner.
    lea     rax, CETCleanup
    mov     qword ptr [rsp], rax

    ; --- ntdll'deki 'syscall; ret' gadget'ina JMP ile atla ---
    jmp     r11

DoCETSafeSyscall ENDP

; ============================================================
;  CETCleanup - syscall donusunde 'ret' buraya getirir
; ============================================================
CETCleanup PROC
    ; Orijinal RSP ve return adresini geri yukle
    mov     rsp, qword ptr [g_CETSavedRsp]
    ; 'ret' yerine 'jmp' ile orijinal return adresine don
    jmp     qword ptr [g_CETSavedRet]
CETCleanup ENDP

END
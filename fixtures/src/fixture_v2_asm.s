# Clean-room Win64 COFF assembly module for fixture_v2.dll.
# Changes relative to fixture_v1_asm.s:
#   - Adds `v2_asm_padding` at top so all asm RVAs shift.
#   - Mutates `hook_clean_frame`'s prologue (extra `push r12`, `sub rsp, 0x28`,
#     plus RIP-relative `mov r12d, dword ptr [rip + g_v2_prologue_flag]` inside
#     the first 14 bytes) while keeping the body/string/constant anchor identical
#     so cross-build reloc matches it and flags PROLOGUE_CHANGED!

.intel_syntax noprefix

.section .rdata,"dr"
.p2align 3
.globl "??_7type_info@@6B@"
"??_7type_info@@6B@":
    .quad 0
    .quad 0

.p2align 3
.globl str_hook_target
str_hook_target:
    .asciz "CALLSCOPE_HOOK_TARGET"

.p2align 3
.globl str_cold_chunk
str_cold_chunk:
    .asciz "CALLSCOPE_COLD_CHUNK"

.p2align 2
.globl g_rip_anchor_val
g_rip_anchor_val:
    .long 0x13572468
.globl g_rip_anchor_val2
g_rip_anchor_val2:
    .long 0x24681357
.globl g_v2_prologue_flag
g_v2_prologue_flag:
    .long 0x00000001

.text

# Padding function shifting all asm RVAs in v2.
.globl v2_asm_padding
.p2align 4
v2_asm_padding:
    mov eax, ecx
    xor eax, 0x55667788
    imul eax, eax, 11
    add eax, edx
    ret
.Lv2_asm_padding_end:
    int3

.globl _purecall
.p2align 4
_purecall:
    ud2
    ret
.Lpurecall_end:
    int3

# MUTATED hook_clean_frame in v2:
#   - Extra `push r12` (2B) + `sub rsp, 0x28` (PrologSize=9, different .xdata!)
#   - RIP-relative load `mov r12d, dword ptr [rip + g_v2_prologue_flag]` at
#     offset 9..16 (strictly inside the 14-byte steal window -> PROLOGUE_CHANGED!)
#   - Body retains exact `"CALLSCOPE_HOOK_TARGET"` xref + `0x1337C0DE` constant.
.globl hook_clean_frame
.p2align 4
hook_clean_frame:
    push rbx                                      # 1B (0..1)
    push rsi                                      # 1B (1..2)
    push rdi                                      # 1B (2..3)
    push r12                                      # 2B (3..5)
    sub rsp, 0x28                                 # 4B (5..9)   <- PrologSize = 9
    mov r12d, dword ptr [rip + g_v2_prologue_flag]# 7B (9..16)  <- RIP-rel inside 14B!
    mov rbx, rcx
    mov esi, edx
    xor edi, edi
    imul ebx, esi
    add ebx, 0x1337C0DE
    lea rax, [rip + str_hook_target]
    movzx edi, byte ptr [rax]
    add ebx, edi
    add ebx, r12d
    mov eax, ebx
    add rsp, 0x28
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.Lhook_clean_frame_end:
    int3

.globl hook_rip_in_prologue
.p2align 4
hook_rip_in_prologue:
    lea rax, [rip + g_rip_anchor_val]
    add ecx, dword ptr [rip + g_rip_anchor_val2]
    mov edx, dword ptr [rax]
    xor edx, ecx
    imul eax, edx, 5
    add eax, 0x42
    ret
.Lhook_rip_in_prologue_end:
    int3

.globl hook_chained_cold
.p2align 4
hook_chained_cold:
    push rbx
    push rsi
    sub rsp, 0x28
    mov ebx, ecx
    mov esi, edx
    test ebx, ebx
    jz hook_chained_cold_coldpart
    imul eax, ebx, 7
    add eax, esi
    add eax, 0x2026
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
.Lhook_chained_cold_end:
    int3

.globl hook_short_leaf
.p2align 4
hook_short_leaf:
    xor eax, eax
    ret
.Lhook_short_leaf_end:
    int3

.globl hook_branch_into_prologue
.p2align 4
hook_branch_into_prologue:
    xor eax, eax
.Lbranch_prologue_loop:
    add eax, ecx
    add eax, 7
    dec edx
    sub ecx, 1
    xor eax, 0x15
    test edx, edx
    jg .Lbranch_prologue_loop
    ret
.Lhook_branch_into_prologue_end:
    int3

.globl hook_chained_cold_coldpart
.p2align 4
hook_chained_cold_coldpart:
    lea rax, [rip + str_cold_chunk]
    movzx eax, byte ptr [rax]
    add eax, esi
    xor eax, 0x55AA
    add eax, 13
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
.Lhook_chained_cold_coldpart_end:
    int3

.globl icf_twin_a
.p2align 4
icf_twin_a:
    mov eax, ecx
    imul eax, eax, 0x29
    add eax, edx
    xor eax, 0x11223344
    ret
.Licf_twin_a_end:
    int3

.globl icf_twin_b
.p2align 4
icf_twin_b:
    mov eax, ecx
    imul eax, eax, 0x29
    add eax, edx
    xor eax, 0x11223344
    ret
.Licf_twin_b_end:
    int3

.globl call_inferred_leaf
.p2align 4
call_inferred_leaf:
    sub rsp, 0x28
    call inferred_leaf_helper
    add eax, 0x77
    add rsp, 0x28
    ret
.Lcall_inferred_leaf_end:
    int3

.globl inferred_leaf_helper
.p2align 4
inferred_leaf_helper:
    lea eax, [rcx + rcx*4 + 0x19]
    xor eax, 0x334455
    ret
.Linferred_leaf_helper_end:
    int3

.section .xdata,"dr"
.p2align 2

.Lxdata_v2_asm_padding:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_purecall:
    .byte 0x01, 0x00, 0x00, 0x00

# hook_clean_frame v2: PrologSize=9, 5 codes (+1 pad slot):
#   off 9: UWOP_ALLOC_SMALL (0x28 -> 0x42)
#   off 5: UWOP_PUSH_NONVOL r12(12) -> 0xC0
#   off 3: UWOP_PUSH_NONVOL rdi(7)  -> 0x70
#   off 2: UWOP_PUSH_NONVOL rsi(6)  -> 0x60
#   off 1: UWOP_PUSH_NONVOL rbx(3)  -> 0x30
.Lxdata_hook_clean_frame:
    .byte 0x01, 0x09, 0x05, 0x00
    .byte 0x09, 0x42
    .byte 0x05, 0xC0
    .byte 0x03, 0x70
    .byte 0x02, 0x60
    .byte 0x01, 0x30
    .byte 0x00, 0x00

.Lxdata_hook_rip_in_prologue:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_hook_chained_primary:
    .byte 0x01, 0x06, 0x03, 0x00
    .byte 0x06, 0x42
    .byte 0x02, 0x60
    .byte 0x01, 0x30
    .byte 0x00, 0x00

.Lxdata_hook_short_leaf:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_hook_branch_into_prologue:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_hook_chained_cold:
    .byte 0x21, 0x00, 0x00, 0x00
    .rva hook_chained_cold
    .rva .Lhook_chained_cold_end
    .rva .Lxdata_hook_chained_primary

.Lxdata_icf_twin_a:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_icf_twin_b:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_call_inferred_leaf:
    .byte 0x01, 0x04, 0x01, 0x00
    .byte 0x04, 0x42
    .byte 0x00, 0x00

.section .pdata,"dr"
.p2align 2
    .rva v2_asm_padding
    .rva .Lv2_asm_padding_end
    .rva .Lxdata_v2_asm_padding

    .rva _purecall
    .rva .Lpurecall_end
    .rva .Lxdata_purecall

    .rva hook_clean_frame
    .rva .Lhook_clean_frame_end
    .rva .Lxdata_hook_clean_frame

    .rva hook_rip_in_prologue
    .rva .Lhook_rip_in_prologue_end
    .rva .Lxdata_hook_rip_in_prologue

    .rva hook_chained_cold
    .rva .Lhook_chained_cold_end
    .rva .Lxdata_hook_chained_primary

    .rva hook_short_leaf
    .rva .Lhook_short_leaf_end
    .rva .Lxdata_hook_short_leaf

    .rva hook_branch_into_prologue
    .rva .Lhook_branch_into_prologue_end
    .rva .Lxdata_hook_branch_into_prologue

    .rva hook_chained_cold_coldpart
    .rva .Lhook_chained_cold_coldpart_end
    .rva .Lxdata_hook_chained_cold

    .rva icf_twin_a
    .rva .Licf_twin_a_end
    .rva .Lxdata_icf_twin_a

    .rva icf_twin_b
    .rva .Licf_twin_b_end
    .rva .Lxdata_icf_twin_b

    .rva call_inferred_leaf
    .rva .Lcall_inferred_leaf_end
    .rva .Lxdata_call_inferred_leaf

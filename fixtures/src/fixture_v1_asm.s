# Clean-room Win64 COFF assembly module for fixture_v1.dll.
# Provides:
#   - Minimal MSVC RTTI `??_7type_info@@6B@` stub & `_purecall` stub
#   - Deterministic hook-safety test functions:
#       * hook_clean_frame          (standard Win64 prologue, clean >=14B, no RIP-relocs)
#       * hook_rip_in_prologue      (RIP-relative addressing at offset 0 and +7)
#       * hook_short_leaf           (3-byte leaf function < 5B)
#       * hook_branch_into_prologue (loop jumping back to offset +2 inside prologue)
#       * hook_chained_cold         (non-contiguous cold chunk linked via UNW_FLAG_CHAININFO)
#   - ICF identical twins (icf_twin_a, icf_twin_b)
#   - Non-.pdata inferred leaf helper (call_inferred_leaf -> inferred_leaf_helper)

.intel_syntax noprefix

# ---------------------------------------------------------------------------
# Read-only data: type_info vtable stub + distinct string & RIP anchors
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# Code (.text) - functions appear in strictly ascending address order to match
# the .pdata entries declared below.
# ---------------------------------------------------------------------------
.text

# Pure-virtual call stub referenced by BaseA's vtable slots 4 & 5.
.globl _purecall
.p2align 4
_purecall:
    ud2
    ret
.Lpurecall_end:
    int3

# 1. hook_clean_frame:
#    Prologue (7 bytes): push rbx; push rsi; push rdi; sub rsp, 0x20
#    Clean >=14B prefix (0..14) with zero RIP-rel operands and zero branches
#    into prologue. References "CALLSCOPE_HOOK_TARGET" safely past offset 24.
.globl hook_clean_frame
.p2align 4
hook_clean_frame:
    push rbx                        # 1B (0..1)
    push rsi                        # 1B (1..2)
    push rdi                        # 1B (2..3)
    sub rsp, 0x20                   # 4B (3..7)   <- PrologSize = 7
    mov rbx, rcx                    # 3B (7..10)
    mov esi, edx                    # 2B (10..12)
    xor edi, edi                    # 2B (12..14) <- exact 14B clean boundary
    imul ebx, esi                   # 3B (14..17)
    add ebx, 0x1337C0DE             # 6B (17..23)
    lea rax, [rip + str_hook_target]
    movzx edi, byte ptr [rax]
    add ebx, edi
    mov eax, ebx
    add rsp, 0x20
    pop rdi
    pop rsi
    pop rbx
    ret
.Lhook_clean_frame_end:
    int3

# 2. hook_rip_in_prologue:
#    First instruction (offset 0, 7B) and second instruction (offset 7, 6B)
#    both use RIP-relative memory addressing inside the 5B and 14B steal windows.
.globl hook_rip_in_prologue
.p2align 4
hook_rip_in_prologue:
    lea rax, [rip + g_rip_anchor_val]     # 7B (0..7) RIP-rel!
    add ecx, dword ptr [rip + g_rip_anchor_val2] # 6B (7..13) RIP-rel!
    mov edx, dword ptr [rax]
    xor edx, ecx
    imul eax, edx, 5
    add eax, 0x42
    ret
.Lhook_rip_in_prologue_end:
    int3

# 3. hook_chained_cold (PRIMARY CHUNK):
#    Standard prologue (6B): push rbx; push rsi; sub rsp, 0x28.
#    Jumps to non-contiguous cold chunk `hook_chained_cold_coldpart` placed
#    AFTER hook_short_leaf and hook_branch_into_prologue!
.globl hook_chained_cold
.p2align 4
hook_chained_cold:
    push rbx                        # 1B (0..1)
    push rsi                        # 1B (1..2)
    sub rsp, 0x28                   # 4B (2..6)   <- PrologSize = 6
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

# 4. hook_short_leaf:
#    Tiny 3-byte leaf function (< 5B) -> cannot accept 5B or 14B inline detour.
.globl hook_short_leaf
.p2align 4
hook_short_leaf:
    xor eax, eax                    # 2B (0..2)
    ret                             # 1B (2..3)
.Lhook_short_leaf_end:
    int3

# 5. hook_branch_into_prologue:
#    20-byte function with backward loop branch targeting offset +2
#    (strictly inside BOTH 5B and 14B stolen prologue windows!).
.globl hook_branch_into_prologue
.p2align 4
hook_branch_into_prologue:
    xor eax, eax                    # 2B (0..2)
.Lbranch_prologue_loop:             # offset +2!
    add eax, ecx                    # 2B (2..4)
    add eax, 7                      # 3B (4..7)
    dec edx                         # 2B (7..9)
    sub ecx, 1                      # 3B (9..12)
    xor eax, 0x15                   # 3B (12..15)
    test edx, edx                   # 2B (15..17)
    jg .Lbranch_prologue_loop       # 2B (17..19) -> jumps back to +2!
    ret                             # 1B (19..20)
.Lhook_branch_into_prologue_end:
    int3

# 6. hook_chained_cold_coldpart (NON-CONTIGUOUS COLD CHUNK):
#    Separated from `hook_chained_cold` by hook_short_leaf and
#    hook_branch_into_prologue. Linked back via UNW_FLAG_CHAININFO in .xdata!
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

# 7. ICF byte-identical twins (exact same 16-byte machine code body).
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

# 8. Non-.pdata leaf function discovery test:
#    `call_inferred_leaf` has a .pdata entry and calls `inferred_leaf_helper`,
#    which intentionally has NO .pdata entry (valid Win64 pure leaf).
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

# ---------------------------------------------------------------------------
# .xdata (UNWIND_INFO records)
# ---------------------------------------------------------------------------
.section .xdata,"dr"
.p2align 2

.Lxdata_purecall:
    .byte 0x01, 0x00, 0x00, 0x00

# hook_clean_frame: PrologSize=7, 4 codes:
#   off 7: UWOP_ALLOC_SMALL (0x20 -> info=(32/8)-1=3 -> 0x32)
#   off 3: UWOP_PUSH_NONVOL rdi(7) -> 0x70
#   off 2: UWOP_PUSH_NONVOL rsi(6) -> 0x60
#   off 1: UWOP_PUSH_NONVOL rbx(3) -> 0x30
.Lxdata_hook_clean_frame:
    .byte 0x01, 0x07, 0x04, 0x00
    .byte 0x07, 0x32
    .byte 0x03, 0x70
    .byte 0x02, 0x60
    .byte 0x01, 0x30

.Lxdata_hook_rip_in_prologue:
    .byte 0x01, 0x00, 0x00, 0x00

# hook_chained_cold primary: PrologSize=6, 3 codes (+1 pad slot):
#   off 6: UWOP_ALLOC_SMALL (0x28 -> info=(40/8)-1=4 -> 0x42)
#   off 2: UWOP_PUSH_NONVOL rsi(6) -> 0x60
#   off 1: UWOP_PUSH_NONVOL rbx(3) -> 0x30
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

# hook_chained_cold_coldpart: Version=1, Flags=UNW_FLAG_CHAININFO(4) -> 0x21
.Lxdata_hook_chained_cold:
    .byte 0x21, 0x00, 0x00, 0x00
    .rva hook_chained_cold
    .rva .Lhook_chained_cold_end
    .rva .Lxdata_hook_chained_primary

.Lxdata_icf_twin_a:
    .byte 0x01, 0x00, 0x00, 0x00

.Lxdata_icf_twin_b:
    .byte 0x01, 0x00, 0x00, 0x00

# call_inferred_leaf: PrologSize=4, 1 code (+1 pad slot):
#   off 4: UWOP_ALLOC_SMALL (0x28 -> 0x42)
.Lxdata_call_inferred_leaf:
    .byte 0x01, 0x04, 0x01, 0x00
    .byte 0x04, 0x42
    .byte 0x00, 0x00

# ---------------------------------------------------------------------------
# .pdata (RUNTIME_FUNCTION entries, strictly sorted by BeginAddress!)
# NOTE: inferred_leaf_helper is intentionally omitted from .pdata!
# ---------------------------------------------------------------------------
.section .pdata,"dr"
.p2align 2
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

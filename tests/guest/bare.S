// The smallest guest: writes a line to standard output and exits with 42, with two raw
// system calls. No imports, no ntdll. NtWriteFile = 8, NtTerminateProcess = 0x2C.
        .text
        .globl start
start:
#if defined(__x86_64__)
        sub  $0x68, %rsp
        mov  $8, %ecx                    // standard output: the second handle the kernel makes
        xor  %edx, %edx
        xor  %r8d, %r8d
        xor  %r9d, %r9d
        lea  0x58(%rsp), %rax
        mov  %rax, 0x20(%rsp)           // IoStatusBlock
        lea  msg(%rip), %rax
        mov  %rax, 0x28(%rsp)
        movq $(end - msg), 0x30(%rsp)
        movq $0, 0x38(%rsp)
        movq $0, 0x40(%rsp)
        call write
        mov  $-1, %rcx
        mov  $42, %edx
        mov  %rcx, %r10
        mov  $0x2C, %eax
        syscall
        int3
write:  mov  %rcx, %r10
        mov  $8, %eax
        syscall
        ret
#else
        sub  sp, sp, #0x40
        mov  x0, #8
        mov  x1, #0
        mov  x2, #0
        mov  x3, #0
        add  x4, sp, #0x30
        adrp x5, msg
        add  x5, x5, :lo12:msg
        mov  x6, #(end - msg)
        mov  x7, #0
        str  xzr, [sp]
        svc  #8
        mov  x0, #-1
        mov  x1, #42
        svc  #0x2C
        brk  #0
#endif
        .section .rdata,"dr"
msg:    .ascii "hello from a bare PE\n"
end:

OPTION PROLOGUE:NONE
OPTION EPILOGUE:NONE

_TEXT SEGMENT

PUBLIC MhBootstrapNtOpenSection
PUBLIC MhBootstrapNtMapViewOfSection
PUBLIC MhBootstrapNtUnmapViewOfSection
PUBLIC MhBootstrapNtClose

MhBootstrapNtOpenSection PROC
    mov r10, rcx
    mov eax, 37h
    syscall
    ret
MhBootstrapNtOpenSection ENDP

MhBootstrapNtMapViewOfSection PROC
    mov r10, rcx
    mov eax, 28h
    syscall
    ret
MhBootstrapNtMapViewOfSection ENDP

MhBootstrapNtUnmapViewOfSection PROC
    mov r10, rcx
    mov eax, 2Ah
    syscall
    ret
MhBootstrapNtUnmapViewOfSection ENDP

MhBootstrapNtClose PROC
    mov r10, rcx
    mov eax, 0Fh
    syscall
    ret
MhBootstrapNtClose ENDP

_TEXT ENDS
END

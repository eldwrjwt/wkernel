// The system calls of bare.c, with the numbers that they have in Windows 11 24H2 on both processors.
// wkernel reads this file too, for a start without ntdll.dll.
CALL(NtWaitForSingleObject, 4)
CALL(NtWriteFile, 8)
CALL(NtSetEvent, 14)
CALL(NtAllocateVirtualMemory, 24)
CALL(NtMapViewOfSection, 40)
CALL(NtTerminateProcess, 44)
CALL(NtCreateEvent, 72)
CALL(NtCreateSection, 74)
CALL(NtProtectVirtualMemory, 80)
CALL(NtCreateUserProcess, 209)
CALL(NtFlushInstructionCache, 241)

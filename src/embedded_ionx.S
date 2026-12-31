// Embedded ionx-core daemon binary (built by Makefile from vendor/ionx-core).
.section .rodata
.balign 16
.global ionx_core_bin_start
.type ionx_core_bin_start, %object
ionx_core_bin_start:
.incbin "build/ionx_core_daemon"
.global ionx_core_bin_end
.type ionx_core_bin_end, %object
ionx_core_bin_end:
.byte 0

.section .note.GNU-stack,"",%progbits

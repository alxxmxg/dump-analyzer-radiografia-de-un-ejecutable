option casemap:none

; Funciones de la API de Windows (kernel32.dll)
extern GetStdHandle     : proc
extern WriteFile        : proc
extern ReadFile         : proc
extern CreateFileA      : proc
extern CloseHandle      : proc
extern GetCommState     : proc
extern SetCommState     : proc
extern SetCommTimeouts  : proc
extern Sleep            : proc
extern ExitProcess      : proc

; Constantes de Windows
STD_INPUT_HANDLE      equ -10
STD_OUTPUT_HANDLE     equ -11
GENERIC_READ          equ 80000000h
GENERIC_WRITE         equ 40000000h
FILE_SHARE_READ       equ 1
OPEN_EXISTING         equ 3
FILE_ATTRIBUTE_NORMAL equ 80h
INVALID_HANDLE_VALUE  equ -1

; Macro para imprimir cadenas terminadas en 0
PRINT_STR MACRO texto
    lea rcx, texto
    call ImprimirCadena
ENDM

.data
    ; <-- CAMBIA EL NUMERO DE COM AQUI SI TU ARDUINO USA OTRO PUERTO (EJ. COM4) -->
    comPort         db "\\.\COM6", 0

    msgTitulo       db "=== RADIOGRAFIA DE UN EJECUTABLE (DUMP ANALYZER) ===", 13, 10, 0
    msgPedirRuta    db "Escribe la ruta del archivo .exe (ej. normal.exe o sospechoso.exe): ", 13, 10, "> ", 0
    msgErrorArchivo db 13, 10, "[ERROR] No se pudo abrir el archivo. Verifica el nombre.", 13, 10, 0
    msgNoEsPE       db 13, 10, "[ERROR] El archivo no es un ejecutable PE valido.", 13, 10, 0
    
    msgEntry        db 13, 10, "AddressOfEntryPoint (RVA): 0x", 0
    msgTime         db 13, 10, "TimeDateStamp (Hex):       0x", 0
    msgNumSec       db 13, 10, "Numero de secciones:       0x", 0
    msgSecTitulo    db 13, 10, 13, 10, "--- SECCIONES ENCONTRADAS ---", 13, 10, 0
    msgImpTitulo    db 13, 10, "--- TABLA DE IMPORTACIONES (DLLs) ---", 13, 10, 0
    msgGuion        db "  - ", 0
    msgSalto        db 13, 10, 0

    msgResAlerta    db 13, 10, "[DIAGNOSTICO] ALERTA: Ejecutable empaquetado (UPX) o TimeDateStamp=0.", 13, 10, 0
    msgResNormal    db 13, 10, "[DIAGNOSTICO] NORMAL: Ejecutable limpio.", 13, 10, 0

    msgComAbriendo  db 13, 10, "[ARDUINO] Conectando puerto serie y esperando reinicio (2s)...", 13, 10, 0
    msgComError     db "[ARDUINO] No se pudo abrir el puerto COM. Revisa el numero o cierra el Monitor Serie.", 13, 10, 0
    msgHandshakeOk  db "[ARDUINO] Handshake exitoso (PC: 'H' -> Arduino: 'K').", 13, 10, 0
    msgHandshakeErr db "[ARDUINO] El Arduino no respondio al saludo 'H'.", 13, 10, 0
    msgCmdAlerta    db "[ARDUINO] Comando 'A' enviado -> LED PARPADEANDO (Confirmacion: '1').", 13, 10, 0
    msgCmdNormal    db "[ARDUINO] Comando 'N' enviado -> LED APAGADO (Confirmacion: '0').", 13, 10, 0

.data?
    hStdIn          dq ?
    hStdOut         dq ?
    hFile           dq ?
    hCom            dq ?
    bytesRead       dd ?
    bytesWritten    dd ?
    
    rutaExe         db 260 dup(?)
    hexBuffer       db 16 dup(?)
    secNameBuf      db 12 dup(?)
    
    pSectionTable   dq ?
    numSections     dw ?
    timeStamp       dd ?
    importRva       dd ?
    esSospechoso    db ?
    txByte          db ?
    rxByte          db ?

    dcbStruct       db 28 dup(?)        ; Estructura DCB de Windows (28 bytes)
    timeoutsStruct  dd 5 dup(?)         ; Estructura COMMTIMEOUTS (20 bytes)
    
    fileBuffer      db 2097152 dup(?)   ; Buffer de 2 MB para el .exe

.code

; -------------------------------------------------------------------------
; Procedimiento: ImprimirCadena
; -------------------------------------------------------------------------
ImprimirCadena PROC
    push rsi
    sub rsp, 30h
    mov rsi, rcx
    xor r8d, r8d

contar_len:
    cmp byte ptr [rsi + r8], 0
    je fin_len
    inc r8
    jmp contar_len

fin_len:
    test r8, r8
    jz salir_imp
    mov rcx, hStdOut
    mov rdx, rsi
    lea r9, bytesWritten
    mov qword ptr [rsp+20h], 0
    call WriteFile

salir_imp:
    add rsp, 30h
    pop rsi
    ret
ImprimirCadena ENDP

; -------------------------------------------------------------------------
; Procedimiento: ImprimirHex32
; -------------------------------------------------------------------------
ImprimirHex32 PROC
    push rbx
    sub rsp, 20h
    mov eax, ecx
    lea rbx, hexBuffer
    mov ecx, 8

bucle_hex:
    mov edx, eax
    and edx, 0Fh
    cmp dl, 9
    jbe es_digito
    add dl, 7
es_digito:
    add dl, '0'
    mov [rbx + rcx - 1], dl
    shr eax, 4
    dec ecx
    jnz bucle_hex

    mov byte ptr [rbx + 8], 0
    lea rcx, hexBuffer
    call ImprimirCadena

    add rsp, 20h
    pop rbx
    ret
ImprimirHex32 ENDP

; -------------------------------------------------------------------------
; Procedimiento: RvaToOffset
; -------------------------------------------------------------------------
RvaToOffset PROC
    mov r8, pSectionTable
    movzx r9d, numSections
    xor r10d, r10d

buscar_sec:
    cmp r10d, r9d
    jge no_encontrada
    mov eax, [r8 + 0Ch]
    mov edx, [r8 + 10h]
    add edx, eax
    cmp ecx, eax
    jb siguiente_sec
    cmp ecx, edx
    jae siguiente_sec

    sub ecx, eax
    add ecx, [r8 + 14h]
    mov eax, ecx
    ret

siguiente_sec:
    add r8, 28h
    inc r10d
    jmp buscar_sec

no_encontrada:
    xor eax, eax
    ret
RvaToOffset ENDP

; -------------------------------------------------------------------------
; Procedimiento: AnalizarPE
; -------------------------------------------------------------------------
AnalizarPE PROC
    push rbx
    push rsi
    push rdi
    sub rsp, 20h

    lea rbx, fileBuffer
    mov esSospechoso, 0

    ; 1. Verificar firma DOS ("MZ")
    cmp word ptr [rbx], 5A4Dh
    jne invalido_pe

    ; 2. Saltar a cabecera PE (e_lfanew en +0x3C)
    mov eax, [rbx + 3Ch]
    lea rsi, [rbx + rax]

    ; 3. Verificar firma NT ("PE\0\0")
    cmp dword ptr [rsi], 00004550h
    jne invalido_pe

    ; 4. Leer NumberOfSections (+0x06) y TimeDateStamp (+0x08)
    mov ax, [rsi + 6]
    mov numSections, ax

    mov eax, [rsi + 8]
    mov timeStamp, eax
    test eax, eax
    jnz revisar_entry
    mov esSospechoso, 1             ; TimeDateStamp == 0 -> Alerta forense

revisar_entry:
    PRINT_STR msgEntry
    mov ecx, [rsi + 28h]
    call ImprimirHex32

    PRINT_STR msgTime
    mov ecx, timeStamp
    call ImprimirHex32

    PRINT_STR msgNumSec
    movzx ecx, numSections
    call ImprimirHex32

    ; 5. Tabla de Secciones
    movzx eax, word ptr [rsi + 14h]
    lea rdi, [rsi + 18h]
    add rdi, rax
    mov pSectionTable, rdi

    PRINT_STR msgSecTitulo
    movzx ecx, numSections
    test ecx, ecx
    jz revisar_imports

bucle_secciones:
    push rcx
    mov rax, [rdi]
    mov qword ptr [secNameBuf], rax
    mov byte ptr [secNameBuf + 8], 0

    cmp byte ptr [secNameBuf], 'U'
    jne imprimir_sec
    cmp byte ptr [secNameBuf + 1], 'P'
    jne imprimir_sec
    cmp byte ptr [secNameBuf + 2], 'X'
    jne imprimir_sec
    mov esSospechoso, 1             ; Seccion UPX -> Alerta forense

imprimir_sec:
    PRINT_STR msgGuion
    PRINT_STR secNameBuf
    PRINT_STR msgSalto

    add rdi, 28h
    pop rcx
    dec ecx
    jnz bucle_secciones

revisar_imports:
    cmp word ptr [rsi + 18h], 020Bh
    je es_64bits
    mov eax, [rsi + 80h]
    jmp procesar_imports
es_64bits:
    mov eax, [rsi + 90h]

procesar_imports:
    mov importRva, eax
    PRINT_STR msgImpTitulo
    mov ecx, importRva
    test ecx, ecx
    jz mostrar_diagnostico
    call RvaToOffset
    test eax, eax
    jz mostrar_diagnostico

    lea rdi, [rbx + rax]

bucle_dlls:
    mov ecx, [rdi + 0Ch]
    test ecx, ecx
    jz mostrar_diagnostico

    call RvaToOffset
    test eax, eax
    jz mostrar_diagnostico

    lea rsi, [rbx + rax]
    PRINT_STR msgGuion
    mov rcx, rsi
    call ImprimirCadena
    PRINT_STR msgSalto

    add rdi, 14h
    jmp bucle_dlls

mostrar_diagnostico:
    cmp esSospechoso, 1
    je alerta_pe
    PRINT_STR msgResNormal
    jmp salir_pe
alerta_pe:
    PRINT_STR msgResAlerta
    jmp salir_pe

invalido_pe:
    PRINT_STR msgNoEsPE

salir_pe:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
AnalizarPE ENDP

; -------------------------------------------------------------------------
; Procedimiento: ComunicarseArduino
; Abre el puerto COM a 9600 baudios, ejecuta Handshake ('H'->'K') y envia resultado
; -------------------------------------------------------------------------
ComunicarseArduino PROC
    push rbx
    push rsi
    sub rsp, 48h

    PRINT_STR msgComAbriendo

    ; 1. Abrir puerto COM en modo lectura y escritura
    lea rcx, comPort
    mov edx, GENERIC_READ or GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], OPEN_EXISTING
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], 0
    call CreateFileA

    cmp rax, INVALID_HANDLE_VALUE
    je error_com
    mov hCom, rax

    ; 2. Configurar DCB (9600 baudios, 8 bits, sin paridad, 1 bit parada)
    lea rbx, dcbStruct
    mov dword ptr [rbx], 28         ; DCBlength = 28 bytes
    mov rcx, hCom
    mov rdx, rbx
    call GetCommState

    mov dword ptr [rbx + 4], 9600   ; BaudRate = 9600
    mov byte ptr [rbx + 18], 8      ; ByteSize = 8
    mov byte ptr [rbx + 19], 0      ; Parity = NOPARITY
    mov byte ptr [rbx + 20], 0      ; StopBits = ONESTOPBIT

    mov rcx, hCom
    mov rdx, rbx
    call SetCommState

    ; 3. Configurar tiempos de espera (Timeouts)
    lea rsi, timeoutsStruct
    mov dword ptr [rsi], 50         ; ReadIntervalTimeout
    mov dword ptr [rsi + 4], 50     ; ReadTotalTimeoutMultiplier
    mov dword ptr [rsi + 8], 1000   ; ReadTotalTimeoutConstant (1 seg)
    mov dword ptr [rsi + 12], 50    ; WriteTotalTimeoutMultiplier
    mov dword ptr [rsi + 16], 1000  ; WriteTotalTimeoutConstant
    mov rcx, hCom
    mov rdx, rsi
    call SetCommTimeouts

    ; 4. Esperar 2000 ms a que el Arduino termine de reiniciar tras abrir el puerto
    mov ecx, 2000
    call Sleep

    ; 5. HANDSHAKE: Enviar 'H' al Arduino
    mov txByte, 'H'
    mov rcx, hCom
    lea rdx, txByte
    mov r8d, 1
    lea r9, bytesWritten
    mov qword ptr [rsp+20h], 0
    call WriteFile

    ; Leer respuesta 'K' del Arduino
    mov rxByte, 0
    mov rcx, hCom
    lea rdx, rxByte
    mov r8d, 1
    lea r9, bytesRead
    mov qword ptr [rsp+20h], 0
    call ReadFile

    cmp rxByte, 'K'
    jne fallo_handshake
    PRINT_STR msgHandshakeOk

    ; 6. Enviar resultado del analisis ('A' = Alerta, 'N' = Normal)
    cmp esSospechoso, 1
    je enviar_alerta
    mov txByte, 'N'
    jmp transmitir_resultado
enviar_alerta:
    mov txByte, 'A'

transmitir_resultado:
    mov rcx, hCom
    lea rdx, txByte
    mov r8d, 1
    lea r9, bytesWritten
    mov qword ptr [rsp+20h], 0
    call WriteFile

    ; Leer confirmacion final ('1' o '0')
    mov rxByte, 0
    mov rcx, hCom
    lea rdx, rxByte
    mov r8d, 1
    lea r9, bytesRead
    mov qword ptr [rsp+20h], 0
    call ReadFile

    cmp rxByte, '1'
    je confirmo_alerta
    PRINT_STR msgCmdNormal
    jmp cerrar_com
confirmo_alerta:
    PRINT_STR msgCmdAlerta
    jmp cerrar_com

fallo_handshake:
    PRINT_STR msgHandshakeErr

cerrar_com:
    mov rcx, hCom
    call CloseHandle
    jmp salir_com

error_com:
    PRINT_STR msgComError

salir_com:
    add rsp, 48h
    pop rsi
    pop rbx
    ret
ComunicarseArduino ENDP

; -------------------------------------------------------------------------
; Procedimiento Principal: main
; -------------------------------------------------------------------------
main PROC
    sub rsp, 48h

    mov ecx, STD_INPUT_HANDLE
    call GetStdHandle
    mov hStdIn, rax

    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    mov hStdOut, rax

    PRINT_STR msgTitulo
    PRINT_STR msgPedirRuta

    mov rcx, hStdIn
    lea rdx, rutaExe
    mov r8d, 255
    lea r9, bytesRead
    mov qword ptr [rsp+20h], 0
    call ReadFile

    lea rsi, rutaExe
    mov ecx, bytesRead
    test ecx, ecx
    jz abrir_archivo
limpiar_ruta:
    dec ecx
    mov al, [rsi + rcx]
    cmp al, 13
    je poner_nulo
    cmp al, 10
    je poner_nulo
    jmp abrir_archivo
poner_nulo:
    mov byte ptr [rsi + rcx], 0
    test ecx, ecx
    jnz limpiar_ruta

abrir_archivo:
    lea rcx, rutaExe
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov qword ptr [rsp+20h], OPEN_EXISTING
    mov qword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileA

    cmp rax, INVALID_HANDLE_VALUE
    je error_abrir
    mov hFile, rax

    mov rcx, hFile
    lea rdx, fileBuffer
    mov r8d, 2097152
    lea r9, bytesRead
    mov qword ptr [rsp+20h], 0
    call ReadFile

    mov rcx, hFile
    call CloseHandle

    call AnalizarPE
    call ComunicarseArduino
    jmp fin_programa

error_abrir:
    PRINT_STR msgErrorArchivo

fin_programa:
    xor ecx, ecx
    call ExitProcess
main ENDP

END
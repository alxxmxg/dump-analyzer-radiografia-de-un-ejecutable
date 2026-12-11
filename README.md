# Proyecto Integrador Final – Dump Analyzer (Radiografía de un Ejecutable PE)

## Integrantes
- **Julio Alejandro Magaña Núñez** – Desarrollo del analizador estático PE en ensamblador x86-64 (`pc/main.asm`), programación de registros UART0 y GPIO en ensamblador inline AVR (`arduino/main.ino`), integración serie (`COM6`) y validación en `x64dbg`.
- **Jesús Antonio Guzmán Ávila** – Implementación y pruebas de lectura de cabeceras PE (`IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS`, tabla de secciones e importaciones) y preparación de binarios de prueba (`normal.exe` y `sospechoso.exe`).
- **Erick Angel Godinez Ruiz** – Configuración y pruebas del protocolo de comunicación serie (*Handshake* `'H'`/`'K'` y envío de comandos `'A'`/`'N'`) a 9600 baudios (8N1) en Arduino Uno.

## Descripción
Analizador estático forense de archivos ejecutables de Windows (formato PE32/PE32+) desarrollado en ensamblador x86-64 (`UASM64` + `GoLink`) que inspecciona sin ejecución las cabeceras DOS/NT, el `AddressOfEntryPoint`, la tabla de secciones y las librerías DLL importadas. Detecta anomalías como marcas de tiempo borradas (`TimeDateStamp = 0`) o empaquetado `UPX` y transmite el diagnóstico por comunicación serie UART (9600 baudios, 8N1) mediante un protocolo *Handshake* (`H`/`K`) hacia un microcontrolador **Arduino Uno** programado con ensamblador inline AVR (`UDR0`, `UCSR0A/B/C`, `DDRB`, `PORTB`) para activar una alerta visual en el LED integrado (`PB5`).

## Estructura del repositorio
```text
/
├── pc/                               # Código fuente en ensamblador x64 (UASM) y binarios de prueba
│   ├── main.asm                      # Analizador PE y comunicación UART por puerto COM6
│   ├── main.exe                      # Ejecutable compilado y enlazado con GoLink
│   ├── normal.exe                    # Ejecutable limpio de prueba (TimeDateStamp: 0x0F287B86)
│   └── sospechoso.exe                # Ejecutable manipulado de prueba (TimeDateStamp: 0x00000000)
├── arduino/                          # Código del Arduino Uno (C + ASM inline AVR)
│   └── main.ino                      # Control directo de registros UART0 y GPIO (PB5)
├── docs/                             # Documentación adicional y evidencias de ejecución
│   └── diagramas/
│       ├── analisis_normal.png       # Salida en consola para normal.exe
│       ├── analisis_sospechoso.png   # Salida en consola para sospechoso.exe
│       └── validacion_x64dbg_rva.jpg # Cotejo en vivo: VS Code + x64dbg + Calculadora (RVA 0x00027B90)
└── README.md                         # Este archivo
```

## Cómo compilar y ejecutar

### PC (Windows x64)
1. Abrir una terminal en la carpeta `pc/` (asegurándose de que el Monitor Serie del IDE de Arduino esté cerrado para dejar libre el puerto `COM6`).
2. Ensamblar, enlazar y ejecutar:
```powershell
uasm64 -win64 main.asm
GoLink.exe main.obj kernel32.dll /fo main.exe /console /entry main
.\main.exe
```
3. Ingresar `normal.exe` para validar un ejecutable limpio (LED apagado) o `sospechoso.exe` para probar la detección de anomalías (LED parpadeando).

### Arduino (Arduino Uno — ATmega328P)
1. Abrir `arduino/main.ino` en el IDE de Arduino.
2. Seleccionar placa: **Arduino Uno** y el puerto serie asignado (`COM6`).
3. Subir el programa a la placa y cerrar el Monitor Serie antes de ejecutar `main.exe`.

## Declaración de IA
"Declaro que hemos utilizado herramientas de IA para comprender la estructura interna del formato Portable Executable (PE) de Windows, estructurar las llamadas a la API de `kernel32.dll` (`CreateFileA`, `SetCommState`, `WriteFile`, `ReadFile`) en ensamblador x64, configurar los registros UART y GPIO en ensamblador inline AVR para el ATmega328P y redactar la documentación técnica. Todo el código ha sido depurado y comprendido por el equipo. Adjuntamos los prompts principales como evidencia."

## Prompts utilizados
- **Prompt 1:** "Explica cómo navegar en ensamblador x86-64 (UASM) desde la firma MZ y el puntero e_lfanew (+0x3C) hasta la cabecera PE\0\0 para extraer AddressOfEntryPoint, TimeDateStamp, la tabla de secciones y convertir RVAs a offsets físicos."
- **Prompt 2:** "Cómo configurar un puerto COM a 9600 baudios (8N1) en Windows x64 usando CreateFileA, GetCommState, SetCommState y SetCommTimeouts desde ensamblador para enviar un saludo 'H' y recibir 'K' desde Arduino."
- **Prompt 3:** "Implementa en ensamblador inline AVR para ATmega328P la recepción y transmisión UART0 mediante los registros UBRR0H/L, UCSR0A/B/C y UDR0 a 9600 baudios, controlando el parpadeo del LED integrado en el pin PB5 con DDRB y PORTB sin usar Serial ni digitalWrite."


## Video de demostración
Demostración técnica en video (3 minutos): recorrido por el código `main.asm` y `main.ino`, análisis en vivo de `normal.exe` y `sospechoso.exe` con respuesta visual en el Arduino Uno (`COM6`) y validación de cabeceras en `x64dbg` (adjunto en la entrega final de Moodle).

## Enlace del video
https://youtu.be/DWdeRDJEYXQ

## Checkpoints
- [x] Entrega Final (Semana 16)
```
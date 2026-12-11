#define F_CPU 16000000UL
#include <avr/io.h>
#include <util/delay.h>

uint8_t alerta_activa = 0;

// Envía 1 byte hacia la PC usando ensamblador inline AVR
void uart_enviar_asm(uint8_t dato) {
    asm volatile (
        "1: \n\t"
        "lds r16, %0 \n\t"      // Lee registro de estado UCSR0A
        "sbrs r16, 5 \n\t"      // Salta la siguiente línea si UDRE0 (bit 5) es 1 (canal libre)
        "rjmp 1b \n\t"          // Si sigue ocupado, repite la espera
        "sts %1, %2 \n\t"       // Escribe el byte en UDR0 para transmitirlo
        :
        : "M" (_SFR_MEM_ADDR(UCSR0A)),
          "M" (_SFR_MEM_ADDR(UDR0)),
          "r" (dato)
        : "r16"
    );
}

// Revisa si llegó un byte desde la PC usando ensamblador inline AVR
uint8_t uart_recibir_asm() {
    uint8_t recibido = 0;
    asm volatile (
        "lds r16, %1 \n\t"      // Lee registro de estado UCSR0A
        "sbrs r16, 7 \n\t"      // Salta si RXC0 (bit 7) es 1 (hay un byte nuevo)
        "rjmp 1f \n\t"          // Si no llegó nada, termina y devuelve 0
        "lds %0, %2 \n\t"       // Lee el byte recibido desde UDR0
        "1: \n\t"
        : "+r" (recibido)
        : "M" (_SFR_MEM_ADDR(UCSR0A)),
          "M" (_SFR_MEM_ADDR(UDR0))
        : "r16"
    );
    return recibido;
}

void setup() {
    // 1. Configurar LED integrado (Pin 13 / PB5) como salida y apagarlo en ASM
    asm volatile (
        "sbi %0, 5 \n\t"        // Pone en 1 el bit 5 de DDRB (salida)
        "cbi %1, 5 \n\t"        // Pone en 0 el bit 5 de PORTB (LED apagado)
        :
        : "I" (_SFR_IO_ADDR(DDRB)),
          "I" (_SFR_IO_ADDR(PORTB))
    );

    // 2. Configurar UART a 9600 baudios (8N1) directamente en registros con ASM
    asm volatile (
        "ldi r16, 0 \n\t"
        "sts %0, r16 \n\t"              // UBRR0H = 0
        "ldi r16, 103 \n\t"
        "sts %1, r16 \n\t"              // UBRR0L = 103 (9600 baudios a 16 MHz)
        "ldi r16, (1<<4)|(1<<3) \n\t"   // Activa RXEN0 (bit 4) y TXEN0 (bit 3)
        "sts %2, r16 \n\t"              // Guarda en UCSR0B
        "ldi r16, (1<<2)|(1<<1) \n\t"   // Configura trama de 8 bits (UCSZ01 y UCSZ00)
        "sts %3, r16 \n\t"              // Guarda en UCSR0C
        :
        : "M" (_SFR_MEM_ADDR(UBRR0H)),
          "M" (_SFR_MEM_ADDR(UBRR0L)),
          "M" (_SFR_MEM_ADDR(UCSR0B)),
          "M" (_SFR_MEM_ADDR(UCSR0C))
        : "r16"
    );
}

void loop() {
    uint8_t comando = uart_recibir_asm();

    if (comando == 'H') {
        // Handshake: responde 'K' a la PC
        uart_enviar_asm('K');
    } 
    else if (comando == 'A') {
        // Alerta: activa el parpadeo y responde '1'
        alerta_activa = 1;
        uart_enviar_asm('1');
    } 
    else if (comando == 'N') {
        // Normal: apaga el LED con instruccion cbi en ASM y responde '0'
        alerta_activa = 0;
        asm volatile ("cbi %0, 5" : : "I" (_SFR_IO_ADDR(PORTB)));
        uart_enviar_asm('0');
    }

    // Parpadeo usando XOR (eor) en ensamblador sobre el bit 5 de PORTB
    if (alerta_activa == 1) {
        asm volatile (
            "in r16, %0 \n\t"           // Lee el estado actual de PORTB
            "ldi r17, (1<<5) \n\t"      // Carga máscara para el bit 5 (LED integrado)
            "eor r16, r17 \n\t"         // Invierte el bit (si estaba en 1 pasa a 0 y viceversa)
            "out %0, r16 \n\t"          // Escribe el nuevo estado en PORTB
            :
            : "I" (_SFR_IO_ADDR(PORTB))
            : "r16", "r17"
        );
        _delay_ms(150);
    }
}
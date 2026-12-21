# beacon

**Category:** Reverse · **Difficulty:** Easy · **Platform:** Atmel AVR (ATmega328P / Arduino Nano)

> A dusty board was pulled off a shelf. It has an ATmega328P, a 16 MHz crystal, and a single wire soldered to pin D9. The board chirps something out that pin whenever power is applied. Someone saved a copy of the firmware. Decode what it's trying to say. *Hint: the pin is labelled "TX".*

Files (per team, from the instance page): `beacon.elf` (not stripped, DWARF) and `beacon.hex`.

## What the firmware does
At power-on `main()` toggles **PB1 (D9)** as a **bit-banged UART TX, 9600 baud, 8N1, LSB first**, then halts. There is no string: every flag byte is unrolled into calls

```
tx(0); gap_bit();                       start bit
tx(b0); gap_bit(); ... tx(b7); gap_bit(); 8 data bits, LSB first
tx(1); gap_bit();                       stop bit
gap_byte();                             ~5 ms between characters
```
`tx(level)` sets/clears PORTB bit 1. The argument travels in **r24** (AVR calling convention).

## Step by step
1. `avr-nm beacon.elf` → `tx`, `gap_bit`, `gap_byte`, `main` (not stripped).
2. `avr-objdump -d --disassemble=main beacon.elf`:
   ```
   aa: ldi r24, 0x01 ; call <tx>     idle line high (not data)
   c2: ldi r24, 0x00 ; call <tx>     start bit
       call <gap_bit>
   cc: ldi r24, 0x01 ; call <tx>     data bit 0 (LSB)
   ...
   ```
3. Write the bits in call order (skip the first idle `tx(1)`), cut into 10-bit frames (0, 8 data, 1), rebuild each byte LSB first. `1 1 1 1 0 0 1 0` → 0x4F = `O`.
4. The bytes spell the flag.

Alternatives: simulate (`simavr`, SimulIDE/Wokwi serial monitor on D9 at 9600 8N1) or flash `beacon.hex` to a Nano and read D9 with a USB-UART.

## One-command PoC
```
python3 solve.py https://<instance>.euN.ctf.bracken.sh      # or: python3 solve.py beacon.elf
```
[`solve.py`](solve.py) is stdlib only: it reads the ELF symbol table, decodes the AVR `ldi r24` / `call` / `rcall` opcodes in `main()` itself (no avr-objdump needed) and rebuilds the UART frames.

Tested run:
```
[+] downloaded this team's beacon.elf (59268 bytes)
[+] 281 tx() calls in main() -> 28 UART frames
[+] decoded: OVERPASS{beacon_local8fb17a}
```

## Catches
- Skip the first `tx(1)` (idle), or every frame shifts.
- UART is LSB first.
- Other `ldi r24` lines load delay constants; only the value right before `call tx` counts.
- Each team's firmware carries its own flag.
